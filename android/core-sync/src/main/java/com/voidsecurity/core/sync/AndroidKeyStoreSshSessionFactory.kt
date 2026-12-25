package com.voidsecurity.core.sync

import com.voidsecurity.core.hardware.BiometricVaultKeystore
import java.io.File
import java.net.InetSocketAddress
import java.nio.file.Path
import java.security.KeyPair
import java.security.PublicKey
import java.security.Signature as JcaSignature
import org.apache.sshd.common.config.keys.KeyUtils
import org.apache.sshd.common.config.keys.PublicKeyEntry
import org.apache.sshd.common.config.keys.PublicKeyEntryResolver
import org.apache.sshd.common.session.SessionContext
import org.apache.sshd.common.signature.AbstractSignature
import org.apache.sshd.common.util.security.SecurityUtils
import org.eclipse.jgit.transport.CredentialsProvider
import org.eclipse.jgit.transport.sshd.JGitKeyCache
import org.eclipse.jgit.transport.sshd.ServerKeyDatabase
import org.eclipse.jgit.transport.sshd.SshdSessionFactory
import org.eclipse.jgit.transport.sshd.agent.ConnectorFactory

/**
 * Bridges a non-extractable hardware-backed AndroidKeyStore SSH keypair (`ECDSA P-256` or `RSA`)
 * directly into Apache MINA SSHD & JGit so Git SSH authentication signs inside StrongBox/TEE
 * without ever exporting private key material.
 *
 * Also configures an Android-safe writable SSH home directory, disables BouncyCastle/GSSAPI/agent
 * probes that fail on Android, and installs [TofuServerKeyDatabase] pre-seeded with GitHub's
 * official SSH host keys.
 */
class AndroidKeyStoreSshSessionFactory(
    private val keystore: BiometricVaultKeystore,
    private val sshHomeDir: File,
    private val keyAlias: String = BiometricVaultKeystore.SSH_KEY_ALIAS,
) {
    /**
     * Build a JGit [SshdSessionFactory] configured for Android and the hardware-backed key.
     */
    fun createSshdSessionFactory(): SshdSessionFactory {
        val sshDir = File(sshHomeDir, ".ssh")
        configureAndroidSshEnvironment(sshHomeDir, sshDir)
        val hwKeyPair: KeyPair = keystore.getOrCreateHardwareSshKeyPair(alias = keyAlias)
        val knownHostsFile = File(sshDir, "known_hosts")
        val serverKeyDb = TofuServerKeyDatabase(knownHostsFile)

        return object : SshdSessionFactory(JGitKeyCache(), null) {
            override fun getDefaultKeys(sshDir: File): Iterable<KeyPair> = listOf(hwKeyPair)
            override fun getDefaultIdentities(sshDir: File): List<Path> = emptyList()
            override fun getSshConfig(sshDir: File): File? = null
            override fun getConnectorFactory(): ConnectorFactory? = null
            override fun getDefaultPreferredAuthentications(): String = "publickey"
            override fun createServerKeyDatabase(homeDir: File, sshDir: File): ServerKeyDatabase =
                serverKeyDb
        }.apply {
            setHomeDirectory(sshHomeDir)
            setSshDirectory(sshDir)
        }
    }

    /**
     * Standalone hardware SSH signer helper wrapping AndroidKeyStore `Signature` into
     * Apache MINA SSHD wire format (`r || s` mpints for ECDSA P-256, raw bytes for RSA).
     */
    fun createHardwareSignature(isEcdsa: Boolean = true): AbstractSignature {
        val alg = if (isEcdsa) "SHA256withECDSA" else "SHA256withRSA"
        return AndroidHardwareSshSignature(
            algorithm = alg,
            isEcdsa = isEcdsa,
            keystore = keystore,
            keyAlias = keyAlias,
        )
    }

    companion object {
        fun configureAndroidSshEnvironment(homeDir: File, sshDir: File = File(homeDir, ".ssh")) {
            homeDir.mkdirs()
            sshDir.mkdirs()
            val currentHome = System.getProperty("user.home")
            if (currentHome.isNullOrBlank() || currentHome == "/") {
                System.setProperty("user.home", homeDir.absolutePath)
            }
            // Prevent MINA SSHD from binding Signature.getInstance() to Android's stripped "BC" provider
            // instead of letting Android JCA route hardware PrivateKeys to AndroidKeyStore.
            System.setProperty(SecurityUtils.REGISTER_BOUNCY_CASTLE_PROP, "false")
        }

        fun noopCredentialsProvider(): CredentialsProvider = object : CredentialsProvider() {
            override fun isInteractive(): Boolean = false
            override fun supports(vararg items: org.eclipse.jgit.transport.CredentialItem): Boolean = false
            override fun get(
                uri: org.eclipse.jgit.transport.URIish,
                vararg items: org.eclipse.jgit.transport.CredentialItem,
            ): Boolean = false
        }
    }
}

/**
 * Android-safe `known_hosts` database pre-seeded with GitHub's official SSH host keys.
 * Uses Trust-On-First-Use (TOFU) for other hosts and rejects any subsequent host key mismatch.
 */
class TofuServerKeyDatabase(private val knownHostsFile: File) : ServerKeyDatabase {

    init {
        ensureSeeded()
    }

    private fun ensureSeeded() {
        knownHostsFile.parentFile?.mkdirs()
        if (!knownHostsFile.exists() || knownHostsFile.length() == 0L) {
            knownHostsFile.writeText(GITHUB_KNOWN_HOSTS.joinToString("\n", postfix = "\n"))
        }
    }

    override fun lookup(
        connectAddress: String,
        remoteAddress: InetSocketAddress,
        config: ServerKeyDatabase.Configuration?,
    ): List<PublicKey> {
        ensureSeeded()
        val host = normalizeHost(connectAddress, remoteAddress)
        if (!knownHostsFile.exists()) return emptyList()
        val keys = mutableListOf<PublicKey>()
        knownHostsFile.forEachLine { rawLine ->
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#")) return@forEachLine
            val firstSpace = line.indexOf(' ')
            if (firstSpace <= 0) return@forEachLine
            val hostsField = line.substring(0, firstSpace)
            val keyPart = line.substring(firstSpace + 1).trim()
            val matchesHost = hostsField.split(',').any { it.trim().equals(host, ignoreCase = true) }
            if (!matchesHost) return@forEachLine
            runCatching {
                PublicKeyEntry.parsePublicKeyEntry(keyPart)
                    .resolvePublicKey(null, emptyMap(), PublicKeyEntryResolver.IGNORING)
            }.getOrNull()?.let { keys.add(it) }
        }
        return keys
    }

    override fun accept(
        connectAddress: String,
        remoteAddress: InetSocketAddress,
        serverKey: PublicKey,
        config: ServerKeyDatabase.Configuration?,
        provider: CredentialsProvider?,
    ): Boolean {
        val pinned = lookup(connectAddress, remoteAddress, config)
        if (pinned.isNotEmpty()) {
            return pinned.any { KeyUtils.compareKeys(it, serverKey) }
        }
        val host = normalizeHost(connectAddress, remoteAddress)
        val encoded = runCatching { PublicKeyEntry.toString(serverKey) }.getOrNull() ?: return false
        knownHostsFile.parentFile?.mkdirs()
        val prefix = if (knownHostsFile.exists() && knownHostsFile.length() > 0L) {
            val tail = runCatching { knownHostsFile.readText().lastOrNull() }.getOrNull()
            if (tail != null && tail != '\n') "\n" else ""
        } else {
            ""
        }
        knownHostsFile.appendText("$prefix$host $encoded\n")
        return true
    }

    private fun normalizeHost(connectAddress: String, remoteAddress: InetSocketAddress): String {
        val rawHost = connectAddress.trim().ifBlank { remoteAddress.hostString.orEmpty() }
            .substringAfter('@')
            .trim('[', ']')
            .substringBefore(':')
            .lowercase()
        val port = remoteAddress.port
        return if (port > 0 && port != 22) "[$rawHost]:$port" else rawHost
    }

    companion object {
        // Official GitHub SSH host keys from https://api.github.com/meta
        val GITHUB_KNOWN_HOSTS = listOf(
            "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
            "github.com ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=",
            "github.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk=",
        )
    }
}

private class AndroidHardwareSshSignature(
    algorithm: String,
    private val isEcdsa: Boolean,
    private val keystore: BiometricVaultKeystore,
    private val keyAlias: String,
) : AbstractSignature(algorithm) {

    private var activeSigner: JcaSignature? = null

    override fun initSigner(session: SessionContext?, key: java.security.PrivateKey) {
        activeSigner = keystore.createSshSignature(keyAlias)
    }

    override fun update(session: SessionContext?, hash: ByteArray, off: Int, len: Int) {
        activeSigner?.update(hash, off, len)
            ?: error("Hardware SSH signer not initialized")
    }

    override fun sign(session: SessionContext?): ByteArray {
        val raw = activeSigner?.sign() ?: error("Hardware SSH signer not initialized")
        return if (isEcdsa) OpenSshKeyEncoder.derEcdsaToSshSignature(raw) else raw
    }

    override fun verify(session: SessionContext?, sig: ByteArray): Boolean = false
}
