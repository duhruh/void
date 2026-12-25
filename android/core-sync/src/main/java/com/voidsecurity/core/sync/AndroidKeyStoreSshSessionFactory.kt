package com.voidsecurity.core.sync

import com.voidsecurity.core.hardware.BiometricVaultKeystore
import java.io.File
import java.security.KeyPair
import java.security.Signature as JcaSignature
import org.apache.sshd.common.session.SessionContext
import org.apache.sshd.common.signature.AbstractSignature
import org.eclipse.jgit.transport.CredentialsProvider
import org.eclipse.jgit.transport.sshd.JGitKeyCache
import org.eclipse.jgit.transport.sshd.SshdSessionFactory

/**
 * Bridges a non-extractable hardware-backed AndroidKeyStore SSH keypair (`ECDSA P-256` or `RSA`)
 * directly into Apache MINA SSHD & JGit so Git SSH authentication signs inside StrongBox/TEE
 * without ever exporting private key material.
 */
class AndroidKeyStoreSshSessionFactory(
    private val keystore: BiometricVaultKeystore,
    private val keyAlias: String = BiometricVaultKeystore.SSH_KEY_ALIAS,
) {
    /**
     * Build a JGit [SshdSessionFactory] configured to authenticate using the hardware-backed key.
     */
    fun createSshdSessionFactory(): SshdSessionFactory {
        val hwKeyPair: KeyPair = keystore.getOrCreateHardwareSshKeyPair(alias = keyAlias)

        return object : SshdSessionFactory(JGitKeyCache(), null) {
            override fun getDefaultKeys(sshDir: File): Iterable<KeyPair> = listOf(hwKeyPair)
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
