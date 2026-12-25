package com.voidsecurity.core.sync

import java.io.File
import java.net.InetSocketAddress
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import kotlinx.coroutines.test.runTest
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.eclipse.jgit.api.Git
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class SyncModuleTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun encodesEcdsaP256AndRsaPublicKeysToOpenSshFormat() {
        val ecGen = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }
        val ecPub = ecGen.generateKeyPair().public
        val encodedEc = OpenSshKeyEncoder.encodePublicKey(ecPub, "void-pixel")
        assertTrue(encodedEc.startsWith("ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY"))
        assertTrue(encodedEc.endsWith("void-pixel"))

        val rsaGen = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }
        val rsaPub = rsaGen.generateKeyPair().public
        val encodedRsa = OpenSshKeyEncoder.encodePublicKey(rsaPub, "void-rsa")
        assertTrue(encodedRsa.startsWith("ssh-rsa AAAAB3NzaC1yc2E"))
        assertTrue(encodedRsa.endsWith("void-rsa"))
    }

    @Test
    fun buildsCorrectGitHubDeepLinks() {
        assertEquals(
            "https://github.com/example/passwords/settings/keys/new",
            OpenSshKeyEncoder.buildGitHubKeyDeepLink("example/passwords"),
        )
        assertEquals(
            "https://github.com/settings/ssh/new",
            OpenSshKeyEncoder.buildGitHubKeyDeepLink(null),
        )
    }

    @Test
    fun githubDeviceFlowUploadsDeployKeyAndZeroizesToken() = runTest {
        val server = MockWebServer()
        server.enqueue(
            MockResponse()
                .setResponseCode(200)
                .setBody("""{"device_code":"dev123","user_code":"ABCD-EFGH","verification_uri":"https://github.com/login/device","expires_in":900,"interval":5}"""),
        )
        server.enqueue(
            MockResponse()
                .setResponseCode(200)
                .setBody("""{"id":99,"title":"Void Android","read_only":false}"""),
        )
        server.start()
        try {
            val base = server.url("/").toString().trimEnd('/')
            val client = GitHubDeviceFlowClient(
                clientId = "Ov23liTestId",
                webBaseUrl = base,
                apiBaseUrl = base,
            )
            val device = client.startDeviceFlow(accountWideKey = false)
            assertEquals("ABCD-EFGH", device.userCode)

            val token = "gho_super_secret_ephemeral_token".toCharArray()
            val key = client.installDeployKeyAndDiscardToken(
                accessToken = token,
                repoFullName = "example/passwords",
                title = "Void Android",
                publicKeyOpenSsh = "ecdsa-sha2-nistp256 AAAAtest void",
            )
            assertEquals(99L, key.id)
            assertEquals(false, key.readOnly)
            // Verify token buffer was completely zeroized after upload!
            assertTrue(token.all { it == '\u0000' })
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun jgitCloneCommitPullAndPushAgainstLocalBareRepo() = runTest {
        val bareDir = tempFolder.newFolder("remote.git")
        Git.init().setBare(true).setDirectory(bareDir).call().close()

        val cloneDir = File(tempFolder.root, "clone-a")
        val gitRepo = VaultGitRepository()
        gitRepo.cloneRepository(bareDir.toURI().toString(), cloneDir)

        File(cloneDir, "vault.json").writeText("""{"format":"void-native","version":1}""")
        val commitId = gitRepo.commitAll(cloneDir, "void: init vault")
        assertTrue(commitId.length == 40)

        val outcome = gitRepo.pullAndPush(cloneDir)
        assertTrue(outcome is GitSyncOutcome.Synced || outcome is GitSyncOutcome.UpToDate)

        val (isClean, dirtyCount) = gitRepo.getStatusSummary(cloneDir)
        assertTrue(isClean)
        assertEquals(0, dirtyCount)
    }

    @Test
    fun jgitInitRepositoryConfiguresOriginAndCommits() = runTest {
        val repoDir = File(tempFolder.root, "fresh-vault")
        val gitRepo = VaultGitRepository()
        val initialized = gitRepo.initRepository(repoDir, "git@github.com:example/vault.git")
        assertTrue(File(initialized, ".git").exists())

        File(initialized, "vault.json").writeText("""{"format":"void-native","version":1}""")
        val commitId = gitRepo.commitAll(initialized, "void: init vault")
        assertEquals(40, commitId.length)

        Git.open(initialized).use { git ->
            val origins = git.remoteList().call().filter { it.name == "origin" }
            assertEquals(1, origins.size)
            assertEquals("git@github.com:example/vault.git", origins.first().urIs.first().toString())
        }
    }

    @Test
    fun tofuServerKeyDatabasePreSeedsGitHubAndPinsNewHosts() {
        val knownHosts = File(tempFolder.root, ".ssh/known_hosts")
        val db = TofuServerKeyDatabase(knownHosts)

        val githubAddr = InetSocketAddress.createUnresolved("github.com", 22)
        val githubKeys = db.lookup("github.com", githubAddr, null)
        assertTrue("Expected GitHub host keys to be pre-seeded", githubKeys.isNotEmpty())

        val ecGen = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }
        val wrongKey = ecGen.generateKeyPair().public
        assertFalse(db.accept("github.com", githubAddr, wrongKey, null, null))

        val customAddr = InetSocketAddress.createUnresolved("git.example.com", 22)
        val firstKey = ecGen.generateKeyPair().public
        val rotatedKey = ecGen.generateKeyPair().public
        assertTrue(db.accept("git.example.com", customAddr, firstKey, null, null))
        assertTrue(db.accept("git.example.com", customAddr, firstKey, null, null))
        assertFalse(db.accept("git.example.com", customAddr, rotatedKey, null, null))
    }

    @Test
    fun formatGitErrorSurfacesDeepestRootCause() {
        val root = IllegalStateException("Permission denied (publickey)")
        val outer = RuntimeException("git@github.com:user/repo.git: remote hung up unexpectedly", root)
        val formatted = VaultGitRepository.formatGitError(outer)
        assertTrue(formatted.contains("remote hung up unexpectedly"))
        assertTrue(formatted.contains("Permission denied (publickey)"))
    }
}
