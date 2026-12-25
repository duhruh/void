package com.voidsecurity.core.sync

import com.voidsecurity.core.hardware.BiometricVaultKeystore
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import org.eclipse.jgit.api.Git
import org.eclipse.jgit.api.MergeResult
import org.eclipse.jgit.api.ResetCommand
import org.eclipse.jgit.api.TransportConfigCallback
import org.eclipse.jgit.transport.SshSessionFactory
import org.eclipse.jgit.transport.SshTransport
import org.eclipse.jgit.transport.URIish
import org.eclipse.jgit.transport.UsernamePasswordCredentialsProvider

@Serializable
data class MountedVaultConfig(
    val id: String,
    val alias: String,
    val remoteUrl: String,
    val localPath: String,
    val vaultKind: String, // "VOID_NATIVE", "AGE_GIT", "GOPASS_GPG"
    val useHttpsToken: Boolean = false,
)

sealed interface GitSyncOutcome {
    data class UpToDate(val headCommit: String) : GitSyncOutcome
    data class Synced(val headCommit: String, val pulledChanges: Boolean, val pushedChanges: Boolean) : GitSyncOutcome
    data class Conflict(val message: String, val conflictingPaths: List<String>) : GitSyncOutcome
    data class Error(val message: String) : GitSyncOutcome
}

/**
 * Pure JGit repository operations supporting:
 * - Hardware-backed SSH auth via [AndroidKeyStoreSshSessionFactory]
 * - HTTPS PAT auth fallback
 * - Opaque commit messages for `VoidNativeBackend` (`docs/void-native-format.md`)
 * - Offline-first local commit + fast-forward / pull-rebase sync
 */
class VaultGitRepository(
    private val sshSessionFactoryProvider: (() -> SshSessionFactory)? = null,
) {
    private fun transportCallback(): TransportConfigCallback {
        return TransportConfigCallback { transport ->
            if (transport is SshTransport && sshSessionFactoryProvider != null) {
                transport.sshSessionFactory = sshSessionFactoryProvider.invoke()
            }
        }
    }

    suspend fun initRepository(
        targetDir: File,
        remoteUrl: String? = null,
    ): File = withContext(Dispatchers.IO) {
        targetDir.mkdirs()
        val git = if (File(targetDir, ".git").exists()) {
            Git.open(targetDir)
        } else {
            Git.init().setDirectory(targetDir).call()
        }
        git.use { repo ->
            if (!remoteUrl.isNullOrBlank()) {
                val hasOrigin = repo.remoteList().call().any { it.name == "origin" }
                if (!hasOrigin) {
                    repo.remoteAdd()
                        .setName("origin")
                        .setUri(URIish(remoteUrl.trim()))
                        .call()
                }
            }
        }
        targetDir
    }

    suspend fun cloneRepository(
        remoteUrl: String,
        targetDir: File,
        httpsToken: String? = null,
    ): String = withContext(Dispatchers.IO) {
        if (targetDir.exists() && File(targetDir, ".git").exists()) {
            return@withContext Git.open(targetDir).use { it.repository.resolve("HEAD")?.name.orEmpty() }
        }
        targetDir.parentFile?.mkdirs()
        Git.cloneRepository()
            .setURI(remoteUrl)
            .setDirectory(targetDir)
            .apply {
                if (!httpsToken.isNullOrBlank()) {
                    setCredentialsProvider(UsernamePasswordCredentialsProvider("oauth2", httpsToken))
                } else {
                    setTransportConfigCallback(transportCallback())
                }
            }
            .call()
            .use { git ->
                git.repository.resolve("HEAD")?.name.orEmpty()
            }
    }

    suspend fun commitAll(
        repoDir: File,
        message: String,
        authorName: String = "Void Android",
        authorEmail: String = "void-android@local",
    ): String = withContext(Dispatchers.IO) {
        Git.open(repoDir).use { git ->
            git.add().addFilepattern(".").call()
            git.add().setUpdate(true).addFilepattern(".").call()
            val rev = git.commit()
                .setMessage(message)
                .setAuthor(authorName, authorEmail)
                .setCommitter(authorName, authorEmail)
                .setSign(false)
                .call()
            rev.name
        }
    }

    suspend fun pullAndPush(
        repoDir: File,
        httpsToken: String? = null,
    ): GitSyncOutcome = withContext(Dispatchers.IO) {
        try {
            Git.open(repoDir).use { git ->
                val hasRemote = git.remoteList().call().any { it.name == "origin" }
                if (!hasRemote) {
                    val head = git.repository.resolve("HEAD")?.name.orEmpty()
                    return@withContext GitSyncOutcome.UpToDate(head)
                }

                val beforeHead = git.repository.resolve("HEAD")?.name.orEmpty()
                val remoteRefs = runCatching {
                    git.lsRemote().setRemote("origin").setTransportConfigCallback(transportCallback()).call()
                }.getOrDefault(emptyList())

                if (remoteRefs.isNotEmpty()) {
                    val pullCmd = git.pull()
                        .setRebase(false)
                        .setTransportConfigCallback(transportCallback())
                    if (!httpsToken.isNullOrBlank()) {
                        pullCmd.setCredentialsProvider(UsernamePasswordCredentialsProvider("oauth2", httpsToken))
                    }
                    val pullRes = pullCmd.call()

                    if (!pullRes.isSuccessful) {
                        val conflicts = pullRes.mergeResult?.conflicts?.keys?.toList().orEmpty()
                        if (conflicts.isNotEmpty() || pullRes.mergeResult?.mergeStatus == MergeResult.MergeStatus.CONFLICTING) {
                            return@withContext GitSyncOutcome.Conflict(
                                message = "Concurrent remote changes detected. Review conflict entries.",
                                conflictingPaths = conflicts,
                            )
                        }
                        return@withContext GitSyncOutcome.Error("Git pull failed: ${pullRes.mergeResult?.mergeStatus}")
                    }
                }

                val afterPullHead = git.repository.resolve("HEAD")?.name.orEmpty()
                val pushed = runCatching {
                    val pushCmd = git.push()
                        .setTransportConfigCallback(transportCallback())
                    if (!httpsToken.isNullOrBlank()) {
                        pushCmd.setCredentialsProvider(UsernamePasswordCredentialsProvider("oauth2", httpsToken))
                    }
                    val results = pushCmd.call()
                    results.any { r -> r.remoteUpdates.any { it.status.name == "OK" } }
                }.getOrDefault(false)

                if (beforeHead == afterPullHead && !pushed) {
                    GitSyncOutcome.UpToDate(afterPullHead)
                } else {
                    GitSyncOutcome.Synced(
                        headCommit = afterPullHead,
                        pulledChanges = beforeHead != afterPullHead,
                        pushedChanges = pushed,
                    )
                }
            }
        } catch (e: Exception) {
            GitSyncOutcome.Error(e.message ?: "Git sync failed")
        }
    }

    suspend fun getStatusSummary(repoDir: File): Pair<Boolean, Int> = withContext(Dispatchers.IO) {
        if (!File(repoDir, ".git").exists()) return@withContext false to 0
        Git.open(repoDir).use { git ->
            val status = git.status().call()
            val dirtyCount = status.added.size + status.changed.size + status.modified.size +
                status.removed.size + status.untracked.size + status.missing.size
            status.isClean to dirtyCount
        }
    }

    suspend fun abortMerge(repoDir: File) = withContext(Dispatchers.IO) {
        Git.open(repoDir).use { git ->
            git.reset().setMode(ResetCommand.ResetType.HARD).call()
        }
    }

    companion object {
        fun withHardwareSsh(keystore: BiometricVaultKeystore): VaultGitRepository =
            VaultGitRepository {
                AndroidKeyStoreSshSessionFactory(keystore).createSshdSessionFactory()
            }
    }
}
