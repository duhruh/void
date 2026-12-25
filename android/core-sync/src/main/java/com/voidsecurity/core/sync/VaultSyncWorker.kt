package com.voidsecurity.core.sync

import android.content.Context
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Offline-first WorkManager background worker that pushes queued local vault commits
 * once network connectivity is available, with exponential backoff.
 */
class VaultSyncWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val repoPath = inputData.getString(KEY_REPO_PATH) ?: return Result.failure()
        val repoDir = File(repoPath)
        if (!repoDir.exists()) return Result.failure()

        val repo = VaultGitRepository()
        return when (repo.pullAndPush(repoDir)) {
            is GitSyncOutcome.UpToDate, is GitSyncOutcome.Synced -> Result.success()
            is GitSyncOutcome.Conflict -> Result.failure(
                workDataOf(KEY_ERROR to "Conflict requires review inside Void"),
            )
            is GitSyncOutcome.Error -> {
                if (runAttemptCount < 5) Result.retry() else Result.failure()
            }
        }
    }

    companion object {
        const val KEY_REPO_PATH = "repo_path"
        const val KEY_ERROR = "sync_error"
        private const val UNIQUE_PREFIX = "void_sync_"

        fun enqueueSync(context: Context, vaultId: String, repoPath: String) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()
            val req = OneTimeWorkRequestBuilder<VaultSyncWorker>()
                .setConstraints(constraints)
                .setInputData(workDataOf(KEY_REPO_PATH to repoPath))
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 15, TimeUnit.SECONDS)
                .build()
            WorkManager.getInstance(context).enqueueUniqueWork(
                "$UNIQUE_PREFIX$vaultId",
                ExistingWorkPolicy.REPLACE,
                req,
            )
        }
    }
}
