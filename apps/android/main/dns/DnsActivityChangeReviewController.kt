package org.privacage.android

import java.io.IOException
import java.util.concurrent.Executor
import java.util.concurrent.ExecutorService
import java.util.concurrent.Future
import java.util.concurrent.Executors
import java.util.UUID
import java.util.concurrent.RejectedExecutionException

internal enum class DnsActivityChangeReviewStartResult {
    STARTED,
    HISTORY_DISABLED,
    ALREADY_RUNNING,
    CLOSED,
    REJECTED
}

internal sealed interface DnsActivityChangeReviewState {
    object Idle : DnsActivityChangeReviewState
    object HistoryDisabled : DnsActivityChangeReviewState
    object Loading : DnsActivityChangeReviewState
    data class Completed(val report: String, val reviewId: String) : DnsActivityChangeReviewState
    data class Failed(val message: String) : DnsActivityChangeReviewState
    object Cancelled : DnsActivityChangeReviewState
}

internal data class DnsActivityChangeReviewPresentation(
    val message: String,
    val actionEnabled: Boolean
)

internal object DnsActivityChangeReviewPresenter {
    const val HISTORY_DISABLED_MESSAGE =
        "Local DNS history is disabled. Enable recording before reviewing new activity; saved history is not displayed while recording is off."
    const val HISTORY_READ_FAILED_MESSAGE =
        "Saved DNS history could not be authenticated or parsed. Existing data was preserved; inspect or clear it only if you intend to discard it."
    const val REVIEW_FAILED_MESSAGE =
        "The activity-change review could not be completed. Existing history was not changed; refresh the history and try again."
    const val START_FAILED_MESSAGE =
        "The activity-change review could not be started. Close and reopen the review screen before trying again."

    fun present(state: DnsActivityChangeReviewState): DnsActivityChangeReviewPresentation =
        when (state) {
            DnsActivityChangeReviewState.Idle -> DnsActivityChangeReviewPresentation(
                message = "No DNS activity-change review has been run.",
                actionEnabled = true
            )
            DnsActivityChangeReviewState.HistoryDisabled -> DnsActivityChangeReviewPresentation(
                message = HISTORY_DISABLED_MESSAGE,
                actionEnabled = true
            )
            DnsActivityChangeReviewState.Loading -> DnsActivityChangeReviewPresentation(
                message = "Validating retained DNS history and comparing the two six-hour windows...",
                actionEnabled = false
            )
            is DnsActivityChangeReviewState.Completed -> DnsActivityChangeReviewPresentation(
                message = state.report,
                actionEnabled = true
            )
            is DnsActivityChangeReviewState.Failed -> DnsActivityChangeReviewPresentation(
                message = state.message,
                actionEnabled = true
            )
            DnsActivityChangeReviewState.Cancelled -> DnsActivityChangeReviewPresentation(
                message = "DNS activity review cancelled because PrivaCage left the foreground. Start it again when ready.",
                actionEnabled = true
            )
        }

    fun presentStartResult(
        result: DnsActivityChangeReviewStartResult
    ): DnsActivityChangeReviewPresentation? = when (result) {
        DnsActivityChangeReviewStartResult.ALREADY_RUNNING -> DnsActivityChangeReviewPresentation(
            message = "A DNS activity-change review is already running.",
            actionEnabled = false
        )
        DnsActivityChangeReviewStartResult.CLOSED -> DnsActivityChangeReviewPresentation(
            message = "The DNS activity-change review is no longer available. Reopen PrivaCage and try again.",
            actionEnabled = false
        )
        DnsActivityChangeReviewStartResult.STARTED,
        DnsActivityChangeReviewStartResult.HISTORY_DISABLED,
        DnsActivityChangeReviewStartResult.REJECTED -> null
    }
}

/**
 * Runs a user-requested comparison without tying DNS-history parsing to the Activity lifecycle.
 *
 * The controller owns [worker]. Call [cancel] when the screen leaves the foreground and
 * [close] when its Activity is destroyed. Callback delivery is guarded by a request generation
 * so a cancelled or superseded read cannot replace newer UI state.
 */
internal class DnsActivityChangeReviewController(
    private val historyEnabled: () -> Boolean,
    private val worker: ExecutorService,
    private val callbackExecutor: Executor,
    private val onState: (DnsActivityChangeReviewState) -> Unit
) : AutoCloseable {
    companion object {
        private const val WORKER_THREAD_NAME = "PrivaCage-DNS-activity-change-review"

        fun create(
            historyEnabled: () -> Boolean,
            callbackExecutor: Executor,
            onState: (DnsActivityChangeReviewState) -> Unit
        ): DnsActivityChangeReviewController {
            val worker = Executors.newSingleThreadExecutor { command ->
                Thread(command, WORKER_THREAD_NAME).apply {
                    isDaemon = true
                }
            }
            return DnsActivityChangeReviewController(
                historyEnabled = historyEnabled,
                worker = worker,
                callbackExecutor = callbackExecutor,
                onState = onState
            )
        }
    }

    private val lock = Any()
    private var generation = 0L
    private var activeRequest = false
    private var closed = false
    private var task: Future<*>? = null

    fun review(
        reportProvider: () -> String
    ): DnsActivityChangeReviewStartResult {
        val requestId = synchronized(lock) {
            when {
                closed -> return DnsActivityChangeReviewStartResult.CLOSED
                activeRequest -> return DnsActivityChangeReviewStartResult.ALREADY_RUNNING
                else -> {
                    generation += 1
                    activeRequest = true
                    task = null
                    generation
                }
            }
        }

        val enabled = try {
            historyEnabled()
        } catch (_: Exception) {
            publish(requestId, DnsActivityChangeReviewState.Failed(DnsActivityChangeReviewPresenter.START_FAILED_MESSAGE))
            return DnsActivityChangeReviewStartResult.REJECTED
        }

        if (!enabled) {
            publish(requestId, DnsActivityChangeReviewState.HistoryDisabled)
            return DnsActivityChangeReviewStartResult.HISTORY_DISABLED
        }

        if (!publish(requestId, DnsActivityChangeReviewState.Loading)) {
            return DnsActivityChangeReviewStartResult.REJECTED
        }
        val submitted = try {
            worker.submit {
                runReport(requestId, reportProvider)
            }
        } catch (_: RejectedExecutionException) {
            publish(requestId, DnsActivityChangeReviewState.Failed(DnsActivityChangeReviewPresenter.START_FAILED_MESSAGE))
            return DnsActivityChangeReviewStartResult.REJECTED
        }

        synchronized(lock) {
            if (closed || generation != requestId || !activeRequest) {
                submitted.cancel(true)
            } else {
                task = submitted
            }
        }
        return DnsActivityChangeReviewStartResult.STARTED
    }

    private fun runReport(
        requestId: Long,
        reportProvider: () -> String
    ) {
        val result = try {
            val report = reportProvider()
            if (historyEnabled()) {
                DnsActivityChangeReviewState.Completed(report, UUID.randomUUID().toString())
            } else {
                DnsActivityChangeReviewState.HistoryDisabled
            }
        } catch (_: IOException) {
            DnsActivityChangeReviewState.Failed(DnsActivityChangeReviewPresenter.HISTORY_READ_FAILED_MESSAGE)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            DnsActivityChangeReviewState.Failed(DnsActivityChangeReviewPresenter.REVIEW_FAILED_MESSAGE)
        } catch (_: Exception) {
            DnsActivityChangeReviewState.Failed(DnsActivityChangeReviewPresenter.REVIEW_FAILED_MESSAGE)
        }
        publish(requestId, result)
    }

    fun cancel(): Boolean {
        val requestId = synchronized(lock) {
            if (closed || !activeRequest) return false
            generation += 1
            activeRequest = false
            task?.cancel(true)
            task = null
            generation
        }
        publish(requestId, DnsActivityChangeReviewState.Cancelled)
        return true
    }

    override fun close() {
        synchronized(lock) {
            if (closed) return
            closed = true
            generation += 1
            activeRequest = false
            task?.cancel(true)
            task = null
        }
        worker.shutdownNow()
    }

    private fun publish(
        requestId: Long,
        state: DnsActivityChangeReviewState
    ): Boolean {
        return try {
            callbackExecutor.execute {
                val deliver = synchronized(lock) {
                    if (closed || generation != requestId) {
                        false
                    } else {
                        if (state != DnsActivityChangeReviewState.Loading) {
                            activeRequest = false
                            task = null
                        }
                        true
                    }
                }
                if (deliver) onState(state)
            }
            true
        } catch (_: RejectedExecutionException) {
            val cancelledTask = synchronized(lock) {
                if (closed || generation != requestId) {
                    null
                } else {
                    generation += 1
                    activeRequest = false
                    task.also { task = null }
                }
            }
            cancelledTask?.cancel(true)
            false
        }
    }
}
