package org.privacage.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.UUID

class DnsActivityChangeReviewControllerTest {
    @Test
    fun disabledHistoryDoesNotInvokeTheReportProvider() {
        val states = CopyOnWriteArrayList<DnsActivityChangeReviewState>()
        var providerCalled = false
        val controller = createController(
            historyEnabled = { false },
            onState = { states.add(it) }
        )

        try {
            assertEquals(
                DnsActivityChangeReviewStartResult.HISTORY_DISABLED,
                controller.review {
                    providerCalled = true
                    "unexpected report"
                }
            )
            assertFalse(providerCalled)
            assertEquals(DnsActivityChangeReviewState.HistoryDisabled, states.single())
            assertEquals(
                DnsActivityChangeReviewPresenter.HISTORY_DISABLED_MESSAGE,
                DnsActivityChangeReviewPresenter.present(states.single()).message
            )
        } finally {
            controller.close()
        }
    }

    @Test
    fun successfulReviewPublishesLoadingBeforeTheCompletedReport() {
        val states = CopyOnWriteArrayList<DnsActivityChangeReviewState>()
        val completed = CountDownLatch(1)
        val controller = createController(onState = {
            states.add(it)
            if (it is DnsActivityChangeReviewState.Completed) completed.countDown()
        })

        try {
            assertEquals(
                DnsActivityChangeReviewStartResult.STARTED,
                controller.review { "bounded DNS report" }
            )
            await(completed)
            assertEquals(DnsActivityChangeReviewState.Loading, states.first())
            val completedState = states.last() as DnsActivityChangeReviewState.Completed
            assertEquals("bounded DNS report", completedState.report)
            assertEquals(completedState.reviewId, UUID.fromString(completedState.reviewId).toString())
            assertTrue(DnsActivityChangeReviewPresenter.present(completedState).actionEnabled)
        } finally {
            controller.close()
        }
    }

    @Test
    fun aSecondReviewCannotOverlapAnActiveHistoryRead() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val completed = CountDownLatch(1)
        val controller = createController(onState = {
            if (it is DnsActivityChangeReviewState.Completed) completed.countDown()
        })

        try {
            assertEquals(
                DnsActivityChangeReviewStartResult.STARTED,
                controller.review {
                    entered.countDown()
                    release.await()
                    "first report"
                }
            )
            await(entered)
            assertEquals(
                DnsActivityChangeReviewStartResult.ALREADY_RUNNING,
                controller.review { "second report must not run" }
            )
            release.countDown()
            await(completed)
        } finally {
            release.countDown()
            controller.close()
        }
    }

    @Test
    fun cancelInvalidatesLateResultsAndPublishesARecoverableState() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val finished = CountDownLatch(1)
        val states = CopyOnWriteArrayList<DnsActivityChangeReviewState>()
        val controller = createController(onState = { states.add(it) })

        try {
            assertEquals(
                DnsActivityChangeReviewStartResult.STARTED,
                controller.review {
                    entered.countDown()
                    try {
                        awaitReleaseIgnoringInterrupts(release)
                        "late report"
                    } finally {
                        finished.countDown()
                    }
                }
            )
            await(entered)
            assertTrue(controller.cancel())
            assertEquals(DnsActivityChangeReviewState.Cancelled, states.last())
            release.countDown()
            await(finished)
            assertFalse(states.any { it is DnsActivityChangeReviewState.Completed })
            assertTrue(DnsActivityChangeReviewPresenter.present(states.last()).actionEnabled)
            assertFalse(controller.cancel())
        } finally {
            release.countDown()
            controller.close()
        }
    }

    @Test
    fun closingTheActivityControllerSuppressesPendingCallbacks() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val finished = CountDownLatch(1)
        val states = CopyOnWriteArrayList<DnsActivityChangeReviewState>()
        val controller = createController(onState = { states.add(it) })

        assertEquals(
            DnsActivityChangeReviewStartResult.STARTED,
            controller.review {
                entered.countDown()
                try {
                    awaitReleaseIgnoringInterrupts(release)
                    "must not reach a destroyed Activity"
                } finally {
                    finished.countDown()
                }
            }
        )
        await(entered)
        controller.close()
        release.countDown()
        await(finished)

        assertFalse(states.any { it is DnsActivityChangeReviewState.Completed })
        assertEquals(DnsActivityChangeReviewState.Loading, states.last())
        assertEquals(DnsActivityChangeReviewStartResult.CLOSED, controller.review { "unused" })
    }

    @Test
    fun unreadableHistoryProducesAStableMessageWithoutLeakingTheException() {
        val states = CopyOnWriteArrayList<DnsActivityChangeReviewState>()
        val completed = CountDownLatch(1)
        val controller = createController(onState = {
            states.add(it)
            if (it is DnsActivityChangeReviewState.Failed) completed.countDown()
        })

        try {
            controller.review { throw IOException("private keystore diagnostic") }
            await(completed)
            val failure = states.last() as DnsActivityChangeReviewState.Failed
            assertEquals(DnsActivityChangeReviewPresenter.HISTORY_READ_FAILED_MESSAGE, failure.message)
            assertFalse(failure.message.contains("private keystore diagnostic"))
        } finally {
            controller.close()
        }
    }

    @Test
    fun unexpectedReadFailureExplainsThatHistoryWasNotChanged() {
        val states = CopyOnWriteArrayList<DnsActivityChangeReviewState>()
        val completed = CountDownLatch(1)
        val controller = createController(onState = {
            states.add(it)
            if (it is DnsActivityChangeReviewState.Failed) completed.countDown()
        })

        try {
            controller.review { throw IllegalStateException("private implementation detail") }
            await(completed)
            val failure = states.last() as DnsActivityChangeReviewState.Failed
            assertEquals(DnsActivityChangeReviewPresenter.REVIEW_FAILED_MESSAGE, failure.message)
            assertFalse(failure.message.contains("private implementation detail"))
        } finally {
            controller.close()
        }
    }

    @Test
    fun historyEnablementFailureDoesNotReadStoredEvents() {
        val states = CopyOnWriteArrayList<DnsActivityChangeReviewState>()
        var providerCalled = false
        val controller = createController(
            historyEnabled = { throw SecurityException("private preference failure") },
            onState = { states.add(it) }
        )

        try {
            assertEquals(
                DnsActivityChangeReviewStartResult.REJECTED,
                controller.review {
                    providerCalled = true
                    "unused"
                }
            )
            assertFalse(providerCalled)
            val failure = states.single() as DnsActivityChangeReviewState.Failed
            assertEquals(DnsActivityChangeReviewPresenter.START_FAILED_MESSAGE, failure.message)
        } finally {
            controller.close()
        }
    }

    @Test
    fun aShutDownWorkerReturnsAVisibleStartFailure() {
        val worker = Executors.newSingleThreadExecutor()
        worker.shutdownNow()
        val states = CopyOnWriteArrayList<DnsActivityChangeReviewState>()
        val controller = createController(worker = worker, onState = { states.add(it) })

        try {
            assertEquals(
                DnsActivityChangeReviewStartResult.REJECTED,
                controller.review { "unused" }
            )
            val failure = states.last() as DnsActivityChangeReviewState.Failed
            assertEquals(DnsActivityChangeReviewPresenter.START_FAILED_MESSAGE, failure.message)
        } finally {
            controller.close()
        }
    }

    @Test
    fun presentationKeepsTheActionDisabledOnlyDuringWork() {
        val loading = DnsActivityChangeReviewPresenter.present(DnsActivityChangeReviewState.Loading)
        val idle = DnsActivityChangeReviewPresenter.present(DnsActivityChangeReviewState.Idle)
        val cancelled = DnsActivityChangeReviewPresenter.present(DnsActivityChangeReviewState.Cancelled)
        val failed = DnsActivityChangeReviewPresenter.present(
            DnsActivityChangeReviewState.Failed("Review failed.")
        )

        assertFalse(loading.actionEnabled)
        assertTrue(loading.message.contains("comparing"))
        assertTrue(idle.actionEnabled)
        assertTrue(cancelled.actionEnabled)
        assertTrue(cancelled.message.contains("cancelled"))
        assertTrue(failed.actionEnabled)
        assertEquals("Review failed.", failed.message)
    }


    @Test
    fun disablingHistoryDuringTheReadDiscardsTheComputedReport() {
        val enabled = java.util.concurrent.atomic.AtomicBoolean(true)
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val completed = CountDownLatch(1)
        val states = CopyOnWriteArrayList<DnsActivityChangeReviewState>()
        val controller = createController(
            historyEnabled = { enabled.get() },
            onState = {
                states.add(it)
                if (it == DnsActivityChangeReviewState.HistoryDisabled) completed.countDown()
            }
        )

        try {
            assertEquals(
                DnsActivityChangeReviewStartResult.STARTED,
                controller.review {
                    entered.countDown()
                    release.await()
                    "report must be discarded"
                }
            )
            await(entered)
            enabled.set(false)
            release.countDown()
            await(completed)
            assertEquals(DnsActivityChangeReviewState.HistoryDisabled, states.last())
            assertFalse(states.any { it is DnsActivityChangeReviewState.Completed })
        } finally {
            release.countDown()
            controller.close()
        }
    }

    @Test
    fun startResultPresentationKeepsDuplicateAndClosedActionsDisabled() {
        val duplicate = DnsActivityChangeReviewPresenter.presentStartResult(
            DnsActivityChangeReviewStartResult.ALREADY_RUNNING
        )
        val closed = DnsActivityChangeReviewPresenter.presentStartResult(
            DnsActivityChangeReviewStartResult.CLOSED
        )

        assertFalse(checkNotNull(duplicate).actionEnabled)
        assertTrue(duplicate.message.contains("already running"))
        assertFalse(checkNotNull(closed).actionEnabled)
        assertTrue(closed.message.contains("Reopen PrivaCage"))
        assertEquals(
            null,
            DnsActivityChangeReviewPresenter.presentStartResult(DnsActivityChangeReviewStartResult.STARTED)
        )
    }


    @Test
    fun rejectedUiDispatcherPreventsTheHistoryReadFromStarting() {
        val worker = Executors.newSingleThreadExecutor()
        var providerCalled = false
        val controller = DnsActivityChangeReviewController(
            historyEnabled = { true },
            worker = worker,
            callbackExecutor = Executor {
                throw java.util.concurrent.RejectedExecutionException("UI is no longer accepting callbacks")
            },
            onState = { throw AssertionError("A rejected callback must not reach the UI.") }
        )

        try {
            assertEquals(
                DnsActivityChangeReviewStartResult.REJECTED,
                controller.review {
                    providerCalled = true
                    "must not run without a UI lifecycle"
                }
            )
            assertFalse(providerCalled)
        } finally {
            controller.close()
        }
    }


    @Test
    fun interruptedReadReturnsTheUiToARecoverableFailureState() {
        val states = CopyOnWriteArrayList<DnsActivityChangeReviewState>()
        val failed = CountDownLatch(1)
        val controller = createController(onState = {
            states.add(it)
            if (it is DnsActivityChangeReviewState.Failed) failed.countDown()
        })

        try {
            assertEquals(
                DnsActivityChangeReviewStartResult.STARTED,
                controller.review { throw InterruptedException("private worker detail") }
            )
            await(failed)
            val state = states.last() as DnsActivityChangeReviewState.Failed
            assertEquals(DnsActivityChangeReviewPresenter.REVIEW_FAILED_MESSAGE, state.message)
            assertTrue(DnsActivityChangeReviewPresenter.present(state).actionEnabled)
        } finally {
            controller.close()
        }
    }

    private fun createController(
        historyEnabled: () -> Boolean = { true },
        worker: ExecutorService = Executors.newSingleThreadExecutor(),
        onState: (DnsActivityChangeReviewState) -> Unit
    ) = DnsActivityChangeReviewController(
        historyEnabled = historyEnabled,
        worker = worker,
        callbackExecutor = Executor { command -> command.run() },
        onState = onState
    )

    private fun await(latch: CountDownLatch) {
        assertTrue("Timed out waiting for the DNS review worker.", latch.await(3, TimeUnit.SECONDS))
    }

    private fun awaitReleaseIgnoringInterrupts(release: CountDownLatch) {
        var released = false
        while (!released) {
            try {
                released = release.await(3, TimeUnit.SECONDS)
            } catch (_: InterruptedException) {
                // Cancellation is observed by the controller; this fixture holds the read to test stale callbacks.
            }
        }
    }
}
