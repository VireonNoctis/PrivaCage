package org.privacage.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.time.Duration
import java.time.Instant

class DnsActivityChangeReviewTest {
    private val now = Instant.parse("2026-11-30T12:00:00Z")

    @Test
    fun onlyForwardedValidHostnamesInsideTheTwoWindowsAreCounted() {
        val events = buildList {
            repeat(5) { index ->
                add(event(now.minus(Duration.ofHours(8)).plusSeconds(index.toLong()), "base$index.example"))
            }
            add(event(now.minus(Duration.ofHours(2)), "New.Example."))
            add(event(now.minus(Duration.ofHours(1)), "blocked.example", LocalDnsEventHistory.EventType.BLOCKED))
            add(event(now.minus(Duration.ofHours(1)), "", LocalDnsEventHistory.EventType.DROPPED))
            add(event(now.minus(Duration.ofHours(1)), "", LocalDnsEventHistory.EventType.DIAGNOSTIC))
            add(event(now.minus(Duration.ofHours(1)), "invalid..example"))
            add(event(now.plusSeconds(30), "future.example"))
            add(event(now.minus(Duration.ofHours(13)), "expired.example"))
        }

        val report = analyze(events)

        assertEquals(DnsActivityChangeReadiness.READY, report.readiness)
        assertEquals(5, report.previousObservationCount)
        assertEquals(1, report.recentObservationCount)
        assertEquals(1, report.signals.size)
        assertEquals("new.example", report.signals.single().hostname)
        assertEquals(DnsActivityChangeKind.FIRST_SEEN_IN_RECENT_WINDOW, report.signals.single().kind)
        assertEquals(3, report.excludedNonForwardedCount)
        assertEquals(1, report.invalidHostnameCount)
        assertEquals(2, report.outsideComparisonWindowCount)
    }

    @Test
    fun insufficientPreviousWindowDoesNotProduceNoveltySignals() {
        val events = buildList {
            repeat(4) { index ->
                add(event(now.minus(Duration.ofHours(8)).plusSeconds(index.toLong()), "base$index.example"))
            }
            add(event(now.minus(Duration.ofHours(1)), "new.example"))
        }

        val report = analyze(events)

        assertEquals(DnsActivityChangeReadiness.INSUFFICIENT_BASELINE, report.readiness)
        assertEquals(4, report.previousObservationCount)
        assertTrue(report.signals.isEmpty())
    }

    @Test
    fun firstSeenSignalRequiresACompleteMinimumPreviousSample() {
        val events = buildList {
            repeat(DnsActivityChangeReview.MIN_BASELINE_OBSERVATIONS) { index ->
                add(event(now.minus(Duration.ofHours(8)).plusSeconds(index.toLong()), "base$index.example"))
            }
            add(event(now.minus(Duration.ofHours(1)), "new.example"))
        }

        val report = analyze(events)

        assertEquals(DnsActivityChangeReadiness.READY, report.readiness)
        assertEquals("new.example", report.signals.single().hostname)
        assertEquals(0, report.signals.single().previousQueryCount)
        assertEquals(1, report.signals.single().recentQueryCount)
    }

    @Test
    fun volumeIncreaseRequiresTwoPriorQueriesSixRecentQueriesAndThreeTimesTheCount() {
        val events = buildList {
            add(event(now.minus(Duration.ofHours(8)), "api.example"))
            add(event(now.minus(Duration.ofHours(7)), "api.example"))
            repeat(3) { index ->
                add(event(now.minus(Duration.ofHours(8)).plusSeconds((index + 2).toLong()), "other$index.example"))
            }
            repeat(6) { index ->
                add(event(now.minus(Duration.ofMinutes(50)).plusSeconds(index.toLong()), "api.example"))
            }
        }

        val report = analyze(events)
        val signal = report.signals.single()

        assertEquals(DnsActivityChangeReadiness.READY, report.readiness)
        assertEquals(DnsActivityChangeKind.QUERY_VOLUME_INCREASE, signal.kind)
        assertEquals("api.example", signal.hostname)
        assertEquals(2, signal.previousQueryCount)
        assertEquals(6, signal.recentQueryCount)
    }

    @Test
    fun fiveRecentQueriesDoNotMeetTheVolumeThreshold() {
        val events = buildList {
            add(event(now.minus(Duration.ofHours(8)), "api.example"))
            add(event(now.minus(Duration.ofHours(7)), "api.example"))
            repeat(3) { index ->
                add(event(now.minus(Duration.ofHours(8)).plusSeconds((index + 2).toLong()), "other$index.example"))
            }
            repeat(5) { index ->
                add(event(now.minus(Duration.ofMinutes(40)).plusSeconds(index.toLong()), "api.example"))
            }
        }

        val report = analyze(events)

        assertEquals(DnsActivityChangeReadiness.READY, report.readiness)
        assertTrue(report.signals.isEmpty())
    }

    @Test
    fun onePriorQueryIsNotTreatedAsAStablePerHostnameBaseline() {
        val events = buildList {
            add(event(now.minus(Duration.ofHours(8)), "api.example"))
            repeat(4) { index ->
                add(event(now.minus(Duration.ofHours(8)).plusSeconds((index + 1).toLong()), "other$index.example"))
            }
            repeat(6) { index ->
                add(event(now.minus(Duration.ofMinutes(30)).plusSeconds(index.toLong()), "api.example"))
            }
        }

        val report = analyze(events)

        assertEquals(DnsActivityChangeReadiness.READY, report.readiness)
        assertTrue(report.signals.none { it.hostname == "api.example" })
    }

    @Test
    fun reachingTheHistoryRecordCapSuppressesPotentiallyIncompleteComparisons() {
        val events = buildList {
            repeat(5) { index ->
                add(event(now.minus(Duration.ofHours(8)).plusSeconds(index.toLong()), "base$index.example"))
            }
            add(event(now.minus(Duration.ofHours(1)), "new.example"))
            repeat(LocalDnsEventHistory.MAX_EVENTS - size) { index ->
                add(
                    LocalDnsObservedEvent(
                        now.minus(Duration.ofHours(20)).plusSeconds(index.toLong()),
                        "",
                        LocalDnsEventHistory.EventType.DIAGNOSTIC
                    )
                )
            }
        }

        assertEquals(LocalDnsEventHistory.MAX_EVENTS, events.size)
        val report = analyze(events)

        assertEquals(DnsActivityChangeReadiness.HISTORY_LIMIT_REACHED, report.readiness)
        assertTrue(report.signals.isEmpty())
    }

    @Test
    fun noRecentObservationsIsDifferentFromAnInsufficientBaseline() {
        val events = (0 until 5).map { index ->
            event(now.minus(Duration.ofHours(8)).plusSeconds(index.toLong()), "base$index.example")
        }

        val report = analyze(events)

        assertEquals(DnsActivityChangeReadiness.NO_RECENT_OBSERVATIONS, report.readiness)
        assertEquals(5, report.previousObservationCount)
        assertEquals(0, report.recentObservationCount)
        assertTrue(report.signals.isEmpty())
    }

    @Test
    fun reportExplainsTheEvidenceSourceAndDoesNotMakeThreatOrAttributionClaims() {
        val events = buildList {
            repeat(5) { index ->
                add(event(now.minus(Duration.ofHours(8)).plusSeconds(index.toLong()), "base$index.example"))
            }
            add(event(now.minus(Duration.ofHours(1)), "new.example"))
        }

        val report = DnsActivityChangeReview.render(analyze(events))

        assertTrue(report.contains("supported DNS path"))
        assertTrue(report.contains("previous six hours"))
        assertTrue(report.contains("does not prove a connection or data transfer"))
        assertTrue(report.contains("No initiating app is identified"))
        assertTrue(report.contains("Possible benign explanations"))
        assertTrue(report.contains("not a persistent per-app baseline"))
        assertFalse(report.contains("malicious"))
        assertFalse(report.contains("app contacted"))
    }

    @Test
    fun catalogueContextIsIncludedWithoutChangingTheSignalClassification() {
        val events = buildList {
            repeat(5) { index ->
                add(event(now.minus(Duration.ofHours(8)).plusSeconds(index.toLong()), "base$index.example"))
            }
            add(event(now.minus(Duration.ofHours(1)), "tracker.example"))
        }
        val catalog = listOf(
            TrackerSignature(
                id = "test-tracker",
                name = "Test tracker",
                category = "analytics",
                domains = listOf("tracker.example"),
                sdkPatterns = emptyList(),
                confidence = "high",
                status = "active",
                lastVerified = "2026-11-20",
                evidence = listOf(TrackerEvidence("https://example.org/evidence", "Test evidence"))
            )
        )

        val report = DnsActivityChangeReview.analyze(events, now, 7, catalog)

        assertEquals(DnsActivityChangeKind.FIRST_SEEN_IN_RECENT_WINDOW, report.signals.single().kind)
        assertTrue(report.signals.single().catalogueContext.contains("active indicator"))
        assertTrue(report.signals.single().catalogueContext.contains("does not identify the initiating app"))
    }

    @Test
    fun outputIsBoundedAndPrioritizesTheMostRecentEvidenceWithinAClass() {
        val events = buildList {
            repeat(5) { index ->
                add(event(now.minus(Duration.ofHours(8)).plusSeconds(index.toLong()), "base$index.example"))
            }
            repeat(25) { index ->
                add(event(now.minusSeconds((25 - index).toLong()), "host$index.example"))
            }
        }

        val report = analyze(events)

        assertEquals(DnsActivityChangeReview.MAX_RESULTS, report.signals.size)
        assertEquals(5, report.omittedSignalCount)
        assertEquals("host24.example", report.signals.first().hostname)
        assertEquals("host5.example", report.signals.last().hostname)
    }

    @Test
    fun invalidRetentionUsesTheExistingSupportedDefault() {
        val events = buildList {
            repeat(5) { index ->
                add(event(now.minus(Duration.ofHours(8)).plusSeconds(index.toLong()), "base$index.example"))
            }
            add(event(now.minus(Duration.ofHours(1)), "new.example"))
        }

        val report = DnsActivityChangeReview.analyze(events, now, 99, emptyList())

        assertEquals(7, report.retentionDays)
        assertTrue(DnsActivityChangeReview.render(report).contains("7 days"))
    }

    @Test
    fun analyzerRejectsAnUnboundedCallerSuppliedList() {
        val events = (0..LocalDnsEventHistory.MAX_EVENTS).map { index ->
            event(now.minus(Duration.ofHours(8)).plusSeconds(index.toLong()), "host$index.example")
        }

        try {
            analyze(events)
            fail("Expected the history input bound to be enforced")
        } catch (exception: IllegalArgumentException) {
            assertTrue(exception.message.orEmpty().contains("bounded retained history"))
        }
    }

    private fun analyze(
        events: List<LocalDnsObservedEvent>,
        catalog: List<TrackerSignature>? = emptyList()
    ) = DnsActivityChangeReview.analyze(
        events = events,
        now = now,
        retentionDays = 7,
        catalog = catalog
    )

    private fun event(
        timestamp: Instant,
        hostname: String,
        action: LocalDnsEventHistory.EventType = LocalDnsEventHistory.EventType.FORWARDED
    ) = LocalDnsObservedEvent(timestamp, hostname, action)
}
