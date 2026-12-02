package org.privacage.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

class DnsDestinationReviewTest {
    @Test
    fun typedHistoryDecoderPreservesValidatedEventsAndLegacyActions() {
        val serialized = """[
            {"timestamp":"2026-11-29T08:00:00Z","domain":"example.com","action":"FORWARDED","socket_owner":"Android system resolver","rule_id":"","reason_code":""},
            {"timestamp":"2026-11-29T08:01:00Z","domain":"blocked.example","action":"BLOCKED","socket_owner":"Unknown","rule_id":"dns-rule-sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reason_code":""},
            {"timestamp":"2026-11-29T08:02:00Z","domain":"legacy.example","action":"ALLOW","socket_owner":"Unknown"}
        ]"""

        val decoded = LocalDnsEventHistory.decodeObservedEvents(serialized)

        assertEquals(3, decoded?.size)
        assertEquals(LocalDnsEventHistory.EventType.FORWARDED, decoded?.get(0)?.action)
        assertEquals(LocalDnsEventHistory.EventType.BLOCKED, decoded?.get(1)?.action)
        assertEquals(LocalDnsEventHistory.EventType.FORWARDED, decoded?.get(2)?.action)
        assertEquals("legacy.example", decoded?.get(2)?.hostname)
    }

    @Test
    fun malformedHistoryCannotBecomeAnEmptyDestinationReport() {
        assertEquals(null, LocalDnsEventHistory.decodeObservedEvents("""[{"action":"FORWARDED"}]"""))
    }

    @Test
    fun reviewGroupsForwardedQueriesAndExcludesBlockedDroppedAndDiagnosticEvents() {
        val events = listOf(
            event("2026-11-29T08:00:00Z", "API.Example.com.", LocalDnsEventHistory.EventType.FORWARDED),
            event("2026-11-29T08:03:00Z", "api.example.com", LocalDnsEventHistory.EventType.FORWARDED),
            event("2026-11-29T08:04:00Z", "blocked.example", LocalDnsEventHistory.EventType.BLOCKED),
            event("2026-11-29T08:05:00Z", "", LocalDnsEventHistory.EventType.DROPPED),
            event("2026-11-29T08:06:00Z", "", LocalDnsEventHistory.EventType.DIAGNOSTIC),
            event("2026-11-29T08:07:00Z", "invalid..example", LocalDnsEventHistory.EventType.FORWARDED)
        )

        val result = DnsDestinationReview.summarize(events, emptyList())

        assertEquals(1, result.size)
        assertEquals("api.example.com", result.single().hostname)
        assertEquals(2, result.single().forwardedQueryCount)
        assertEquals(Instant.parse("2026-11-29T08:00:00Z"), result.single().firstObservedAt)
        assertEquals(Instant.parse("2026-11-29T08:03:00Z"), result.single().lastObservedAt)
        assertTrue(result.single().catalogueContext.contains("no bundled domain indicator matched"))
    }

    @Test
    fun resultsAreOrderedByMostRecentObservationAndBounded() {
        val events = (1..25).map { index ->
            event(
                "2026-11-29T08:${index.toString().padStart(2, '0')}:00Z",
                "host$index.example",
                LocalDnsEventHistory.EventType.FORWARDED
            )
        }

        val result = DnsDestinationReview.summarize(events, null)

        assertEquals(DnsDestinationReview.MAX_RESULTS, result.size)
        assertEquals("host25.example", result.first().hostname)
        assertEquals("host6.example", result.last().hostname)
    }

    @Test
    fun reviewOutputExplainsItsEvidenceAndAttributionLimits() {
        val result = DnsDestinationReview.summarize(
            listOf(event("2026-11-29T08:00:00Z", "example.com", LocalDnsEventHistory.EventType.FORWARDED)),
            null
        )

        val report = DnsDestinationReview.render(result, 7)

        assertTrue(report.contains("supported DNS path only"))
        assertTrue(report.contains("does not prove that a connection or data transfer followed"))
        assertTrue(report.contains("No initiating-app attribution is made"))
        assertTrue(report.contains("earliest matching event in retained local history"))
        assertTrue(result.single().catalogueContext.contains("context unavailable"))
        assertFalse(report.contains("malicious"))
        assertFalse(report.contains("app contacted"))
    }

    @Test
    fun emptyHistoryHasAnExplicitStateAndResultLimitIsValidated() {
        assertTrue(DnsDestinationReview.render(emptyList(), 7).contains("No valid forwarded DNS destinations"))
        try {
            DnsDestinationReview.summarize(emptyList(), null, DnsDestinationReview.MAX_RESULTS + 1)
            throw AssertionError("Expected an excessive result limit to be rejected")
        } catch (exception: IllegalArgumentException) {
            assertTrue(exception.message.orEmpty().contains("Result limit"))
        }
    }

    private fun event(
        timestamp: String,
        hostname: String,
        action: LocalDnsEventHistory.EventType
    ) = LocalDnsObservedEvent(
        timestamp = Instant.parse(timestamp),
        hostname = hostname,
        action = action
    )
}
