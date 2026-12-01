package org.privacage.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant
import java.time.ZoneId

class DnsEventLogFormatterTest {
    private val utc = ZoneId.of("UTC")

    @Test
    fun normalModeUsesReadableLabelsAndLocalTime() {
        val document = DnsEventLogFormatter.present(listOf(event()), DnsEventLogMode.NORMAL, zoneId = utc)
        val row = document.rows.single()
        assertEquals("2026-12-01 08:30:00 UTC", row.timestamp)
        assertEquals("Forwarded to the selected DNS resolver", row.actionLabel)
        assertEquals("example.org", row.hostname)
        assertEquals(null, row.ruleId)
        assertEquals(null, row.reasonCode)
        assertTrue(DnsEventLogFormatter.render(document).contains("not a full device activity feed"))
    }

    @Test
    fun technicalModeExposesOnlyPersistedRuleAndReasonMetadata() {
        val ruleId = "dns-rule-sha256:" + "a".repeat(64)
        val document = DnsEventLogFormatter.present(
            listOf(
                event(action = LocalDnsEventHistory.EventType.BLOCKED, ruleId = ruleId),
                event(
                    timestamp = "2026-12-01T08:31:00Z",
                    action = LocalDnsEventHistory.EventType.DROPPED,
                    hostname = "",
                    reasonCode = LocalDnsEventHistory.ReasonCode.UPSTREAM_FAILURE
                )
            ),
            DnsEventLogMode.CS,
            zoneId = utc
        )
        val output = DnsEventLogFormatter.render(document)
        assertEquals(ruleId, document.rows.last().ruleId)
        assertEquals("UPSTREAM_FAILURE", document.rows.first().reasonCode)
        assertTrue(output.contains("source=PRIVACAGE_DNS_TUNNEL_HISTORY"))
        assertTrue(output.contains("rule_id=" + ruleId))
        assertTrue(output.contains("reason_code=UPSTREAM_FAILURE"))
        assertFalse(output.contains("PID="))
        assertFalse(output.contains("UID="))
        assertFalse(output.contains("pkg="))
        assertFalse(output.contains("socket_owner="))
    }

    @Test
    fun normalModeDoesNotExposeTechnicalRuleDigestOrReasonCode() {
        val ruleId = "dns-rule-sha256:" + "b".repeat(64)
        val output = DnsEventLogFormatter.render(
            listOf(
                event(action = LocalDnsEventHistory.EventType.BLOCKED, ruleId = ruleId),
                event(
                    timestamp = "2026-12-01T08:31:00Z",
                    action = LocalDnsEventHistory.EventType.DROPPED,
                    hostname = "",
                    reasonCode = LocalDnsEventHistory.ReasonCode.PACKET_REJECTED
                )
            ),
            DnsEventLogMode.NORMAL,
            zoneId = utc
        )
        assertTrue(output.contains("Blocked by a configured DNS rule"))
        assertTrue(output.contains("The supported DNS packet parser rejected this request."))
        assertFalse(output.contains(ruleId))
        assertFalse(output.contains("PACKET_REJECTED"))
    }

    @Test
    fun legacyEventsRenderWithoutInventingTechnicalMetadata() {
        val output = DnsEventLogFormatter.render(listOf(event()), DnsEventLogMode.CS, zoneId = utc)
        assertTrue(output.contains("rule_id=none"))
        assertTrue(output.contains("reason_code=none"))
    }

    @Test
    fun diagnosticReasonsAreExplainedWithoutInventingAHostname() {
        val output = DnsEventLogFormatter.render(
            listOf(
                event(
                    action = LocalDnsEventHistory.EventType.DIAGNOSTIC,
                    hostname = "",
                    reasonCode = LocalDnsEventHistory.ReasonCode.DIAGNOSTIC_VALID_RESPONSE
                )
            ),
            DnsEventLogMode.NORMAL,
            zoneId = utc
        )
        assertTrue(output.contains("DNS route diagnostic"))
        assertTrue(output.contains("structurally valid DNS response"))
        assertFalse(output.contains("example.org"))
    }

    @Test
    fun catalogueMatchIsPresentedAsEndpointContextNotRuntimeProof() {
        val tracker = TrackerSignature(
            id = "example-analytics",
            name = "Example Analytics",
            category = "Analytics",
            domains = listOf("tracker.example"),
            sdkPatterns = emptyList(),
            confidence = "high",
            status = "active",
            lastVerified = "2026-11-30",
            evidence = listOf(TrackerEvidence("https://evidence.example/source", "Reviewed endpoint evidence"))
        )
        val output = DnsEventLogFormatter.render(
            listOf(event(hostname = "cdn.tracker.example")),
            DnsEventLogMode.NORMAL,
            catalog = listOf(tracker),
            zoneId = utc
        )
        assertTrue(output.contains("Example Analytics"))
        assertTrue(output.contains("active, high"))
        assertTrue(output.contains("not a runtime verdict"))
        assertFalse(output.contains("https://evidence.example"))
    }

    @Test
    fun missingCatalogueAndNoMatchRemainDistinctStates() {
        val unavailable = DnsEventLogFormatter.render(
            listOf(event()), DnsEventLogMode.NORMAL, catalog = null, zoneId = utc
        )
        val noMatch = DnsEventLogFormatter.render(
            listOf(event()), DnsEventLogMode.NORMAL, catalog = emptyList(), zoneId = utc
        )
        assertTrue(unavailable.contains("Catalogue context unavailable"))
        assertTrue(noMatch.contains("No bundled domain indicator matched"))
        assertFalse(noMatch.contains("Catalogue context unavailable"))
    }

    @Test
    fun newestEventsArePresentedFirstWithoutMutatingTheInputList() {
        val older = event(timestamp = "2026-12-01T08:00:00Z")
        val newer = event(timestamp = "2026-12-01T09:00:00Z")
        val source = listOf(older, newer)
        val document = DnsEventLogFormatter.present(source, DnsEventLogMode.CS, zoneId = utc)
        assertEquals("2026-12-01T09:00:00Z", document.rows.first().timestamp)
        assertEquals("2026-12-01T08:00:00Z", document.rows.last().timestamp)
        assertEquals(older, source.first())
        assertEquals(newer, source.last())
    }

    @Test
    fun normalAndTechnicalModesRenderTheSameObservationCount() {
        val events = listOf(event(), event(timestamp = "2026-12-01T08:31:00Z"))
        val normal = DnsEventLogFormatter.present(events, DnsEventLogMode.NORMAL, zoneId = utc)
        val technical = DnsEventLogFormatter.present(events, DnsEventLogMode.CS, zoneId = utc)
        assertEquals(events.size, normal.rows.size)
        assertEquals(normal.rows.size, technical.rows.size)
        assertEquals(normal.rows.map { it.hostname }, technical.rows.map { it.hostname })
    }

    @Test
    fun emptyHistoryHasAnExplicitModeSpecificStateAndCoverageNotice() {
        val normal = DnsEventLogFormatter.render(emptyList(), DnsEventLogMode.NORMAL, zoneId = utc)
        val technical = DnsEventLogFormatter.render(emptyList(), DnsEventLogMode.CS, zoneId = utc)
        assertTrue(normal.contains("No retained DNS events are available."))
        assertTrue(technical.contains("No retained DNS events are available for technical inspection."))
        assertTrue(normal.contains("not a full device activity feed"))
        assertTrue(technical.contains("initiating app is not established"))
    }

    @Test
    fun bidiAndLineSeparatorCharactersAreRemovedFromRenderedHostnames() {
        val unsafe = "safe.example\u202E" + "evil.invalid\u2028"
        val output = DnsEventLogFormatter.render(
            listOf(event(hostname = unsafe)), DnsEventLogMode.CS, zoneId = utc
        )
        assertFalse(output.contains('\u202E'))
        assertFalse(output.contains('\u2028'))
        assertTrue(output.contains("hostname=safe.exampleevil.invalid"))
    }

    @Test
    fun rejectsInputLargerThanTheBoundedHistory() {
        val events = List(DnsEventLogFormatter.MAX_RENDERED_EVENTS + 1) { event() }
        try {
            DnsEventLogFormatter.present(events, DnsEventLogMode.NORMAL, zoneId = utc)
            throw AssertionError("Expected an oversized event list to be rejected")
        } catch (exception: IllegalArgumentException) {
            assertTrue(exception.message.orEmpty().contains("event limit"))
        }
    }

    @Test
    fun outputNeverExceedsTheConfiguredCharacterLimit() {
        val longHostname = listOf(
            "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61)
        ).joinToString(".")
        val events = List(DnsEventLogFormatter.MAX_RENDERED_EVENTS) { index ->
            event(
                timestamp = Instant.parse("2026-12-01T08:00:00Z").plusSeconds(index.toLong()).toString(),
                hostname = longHostname
            )
        }
        val output = DnsEventLogFormatter.render(events, DnsEventLogMode.CS, zoneId = utc)
        assertTrue(output.length <= DnsEventLogFormatter.MAX_OUTPUT_CHARS)
        assertTrue(output.contains("Output capped at 24 KiB"))
    }

    private fun event(
        timestamp: String = "2026-12-01T08:30:00Z",
        action: LocalDnsEventHistory.EventType = LocalDnsEventHistory.EventType.FORWARDED,
        hostname: String = "example.org",
        ruleId: String? = null,
        reasonCode: LocalDnsEventHistory.ReasonCode? = null
    ) = LocalDnsObservedEvent(
        timestamp = Instant.parse(timestamp),
        hostname = hostname,
        action = action,
        ruleId = ruleId,
        reasonCode = reasonCode
    )
}
