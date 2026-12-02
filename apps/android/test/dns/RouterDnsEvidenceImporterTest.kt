package org.privacage.android

import java.io.ByteArrayInputStream
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class RouterDnsEvidenceImporterTest {
    private val exportedAt = "2026-12-02T08:30:00Z"
    private val firstAt = "2026-12-02T08:10:00Z"
    private val secondAt = "2026-12-02T08:20:00Z"

    private fun header(
        source: String = "Home router export",
        exported: String = exportedAt
    ) = """{"format":"${RouterDnsEvidenceImporter.FORMAT_ID}","schema_version":1,"source_label":"$source","exported_at":"$exported"}"""

    private fun event(
        hostname: String = "Example.COM.",
        action: String = "forwarded",
        observedAt: String = firstAt
    ) = """{"type":"dns_event","observed_at":"$observedAt","hostname":"$hostname","action":"$action"}"""

    private fun parse(vararg lines: String): RouterDnsEvidenceDocument =
        RouterDnsEvidenceImporter.parse(ByteArrayInputStream(lines.joinToString("\n").toByteArray(Charsets.UTF_8)))

    @Test
    fun parsesPortableExportAndNormalizesDnsNames() {
        val document = parse(
            header(),
            event(),
            event("blocked.example", "blocked", secondAt),
            event("dropped.example", "dropped", secondAt)
        )
        assertEquals("Home router export", document.sourceLabel)
        assertEquals(Instant.parse(exportedAt), document.exportedAt)
        assertEquals(3, document.events.size)
        assertEquals("example.com", document.events[0].hostname)
        assertEquals(RouterDnsEvidenceAction.FORWARDED, document.events[0].action)
        assertEquals(RouterDnsEvidenceAction.BLOCKED, document.events[1].action)
        assertEquals(RouterDnsEvidenceAction.DROPPED, document.events[2].action)
    }

    @Test
    fun acceptsCrLfAndOneOptionalTrailingNewline() {
        val text = listOf(header(), event()).joinToString("\r\n") + "\r\n"
        val document = RouterDnsEvidenceImporter.parse(ByteArrayInputStream(text.toByteArray(Charsets.UTF_8)))
        assertEquals(1, document.events.size)
        assertEquals("example.com", document.events.single().hostname)
    }

    @Test
    fun rejectsAnEmptyFileAndAHeaderWithoutEvents() {
        assertFailsWith<RouterDnsEvidenceFormatException> {
            RouterDnsEvidenceImporter.parse(ByteArrayInputStream(ByteArray(0)))
        }
        assertFailsWith<RouterDnsEvidenceFormatException> {
            RouterDnsEvidenceImporter.parseBytes(header().toByteArray(Charsets.UTF_8))
        }
    }

    @Test
    fun rejectsBlankLinesInsteadOfSilentlySkippingRecords() {
        assertFailsWith<RouterDnsEvidenceFormatException> { parse(header(), "", event()) }
        assertFailsWith<RouterDnsEvidenceFormatException> { parse(header(), event(), "", event()) }
    }

    @Test
    fun rejectsUtf8BomAndMalformedUtf8() {
        val withBom = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte()) +
            (header() + "\n" + event()).toByteArray(Charsets.UTF_8)
        val malformed = byteArrayOf(0xC3.toByte(), 0x28)
        assertFailsWith<RouterDnsEvidenceFormatException> { RouterDnsEvidenceImporter.parseBytes(withBom) }
        assertFailsWith<RouterDnsEvidenceFormatException> { RouterDnsEvidenceImporter.parseBytes(malformed) }
    }

    @Test
    fun rejectsFilesAboveTheOneMebibyteLimit() {
        val oversized = ByteArray(RouterDnsEvidenceImporter.MAX_FILE_BYTES + 1) { ' '.code.toByte() }
        assertFailsWith<RouterDnsEvidenceFormatException> {
            RouterDnsEvidenceImporter.parseBytes(oversized)
        }
    }

    @Test
    fun streamingReaderStopsAtTheBoundedInputLimit() {
        val source = ByteArray(RouterDnsEvidenceImporter.MAX_FILE_BYTES + 2) { 'x'.code.toByte() }
        assertFailsWith<RouterDnsEvidenceFormatException> {
            RouterDnsEvidenceImporter.parse(ByteArrayInputStream(source))
        }
    }

    @Test
    fun rejectsAnOverlongLineBeforeParsingItsJson() {
        val longSource = "x".repeat(RouterDnsEvidenceImporter.MAX_LINE_CHARS)
        assertFailsWith<RouterDnsEvidenceFormatException> { parse(header(source = longSource), event()) }
    }

    @Test
    fun rejectsMoreThanFiveThousandEvents() {
        val source = buildString {
            append(header())
            repeat(RouterDnsEvidenceImporter.MAX_EVENTS + 1) {
                append('\n')
                append(event())
            }
        }
        assertFailsWith<RouterDnsEvidenceFormatException> {
            RouterDnsEvidenceImporter.parseBytes(source.toByteArray(Charsets.UTF_8))
        }
    }

    @Test
    fun rejectsWrongFormatAndUnsupportedSchemaVersions() {
        val wrongFormat = header().replace(RouterDnsEvidenceImporter.FORMAT_ID, "vendor-router-log")
        val wrongVersion = header().replace("\"schema_version\":1", "\"schema_version\":2")
        assertFailsWith<RouterDnsEvidenceFormatException> { parse(wrongFormat, event()) }
        assertFailsWith<RouterDnsEvidenceFormatException> { parse(wrongVersion, event()) }
    }

    @Test
    fun rejectsUnknownAndMissingHeaderFields() {
        val unknown = header().replace("\"source_label\"", "\"unexpected\":true,\"source_label\"")
        val missing = header().replace(",\"source_label\":\"Home router export\"", "")
        assertFailsWith<RouterDnsEvidenceFormatException> { parse(unknown, event()) }
        assertFailsWith<RouterDnsEvidenceFormatException> { parse(missing, event()) }
    }

    @Test
    fun rejectsUnknownEventFieldsIncludingClientIdentifiers() {
        val eventWithClientIp = event().replace(
            "\"hostname\":\"Example.COM.\"",
            "\"hostname\":\"Example.COM.\",\"client_ip\":\"192.0.2.10\""
        )
        assertFailsWith<RouterDnsEvidenceFormatException> { parse(header(), eventWithClientIp) }
    }

    @Test
    fun rejectsDuplicateJsonKeysInHeaderAndEvents() {
        val duplicateHeader = header().replace(
            "\"schema_version\":1",
            "\"schema_version\":1,\"schema_version\":1"
        )
        val duplicateEvent = event().replace(
            "\"action\":\"forwarded\"",
            "\"action\":\"forwarded\",\"action\":\"blocked\""
        )
        assertFailsWith<RouterDnsEvidenceFormatException> { parse(duplicateHeader, event()) }
        assertFailsWith<RouterDnsEvidenceFormatException> { parse(header(), duplicateEvent) }
    }

    @Test
    fun rejectsNonCanonicalOrInvalidTimestamps() {
        assertFailsWith<RouterDnsEvidenceFormatException> {
            parse(header(exported = "2026-12-02T08:10:00+00:00"), event())
        }
        assertFailsWith<RouterDnsEvidenceFormatException> {
            parse(header(), event(observedAt = "2026-12-02"))
        }
    }

    @Test
    fun rejectsInvalidHostnamesAndUnsafeUnicode() {
        listOf("bad..example", " example.com", "example.com\u202E", "bad\u0000.example").forEach { hostname ->
            assertFailsWith<RouterDnsEvidenceFormatException> { parse(header(), event(hostname = hostname)) }
        }
    }

    @Test
    fun rejectsUnsupportedActionsAndRecordTypes() {
        assertFailsWith<RouterDnsEvidenceFormatException> { parse(header(), event(action = "allowed")) }
        assertFailsWith<RouterDnsEvidenceFormatException> { parse(header(), event(action = "FORWARDED")) }
        val wrongType = event().replace("\"type\":\"dns_event\"", "\"type\":\"http_request\"")
        assertFailsWith<RouterDnsEvidenceFormatException> { parse(header(), wrongType) }
    }

    @Test
    fun rejectsUnsafeAndOverlongSourceLabels() {
        listOf(" ", " padded ", "router\nexport", "router\u2066export", "r".repeat(81)).forEach { label ->
            assertFailsWith<RouterDnsEvidenceFormatException> { parse(header(source = label), event()) }
        }
    }

    @Test
    fun summaryKeepsRouterClaimsSeparateFromDeviceDnsHistory() {
        val document = parse(
            header(),
            event("tracker.example", "forwarded"),
            event("tracker.example", "blocked", secondAt),
            event("plain.example", "dropped", secondAt)
        )
        val rendered = RouterDnsEvidencePresenter.render(document, null)
        assertTrue(rendered.contains("USER-SUPPLIED ROUTER DNS EVIDENCE"))
        assertTrue(rendered.contains("Source label (self-asserted): Home router export"))
        assertTrue(rendered.contains("Events: 3 · unique hostnames: 2"))
        assertTrue(rendered.contains("forwarded 1 · blocked 1 · dropped 1"))
        assertTrue(rendered.contains("not signed or independently authenticated"))
        assertTrue(rendered.contains("does not prove a connection or data transfer"))
        assertTrue(rendered.contains("not saved or merged into phone DNS history"))
        assertFalse(rendered.contains("client_ip"))
        assertFalse(rendered.contains("192.0.2.10"))
    }

    @Test
    fun catalogueMatchesRemainEndpointContextNotAThreatVerdict() {
        val document = parse(header(), event("tracker.example"))
        val catalog = listOf(
            TrackerSignature(
                id = "test-indicator",
                name = "Test indicator",
                category = "analytics",
                domains = listOf("tracker.example"),
                sdkPatterns = emptyList(),
                confidence = "high",
                status = "active",
                lastVerified = "2026-11-20",
                evidence = listOf(TrackerEvidence("https://example.org/evidence", "Test source"))
            )
        )
        val rendered = RouterDnsEvidencePresenter.render(document, catalog)
        assertTrue(rendered.contains("Hostnames matching bundled indicators: 1"))
        assertTrue(rendered.contains("active indicator"))
        assertTrue(rendered.contains("not a runtime verdict"))
        assertFalse(rendered.contains("malicious"))
    }

    @Test
    fun rendererCapsHostRowsAndReportsOmittedHostnames() {
        val lines = buildList {
            add(header())
            repeat(RouterDnsEvidencePresenter.MAX_RENDERED_HOSTNAMES + 5) { index ->
                add(event("host$index.example", observedAt = firstAt))
            }
        }
        val document = parse(*lines.toTypedArray())
        val rendered = RouterDnsEvidencePresenter.render(document, null)
        assertTrue(rendered.contains("Additional hostnames omitted from this view: 5"))
        assertTrue(rendered.length <= RouterDnsEvidencePresenter.MAX_OUTPUT_CHARS)
        assertTrue(rendered.contains("host0.example"))
        assertFalse(rendered.contains("host9.example"))
    }

    @Test
    fun rendererCapsLongHostnamesAndCatalogueContextByCharacterCount() {
        val longTimestamp = "2026-12-02T08:10:00.123456789Z"
        val hostnames = (0 until RouterDnsEvidencePresenter.MAX_RENDERED_HOSTNAMES).map { index ->
            "a".repeat(63) + "." +
                "b".repeat(63) + "." +
                "c".repeat(63) + "." +
                ("x".repeat(58) + index.toString().padStart(3, '0'))
        }
        val lines = buildList {
            add(header())
            hostnames.forEach { hostname ->
                add(event(hostname = hostname, observedAt = longTimestamp))
            }
        }
        val document = parse(*lines.toTypedArray())
        val catalog = listOf(
            TrackerSignature(
                id = "long-hostnames",
                name = "n".repeat(200),
                category = "analytics",
                domains = hostnames,
                sdkPatterns = emptyList(),
                confidence = "high",
                status = "active",
                lastVerified = "2026-11-20",
                evidence = listOf(TrackerEvidence("https://example.org/evidence", "Test source"))
            )
        )

        val rendered = RouterDnsEvidencePresenter.render(document, catalog)

        assertEquals(RouterDnsEvidencePresenter.MAX_OUTPUT_CHARS, rendered.length)
        assertTrue(rendered.contains("Output capped at 24,576 characters"))
        assertTrue(rendered.endsWith("]\n"))
    }

    @Test
    fun parserOutputContainsNoClientOrDeviceIdentityFields() {
        val document = parse(header(), event())
        assertFalse(document.toString().contains("client_ip"))
        assertFalse(document.toString().contains("device_id"))
        assertEquals(3, document.events.single().let { setOf(it.observedAt, it.hostname, it.action).size })
    }
}
