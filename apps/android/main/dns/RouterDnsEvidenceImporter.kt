package org.privacage.android

import org.json.JSONObject
import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.time.format.DateTimeParseException

internal enum class RouterDnsEvidenceAction(val wireValue: String) {
    FORWARDED("forwarded"),
    BLOCKED("blocked"),
    DROPPED("dropped");

    companion object {
        fun fromWireValue(value: String): RouterDnsEvidenceAction =
            values().firstOrNull { it.wireValue == value }
                ?: throw RouterDnsEvidenceFormatException("An event contains an unsupported DNS action.")
    }
}

internal data class RouterDnsEvidenceEvent(
    val observedAt: Instant,
    val hostname: String,
    val action: RouterDnsEvidenceAction
)

internal data class RouterDnsEvidenceDocument(
    val sourceLabel: String,
    val exportedAt: Instant,
    val events: List<RouterDnsEvidenceEvent>
)

internal class RouterDnsEvidenceFormatException(
    message: String,
    cause: Throwable? = null
) : IOException(message, cause)

/**
 * Imports the documented PrivaCage JSON Lines interchange format.
 *
 * The selected file is parsed in memory only. This adapter does not persist events, merge them
 * into device DNS history, contact a router, or authenticate the source that produced the file.
 */
internal object RouterDnsEvidenceImporter {
    const val FORMAT_ID = "privacage-router-dns-evidence"
    const val MAX_FILE_BYTES = 1024 * 1024
    const val MAX_EVENTS = 5_000
    const val MAX_LINE_CHARS = 4_096
    const val MAX_SOURCE_LABEL_CHARS = 80

    private val headerFields = setOf("format", "schema_version", "source_label", "exported_at")
    private val eventFields = setOf("type", "observed_at", "hostname", "action")

    fun parse(input: InputStream): RouterDnsEvidenceDocument {
        val bytes = readBounded(input)
        return try {
            parseBytes(bytes)
        } finally {
            bytes.fill(0)
        }
    }

    internal fun parseBytes(bytes: ByteArray): RouterDnsEvidenceDocument {
        if (bytes.isEmpty()) throw RouterDnsEvidenceFormatException("The selected evidence file is empty.")
        if (bytes.size > MAX_FILE_BYTES) {
            throw RouterDnsEvidenceFormatException("The selected evidence file exceeds the 1 MiB limit.")
        }

        val text = try {
            StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()
        } catch (exception: Exception) {
            throw RouterDnsEvidenceFormatException("The evidence file is not valid UTF-8.", exception)
        }
        if (text.startsWith('\uFEFF')) {
            throw RouterDnsEvidenceFormatException("The evidence file must not contain a UTF-8 byte-order mark.")
        }

        val lines = splitLines(text)
        if (lines.size < 2) {
            throw RouterDnsEvidenceFormatException("The file must contain one header and at least one DNS event.")
        }
        if (lines.size > MAX_EVENTS + 1) {
            throw RouterDnsEvidenceFormatException("The evidence file exceeds the 5,000-event limit.")
        }

        val header = parseObject(lines.first(), headerFields, "evidence header")
        if (requiredString(header, "format", "evidence header") != FORMAT_ID) {
            throw RouterDnsEvidenceFormatException("The selected file is not a supported PrivaCage router DNS export.")
        }
        if (header.opt("schema_version") !is Int || header.optInt("schema_version") != 1) {
            throw RouterDnsEvidenceFormatException("The router DNS evidence schema version is not supported.")
        }

        val sourceLabel = requiredString(header, "source_label", "evidence header")
        if (sourceLabel.isBlank() || sourceLabel != sourceLabel.trim() ||
            sourceLabel.length > MAX_SOURCE_LABEL_CHARS || hasUnsafeCharacters(sourceLabel)
        ) {
            throw RouterDnsEvidenceFormatException("The source label is empty, unsafe, or too long.")
        }
        val exportedAt = parseCanonicalInstant(
            requiredString(header, "exported_at", "evidence header"),
            "exported_at"
        )

        val events = ArrayList<RouterDnsEvidenceEvent>(lines.size - 1)
        lines.drop(1).forEachIndexed { index, line ->
            val label = "DNS event ${index + 1}"
            val item = parseObject(line, eventFields, label)
            if (requiredString(item, "type", label) != "dns_event") {
                throw RouterDnsEvidenceFormatException("$label has an unsupported record type.")
            }
            val observedAt = parseCanonicalInstant(
                requiredString(item, "observed_at", label),
                "$label observed_at"
            )
            val rawHostname = requiredString(item, "hostname", label)
            if (rawHostname.length > 1_024 || hasUnsafeCharacters(rawHostname)) {
                throw RouterDnsEvidenceFormatException("$label contains an invalid hostname.")
            }
            val hostname = DnsHistoryDomainClassifier.classify(rawHostname, emptyList())
                .normalizedHostname
                ?: throw RouterDnsEvidenceFormatException("$label contains an invalid DNS hostname.")
            val action = RouterDnsEvidenceAction.fromWireValue(requiredString(item, "action", label))
            events += RouterDnsEvidenceEvent(observedAt, hostname, action)
        }

        return RouterDnsEvidenceDocument(sourceLabel, exportedAt, events.toList())
    }

    private fun splitLines(text: String): List<String> {
        val lines = mutableListOf<String>()
        var start = 0
        text.forEachIndexed { index, character ->
            if (character == '\n') {
                lines += normalizeLine(text.substring(start, index), lines.size + 1)
                start = index + 1
            }
        }
        if (start < text.length) lines += normalizeLine(text.substring(start), lines.size + 1)
        return lines
    }

    private fun normalizeLine(rawLine: String, lineNumber: Int): String {
        val line = rawLine.removeSuffix("\r")
        if (line.isEmpty() || line.contains('\r')) {
            throw RouterDnsEvidenceFormatException("Evidence line $lineNumber is blank or has an invalid line ending.")
        }
        if (line.length > MAX_LINE_CHARS) {
            throw RouterDnsEvidenceFormatException("Evidence line $lineNumber exceeds the 4,096-character limit.")
        }
        return line
    }

    private fun readBounded(input: InputStream): ByteArray {
        val buffer = ByteArray(MAX_FILE_BYTES + 1)
        var size = 0
        try {
            while (true) {
                if (size == buffer.size) {
                    if (input.read() >= 0) {
                        throw RouterDnsEvidenceFormatException("The selected evidence file exceeds the 1 MiB limit.")
                    }
                    break
                }
                val count = input.read(buffer, size, minOf(8_192, buffer.size - size))
                when {
                    count < 0 -> break
                    count == 0 -> {
                        val single = input.read()
                        if (single < 0) break
                        buffer[size++] = single.toByte()
                    }
                    else -> size += count
                }
            }
            if (size == 0) throw RouterDnsEvidenceFormatException("The selected evidence file is empty.")
            if (size > MAX_FILE_BYTES) {
                throw RouterDnsEvidenceFormatException("The selected evidence file exceeds the 1 MiB limit.")
            }
            return buffer.copyOf(size)
        } finally {
            buffer.fill(0)
        }
    }

    private fun parseObject(line: String, expected: Set<String>, label: String): JSONObject {
        try {
            StrictJsonKeyScanner.validate(line, label)
        } catch (exception: Exception) {
            throw RouterDnsEvidenceFormatException("$label is malformed or contains duplicate JSON keys.", exception)
        }
        val value = try {
            JSONObject(line)
        } catch (exception: Exception) {
            throw RouterDnsEvidenceFormatException("$label is not a JSON object.", exception)
        }
        if (value.keys().asSequence().toSet() != expected) {
            throw RouterDnsEvidenceFormatException("$label contains missing or unsupported fields.")
        }
        return value
    }

    private fun requiredString(value: JSONObject, key: String, label: String): String =
        value.opt(key) as? String
            ?: throw RouterDnsEvidenceFormatException("$label field $key must be a string.")

    private fun parseCanonicalInstant(value: String, field: String): Instant {
        if (value.length > 32) {
            throw RouterDnsEvidenceFormatException("$field is not a supported UTC timestamp.")
        }
        val instant = try {
            Instant.parse(value)
        } catch (exception: DateTimeParseException) {
            throw RouterDnsEvidenceFormatException("$field is not a valid UTC timestamp.", exception)
        }
        if (instant.toString() != value) {
            throw RouterDnsEvidenceFormatException("$field must use canonical UTC ISO-8601 notation.")
        }
        return instant
    }

    private fun hasUnsafeCharacters(value: String): Boolean = value.any { character ->
        Character.isISOControl(character) ||
            character == '\u2028' ||
            character == '\u2029' ||
            character in '\u202A'..'\u202E' ||
            character in '\u2066'..'\u2069'
    }
}

internal object RouterDnsEvidencePresenter {
    const val MAX_RENDERED_HOSTNAMES = 40
    const val MAX_OUTPUT_CHARS = 24 * 1024
    private const val MAX_CONTEXT_CHARS = 220
    private const val OUTPUT_LIMIT_NOTICE =
        "\n[Output capped at 24,576 characters. Import a smaller evidence file to inspect more detail.]\n"

    private data class HostSummary(
        val hostname: String,
        val forwarded: Int,
        val blocked: Int,
        val dropped: Int,
        val firstObservedAt: Instant,
        val lastObservedAt: Instant,
        val catalogueContext: String,
        val hasCatalogueMatch: Boolean
    ) {
        val total: Int
            get() = forwarded + blocked + dropped
    }

    fun render(document: RouterDnsEvidenceDocument, catalog: List<TrackerSignature>?): String {
        require(document.events.isNotEmpty() && document.events.size <= RouterDnsEvidenceImporter.MAX_EVENTS) {
            "Router DNS evidence must contain between one and 5,000 validated events."
        }
        val summaries = document.events.groupBy(RouterDnsEvidenceEvent::hostname)
            .map { (hostname, events) ->
                val classification = DnsHistoryDomainClassifier.classify(hostname, catalog)
                HostSummary(
                    hostname = hostname,
                    forwarded = events.count { it.action == RouterDnsEvidenceAction.FORWARDED },
                    blocked = events.count { it.action == RouterDnsEvidenceAction.BLOCKED },
                    dropped = events.count { it.action == RouterDnsEvidenceAction.DROPPED },
                    firstObservedAt = events.minOf(RouterDnsEvidenceEvent::observedAt),
                    lastObservedAt = events.maxOf(RouterDnsEvidenceEvent::observedAt),
                    catalogueContext = safeDisplayText(
                        classification.summary(maxMatches = 2).replace('\n', ' '),
                        MAX_CONTEXT_CHARS
                    ),
                    hasCatalogueMatch = classification.matches.isNotEmpty()
                )
            }
            .sortedWith(compareByDescending<HostSummary> { it.total }.thenBy { it.hostname })

        val forwarded = document.events.count { it.action == RouterDnsEvidenceAction.FORWARDED }
        val blocked = document.events.count { it.action == RouterDnsEvidenceAction.BLOCKED }
        val dropped = document.events.count { it.action == RouterDnsEvidenceAction.DROPPED }
        val firstObservedAt = document.events.minOf(RouterDnsEvidenceEvent::observedAt)
        val lastObservedAt = document.events.maxOf(RouterDnsEvidenceEvent::observedAt)
        val matchedHosts = summaries.count(HostSummary::hasCatalogueMatch)

        val output = StringBuilder()
        output.appendLine("USER-SUPPLIED ROUTER DNS EVIDENCE")
        output.appendLine("Format: ${RouterDnsEvidenceImporter.FORMAT_ID} · schema 1")
        output.appendLine("Source label (self-asserted): ${safeDisplayText(document.sourceLabel, RouterDnsEvidenceImporter.MAX_SOURCE_LABEL_CHARS)}")
        output.appendLine("Exported at: ${document.exportedAt}")
        output.appendLine("Events: ${document.events.size} · unique hostnames: ${summaries.size}")
        output.appendLine("Source-reported actions: forwarded $forwarded · blocked $blocked · dropped $dropped")
        output.appendLine("Observed timestamp range: $firstObservedAt → $lastObservedAt")
        output.appendLine("Hostnames matching bundled indicators: $matchedHosts")
        output.appendLine()
        output.appendLine("Provenance: the file and source label are not signed or independently authenticated.")
        output.appendLine("Coverage: only records present in this selected export are shown; missing records are unknown.")
        output.appendLine("A forwarded DNS query does not prove a connection or data transfer.")
        output.appendLine("No client IP, device identifier, app identity, or packet payload is accepted by this format.")
        output.appendLine("The import is an in-memory review only. It is not saved or merged into phone DNS history.")
        output.appendLine()

        summaries.take(MAX_RENDERED_HOSTNAMES).forEachIndexed { index, summary ->
            output.append(summary.hostname)
                .append(" · total ").append(summary.total)
                .append(" · forwarded ").append(summary.forwarded)
                .append(" · blocked ").append(summary.blocked)
                .append(" · dropped ").append(summary.dropped)
                .appendLine()
            output.append("  First / last: ")
                .append(summary.firstObservedAt)
                .append(" / ")
                .append(summary.lastObservedAt)
                .appendLine()
            output.append("  ").append(summary.catalogueContext).appendLine()
            if (index < minOf(summaries.size, MAX_RENDERED_HOSTNAMES) - 1) output.appendLine()
        }

        val omitted = (summaries.size - MAX_RENDERED_HOSTNAMES).coerceAtLeast(0)
        if (omitted > 0) {
            output.appendLine()
            output.appendLine("Additional hostnames omitted from this view: $omitted.")
        }
        if (output.length <= MAX_OUTPUT_CHARS) return output.toString()
        val budget = (MAX_OUTPUT_CHARS - OUTPUT_LIMIT_NOTICE.length).coerceAtLeast(0)
        return output.substring(0, minOf(output.length, budget)) + OUTPUT_LIMIT_NOTICE
    }

    private fun safeDisplayText(value: String, maxChars: Int): String = buildString {
        for (character in value) {
            if (Character.isISOControl(character) ||
                character == '\u2028' ||
                character == '\u2029' ||
                character in '\u202A'..'\u202E' ||
                character in '\u2066'..'\u2069'
            ) continue
            append(character)
            if (length >= maxChars) break
        }
    }
}
