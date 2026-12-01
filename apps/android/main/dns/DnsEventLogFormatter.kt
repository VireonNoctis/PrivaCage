package org.privacage.android

import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

internal enum class DnsEventLogMode {
    NORMAL,
    CS
}

internal data class DnsEventLogRow(
    val timestamp: String,
    val actionLabel: String,
    val hostname: String?,
    val detail: String?,
    val ruleId: String?,
    val reasonCode: String?,
    val catalogueContext: String?
)

internal data class DnsEventLogDocument(
    val mode: DnsEventLogMode,
    val sourceLabel: String,
    val coverageNotice: String,
    val attributionNotice: String,
    val emptyMessage: String,
    val rows: List<DnsEventLogRow>
)

internal object DnsEventLogFormatter {
    const val MAX_RENDERED_EVENTS = LocalDnsEventHistory.MAX_EVENTS
    const val MAX_OUTPUT_CHARS = 24 * 1024
    private const val MAX_CATALOGUE_CONTEXT_CHARS = 240
    private const val OUTPUT_LIMIT_NOTICE =
        "\n[Output capped at 24 KiB. Reduce retention or inspect a smaller history sample.]\n"
    private val normalTimestamp = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss z", Locale.ROOT)

    fun present(
        events: List<LocalDnsObservedEvent>,
        mode: DnsEventLogMode,
        catalog: List<TrackerSignature>? = null,
        zoneId: ZoneId = ZoneId.systemDefault()
    ): DnsEventLogDocument {
        require(events.size <= MAX_RENDERED_EVENTS) {
            "DNS log input exceeds the retained-history event limit."
        }
        val rows = events.sortedByDescending { it.timestamp }
            .map { event -> presentEvent(event, mode, catalog, zoneId) }
        return DnsEventLogDocument(
            mode = mode,
            sourceLabel = "PRIVACAGE_DNS_TUNNEL_HISTORY",
            coverageNotice =
                "Only events recorded by PrivaCage's supported DNS path are shown. " +
                    "This is not a full device activity feed or a general traffic monitor.",
            attributionNotice =
                "The initiating app is not established by these records. No PID, UID or package " +
                    "attribution is inferred from a DNS query.",
            emptyMessage = when (mode) {
                DnsEventLogMode.NORMAL -> "No retained DNS events are available."
                DnsEventLogMode.CS -> "No retained DNS events are available for technical inspection."
            },
            rows = rows
        )
    }

    fun render(
        events: List<LocalDnsObservedEvent>,
        mode: DnsEventLogMode,
        catalog: List<TrackerSignature>? = null,
        zoneId: ZoneId = ZoneId.systemDefault()
    ): String = render(present(events, mode, catalog, zoneId))

    internal fun render(document: DnsEventLogDocument): String {
        require(document.rows.size <= MAX_RENDERED_EVENTS) {
            "DNS log presentation exceeds the retained-history event limit."
        }
        val output = StringBuilder()
        val modeLabel = if (document.mode == DnsEventLogMode.NORMAL) "Normal" else "CS / technical"
        output.append("DNS history · ").append(modeLabel)
            .append(" · ").append(document.rows.size).append(" event(s)").appendLine()
        output.append("Source: ").append(document.sourceLabel).appendLine()
        output.append(document.coverageNotice).appendLine()
        output.append(document.attributionNotice).appendLine().appendLine()
        if (document.rows.isEmpty()) {
            output.append(document.emptyMessage)
            return output.toString()
        }
        for (row in document.rows) {
            val text = if (document.mode == DnsEventLogMode.NORMAL) {
                renderNormalRow(row)
            } else {
                renderTechnicalRow(document.sourceLabel, row)
            }
            if (!appendWithinLimit(output, text)) break
        }
        return output.toString()
    }

    private fun presentEvent(
        event: LocalDnsObservedEvent,
        mode: DnsEventLogMode,
        catalog: List<TrackerSignature>?,
        zoneId: ZoneId
    ): DnsEventLogRow {
        val hostname = event.hostname.takeIf { it.isNotBlank() }
            ?.let { safeDisplayText(it, 253) }?.takeIf { it.isNotBlank() }
        val catalogueContext = event.hostname.takeIf { it.isNotBlank() }
            ?.let { catalogueContext(it, catalog) }
        val timestamp = if (mode == DnsEventLogMode.NORMAL) {
            normalTimestamp.withZone(zoneId).format(event.timestamp)
        } else {
            DateTimeFormatter.ISO_INSTANT.format(event.timestamp)
        }
        return if (mode == DnsEventLogMode.NORMAL) {
            DnsEventLogRow(
                timestamp,
                normalActionLabel(event.action),
                hostname,
                event.reasonCode?.let(::normalReasonDescription),
                null,
                null,
                catalogueContext
            )
        } else {
            DnsEventLogRow(
                timestamp,
                event.action.name,
                hostname,
                null,
                event.ruleId?.let { safeDisplayText(it, 96) },
                event.reasonCode?.name,
                catalogueContext
            )
        }
    }

    private fun renderNormalRow(row: DnsEventLogRow): String = buildString {
        append(row.timestamp).append(" · ").append(row.actionLabel)
        row.hostname?.let { append(" · ").append(it) }
        appendLine()
        row.detail?.let { append("  ").append(it).appendLine() }
        row.catalogueContext?.let { append("  ").append(it).appendLine() }
        appendLine()
    }

    private fun renderTechnicalRow(source: String, row: DnsEventLogRow): String = buildString {
        append("timestamp=").append(row.timestamp).appendLine()
        append("source=").append(source).appendLine()
        append("action=").append(row.actionLabel).appendLine()
        append("hostname=").append(row.hostname ?: "none").appendLine()
        append("rule_id=").append(row.ruleId ?: "none").appendLine()
        append("reason_code=").append(row.reasonCode ?: "none").appendLine()
        row.catalogueContext?.let { append("catalogue_context=").append(it).appendLine() }
        appendLine()
    }

    private fun normalActionLabel(action: LocalDnsEventHistory.EventType): String = when (action) {
        LocalDnsEventHistory.EventType.BLOCKED -> "Blocked by a configured DNS rule"
        LocalDnsEventHistory.EventType.FORWARDED -> "Forwarded to the selected DNS resolver"
        LocalDnsEventHistory.EventType.DROPPED -> "DNS request dropped"
        LocalDnsEventHistory.EventType.DIAGNOSTIC -> "DNS route diagnostic"
    }

    private fun normalReasonDescription(reason: LocalDnsEventHistory.ReasonCode): String = when (reason) {
        LocalDnsEventHistory.ReasonCode.PACKET_REJECTED ->
            "The supported DNS packet parser rejected this request."
        LocalDnsEventHistory.ReasonCode.UPSTREAM_FAILURE ->
            "The upstream resolver failed; a successful answer is not claimed."
        LocalDnsEventHistory.ReasonCode.DIAGNOSTIC_VALID_RESPONSE ->
            "The diagnostic received a structurally valid DNS response."
        LocalDnsEventHistory.ReasonCode.DIAGNOSTIC_INVALID_RESPONSE ->
            "The diagnostic received an invalid DNS response."
        LocalDnsEventHistory.ReasonCode.DIAGNOSTIC_FAILED ->
            "The DNS route diagnostic could not complete."
    }

    private fun catalogueContext(hostname: String, catalog: List<TrackerSignature>?): String {
        val classification = DnsHistoryDomainClassifier.classify(hostname, catalog)
        if (!classification.catalogAvailable) return "Catalogue context unavailable."
        if (classification.matches.isEmpty()) {
            return "No bundled domain indicator matched; this is not a safety verdict."
        }
        val labels = classification.matches.take(3).map { match ->
            safeDisplayText(match.category + " · " + match.recordName, 80) +
                " (" + safeDisplayText(match.status, 16) +
                ", " + safeDisplayText(match.confidence, 16) + ")"
        }
        val extra = classification.matches.size - labels.size
        val suffix = if (extra > 0) "; " + extra + " more" else ""
        return safeDisplayText(
            "Catalogue endpoint indicator(s): " + labels.joinToString("; ") + suffix +
                ". Endpoint context only; not a runtime verdict.",
            MAX_CATALOGUE_CONTEXT_CHARS
        )
    }

    private fun safeDisplayText(value: String, maxChars: Int): String = buildString {
        for (character in value) {
            if (Character.isISOControl(character) ||
                character == '\u2028' || character == '\u2029' ||
                character in '\u202A'..'\u202E' || character in '\u2066'..'\u2069'
            ) continue
            append(character)
            if (length >= maxChars) break
        }
    }

    private fun appendWithinLimit(output: StringBuilder, value: String): Boolean {
        if (output.length + value.length <= MAX_OUTPUT_CHARS) {
            output.append(value)
            return true
        }
        val available = (MAX_OUTPUT_CHARS - output.length).coerceAtLeast(0)
        val budget = (available - OUTPUT_LIMIT_NOTICE.length).coerceAtLeast(0)
        if (budget > 0) output.append(value.take(budget))
        if (output.length + OUTPUT_LIMIT_NOTICE.length <= MAX_OUTPUT_CHARS) {
            output.append(OUTPUT_LIMIT_NOTICE)
        }
        return false
    }
}
