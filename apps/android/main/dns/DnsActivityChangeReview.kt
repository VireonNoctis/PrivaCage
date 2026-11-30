package org.privacage.android

import java.time.Duration
import java.time.Instant

internal enum class DnsActivityChangeReadiness {
    HISTORY_LIMIT_REACHED,
    INSUFFICIENT_BASELINE,
    NO_RECENT_OBSERVATIONS,
    READY
}

internal enum class DnsActivityChangeKind {
    FIRST_SEEN_IN_RECENT_WINDOW,
    QUERY_VOLUME_INCREASE
}

internal data class DnsActivityChangeSignal(
    val hostname: String,
    val kind: DnsActivityChangeKind,
    val previousQueryCount: Int,
    val recentQueryCount: Int,
    val firstObservedAt: Instant,
    val lastObservedAt: Instant,
    val catalogueContext: String
)

internal data class DnsActivityChangeReport(
    val readiness: DnsActivityChangeReadiness,
    val generatedAt: Instant,
    val previousWindowStart: Instant,
    val recentWindowStart: Instant,
    val previousObservationCount: Int,
    val recentObservationCount: Int,
    val retainedEventCount: Int,
    val excludedNonForwardedCount: Int,
    val invalidHostnameCount: Int,
    val outsideComparisonWindowCount: Int,
    val omittedSignalCount: Int,
    val retentionDays: Int,
    val signals: List<DnsActivityChangeSignal>
)

internal object DnsActivityChangeReview {
    val WINDOW: Duration = Duration.ofHours(6)
    const val MIN_BASELINE_OBSERVATIONS = 5
    const val MIN_HOST_BASELINE_QUERIES = 2
    const val MIN_RECENT_SURGE_QUERIES = 6
    const val SURGE_MULTIPLIER = 3
    const val MAX_RESULTS = 20

    private data class Observation(
        val hostname: String,
        val timestamp: Instant
    )

    private data class SignalBuildResult(
        val signals: List<DnsActivityChangeSignal>,
        val omittedCount: Int
    )

    fun analyze(
        events: List<LocalDnsObservedEvent>,
        now: Instant,
        retentionDays: Int,
        catalog: List<TrackerSignature>?,
        historyMayBeTruncated: Boolean = events.size >= LocalDnsEventHistory.MAX_EVENTS
    ): DnsActivityChangeReport {
        require(events.size <= LocalDnsEventHistory.MAX_EVENTS) {
            "DNS activity review accepts only the bounded retained history."
        }

        val previousWindowStart = now.minus(WINDOW.multipliedBy(2))
        val recentWindowStart = now.minus(WINDOW)
        val observations = ArrayList<Observation>(events.size)
        var excludedNonForwardedCount = 0
        var invalidHostnameCount = 0
        var outsideComparisonWindowCount = 0

        events.forEach { event ->
            if (event.action != LocalDnsEventHistory.EventType.FORWARDED) {
                excludedNonForwardedCount += 1
                return@forEach
            }
            if (event.timestamp.isBefore(previousWindowStart) || event.timestamp.isAfter(now)) {
                outsideComparisonWindowCount += 1
                return@forEach
            }

            val hostname = DnsHistoryDomainClassifier.classify(event.hostname, catalog).normalizedHostname
            if (hostname == null) {
                invalidHostnameCount += 1
                return@forEach
            }
            observations += Observation(hostname, event.timestamp)
        }

        val previousWindow = observations.filter { observation ->
            !observation.timestamp.isBefore(previousWindowStart) &&
                observation.timestamp.isBefore(recentWindowStart)
        }
        val recentWindow = observations.filter { observation ->
            !observation.timestamp.isBefore(recentWindowStart) &&
                !observation.timestamp.isAfter(now)
        }

        val readiness = when {
            historyMayBeTruncated -> DnsActivityChangeReadiness.HISTORY_LIMIT_REACHED
            previousWindow.size < MIN_BASELINE_OBSERVATIONS ->
                DnsActivityChangeReadiness.INSUFFICIENT_BASELINE
            recentWindow.isEmpty() -> DnsActivityChangeReadiness.NO_RECENT_OBSERVATIONS
            else -> DnsActivityChangeReadiness.READY
        }

        val signalBuild = if (readiness == DnsActivityChangeReadiness.READY) {
            buildSignals(previousWindow, recentWindow, catalog)
        } else {
            SignalBuildResult(emptyList(), 0)
        }

        return DnsActivityChangeReport(
            readiness = readiness,
            generatedAt = now,
            previousWindowStart = previousWindowStart,
            recentWindowStart = recentWindowStart,
            previousObservationCount = previousWindow.size,
            recentObservationCount = recentWindow.size,
            retainedEventCount = events.size,
            excludedNonForwardedCount = excludedNonForwardedCount,
            invalidHostnameCount = invalidHostnameCount,
            outsideComparisonWindowCount = outsideComparisonWindowCount,
            omittedSignalCount = signalBuild.omittedCount,
            retentionDays = LocalDnsEventHistory.normalizeRetentionDays(retentionDays),
            signals = signalBuild.signals
        )
    }

    private fun buildSignals(
        previousWindow: List<Observation>,
        recentWindow: List<Observation>,
        catalog: List<TrackerSignature>?
    ): SignalBuildResult {
        val previousCounts = previousWindow.groupingBy(Observation::hostname).eachCount()
        val recentByHostname = recentWindow.groupBy(Observation::hostname)
        val candidates = recentByHostname.mapNotNull { (hostname, recentObservations) ->
            val previousCount = previousCounts[hostname] ?: 0
            val recentCount = recentObservations.size
            val kind = classifyChange(previousCount, recentCount)
                ?: return@mapNotNull null

            DnsActivityChangeSignal(
                hostname = hostname,
                kind = kind,
                previousQueryCount = previousCount,
                recentQueryCount = recentCount,
                firstObservedAt = checkNotNull(recentObservations.minOfOrNull(Observation::timestamp)),
                lastObservedAt = checkNotNull(recentObservations.maxOfOrNull(Observation::timestamp)),
                catalogueContext = DnsHistoryDomainClassifier.classify(hostname, catalog).summary()
            )
        }.sortedWith(
            compareBy<DnsActivityChangeSignal> { it.kind.ordinal }
                .thenByDescending { it.recentQueryCount }
                .thenByDescending { it.lastObservedAt }
                .thenBy { it.hostname }
        )

        return SignalBuildResult(
            signals = candidates.take(MAX_RESULTS),
            omittedCount = (candidates.size - MAX_RESULTS).coerceAtLeast(0)
        )
    }

    private fun classifyChange(
        previousQueryCount: Int,
        recentQueryCount: Int
    ): DnsActivityChangeKind? = when {
        previousQueryCount == 0 -> DnsActivityChangeKind.FIRST_SEEN_IN_RECENT_WINDOW
        previousQueryCount >= MIN_HOST_BASELINE_QUERIES &&
            recentQueryCount >= MIN_RECENT_SURGE_QUERIES &&
            recentQueryCount >= previousQueryCount * SURGE_MULTIPLIER ->
            DnsActivityChangeKind.QUERY_VOLUME_INCREASE
        else -> null
    }

    fun render(report: DnsActivityChangeReport): String = buildString {
        appendLine("LOCAL DNS ACTIVITY-CHANGE REVIEW")
        appendLine("Evidence: valid forwarded DNS queries recorded by PrivaCage's supported DNS path.")
        appendLine("Comparison: previous six hours versus the most recent six hours.")
        appendLine("Generated at: ${report.generatedAt}")
        appendLine("Previous window starts: ${report.previousWindowStart}")
        appendLine("Recent window starts: ${report.recentWindowStart}")
        appendLine(
            "Retained history: ${LocalDnsEventHistory.retentionLabel(report.retentionDays)}; " +
                "maximum ${LocalDnsEventHistory.MAX_EVENTS} records."
        )
        appendLine("Retained records read: ${report.retainedEventCount}")
        appendLine("Previous-window observations: ${report.previousObservationCount}")
        appendLine("Recent-window observations: ${report.recentObservationCount}")
        appendLine("Non-forwarded records excluded: ${report.excludedNonForwardedCount}")
        appendLine("Invalid forwarded hostnames excluded: ${report.invalidHostnameCount}")
        appendLine("Forwarded records outside the comparison windows: ${report.outsideComparisonWindowCount}")
        appendLine()
        appendLine("A DNS query does not prove a connection or data transfer. No initiating app is identified.")
        appendLine("The comparison is local to this retained sample; it is not a persistent per-app baseline.")
        appendLine()

        when (report.readiness) {
            DnsActivityChangeReadiness.HISTORY_LIMIT_REACHED -> {
                appendLine(
                    "Comparison withheld: history reached its record cap. Earlier observations may have " +
                        "been evicted, so the baseline could be incomplete."
                )
            }
            DnsActivityChangeReadiness.INSUFFICIENT_BASELINE -> {
                appendLine(
                    "Not enough prior observations to compare reliably. At least " +
                        MIN_BASELINE_OBSERVATIONS +
                        " valid forwarded queries are required in the previous window."
                )
            }
            DnsActivityChangeReadiness.NO_RECENT_OBSERVATIONS -> {
                appendLine("No valid forwarded DNS queries were recorded in the recent window.")
                appendLine("Other DNS paths may bypass this VPN; this is not proof of no network activity.")
            }
            DnsActivityChangeReadiness.READY -> {
                if (report.signals.isEmpty()) {
                    appendLine("No change signal met the conservative review thresholds.")
                    appendLine("This is not a clean bill of health and does not cover DNS paths outside PrivaCage.")
                } else {
                    appendLine("Review cues")
                    appendLine()
                    report.signals.forEachIndexed { index, signal ->
                        appendSignal(signal)
                        if (index < report.signals.lastIndex) appendLine()
                    }
                    if (report.omittedSignalCount > 0) {
                        appendLine()
                        appendLine(
                            "Additional qualifying cues omitted from this view: ${report.omittedSignalCount}."
                        )
                    }
                    appendLine()
                    appendLine(
                        "Possible benign explanations include app updates, new features, CDN or sign-in changes, " +
                            "background synchronization, push services, and user activity."
                    )
                    appendLine("Review the hostname and catalogue evidence before changing any blocking rule.")
                }
            }
        }
    }

    private fun StringBuilder.appendSignal(signal: DnsActivityChangeSignal) {
        when (signal.kind) {
            DnsActivityChangeKind.FIRST_SEEN_IN_RECENT_WINDOW ->
                append("First seen in the recent comparison window: ")
            DnsActivityChangeKind.QUERY_VOLUME_INCREASE ->
                append("Query volume increased in the recent comparison window: ")
        }
        appendLine(signal.hostname)
        appendLine(
            "Previous six hours: ${signal.previousQueryCount}; " +
                "recent six hours: ${signal.recentQueryCount}."
        )
        appendLine("First recorded in recent window: ${signal.firstObservedAt}")
        appendLine("Last recorded in recent window: ${signal.lastObservedAt}")
        appendLine(signal.catalogueContext)
    }
}
