package org.privacage.android

import java.time.Instant

/**
 * A grouped view of DNS queries forwarded by PrivaCage during the currently retained history.
 *
 * This is intentionally not a per-app behavior baseline: socket ownership is best-effort and
 * the Android system resolver may own a query on behalf of another app.
 */
internal data class DnsDestinationReviewItem(
    val hostname: String,
    val firstObservedAt: Instant,
    val lastObservedAt: Instant,
    val forwardedQueryCount: Int,
    val catalogueContext: String
)

internal object DnsDestinationReview {
    const val MAX_RESULTS = 20

    fun summarize(
        events: List<LocalDnsObservedEvent>,
        catalog: List<TrackerSignature>?,
        limit: Int = MAX_RESULTS
    ): List<DnsDestinationReviewItem> {
        require(limit in 1..MAX_RESULTS) { "Result limit must be between 1 and $MAX_RESULTS." }

        val normalized = events.mapNotNull { event ->
            if (event.action != LocalDnsEventHistory.EventType.FORWARDED) return@mapNotNull null
            val hostname = DnsHistoryDomainClassifier.classify(event.hostname, catalog).normalizedHostname
                ?: return@mapNotNull null
            hostname to event.timestamp
        }

        return normalized.groupBy({ it.first }, { it.second })
            .map { (hostname, timestamps) ->
                DnsDestinationReviewItem(
                    hostname = hostname,
                    firstObservedAt = checkNotNull(timestamps.minOrNull()),
                    lastObservedAt = checkNotNull(timestamps.maxOrNull()),
                    forwardedQueryCount = timestamps.size,
                    catalogueContext = if (catalog == null) {\n                        "Tracker catalogue context unavailable; no indicator match is inferred."\n                    } else {\n                        DnsHistoryDomainClassifier.classify(hostname, catalog).summary()\n                    }
                )
            }
            .sortedWith(
                compareByDescending<DnsDestinationReviewItem> { it.lastObservedAt }
                    .thenBy { it.hostname }
            )
            .take(limit)
    }

    fun render(items: List<DnsDestinationReviewItem>, retentionDays: Int): String {
        require(items.size <= MAX_RESULTS) { "Review output exceeds the supported result limit." }
        val safeRetentionDays = LocalDnsEventHistory.normalizeRetentionDays(retentionDays)
        return buildString {
            appendLine("FORWARDED DNS DESTINATION REVIEW")
            appendLine("Scope: DNS queries forwarded through PrivaCage's supported DNS path only.")
            appendLine("A forwarded query does not prove that a connection or data transfer followed.")
            appendLine("No initiating-app attribution is made; socket-owner labels are deliberately excluded.")
            appendLine(
                "First observed means the earliest matching event in retained local history " +
                    "(up to 100 events; $safeRetentionDays-day retention)."
            )
            appendLine()

            if (items.isEmpty()) {
                append("No valid forwarded DNS destinations are available in retained history.")
            } else {
                items.forEachIndexed { index, item ->
                    append(index + 1).append(". ").appendLine(item.hostname)
                    append("   First observed: ").appendLine(item.firstObservedAt.toString())
                    append("   Last observed: ").appendLine(item.lastObservedAt.toString())
                    append("   Forwarded DNS queries recorded: ").appendLine(item.forwardedQueryCount.toString())
                    append("   ").appendLine(item.catalogueContext)
                    if (index < items.lastIndex) appendLine()
                }
            }
        }
    }
}
