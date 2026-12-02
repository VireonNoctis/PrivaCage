package org.privacage.android

import org.privacage.dns.DnsPolicyEngine

internal enum class DnsSetupMode { RECOMMENDED, ADVANCED }

internal data class DnsSetupDomainRule(
    val domain: String,
    val categories: List<String>,
    val indicators: List<TrackerSignature>
)

internal data class DnsSetupPlan(
    val mode: DnsSetupMode,
    val rules: List<DnsSetupDomainRule>
) {
    val blockedDomains: Set<String>
        get() = rules.mapTo(linkedSetOf()) { it.domain }
}

/**
 * Builds explicit DNS-only setup plans from the canonical tracker catalogue.
 * Recommended mode includes active, high-confidence domain indicators. Advanced mode
 * accepts active domain indicators only; review/retired records and SDK class patterns
 * are never treated as DNS rules. This planner does not change OS settings or start a VPN.
 */
internal object DnsSetupPlanner {
    const val MAX_RULES = 10_000

    fun eligibleDomainRules(catalog: List<TrackerSignature>): List<DnsSetupDomainRule> {
        val grouped = catalog.asSequence()
            .filter { it.status == "active" && it.domains.isNotEmpty() }
            .flatMap { record -> record.domains.asSequence().map { domain -> domain to record } }
            .groupBy({ it.first }, { it.second })

        return grouped.map { (domain, records) ->
            DnsSetupDomainRule(
                domain = domain,
                categories = records.map { it.category }.distinct().sorted(),
                indicators = records.distinctBy { it.id }.sortedBy { it.id }
            )
        }.sortedBy { it.domain }
    }

    /**
     * Returns the exact canonical set that DnsPolicyEngine will enforce.
     * Each input is normalized by the engine itself; equivalent case/trailing-dot
     * variants collapse to one stored hostname.
     */
    fun normalizeRules(rules: Set<String>): Set<String> {
        if (rules.isEmpty()) return emptySet()
        val engine = DnsPolicyEngine(rules)
        return rules.mapTo(linkedSetOf()) { raw ->
            engine.matchingRuleForDomain(raw)
                ?: throw IllegalArgumentException("DNS rule could not be normalized.")
        }
    }

    fun recommended(catalog: List<TrackerSignature>): DnsSetupPlan {
        val selected = eligibleDomainRules(catalog).filter { rule ->
            rule.indicators.any { it.confidence == "high" }
        }
        return createPlan(DnsSetupMode.RECOMMENDED, selected)
    }

    fun advanced(catalog: List<TrackerSignature>, selectedDomains: Set<String>): DnsSetupPlan {
        require(selectedDomains.all { it.isNotBlank() && it == it.trim() && it == it.lowercase() }) {
            "Advanced DNS selections must be canonical lowercase hostnames."
        }
        val eligible = eligibleDomainRules(catalog).associateBy { it.domain }
        val unsupported = selectedDomains - eligible.keys
        require(unsupported.isEmpty()) {
            "Only active catalogue domain indicators can be selected here; review-only and SDK-only records are excluded."
        }
        val selected = selectedDomains.map { eligible.getValue(it) }.sortedBy { it.domain }
        return createPlan(DnsSetupMode.ADVANCED, selected)
    }

    private fun createPlan(mode: DnsSetupMode, rules: List<DnsSetupDomainRule>): DnsSetupPlan {
        require(rules.size <= MAX_RULES) { "DNS setup exceeds the supported rule limit." }
        val domains = rules.mapTo(linkedSetOf()) { it.domain }
        if (domains.isNotEmpty()) DnsPolicyEngine(domains)
        return DnsSetupPlan(mode, rules)
    }
}
