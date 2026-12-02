package org.privacage.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsSetupPlannerTest {
    private fun indicator(
        id: String,
        status: String = "active",
        confidence: String = "high",
        domains: List<String> = emptyList(),
        sdkPatterns: List<String> = emptyList()
    ) = TrackerSignature(
        id = id,
        name = id.replace('-', ' '),
        category = "analytics",
        domains = domains,
        sdkPatterns = sdkPatterns,
        confidence = confidence,
        status = status,
        lastVerified = "2026-10-25",
        evidence = listOf(
            TrackerEvidence(
                url = "https://evidence.example/$id",
                description = "Test evidence"
            )
        )
    )

    @Test
    fun recommendedIncludesOnlyHighConfidenceActiveDomainIndicators() {
        val catalog = listOf(
            indicator("active-high", domains = listOf("high.example")),
            indicator("active-medium", confidence = "medium", domains = listOf("medium.example")),
            indicator("review-only", status = "review", domains = listOf("review.example")),
            indicator("sdk-only", sdkPatterns = listOf("com.example.Analytics"))
        )

        val plan = DnsSetupPlanner.recommended(catalog)

        assertEquals(DnsSetupMode.RECOMMENDED, plan.mode)
        assertEquals(setOf("high.example"), plan.blockedDomains)
        assertEquals(listOf("active-high"), plan.rules.single().indicators.map { it.id })
        assertFalse("review.example" in plan.blockedDomains)
        assertFalse("medium.example" in plan.blockedDomains)
    }

    @Test
    fun advancedSelectionAllowsActiveMediumConfidenceDomains() {
        val catalog = listOf(
            indicator("active-medium", confidence = "medium", domains = listOf("medium.example")),
            indicator("review-only", status = "review", domains = listOf("review.example"))
        )

        val plan = DnsSetupPlanner.advanced(catalog, setOf("medium.example"))

        assertEquals(DnsSetupMode.ADVANCED, plan.mode)
        assertEquals(setOf("medium.example"), plan.blockedDomains)
    }

    @Test
    fun advancedSelectionRejectsReviewSdkOnlyAndUnknownIndicators() {
        val catalog = listOf(
            indicator("review-only", status = "review", domains = listOf("review.example")),
            indicator("sdk-only", sdkPatterns = listOf("com.example.Analytics"))
        )

        assertThrows(IllegalArgumentException::class.java) {
            DnsSetupPlanner.advanced(catalog, setOf("review.example"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            DnsSetupPlanner.advanced(catalog, setOf("com.example.Analytics"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            DnsSetupPlanner.advanced(catalog, setOf("unknown.example"))
        }
    }

    @Test
    fun duplicateDomainIndicatorsProduceOneRuleWithAllEvidenceRecords() {
        val catalog = listOf(
            indicator("first-indicator", domains = listOf("shared.example")),
            indicator("second-indicator", domains = listOf("shared.example"))
        )

        val rule = DnsSetupPlanner.recommended(catalog).rules.single()

        assertEquals("shared.example", rule.domain)
        assertEquals(listOf("first-indicator", "second-indicator"), rule.indicators.map { it.id })
        assertEquals(setOf("shared.example"), DnsSetupPlanner.recommended(catalog).blockedDomains)
    }

    @Test
    fun advancedSelectionCanBeEmptyWhenUserSuppliesOnlyManualRulesElsewhere() {
        val plan = DnsSetupPlanner.advanced(
            listOf(indicator("active", domains = listOf("active.example"))),
            emptySet()
        )

        assertTrue(plan.rules.isEmpty())
        assertTrue(plan.blockedDomains.isEmpty())
    }

    @Test
    fun advancedSelectionRejectsNonCanonicalHostname() {
        val catalog = listOf(indicator("active", domains = listOf("active.example")))

        assertThrows(IllegalArgumentException::class.java) {
            DnsSetupPlanner.advanced(catalog, setOf("ACTIVE.EXAMPLE"))
        }
    }

    @Test
    fun manualRulesAreNormalizedAndDeduplicatedUsingTheLivePolicyEngine() {
        assertEquals(
            setOf("example.com", "sub.example.com"),
            DnsSetupPlanner.normalizeRules(
                setOf("Example.COM.", "example.com", "Sub.Example.com")
            )
        )
    }

    @Test
    fun manualRuleNormalizationRejectsMalformedHostnames() {
        assertThrows(IllegalArgumentException::class.java) {
            DnsSetupPlanner.normalizeRules(setOf("bad_domain.example"))
        }
    }

    @Test
    fun malformedSelectedCatalogDomainFailsPolicyValidation() {
        val catalog = listOf(indicator("invalid", domains = listOf("bad_domain.example")))

        assertThrows(IllegalArgumentException::class.java) {
            DnsSetupPlanner.advanced(catalog, setOf("bad_domain.example"))
        }
    }
}
