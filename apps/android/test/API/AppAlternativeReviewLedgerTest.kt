package org.privacage.android

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

class AppAlternativeReviewLedgerTest {
    @Test
    fun reviewIsBoundToTheSelectedSourceAndCurrentCatalogueDetails() {
        val alternative = alternative()
        val play = alternative.sources.first { it.id == "play" }
        val fdroid = alternative.sources.first { it.id == "fdroid" }
        val ledger = AppAlternativeReviewLedger.empty()

        ledger.markReviewed(alternative, play)

        assertTrue(ledger.isReviewed(alternative, play))
        assertFalse(ledger.isReviewed(alternative, fdroid))
        assertFalse(ledger.isReviewed(alternative.copy(tradeoffs = "Updated trade-offs."), play))

        val changedSource = play.copy(url = "https://play.google.com/store/apps/details?id=changed")
        val changedAlternative = alternative.copy(
            sources = alternative.sources.map { if (it.id == "play") changedSource else it }
        )
        assertFalse(ledger.isReviewed(changedAlternative, changedSource))
    }

    @Test
    fun roundTripPersistsOnlyAlternativeIdsAndFingerprints() {
        val alternative = alternative()
        val source = alternative.sources.first()
        val ledger = AppAlternativeReviewLedger.empty()
        ledger.markReviewed(alternative, source)

        val encoded = ledger.toJson()
        val restored = AppAlternativeReviewLedger.parse(encoded)

        assertTrue(restored.isReviewed(alternative, source))
        assertFalse(encoded.contains("https://"))
        assertFalse(encoded.contains(alternative.packageName))
        assertFalse(encoded.contains(alternative.name))
        assertTrue(encoded == restored.toJson())
    }

    @Test
    fun catalogueRemovalDropsStaleReviewRecords() {
        val alternative = alternative()
        val ledger = AppAlternativeReviewLedger.empty()
        ledger.markReviewed(alternative, alternative.sources.first())

        ledger.retainCatalog(emptyList())

        assertFalse(ledger.isReviewed(alternative, alternative.sources.first()))
        assertTrue(ledger.isEmpty())
    }

    @Test
    fun rejectsDuplicateKeysUnknownFieldsAndUnsupportedVersions() {
        assertFails(
            """{"schema_version":1,"schema_version":1,"reviewed_sources":{}}""",
            "malformed or ambiguous"
        )
        assertFails(
            """{"schema_version":1,"reviewed_sources":{},"extra":true}""",
            "invalid field set"
        )
        assertFails(
            """{"schema_version":2,"reviewed_sources":{}}""",
            "schema version"
        )
    }

    @Test
    fun rejectsInvalidIdsFingerprintsAndOversizedLedgers() {
        val validDigest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        assertFails(
            """{"schema_version":1,"reviewed_sources":{"Invalid ID":"$validDigest"}}""",
            "invalid entry ID"
        )
        assertFails(
            """{"schema_version":1,"reviewed_sources":{"mail-client":"not-a-digest"}}""",
            "invalid fingerprint"
        )
        assertFails(
            " ".repeat(AppAlternativeReviewLedger.MAX_BYTES + 1),
            "size limit"
        )
    }

    @Test
    fun rejectsReviewOfASourceThatDoesNotBelongToTheEntry() {
        val alternative = alternative()
        val unrelated = alternative.sources.first().copy(
            url = "https://f-droid.org/packages/example.invalid/"
        )
        try {
            AppAlternativeReviewLedger.empty().markReviewed(alternative, unrelated)
            throw AssertionError("Expected an unrelated source to be rejected")
        } catch (exception: IllegalArgumentException) {
            assertTrue(exception.message.orEmpty().contains("belong"))
        }
    }

    private fun assertFails(document: String, expected: String) {
        try {
            AppAlternativeReviewLedger.parse(document)
            throw AssertionError("Expected invalid ledger to be rejected")
        } catch (exception: IOException) {
            assertTrue(
                "Invalid ledger did not report the expected error.",
                exception.message.orEmpty().contains(expected, ignoreCase = true)
            )
        }
    }

    private fun alternative(): AppAlternative = AppAlternativeCatalog.parseJson(
        """{
          "schema_version": 1,
          "updated_at": "2026-10-25",
          "alternatives": [{
            "id": "gmail-proton-mail",
            "package_name": "ch.protonmail.android",
            "replaces": "Gmail",
            "category": "Email",
            "name": "Proton Mail",
            "summary": "Privacy-oriented email.",
            "tradeoffs": "Account and mail-delivery metadata still exist.",
            "evidence_url": "https://proton.me/mail/security",
            "sources": [
              {
                "id": "play",
                "label": "Google Play",
                "url": "https://play.google.com/store/apps/details?id=ch.protonmail.android"
              },
              {
                "id": "fdroid",
                "label": "F-Droid",
                "url": "https://f-droid.org/packages/ch.protonmail.android/"
              }
            ]
          }]
        }"""
    ).single()
}
