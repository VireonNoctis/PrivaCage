package org.privacage.android

import java.time.Instant
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DnsActivityReviewFeedbackLedgerTest {
    private val firstId = "abcdefab-cdef-4abc-8def-abcdefabcdef"
    private val secondId = "abcdefab-cdef-4abc-8def-abcdefabcdee"
    private val firstTime = Instant.parse("2026-11-30T08:00:00Z")
    private val secondTime = Instant.parse("2026-11-30T09:00:00Z")

    private fun entry(
        id: String = firstId,
        at: Instant = firstTime,
        outcome: DnsActivityReviewOutcome = DnsActivityReviewOutcome.USEFUL
    ) = DnsActivityReviewFeedback(id, at, outcome)

    @Test
    fun roundTripsEverySupportedOutcomeAndCanonicalTimestamp() {
        val original = listOf(
            entry(outcome = DnsActivityReviewOutcome.USEFUL),
            entry(secondId, secondTime, DnsActivityReviewOutcome.EXPECTED_ACTIVITY),
            entry(
                "00000000-0000-4000-8000-000000000003",
                secondTime.plusSeconds(60),
                DnsActivityReviewOutcome.NEEDS_FOLLOW_UP
            )
        )
        val encoded = DnsActivityReviewFeedbackLedger.encodeRecords(original)
        assertEquals(original, DnsActivityReviewFeedbackLedger.decodeRecords(encoded))
        assertTrue(encoded.contains("\"schema_version\":1"))
    }

    @Test
    fun rejectsDuplicateJsonKeysAndUnknownRootOrEntryFields() {
        val valid = DnsActivityReviewFeedbackLedger.encodeRecords(listOf(entry()))
        val duplicateKey = valid.replaceFirst(
            "\"schema_version\":1",
            "\"schema_version\":1,\"schema_version\":1"
        )
        val unknownRoot = valid.replaceFirst("{", "{\"unexpected\":true,")
        val unknownEntry = valid.replaceFirst(
            "\"review_id\"",
            "\"unexpected\":true,\"review_id\""
        )
        listOf(duplicateKey, unknownRoot, unknownEntry).forEach { encoded ->
            assertFailsWith<IllegalStateException> {
                DnsActivityReviewFeedbackLedger.decodeRecords(encoded)
            }
        }
    }

    @Test
    fun rejectsUnsupportedSchemaAndMissingEntryFields() {
        val valid = DnsActivityReviewFeedbackLedger.encodeRecords(listOf(entry()))
        val unsupported = valid.replace("\"schema_version\":1", "\"schema_version\":2")
        val missingOutcome = valid.replace(",\"outcome\":\"useful\"", "")
        assertFailsWith<IllegalStateException> {
            DnsActivityReviewFeedbackLedger.decodeRecords(unsupported)
        }
        assertFailsWith<IllegalStateException> {
            DnsActivityReviewFeedbackLedger.decodeRecords(missingOutcome)
        }
    }

    @Test
    fun rejectsNonCanonicalReviewIdsAndTimestamps() {
        val valid = DnsActivityReviewFeedbackLedger.encodeRecords(listOf(entry()))
        val invalidId = valid.replace(firstId, "not-a-uuid")
        val nonCanonicalId = valid.replace(firstId, firstId.uppercase())
        val invalidTimestamp = valid.replace("2026-11-30T08:00:00Z", "2026-11-30")
        listOf(invalidId, nonCanonicalId, invalidTimestamp).forEach { encoded ->
            assertFailsWith<IllegalStateException> {
                DnsActivityReviewFeedbackLedger.decodeRecords(encoded)
            }
        }
    }

    @Test
    fun rejectsUnknownOutcomesAndDuplicateReviewIds() {
        val valid = DnsActivityReviewFeedbackLedger.encodeRecords(listOf(entry()))
        val unknownOutcome = valid.replace("\"outcome\":\"useful\"", "\"outcome\":\"safe\"")
        val itemStart = valid.indexOf("\"entries\":[") + "\"entries\":[".length
        val itemEnd = valid.lastIndexOf("]}")
        val item = valid.substring(itemStart, itemEnd)
        val duplicate = valid.replaceRange(itemStart, itemEnd, item + "," + item)
        assertFailsWith<IllegalStateException> {
            DnsActivityReviewFeedbackLedger.decodeRecords(unknownOutcome)
        }
        assertFailsWith<IllegalStateException> {
            DnsActivityReviewFeedbackLedger.decodeRecords(duplicate)
        }
    }

    @Test
    fun rejectsMoreThanThirtyRecordsAndOversizedSerializedInput() {
        val records = (0..DnsActivityReviewFeedbackLedger.MAX_RECORDS).map { index ->
            val id = UUID(0L, index.toLong() + 1L).toString()
            entry(id, firstTime.plusSeconds(index.toLong()), DnsActivityReviewOutcome.USEFUL)
        }
        assertFailsWith<IllegalArgumentException> {
            DnsActivityReviewFeedbackLedger.encodeRecords(records)
        }
        val oversized = "{\"schema_version\":1,\"entries\":[]}" +
            " ".repeat(DnsActivityReviewFeedbackLedger.MAX_PLAINTEXT_BYTES)
        assertFailsWith<IllegalStateException> {
            DnsActivityReviewFeedbackLedger.decodeRecords(oversized)
        }
    }

    @Test
    fun upsertsAChangedOutcomeForTheSameReviewId() {
        val updated = DnsActivityReviewFeedbackLedger.appendRecord(
            listOf(entry()),
            firstId,
            DnsActivityReviewOutcome.NEEDS_FOLLOW_UP,
            secondTime
        )
        assertEquals(1, updated.size)
        assertEquals(firstId, updated.single().reviewId)
        assertEquals(secondTime, updated.single().recordedAt)
        assertEquals(DnsActivityReviewOutcome.NEEDS_FOLLOW_UP, updated.single().outcome)
    }

    @Test
    fun appendingANewReviewKeepsOnlyTheNewestThirtyRecords() {
        val initial = (0 until DnsActivityReviewFeedbackLedger.MAX_RECORDS).map { index ->
            entry(
                UUID(0L, index.toLong() + 1L).toString(),
                firstTime.plusSeconds(index.toLong())
            )
        }
        val newestId = "00000000-0000-4000-8000-000000000099"
        val updated = DnsActivityReviewFeedbackLedger.appendRecord(
            initial,
            newestId,
            DnsActivityReviewOutcome.EXPECTED_ACTIVITY,
            secondTime
        )
        assertEquals(DnsActivityReviewFeedbackLedger.MAX_RECORDS, updated.size)
        assertFalse(updated.any { it.reviewId == initial.first().reviewId })
        assertEquals(newestId, updated.last().reviewId)
    }

    @Test
    fun invalidReviewIdCannotBePersistedThroughTheDomainAppendPath() {
        assertFailsWith<IllegalArgumentException> {
            DnsActivityReviewFeedbackLedger.appendRecord(
                emptyList(),
                "review-1",
                DnsActivityReviewOutcome.USEFUL,
                firstTime
            )
        }
    }

    @Test
    fun emptyAndPopulatedHistoryExplainThatFeedbackIsNotAnAutomatedVerdict() {
        val empty = DnsActivityReviewFeedbackLedger.renderHistory(emptyList())
        val rendered = DnsActivityReviewFeedbackLedger.renderHistory(
            listOf(entry(), entry(secondId, secondTime, DnsActivityReviewOutcome.EXPECTED_ACTIVITY))
        )
        assertTrue(empty.contains("optional"))
        assertTrue(rendered.contains("user-reported outcomes"))
        assertTrue(rendered.contains("not automated safety verdicts"))
        assertTrue(rendered.contains("No hostname"))
        assertTrue(rendered.contains("does not change DNS rules"))
        assertTrue(rendered.contains("Expected activity"))
        assertFalse(rendered.contains(firstId))
        assertFalse(rendered.contains("example.com"))
    }

    @Test
    fun serializedFeedbackContainsNoDnsEvidenceFieldsOrValues() {
        val encoded = DnsActivityReviewFeedbackLedger.encodeRecords(listOf(entry()))
        assertFalse(encoded.contains("hostname"))
        assertFalse(encoded.contains("query"))
        assertFalse(encoded.contains("package"))
        assertFalse(encoded.contains("report"))
        assertFalse(encoded.contains("example.com"))
    }

    @Test
    fun emptyLedgerHasTheStableVersionedSchema() {
        val encoded = DnsActivityReviewFeedbackLedger.encodeRecords(emptyList())
        assertEquals(emptyList(), DnsActivityReviewFeedbackLedger.decodeRecords(encoded))
        assertEquals("{\"schema_version\":1,\"entries\":[]}", encoded)
    }
}
