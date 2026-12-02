package org.privacage.android

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.time.Instant
import java.time.format.DateTimeParseException
import java.util.UUID

internal enum class DnsActivityReviewOutcome(
    val wireValue: String,
    val displayName: String
) {
    USEFUL("useful", "Useful"),
    EXPECTED_ACTIVITY("expected_activity", "Expected activity"),
    NEEDS_FOLLOW_UP("needs_follow_up", "Needs follow-up");

    companion object {
        fun fromWireValue(value: String): DnsActivityReviewOutcome =
            values().firstOrNull { it.wireValue == value }
                ?: throw IllegalStateException("DNS review feedback contains an unknown outcome.")
    }
}

internal data class DnsActivityReviewFeedback(
    val reviewId: String,
    val recordedAt: Instant,
    val outcome: DnsActivityReviewOutcome
)

/**
 * Optional user feedback about a completed DNS activity review.
 *
 * The ledger intentionally stores no hostname, query, application identity, report body,
 * rule change, or inferred safety verdict. Its review ID is a random, in-memory correlation
 * token created only after a successful review. Feedback is encrypted with its own Keystore
 * key and bounded independently from DNS history.
 */
internal object DnsActivityReviewFeedbackLedger {
    const val MAX_RECORDS = 30
    const val MAX_PLAINTEXT_BYTES = 16 * 1024

    private const val PREFERENCES_NAME = "privacage_dns_activity_review_feedback"
    private const val ENCRYPTED_KEY = "dns_activity_review_feedback_encrypted_v1"
    private const val KEY_ALIAS = "org.privacage.dns-review-feedback.v1"
    private const val AAD_LABEL = "dns-activity-review-feedback"
    private const val SCHEMA_VERSION = 1
    private const val DISPLAY_RECORDS = 10

    private val rootFields = setOf("schema_version", "entries")
    private val entryFields = setOf("review_id", "recorded_at", "outcome")
    private const val EMPTY_JSON = """{"schema_version":1,"entries":[]}"""

    @Synchronized
    fun read(context: Context): List<DnsActivityReviewFeedback> {
        val encoded = AndroidSensitivePreferenceVault.read(
            context = context.applicationContext,
            preferencesName = PREFERENCES_NAME,
            encryptedKey = ENCRYPTED_KEY,
            keyAlias = KEY_ALIAS,
            aadLabel = AAD_LABEL,
            defaultValue = EMPTY_JSON,
            maximumPlaintextBytes = MAX_PLAINTEXT_BYTES,
            validateValue = { decodeRecords(it) }
        ) ?: EMPTY_JSON
        return decodeRecords(encoded)
    }

    @Synchronized
    fun record(
        context: Context,
        reviewId: String,
        outcome: DnsActivityReviewOutcome,
        recordedAt: Instant = Instant.now()
    ): List<DnsActivityReviewFeedback> {
        val updated = appendRecord(read(context), reviewId, outcome, recordedAt)
        val encoded = encodeRecords(updated)
        AndroidSensitivePreferenceVault.write(
            context = context.applicationContext,
            preferencesName = PREFERENCES_NAME,
            encryptedKey = ENCRYPTED_KEY,
            keyAlias = KEY_ALIAS,
            aadLabel = AAD_LABEL,
            plaintext = encoded,
            maximumPlaintextBytes = MAX_PLAINTEXT_BYTES,
            validateValue = { decodeRecords(it) }
        )
        return updated
    }

    @Synchronized
    fun clear(context: Context): Boolean =
        AndroidSensitivePreferenceVault.clear(
            context = context.applicationContext,
            preferencesName = PREFERENCES_NAME,
            encryptedKey = ENCRYPTED_KEY
        )

    internal fun appendRecord(
        existing: List<DnsActivityReviewFeedback>,
        reviewId: String,
        outcome: DnsActivityReviewOutcome,
        recordedAt: Instant
    ): List<DnsActivityReviewFeedback> {
        val validated = decodeRecords(encodeRecords(existing))
        val canonicalId = canonicalReviewId(reviewId)
        val updated = validated.filterNot { it.reviewId == canonicalId } +
            DnsActivityReviewFeedback(
                reviewId = canonicalId,
                recordedAt = recordedAt,
                outcome = outcome
            )
        return updated.takeLast(MAX_RECORDS).also { encodeRecords(it) }
    }

    internal fun encodeRecords(records: List<DnsActivityReviewFeedback>): String {
        require(records.size <= MAX_RECORDS) {
            "DNS review feedback exceeds the 30-record limit."
        }
        val seenIds = mutableSetOf<String>()
        val entries = JSONArray()
        records.forEach { record ->
            val reviewId = canonicalReviewId(record.reviewId)
            require(seenIds.add(reviewId)) {
                "DNS review feedback contains a duplicate review ID."
            }
            entries.put(
                JSONObject()
                    .put("review_id", reviewId)
                    .put("recorded_at", record.recordedAt.toString())
                    .put("outcome", record.outcome.wireValue)
            )
        }

        val encoded = JSONObject()
            .put("schema_version", SCHEMA_VERSION)
            .put("entries", entries)
            .toString()
        val bytes = encoded.toByteArray(Charsets.UTF_8)
        try {
            require(bytes.size <= MAX_PLAINTEXT_BYTES) {
                "DNS review feedback exceeds its encrypted storage limit."
            }
        } finally {
            bytes.fill(0)
        }
        decodeRecords(encoded)
        return encoded
    }

    internal fun decodeRecords(encoded: String): List<DnsActivityReviewFeedback> {
        val bytes = encoded.toByteArray(Charsets.UTF_8)
        val invalidSize = bytes.isEmpty() || bytes.size > MAX_PLAINTEXT_BYTES
        bytes.fill(0)
        if (invalidSize) {
            throw IllegalStateException("DNS review feedback is empty or exceeds its size limit.")
        }

        try {
            StrictJsonKeyScanner.validate(encoded, "DNS activity review feedback")
        } catch (exception: Exception) {
            throw IllegalStateException(
                "DNS review feedback is malformed or contains duplicate JSON keys.",
                exception
            )
        }

        val root = try {
            JSONObject(encoded)
        } catch (exception: Exception) {
            throw IllegalStateException("DNS review feedback is not valid JSON.", exception)
        }
        if (root.keys().asSequence().toSet() != rootFields ||
            root.opt("schema_version") !is Int ||
            root.optInt("schema_version") != SCHEMA_VERSION
        ) {
            throw IllegalStateException("DNS review feedback has unsupported fields or schema.")
        }

        val entries = root.optJSONArray("entries")
            ?: throw IllegalStateException("DNS review feedback entries must be an array.")
        if (entries.length() > MAX_RECORDS) {
            throw IllegalStateException("DNS review feedback exceeds the 30-record limit.")
        }

        val seenIds = mutableSetOf<String>()
        val decoded = ArrayList<DnsActivityReviewFeedback>(entries.length())
        for (index in 0 until entries.length()) {
            val item = entries.optJSONObject(index)
                ?: throw IllegalStateException("DNS review feedback entry is not an object.")
            if (item.keys().asSequence().toSet() != entryFields) {
                throw IllegalStateException("DNS review feedback entry has missing or unknown fields.")
            }

            val reviewIdText = requiredString(item, "review_id")
            val reviewId = try {
                canonicalReviewId(reviewIdText)
            } catch (exception: IllegalArgumentException) {
                throw IllegalStateException("DNS review feedback review ID is invalid.", exception)
            }
            if (!seenIds.add(reviewId)) {
                throw IllegalStateException("DNS review feedback contains a duplicate review ID.")
            }
            val recordedAtText = requiredString(item, "recorded_at")
            val recordedAt = try {
                Instant.parse(recordedAtText)
            } catch (exception: DateTimeParseException) {
                throw IllegalStateException("DNS review feedback timestamp is invalid.", exception)
            }
            if (recordedAt.toString() != recordedAtText) {
                throw IllegalStateException("DNS review feedback timestamp is not canonical UTC.")
            }

            decoded += DnsActivityReviewFeedback(
                reviewId = reviewId,
                recordedAt = recordedAt,
                outcome = DnsActivityReviewOutcome.fromWireValue(requiredString(item, "outcome"))
            )
        }
        return decoded
    }

    internal fun renderHistory(records: List<DnsActivityReviewFeedback>): String {
        val validated = decodeRecords(encodeRecords(records))
        if (validated.isEmpty()) {
            return "No DNS review feedback has been saved. Feedback is optional and does not affect review results."
        }

        val firstDisplayedIndex = maxOf(0, validated.size - DISPLAY_RECORDS)
        return buildString {
            appendLine("SAVED DNS REVIEW FEEDBACK")
            appendLine("These are user-reported outcomes, not automated safety verdicts.")
            appendLine("Only a random review ID, the device-clock timestamp, and your selected outcome are stored.")
            appendLine("No hostname, DNS query, app identity, or review report is retained here.")
            appendLine("Feedback does not change DNS rules, alert thresholds, or future comparisons.")
            appendLine()
            appendLine("Showing " + (validated.size - firstDisplayedIndex) + " of " + validated.size + " saved outcomes.")
            for (index in validated.indices.reversed().take(DISPLAY_RECORDS)) {
                val entry = validated[index]
                append(entry.recordedAt)
                append(" — ")
                appendLine(entry.outcome.displayName)
            }
        }
    }

    private fun requiredString(value: JSONObject, key: String): String =
        value.opt(key) as? String
            ?: throw IllegalStateException("DNS review feedback field " + key + " must be a string.")

    private fun canonicalReviewId(value: String): String {
        val canonical = try {
            UUID.fromString(value).toString()
        } catch (exception: IllegalArgumentException) {
            throw IllegalArgumentException("DNS review feedback review ID must be a canonical UUID.", exception)
        }
        require(canonical == value) {
            "DNS review feedback review ID must use canonical UUID notation."
        }
        return canonical
    }
}
