package org.privacage.android

import org.json.JSONException
import org.json.JSONObject
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * Remembers that a user reviewed the exact alternative details and selected source.
 *
 * Only an alternative ID and a SHA-256 fingerprint are persisted. A catalogue change to the
 * package, description, trade-offs, evidence URL, source label, or source URL invalidates review.
 */
internal class AppAlternativeReviewLedger private constructor(
    private val reviewedFingerprints: MutableMap<String, String>
) {
    fun isReviewed(alternative: AppAlternative, source: AppAlternativeSource): Boolean =
        reviewedFingerprints[alternative.id] == fingerprint(alternative, source)

    fun markReviewed(alternative: AppAlternative, source: AppAlternativeSource) {
        require(alternative.sources.any { it == source }) {
            "The reviewed source must belong to the selected catalogue entry."
        }
        reviewedFingerprints[alternative.id] = fingerprint(alternative, source)
    }

    internal fun reviewedFingerprint(alternativeId: String): String? =
        reviewedFingerprints[alternativeId]

    internal fun restoreReviewedFingerprint(alternativeId: String, fingerprint: String?) {
        if (fingerprint == null) {
            reviewedFingerprints.remove(alternativeId)
        } else {
            require(alternativeId.matches(ID_PATTERN))
            require(fingerprint.matches(FINGERPRINT_PATTERN))
            reviewedFingerprints[alternativeId] = fingerprint
        }
    }

    internal fun isEmpty(): Boolean = reviewedFingerprints.isEmpty()

    fun retainCatalog(catalog: List<AppAlternative>) {
        val validIds = catalog.mapTo(mutableSetOf()) { it.id }
        reviewedFingerprints.keys.retainAll(validIds)
    }

    fun toJson(): String {
        val entries = JSONObject()
        reviewedFingerprints.toSortedMap().forEach { (id, value) -> entries.put(id, value) }
        return JSONObject()
            .put("schema_version", SCHEMA_VERSION)
            .put("reviewed_sources", entries)
            .toString()
    }

    private fun fingerprint(
        alternative: AppAlternative,
        source: AppAlternativeSource
    ): String {
        val digest = MessageDigest.getInstance("SHA-256")
        updateDigest(digest, "privacage.app-alternative-review.v1")
        listOf(
            alternative.id,
            alternative.packageName,
            alternative.replaces,
            alternative.category,
            alternative.name,
            alternative.summary,
            alternative.tradeoffs,
            alternative.evidenceUrl,
            source.id,
            source.label,
            source.url
        ).forEach { updateDigest(digest, it) }
        return digest.digest().toLowerHex()
    }

    private fun updateDigest(digest: MessageDigest, value: String) {
        val bytes = value.toByteArray(StandardCharsets.UTF_8)
        digest.update(ByteBuffer.allocate(4).putInt(bytes.size).array())
        digest.update(bytes)
    }

    private fun ByteArray.toLowerHex(): String {
        val alphabet = "0123456789abcdef"
        return buildString(size * 2) {
            for (byte in this@toLowerHex) {
                val value = byte.toInt() and 0xff
                append(alphabet[value ushr 4])
                append(alphabet[value and 0x0f])
            }
        }
    }

    companion object {
        const val SCHEMA_VERSION = 1
        const val MAX_BYTES = 16 * 1024
        const val MAX_ENTRIES = 200

        private val ID_PATTERN = Regex("^[a-z0-9]+(?:-[a-z0-9]+)*$")
        private val FINGERPRINT_PATTERN = Regex("^[0-9a-f]{64}$")
        private val ROOT_KEYS = setOf("schema_version", "reviewed_sources")

        fun empty(): AppAlternativeReviewLedger = AppAlternativeReviewLedger(mutableMapOf())

        @Throws(IOException::class)
        fun parse(document: String): AppAlternativeReviewLedger {
            if (document.toByteArray(StandardCharsets.UTF_8).size > MAX_BYTES) {
                throw IOException("Alternative source review ledger exceeds its size limit.")
            }
            try {
                StrictJsonKeyScanner.validate(document, "Alternative source review ledger")
            } catch (exception: IOException) {
                throw IOException("Alternative source review ledger is malformed or ambiguous.", exception)
            }

            val root = try {
                JSONObject(document)
            } catch (exception: JSONException) {
                throw IOException("Alternative source review ledger is not valid JSON.", exception)
            }
            requireExactKeys(root, ROOT_KEYS, "review ledger")
            val version = root.opt("schema_version")
            if (version !is Int || version != SCHEMA_VERSION) {
                throw IOException("Alternative source review ledger schema version is unsupported.")
            }
            val reviewed = root.opt("reviewed_sources") as? JSONObject
                ?: throw IOException("Alternative source review ledger reviewed_sources must be an object.")
            if (reviewed.length() > MAX_ENTRIES) {
                throw IOException("Alternative source review ledger contains too many entries.")
            }

            val output = mutableMapOf<String, String>()
            val iterator = reviewed.keys()
            while (iterator.hasNext()) {
                val alternativeId = iterator.next()
                if (!alternativeId.matches(ID_PATTERN)) {
                    throw IOException("Alternative source review ledger contains an invalid entry ID.")
                }
                val fingerprint = reviewed.opt(alternativeId) as? String
                    ?: throw IOException("Alternative source review ledger contains a non-string fingerprint.")
                if (!fingerprint.matches(FINGERPRINT_PATTERN)) {
                    throw IOException("Alternative source review ledger contains an invalid fingerprint.")
                }
                output[alternativeId] = fingerprint
            }
            return AppAlternativeReviewLedger(output)
        }

        private fun requireExactKeys(objectValue: JSONObject, expected: Set<String>, context: String) {
            val actual = mutableSetOf<String>()
            val iterator = objectValue.keys()
            while (iterator.hasNext()) actual += iterator.next()
            if (actual != expected) throw IOException("$context has an invalid field set.")
        }
    }
}
