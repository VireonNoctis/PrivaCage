package org.privacage.android

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import org.privacage.rights.CaliforniaDropFollowUpPlanner
import org.privacage.rights.PrivacyRight
import org.privacage.rights.RightsJurisdiction
import org.privacage.rights.RightsResponsePlanningDates
import org.privacage.rights.RightsRequestStatus
import org.privacage.rights.PrivacyRightsRequestBuilder
import java.time.LocalDate
import java.util.UUID

internal data class StoredRightsRequest(
    val id: String,
    val jurisdiction: RightsJurisdiction,
    val right: PrivacyRight,
    val controllerName: String?,
    val preparedOn: LocalDate,
    val receivedOn: LocalDate?,
    val standardResponseDueOn: LocalDate?,
    val extendedResponseDueOn: LocalDate?,
    val acknowledgementReminderOn: LocalDate?,
    val dropSubmittedOn: LocalDate? = null,
    val dropLastStatusCheckedOn: LocalDate? = null,
    val extensionNoticeRecorded: Boolean,
    val status: RightsRequestStatus,
    val officialGuidanceUrl: String
) {
    fun displayLabel(): String = buildString {
        append(jurisdiction.label).append(" — ").append(right.label)
        if (!controllerName.isNullOrBlank()) append(" — ").append(controllerName)
        append("\nStatus: ").append(status.name.replace('_', ' '))
        append(" · Prepared ").append(preparedOn)
        acknowledgementReminderOn?.let { append(" · Receipt-confirmation planning date ").append(it) }
        standardResponseDueOn?.let { append(" · Response planning date ").append(it) }
        if (jurisdiction == RightsJurisdiction.CALIFORNIA_DROP) {
            dropSubmittedOn?.let { submitted ->
                val plan = CaliforniaDropFollowUpPlanner.plan(submitted, dropLastStatusCheckedOn)
                append("\nDROP submission date (user-reported): ").append(submitted)
                dropLastStatusCheckedOn?.let { append("\nLast status check (user-reported): ").append(it) }
                append("\nSuggested next status check: ").append(plan.nextSuggestedCheckOn)
                if (plan.isCheckRecommended) append(" · status check recommended")
            }
        }
    }
}

/**
 * Stores only request-tracker metadata in an AES-GCM encrypted app-private preference.
 * It deliberately never stores draft message text, a user's name/email, identity documents,
 * or submission receipts. A status is user-reported workflow state, not proof that a controller
 * received or complied.
 */
internal object LocalRightsRequestStore {
    private const val PREFERENCES = "org.privacage.rights.tracker"
    private const val KEY_RECORDS = "records_json"
    private const val KEY_RECORDS_ENCRYPTED = "records_encrypted_v1"
    private const val KEY_ALIAS = "org.privacage.android.rights-tracker.aes-gcm.v1"
    private const val AAD_LABEL = "rights-request-tracker"
    private const val MAX_RECORDS = 100
    private const val MAX_CONTROLLER_LENGTH = 256
    private const val MAX_STORE_BYTES = 512 * 1024
    private const val LEGACY_DROP_GUIDANCE_URL = "https://cppa.ca.gov/data_brokers/"
    private val submittedStatuses = setOf(
        RightsRequestStatus.SUBMITTED,
        RightsRequestStatus.ACKNOWLEDGED,
        RightsRequestStatus.RESPONSE_RECEIVED,
        RightsRequestStatus.OUTCOME_REPORTED
    )

    fun list(context: Context): List<StoredRightsRequest> {
        val raw = AndroidSensitivePreferenceVault.read(
            context = context,
            preferencesName = PREFERENCES,
            encryptedKey = KEY_RECORDS_ENCRYPTED,
            keyAlias = KEY_ALIAS,
            aadLabel = AAD_LABEL,
            defaultValue = "[]",
            maximumPlaintextBytes = MAX_STORE_BYTES,
            legacyKeys = setOf(KEY_RECORDS),
            legacyValue = {
                context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)
                    .getString(KEY_RECORDS, null)
                    ?: throw IllegalStateException("The legacy rights-request tracker has no readable value.")
            },
            validateValue = { decodeRecords(it) }
        ) ?: "[]"
        return decodeRecords(raw)
    }

    internal fun decodeRecords(raw: String): List<StoredRightsRequest> {
        if (raw.length > MAX_STORE_BYTES ||
            raw.toByteArray(Charsets.UTF_8).size > MAX_STORE_BYTES
        ) {
            throw IllegalStateException("The local rights-request tracker exceeds its 512 KiB safety limit; existing data was not overwritten.")
        }
        val array = try {
            StrictJsonKeyScanner.validate(raw, "Local rights-request tracker")
            JSONArray(raw)
        } catch (exception: Exception) {
            throw IllegalStateException("The local rights-request tracker is unreadable; existing data was not overwritten.", exception)
        }
        if (array.length() > MAX_RECORDS) {
            throw IllegalStateException("The local rights-request tracker exceeds its supported record limit; existing data was not overwritten.")
        }
        val records = (0 until array.length()).map { index ->
            val item = array.optJSONObject(index)
                ?: throw IllegalStateException("The local rights-request tracker contains an invalid record; existing data was not overwritten.")
            decode(item)
        }
        val ids = HashSet<String>(records.size)
        if (records.any { !ids.add(it.id) }) {
            throw IllegalStateException("The local rights-request tracker contains duplicate record IDs; existing data was not overwritten.")
        }
        return records
    }

    fun add(context: Context, draft: org.privacage.rights.RightsRequestDraft): StoredRightsRequest {
        val controller = draft.controllerName
        require(controller == null || (
            controller.length <= MAX_CONTROLLER_LENGTH &&
            controller.none(Char::isISOControl)
        )) {
            "Controller name must be at most 256 characters and contain no control characters."
        }
        val current = list(context)
        require(current.size < MAX_RECORDS) { "The local rights-request tracker is full (100 records)." }
        val record = StoredRightsRequest(
            id = UUID.randomUUID().toString(),
            jurisdiction = draft.jurisdiction,
            right = draft.right,
            controllerName = controller,
            preparedOn = draft.preparedOn,
            receivedOn = draft.receivedOn,
            standardResponseDueOn = draft.standardResponseDueOn,
            extendedResponseDueOn = draft.extendedResponseDueOn,
            acknowledgementReminderOn = draft.acknowledgementReminderOn,
            extensionNoticeRecorded = draft.extendedResponseDueOn != null,
            status = RightsRequestStatus.DRAFT,
            officialGuidanceUrl = draft.officialGuidanceUrl
        )
        save(context, current + record)
        return record
    }

    fun recordReceivedDate(
        context: Context,
        id: String,
        receivedOn: LocalDate,
        extensionNoticeRecorded: Boolean
    ): StoredRightsRequest {
        val current = list(context)
        val index = current.indexOfFirst { it.id == id }
        require(index >= 0) { "The selected rights-request record no longer exists." }
        val existing = current[index]
        require(existing.status != RightsRequestStatus.DRAFT && existing.status != RightsRequestStatus.REVIEWED) {
            "Record a receipt date only after you have manually submitted the request."
        }
        require(PrivacyRightsRequestBuilder.supportsIndividualReceiptDate(existing.jurisdiction)) {
            "California DROP is a broker-wide mechanism, not an individual controller receipt; record only its user-reported workflow status."
        }
        val deadlineGuidance = org.privacage.rights.PrivacyRightsRequestBuilder.createDraft(
            jurisdiction = existing.jurisdiction,
            right = existing.right,
            controllerName = existing.controllerName.orEmpty(),
            preparedOn = LocalDate.now(),
            receivedOn = receivedOn,
            extensionNoticeRecorded = extensionNoticeRecorded
        )
        val updated = existing.copy(
            receivedOn = receivedOn,
            standardResponseDueOn = deadlineGuidance.standardResponseDueOn,
            extendedResponseDueOn = deadlineGuidance.extendedResponseDueOn,
            acknowledgementReminderOn = deadlineGuidance.acknowledgementReminderOn,
            extensionNoticeRecorded = extensionNoticeRecorded
        )
        save(context, current.toMutableList().apply { set(index, updated) })
        return updated
    }

    fun recordDropSubmissionDate(
        context: Context,
        id: String,
        submittedOn: LocalDate,
        today: LocalDate = LocalDate.now()
    ): StoredRightsRequest {
        val current = list(context)
        val index = current.indexOfFirst { it.id == id }
        require(index >= 0) { "The selected rights-request record no longer exists." }
        val existing = current[index]
        require(existing.jurisdiction == RightsJurisdiction.CALIFORNIA_DROP) {
            "A DROP submission date can be recorded only for a California DROP checklist."
        }
        require(existing.status in submittedStatuses) {
            "Mark the DROP checklist as submitted only after you have submitted it yourself."
        }
        require(!submittedOn.isBefore(existing.preparedOn)) {
            "The DROP submission date cannot be earlier than the prepared checklist."
        }
        CaliforniaDropFollowUpPlanner.requireSubmissionDateNotInFuture(submittedOn, today)
        val lastCheck = existing.dropLastStatusCheckedOn?.takeIf { !it.isBefore(submittedOn) }
        val updated = existing.copy(
            dropSubmittedOn = submittedOn,
            dropLastStatusCheckedOn = lastCheck
        )
        save(context, current.toMutableList().apply { set(index, updated) })
        return updated
    }

    fun recordDropStatusCheckedDate(
        context: Context,
        id: String,
        checkedOn: LocalDate,
        today: LocalDate = LocalDate.now()
    ): StoredRightsRequest {
        val current = list(context)
        val index = current.indexOfFirst { it.id == id }
        require(index >= 0) { "The selected rights-request record no longer exists." }
        val existing = current[index]
        require(existing.jurisdiction == RightsJurisdiction.CALIFORNIA_DROP) {
            "A DROP status-check date can be recorded only for a California DROP checklist."
        }
        require(existing.status in submittedStatuses) {
            "A status check can be recorded only after the user-reported submission step."
        }
        val submittedOn = existing.dropSubmittedOn
            ?: throw IllegalArgumentException("Record the user-reported DROP submission date first.")
        require(!checkedOn.isBefore(submittedOn)) {
            "The DROP status-check date cannot be earlier than the submission date."
        }
        require(!checkedOn.isAfter(today)) {
            "The DROP status-check date cannot be in the future."
        }
        val updated = existing.copy(dropLastStatusCheckedOn = checkedOn)
        save(context, current.toMutableList().apply { set(index, updated) })
        return updated
    }

    fun delete(context: Context, id: String) {
        val current = list(context)
        require(current.any { it.id == id }) { "The selected rights-request record no longer exists." }
        save(context, current.filterNot { it.id == id })
    }

    fun clear(context: Context) {
        save(context, emptyList())
    }

    fun transition(context: Context, id: String, next: RightsRequestStatus): StoredRightsRequest {
        val current = list(context)
        val index = current.indexOfFirst { it.id == id }
        require(index >= 0) { "The selected rights-request record no longer exists." }
        val existing = current[index]
        require(PrivacyRightsRequestBuilder.canTransition(existing.status, next)) {
            "Invalid status transition from ${existing.status} to $next."
        }
        val updated = existing.copy(status = next)
        save(context, current.toMutableList().apply { set(index, updated) })
        return updated
    }

    internal fun encodeRecords(records: List<StoredRightsRequest>): String {
        require(records.size <= MAX_RECORDS) {
            "The local rights-request tracker is full (100 records)."
        }
        val ids = HashSet<String>(records.size)
        records.forEach { record ->
            require(record.id.length == 36) { "Local tracker record ID is invalid." }
            val parsedId = try {
                UUID.fromString(record.id)
            } catch (exception: IllegalArgumentException) {
                throw IllegalArgumentException("Local tracker record ID is invalid.", exception)
            }
            require(parsedId.toString() == record.id && ids.add(record.id)) {
                "Local tracker record IDs must be canonical and unique."
            }
            val controller = record.controllerName
            require(controller == null || (
                controller.isNotBlank() &&
                controller.length <= MAX_CONTROLLER_LENGTH &&
                controller == controller.trim() &&
                controller.none(Char::isISOControl)
            )) { "Local tracker controller name is invalid." }
            require(record.jurisdiction == RightsJurisdiction.CALIFORNIA_DROP || !controller.isNullOrBlank()) {
                "A direct rights request must retain its controller name."
            }
            require(record.officialGuidanceUrl == record.jurisdiction.officialGuidanceUrl) {
                "Local tracker guidance URL does not match the selected jurisdiction."
            }
        }

        val array = JSONArray()
        records.forEach { record ->
            array.put(JSONObject()
                .put("id", record.id)
                .put("jurisdiction", record.jurisdiction.name)
                .put("right", record.right.name)
                .put("controller_name", record.controllerName ?: JSONObject.NULL)
                .put("prepared_on", record.preparedOn.toString())
                .put("received_on", record.receivedOn?.toString() ?: JSONObject.NULL)
                .put("standard_due_on", record.standardResponseDueOn?.toString() ?: JSONObject.NULL)
                .put("extended_due_on", record.extendedResponseDueOn?.toString() ?: JSONObject.NULL)
                .put("acknowledgement_due_on", record.acknowledgementReminderOn?.toString() ?: JSONObject.NULL)
                .put("drop_submitted_on", record.dropSubmittedOn?.toString() ?: JSONObject.NULL)
                .put("drop_last_status_checked_on", record.dropLastStatusCheckedOn?.toString() ?: JSONObject.NULL)
                .put("extension_notice_recorded", record.extensionNoticeRecorded)
                .put("status", record.status.name)
                .put("official_guidance_url", record.officialGuidanceUrl))
        }
        val encoded = array.toString()
        require(encoded.toByteArray(Charsets.UTF_8).size <= MAX_STORE_BYTES) {
            "The local rights-request tracker exceeds its 512 KiB safety limit."
        }
        // Reuse the strict reader so writes and reads enforce the same record invariants.
        decodeRecords(encoded)
        return encoded
    }

    private fun save(context: Context, records: List<StoredRightsRequest>) {
        val encoded = encodeRecords(records)
        AndroidSensitivePreferenceVault.write(
            context = context,
            preferencesName = PREFERENCES,
            encryptedKey = KEY_RECORDS_ENCRYPTED,
            keyAlias = KEY_ALIAS,
            aadLabel = AAD_LABEL,
            plaintext = encoded,
            maximumPlaintextBytes = MAX_STORE_BYTES,
            legacyKeys = setOf(KEY_RECORDS),
            validateValue = { decodeRecords(it) }
        )
    }

    private fun decode(item: JSONObject): StoredRightsRequest {
        return try {
            val expectedKeys = setOf(
                "id", "jurisdiction", "right", "controller_name", "prepared_on", "received_on",
                "standard_due_on", "extended_due_on", "acknowledgement_due_on", "drop_submitted_on",
                "drop_last_status_checked_on", "extension_notice_recorded", "status", "official_guidance_url"
            )
            val legacyNullableKeys = setOf(
                "controller_name", "received_on", "standard_due_on", "extended_due_on",
                "acknowledgement_due_on", "drop_submitted_on", "drop_last_status_checked_on"
            )
            val actualKeys = item.keys().asSequence().toSet()
            require(
                actualKeys.all { it in expectedKeys } &&
                    expectedKeys.minus(actualKeys).all { it in legacyNullableKeys }
            ) {
                "Local tracker record fields are missing or unsupported."
            }

            fun requiredString(key: String): String =
                item.opt(key) as? String
                    ?: throw IllegalArgumentException("Local tracker field $key must be a string.")

            fun optionalString(key: String): String? {
                // Before explicit JSON null serialization, Android JSONObject.put(key, null)
                // omitted nullable keys. Continue reading those existing records.
                if (!item.has(key)) return null
                return when (val value = item.opt(key)) {
                    JSONObject.NULL -> null
                    is String -> value
                    else -> throw IllegalArgumentException("Local tracker field $key must be a string or null.")
                }
            }

            fun optionalDate(key: String): LocalDate? = optionalString(key)?.let { raw ->
                val parsed = try {
                    LocalDate.parse(raw)
                } catch (exception: Exception) {
                    throw IllegalArgumentException("Local tracker date $key is invalid.", exception)
                }
                require(parsed.toString() == raw) { "Local tracker date $key is not canonical." }
                parsed
            }

            val id = requiredString("id")
            val parsedId = try {
                UUID.fromString(id)
            } catch (exception: IllegalArgumentException) {
                throw IllegalArgumentException("Local tracker record ID is invalid.", exception)
            }
            require(parsedId.toString() == id) { "Local tracker record ID is not canonical." }

            val jurisdiction = RightsJurisdiction.valueOf(requiredString("jurisdiction"))
            val right = PrivacyRight.valueOf(requiredString("right"))
            require(right != PrivacyRight.LIMIT_SENSITIVE || jurisdiction == RightsJurisdiction.CALIFORNIA_CCPA) {
                "The right-to-limit tracker record must use the California CCPA/CPRA jurisdiction."
            }
            val controller = optionalString("controller_name")
            require(controller == null || (
                controller.isNotBlank() &&
                controller.length <= MAX_CONTROLLER_LENGTH &&
                controller == controller.trim() &&
                controller.none(Char::isISOControl)
            )) { "Local tracker controller name is invalid." }
            require(jurisdiction == RightsJurisdiction.CALIFORNIA_DROP || !controller.isNullOrBlank()) {
                "A direct rights request must retain its controller name."
            }

            val preparedOn = optionalDate("prepared_on")
                ?: throw IllegalArgumentException("Local tracker preparation date is required.")
            val receivedOn = optionalDate("received_on")
            val standardDueOn = optionalDate("standard_due_on")
            val extendedDueOn = optionalDate("extended_due_on")
            val acknowledgementDueOn = optionalDate("acknowledgement_due_on")
            val dropSubmittedOn = optionalDate("drop_submitted_on")
            val dropLastStatusCheckedOn = optionalDate("drop_last_status_checked_on")
            val hasAcknowledgementDueField = item.has("acknowledgement_due_on")
            val extensionNoticeRecorded = item.opt("extension_notice_recorded") as? Boolean
                ?: throw IllegalArgumentException("Local tracker extension flag must be a boolean.")
            val status = RightsRequestStatus.valueOf(requiredString("status"))
            val storedGuidanceUrl = requiredString("official_guidance_url")
            val isLegacyDropGuidanceUrl =
                jurisdiction == RightsJurisdiction.CALIFORNIA_DROP &&
                    storedGuidanceUrl == LEGACY_DROP_GUIDANCE_URL
            require(storedGuidanceUrl == jurisdiction.officialGuidanceUrl || isLegacyDropGuidanceUrl) {
                "Local tracker guidance URL does not match the selected jurisdiction."
            }
            // Normalize the old broker-facing DROP URL so the next successful save upgrades it.
            val guidanceUrl = jurisdiction.officialGuidanceUrl

            if (receivedOn == null) {
                require(
                    standardDueOn == null && extendedDueOn == null &&
                        acknowledgementDueOn == null && !extensionNoticeRecorded
                ) {
                    "Local tracker deadlines require a recorded receipt date."
                }
            }
            var normalizedStandardDueOn = standardDueOn
            var normalizedExtendedDueOn = extendedDueOn
            var normalizedAcknowledgementDueOn = acknowledgementDueOn
            if (jurisdiction == RightsJurisdiction.CALIFORNIA_DROP) {
                require(standardDueOn == null && extendedDueOn == null && acknowledgementDueOn == null) {
                    "The DROP checklist must not contain an individual response deadline."
                }
                require(dropSubmittedOn == null || status in submittedStatuses) {
                    "A DROP submission date requires a user-reported submitted or later state."
                }
                require(dropSubmittedOn == null || !dropSubmittedOn.isBefore(preparedOn)) {
                    "The DROP submission date cannot precede the prepared checklist."
                }
                require(
                    dropLastStatusCheckedOn == null ||
                        (dropSubmittedOn != null && !dropLastStatusCheckedOn.isBefore(dropSubmittedOn))
                ) {
                    "A DROP status-check date requires and cannot precede the submission date."
                }
            } else {
                require(dropSubmittedOn == null && dropLastStatusCheckedOn == null) {
                    "DROP follow-up dates cannot be attached to a direct controller request."
                }
            }
            if (jurisdiction != RightsJurisdiction.CALIFORNIA_DROP && receivedOn != null) {
                val expected = PrivacyRightsRequestBuilder.calculatePlanningDates(
                    jurisdiction = jurisdiction,
                    right = right,
                    receivedOn = receivedOn,
                    extensionNoticeRecorded = extensionNoticeRecorded
                )
                val matchesCurrentRules =
                    standardDueOn == expected.standardResponseDueOn &&
                        extendedDueOn == expected.extendedResponseDueOn &&
                        acknowledgementDueOn == expected.acknowledgementReminderOn
                val matchesLegacyMissingAcknowledgement = !hasAcknowledgementDueField &&
                    expected.acknowledgementReminderOn != null &&
                    standardDueOn == expected.standardResponseDueOn &&
                    extendedDueOn == expected.extendedResponseDueOn
                val legacyCcpaResponseDates = if (
                    jurisdiction == RightsJurisdiction.CALIFORNIA_CCPA &&
                    right in setOf(PrivacyRight.ACCESS, PrivacyRight.ERASURE, PrivacyRight.CORRECTION)
                ) {
                    RightsResponsePlanningDates(
                        standardResponseDueOn = receivedOn.plusDays(45),
                        extendedResponseDueOn = if (extensionNoticeRecorded) receivedOn.plusDays(90) else null
                    )
                } else {
                    null
                }
                val matchesLegacyResponseDates = legacyCcpaResponseDates != null &&
                    !hasAcknowledgementDueField &&
                    acknowledgementDueOn == null &&
                    standardDueOn == legacyCcpaResponseDates.standardResponseDueOn &&
                    extendedDueOn == legacyCcpaResponseDates.extendedResponseDueOn
                val legacyCcpaOptOut = if (
                    jurisdiction == RightsJurisdiction.CALIFORNIA_CCPA && right == PrivacyRight.OPT_OUT
                ) {
                    RightsResponsePlanningDates(
                        standardResponseDueOn = receivedOn.plusDays(45),
                        extendedResponseDueOn = if (extensionNoticeRecorded) receivedOn.plusDays(90) else null
                    )
                } else {
                    null
                }
                val matchesLegacyOptOutRules = legacyCcpaOptOut != null &&
                    !hasAcknowledgementDueField &&
                    acknowledgementDueOn == null &&
                    standardDueOn == legacyCcpaOptOut.standardResponseDueOn &&
                    extendedDueOn == legacyCcpaOptOut.extendedResponseDueOn
                require(
                    matchesCurrentRules || matchesLegacyMissingAcknowledgement ||
                        matchesLegacyResponseDates || matchesLegacyOptOutRules
                ) {
                    "The planning dates do not match the current jurisdiction/right calculation."
                }
                // Upgrade older records that predate the acknowledgement planning date and the previous
                // 45/90-day CCPA response/opt-out calculations in memory. The next successful save
                // persists the current dates without discarding the user's status or receipt date.
                normalizedStandardDueOn = expected.standardResponseDueOn
                normalizedExtendedDueOn = expected.extendedResponseDueOn
                normalizedAcknowledgementDueOn = expected.acknowledgementReminderOn
            }

            StoredRightsRequest(
                id = id,
                jurisdiction = jurisdiction,
                right = right,
                controllerName = controller,
                preparedOn = preparedOn,
                receivedOn = receivedOn,
                standardResponseDueOn = normalizedStandardDueOn,
                extendedResponseDueOn = normalizedExtendedDueOn,
                acknowledgementReminderOn = normalizedAcknowledgementDueOn,
                dropSubmittedOn = dropSubmittedOn,
                dropLastStatusCheckedOn = dropLastStatusCheckedOn,
                extensionNoticeRecorded = extensionNoticeRecorded,
                status = status,
                officialGuidanceUrl = guidanceUrl
            )
        } catch (exception: Exception) {
            throw IllegalStateException("The local rights-request tracker contains a malformed record; existing data was not overwritten.", exception)
        }
    }
}
