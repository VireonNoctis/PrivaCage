package org.privacage.rights

import java.time.DayOfWeek
import java.time.LocalDate

enum class RightsJurisdiction(
    val label: String,
    val officialGuidanceUrl: String
) {
    UK_GDPR(
        "UK GDPR",
        "https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/individual-rights/individual-rights/right-to-erasure/"
    ),
    CALIFORNIA_CCPA(
        "California CCPA/CPRA",
        "https://cppa.ca.gov/faq/"
    ),
    CALIFORNIA_DROP(
        "California DROP data-broker request",
        "https://privacy.ca.gov/drop/"
    )
}

enum class PrivacyRight(val label: String, val requestPhrase: String) {
    ACCESS("Know / access my data", "request access to the personal information you process about me"),
    ERASURE("Delete my data", "request erasure or deletion of personal information about me"),
    CORRECTION("Correct my data", "request correction of inaccurate personal information about me"),
    OPT_OUT("Opt out of sale or sharing", "opt out of the sale or sharing of my personal information"),
    LIMIT_SENSITIVE(
        "Limit use/disclosure of sensitive personal information",
        "limit the use and disclosure of my sensitive personal information"
    )
}

enum class RightsRequestStatus {
    DRAFT,
    REVIEWED,
    SUBMITTED,
    ACKNOWLEDGED,
    RESPONSE_RECEIVED,
    OUTCOME_REPORTED
}

data class RightsRequestDraft(
    val jurisdiction: RightsJurisdiction,
    val right: PrivacyRight,
    val controllerName: String?,
    val scopeDescription: String,
    val preparedOn: LocalDate,
    val receivedOn: LocalDate?,
    val standardResponseDueOn: LocalDate?,
    val extendedResponseDueOn: LocalDate?,
    val acknowledgementReminderOn: LocalDate?,
    val responsePeriodNote: String,
    val officialGuidanceUrl: String,
    val message: String
)

internal data class RightsResponsePlanningDates(
    val standardResponseDueOn: LocalDate?,
    val extendedResponseDueOn: LocalDate?,
    val acknowledgementReminderOn: LocalDate? = null
)

/**
 * Generates a local draft and deadline guidance. It never sends a request, verifies identity,
 * confirms that a controller received a request, or claims the controller deleted data.
 *
 * CCPA response-period sources rechecked 28 November 2026; UK GDPR source review 27 October 2026.
 * California DROP consumer guidance and the 2027 processing-cycle update were rechecked
 * against CalPrivacy on 1 December 2026. Deadline calculations are planning aids; applicable law,
 * eligibility, representative rules, identity checks, holidays, exemptions and regulator guidance
 * must be checked before using an official service.
 */
object PrivacyRightsRequestBuilder {
    internal fun supportsIndividualReceiptDate(jurisdiction: RightsJurisdiction): Boolean =
        jurisdiction != RightsJurisdiction.CALIFORNIA_DROP

    internal fun calculatePlanningDates(
        jurisdiction: RightsJurisdiction,
        right: PrivacyRight,
        receivedOn: LocalDate?,
        extensionNoticeRecorded: Boolean
    ): RightsResponsePlanningDates {
        val acknowledgementReminder = receivedOn?.takeIf {
            jurisdiction == RightsJurisdiction.CALIFORNIA_CCPA &&
                right in setOf(PrivacyRight.ACCESS, PrivacyRight.ERASURE, PrivacyRight.CORRECTION)
        }?.plusBusinessDays(10)
        val standard = receivedOn?.let { received ->
            when (jurisdiction) {
                RightsJurisdiction.UK_GDPR -> received.plusMonths(1)
                RightsJurisdiction.CALIFORNIA_CCPA ->
                    if (right in setOf(PrivacyRight.OPT_OUT, PrivacyRight.LIMIT_SENSITIVE)) {
                        received.plusBusinessDays(15)
                    } else {
                        received.plusDays(44)
                    }
                RightsJurisdiction.CALIFORNIA_DROP -> null
            }
        }
        val extended = if (!extensionNoticeRecorded || receivedOn == null) null else when (jurisdiction) {
            RightsJurisdiction.UK_GDPR -> receivedOn.plusMonths(3)
            RightsJurisdiction.CALIFORNIA_CCPA ->
                if (right in setOf(PrivacyRight.OPT_OUT, PrivacyRight.LIMIT_SENSITIVE)) null
                else receivedOn.plusDays(89)
            RightsJurisdiction.CALIFORNIA_DROP -> null
        }
        return RightsResponsePlanningDates(standard, extended, acknowledgementReminder)
    }

    private fun LocalDate.plusBusinessDays(days: Int): LocalDate {
        require(days >= 0) { "Business-day count cannot be negative." }
        var date = this
        var remaining = days
        while (remaining > 0) {
            date = date.plusDays(1)
            if (date.dayOfWeek != DayOfWeek.SATURDAY && date.dayOfWeek != DayOfWeek.SUNDAY) {
                remaining -= 1
            }
        }
        return date
    }

    fun createDraft(
        jurisdiction: RightsJurisdiction,
        right: PrivacyRight,
        controllerName: String = "",
        scopeDescription: String = "",
        preparedOn: LocalDate = LocalDate.now(),
        receivedOn: LocalDate? = null,
        extensionNoticeRecorded: Boolean = false
    ): RightsRequestDraft {
        val normalizedController = controllerName.trim().takeIf(String::isNotEmpty)
        val scope = scopeDescription.trim().take(2_000)
        require(scopeDescription.length <= 8_000) { "The request scope is too long." }
        require(right != PrivacyRight.LIMIT_SENSITIVE || jurisdiction == RightsJurisdiction.CALIFORNIA_CCPA) {
            "The separate right to limit sensitive personal information is modeled only for California CCPA/CPRA."
        }
        if (jurisdiction != RightsJurisdiction.CALIFORNIA_DROP) {
            require(!normalizedController.isNullOrBlank()) {
                "Enter the controller's name and verify its official privacy contact before sending."
            }
        }
        if (receivedOn != null) {
            require(!receivedOn.isAfter(LocalDate.now())) {
                "The recorded received date cannot be in the future."
            }
        }

        val planningDates = calculatePlanningDates(
            jurisdiction = jurisdiction,
            right = right,
            receivedOn = receivedOn,
            extensionNoticeRecorded = extensionNoticeRecorded
        )
        val deadline = planningDates.standardResponseDueOn
        val extended = planningDates.extendedResponseDueOn
        val periodNote = when (jurisdiction) {
            RightsJurisdiction.UK_GDPR ->
                "UK GDPR guidance generally uses one calendar month; a further two months may be permitted for complex or numerous requests with timely notice. Confirm identity-related timing and current ICO guidance. This is not a legal determination."
            RightsJurisdiction.CALIFORNIA_CCPA -> when (right) {
                PrivacyRight.OPT_OUT ->
                    "The CPPA requires a business to honor a sale/sharing opt-out as soon as feasibly possible and no later than 15 business days after receipt. The planning date counts Monday-Friday only and does not account for California state holidays or business closures. The 10-business-day receipt-confirmation and 45-day/90-day response rules for delete, correct and know requests do not apply to this opt-out path; a recorded notice does not extend this date. Verify eligibility, exceptions and current rules. This is not a legal determination."
                PrivacyRight.LIMIT_SENSITIVE ->
                    "The CCPA right to limit applies when a covered business uses or discloses sensitive personal information for purposes outside the regulatory exceptions. The business must comply as soon as feasibly possible and no later than 15 business days after receipt. The planning date counts Monday-Friday only and does not account for California state holidays or business closures. The 10-business-day receipt-confirmation and 45-day/90-day response rules for delete, correct and know requests do not apply to this path; a recorded notice does not extend this date. Verify eligibility, exceptions and current rules. This is not a legal determination."
                else ->
                    "For covered delete, correct and know requests, the CPPA requires confirmation of receipt no later than 10 business days after receipt and a substantive response within a 45-calendar-day period that begins on the receipt date. This planning date counts the receipt date as day one. A further 45 calendar days may be used when necessary and after notice, for a maximum 90-calendar-day period that also begins on the receipt date. The acknowledgement and extension dates are user-facing planning dates, not proof of receipt or a legal determination. Business-day dates count Monday-Friday only and do not account for California state holidays or business closures. Verify eligibility, exceptions and current rules."
            }
            RightsJurisdiction.CALIFORNIA_DROP ->
                "This is a user-guided route through California's official DROP mechanism, not a direct submission by PrivaCage. CalPrivacy says brokers may take up to 90 days to report initial processing. The broker processing cycle is 45 days through 31 December 2026 and changes to 30 days on 1 January 2027 under AB 883. The local planner uses these windows only to suggest when a user may revisit the official profile; they are not a consumer deadline, a request to resubmit, or a guarantee. Check the official profile for actual broker status."
        }
        val message = when (jurisdiction) {
            RightsJurisdiction.UK_GDPR -> buildString {
                append("Subject: Data protection rights request — ").append(right.label).append("\n\n")
                append("To: ").append(normalizedController).append("\n\n")
                append("Hello,\n\nI would like to ").append(right.requestPhrase)
                    .append(" under the UK data protection law applicable to your processing.\n\n")
                if (scope.isNotBlank()) append("Scope / context: ").append(scope).append("\n\n")
                append("Please let me know if you need proportionate, necessary information to verify my identity. ")
                append("I will review any requested identity documents before sharing them. If you cannot fully comply, ")
                append("please explain the decision and any applicable complaint route.\n\n")
                append("I have not attached identity documents to this draft.\n\nRegards,\n[Your name]\n[Contact method]")
            }
            RightsJurisdiction.CALIFORNIA_CCPA -> buildString {
                append("Subject: California privacy request — ").append(right.label).append("\n\n")
                append("To: ").append(normalizedController).append("\n\n")
                append("Hello,\n\nIf this business and my request are within the scope of the CCPA as amended by the CPRA, ")
                append("I would like to ").append(right.requestPhrase).append(".\n\n")
                if (scope.isNotBlank()) append("Scope / context: ").append(scope).append("\n\n")
                if (right in setOf(PrivacyRight.OPT_OUT, PrivacyRight.LIMIT_SENSITIVE)) {
                    append("Please request only information necessary to direct this request. A verifiable consumer request is not required for this right under the CCPA regulations; if you need additional information, explain why it is necessary.\n\n")
                } else {
                    append("Please explain the verification steps for this request and any exception or partial denial that you rely on. I will review any request for identity documents before sharing them.\n\n")
                }
                append("I have not attached identity documents to this draft.\n\nRegards,\n[Your name]\n[Contact method]")
            }
            RightsJurisdiction.CALIFORNIA_DROP -> buildString {
                append("CALIFORNIA DROP — USER-GUIDED CHECKLIST\n\n")
                append("1. Open the official CalPrivacy consumer DROP page and choose its 'Get started with DROP' link.\n")
                append("2. Review California residency eligibility for the person whose request is being made, any representative/guardian rules, and the identity-verification and data-handling notices.\n")
                append("3. Choose what information to provide on the official service; PrivaCage does not collect or submit it.\n")
                append("4. Keep your DROP ID private. Do not paste it into PrivaCage or share it; use the official profile to check status.\n")
                append("5. Record only the submission date and dates you checked status in PrivaCage. Never enter your DROP ID, identity details, or identity documents here.\\n\\n")
                append("Requested action: direct the official mechanism to process a deletion request for eligible, non-exempt data-broker information.\n")
                append("This checklist is not a submission receipt or proof of deletion.")
            }
        }

        return RightsRequestDraft(
            jurisdiction = jurisdiction,
            right = right,
            controllerName = normalizedController,
            scopeDescription = scope,
            preparedOn = preparedOn,
            receivedOn = receivedOn,
            standardResponseDueOn = deadline,
            extendedResponseDueOn = extended,
            acknowledgementReminderOn = planningDates.acknowledgementReminderOn,
            responsePeriodNote = periodNote,
            officialGuidanceUrl = jurisdiction.officialGuidanceUrl,
            message = message
        )
    }

    fun canTransition(from: RightsRequestStatus, to: RightsRequestStatus): Boolean = when (from) {
        RightsRequestStatus.DRAFT -> to == RightsRequestStatus.REVIEWED
        RightsRequestStatus.REVIEWED -> to == RightsRequestStatus.DRAFT || to == RightsRequestStatus.SUBMITTED
        RightsRequestStatus.SUBMITTED -> to == RightsRequestStatus.ACKNOWLEDGED || to == RightsRequestStatus.RESPONSE_RECEIVED
        RightsRequestStatus.ACKNOWLEDGED -> to == RightsRequestStatus.RESPONSE_RECEIVED
        RightsRequestStatus.RESPONSE_RECEIVED -> to == RightsRequestStatus.OUTCOME_REPORTED
        RightsRequestStatus.OUTCOME_REPORTED -> false
    }
}
