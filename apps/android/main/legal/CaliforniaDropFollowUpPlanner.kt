package org.privacage.rights

import java.time.LocalDate

/**
 * A local, user-controlled reminder plan for the California DROP consumer workflow.
 *
 * It stores no DROP ID, identity attribute, broker result, or submission receipt. Dates are
 * user-reported. The returned date is a suggested time to revisit the official profile, not a
 * consumer deadline, a request to resubmit, or evidence that a broker complied.
 *
 * Sources checked 1 December 2026:
 * - https://privacy.ca.gov/drop/how-DROP-works/
 * - https://privacy.ca.gov/drop-for-data-brokers/
 */
internal enum class CaliforniaDropFollowUpState {
    WAITING_FOR_INITIAL_STATUS,
    WAITING_FOR_RECHECK,
    CHECK_RECOMMENDED
}

internal data class CaliforniaDropFollowUpPlan(
    val submittedOn: LocalDate,
    val initialStatusCheckOn: LocalDate,
    val lastStatusCheckedOn: LocalDate?,
    val nextSuggestedCheckOn: LocalDate,
    val state: CaliforniaDropFollowUpState
) {
    val isCheckRecommended: Boolean
        get() = state == CaliforniaDropFollowUpState.CHECK_RECOMMENDED
}

/**
 * Plans a conservative first check after CalPrivacy's up-to-90-day initial status window, then
 * uses the broker processing cycle as a reminder cadence. The statutory processing interval
 * changes on 1 January 2027; a reminder spanning that boundary uses the earlier transition date.
 */
internal object CaliforniaDropFollowUpPlanner {
    const val INITIAL_STATUS_WINDOW_DAYS = 90
    const val PROCESSING_INTERVAL_BEFORE_2027_DAYS = 45
    const val PROCESSING_INTERVAL_FROM_2027_DAYS = 30

    val UPDATED_PROCESSING_INTERVAL_EFFECTIVE_ON: LocalDate = LocalDate.of(2027, 1, 1)

    fun requireSubmissionDateNotInFuture(
        submittedOn: LocalDate,
        today: LocalDate = LocalDate.now()
    ) {
        require(!submittedOn.isAfter(today)) {
            "The user-reported DROP submission date cannot be in the future."
        }
    }

    fun plan(
        submittedOn: LocalDate,
        lastStatusCheckedOn: LocalDate?,
        today: LocalDate = LocalDate.now()
    ): CaliforniaDropFollowUpPlan {
        require(lastStatusCheckedOn == null || !lastStatusCheckedOn.isBefore(submittedOn)) {
            "A DROP status-check date cannot be earlier than the recorded submission date."
        }

        val initialCheck = submittedOn.plusDays(INITIAL_STATUS_WINDOW_DAYS.toLong())
        val recurringCheck = lastStatusCheckedOn?.let(::nextProcessingReviewDate)
        val nextCheck = recurringCheck?.let { maxOf(initialCheck, it) } ?: initialCheck
        val state = when {
            today.isBefore(initialCheck) && lastStatusCheckedOn == null ->
                CaliforniaDropFollowUpState.WAITING_FOR_INITIAL_STATUS
            today.isBefore(nextCheck) ->
                CaliforniaDropFollowUpState.WAITING_FOR_RECHECK
            else -> CaliforniaDropFollowUpState.CHECK_RECOMMENDED
        }

        return CaliforniaDropFollowUpPlan(
            submittedOn = submittedOn,
            initialStatusCheckOn = initialCheck,
            lastStatusCheckedOn = lastStatusCheckedOn,
            nextSuggestedCheckOn = nextCheck,
            state = state
        )
    }

    private fun nextProcessingReviewDate(lastCheckedOn: LocalDate): LocalDate {
        if (!lastCheckedOn.isBefore(UPDATED_PROCESSING_INTERVAL_EFFECTIVE_ON)) {
            return lastCheckedOn.plusDays(PROCESSING_INTERVAL_FROM_2027_DAYS.toLong())
        }

        val preChangeDate = lastCheckedOn.plusDays(PROCESSING_INTERVAL_BEFORE_2027_DAYS.toLong())
        val firstPostChangeDate =
            UPDATED_PROCESSING_INTERVAL_EFFECTIVE_ON.plusDays(PROCESSING_INTERVAL_FROM_2027_DAYS.toLong())
        return minOf(preChangeDate, firstPostChangeDate)
    }
}
