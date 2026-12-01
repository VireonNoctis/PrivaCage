package org.privacage.rights

import java.time.LocalDate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class CaliforniaDropFollowUpPlannerTest {
    @Test
    fun firstStatusCheckUsesTheNinetyDayInitialReportingWindow() {
        val submitted = LocalDate.parse("2026-10-01")

        val plan = CaliforniaDropFollowUpPlanner.plan(
            submittedOn = submitted,
            lastStatusCheckedOn = null,
            today = LocalDate.parse("2026-12-01")
        )

        assertEquals(LocalDate.parse("2026-12-30"), plan.initialStatusCheckOn)
        assertEquals(plan.initialStatusCheckOn, plan.nextSuggestedCheckOn)
        assertEquals(CaliforniaDropFollowUpState.WAITING_FOR_INITIAL_STATUS, plan.state)
        assertFalse(plan.isCheckRecommended)
        assertNull(plan.lastStatusCheckedOn)
    }

    @Test
    fun initialStatusCheckBecomesRecommendedOnTheNinetiethDay() {
        val submitted = LocalDate.parse("2026-10-01")
        val due = submitted.plusDays(CaliforniaDropFollowUpPlanner.INITIAL_STATUS_WINDOW_DAYS.toLong())

        val before = CaliforniaDropFollowUpPlanner.plan(submitted, null, due.minusDays(1))
        val onDate = CaliforniaDropFollowUpPlanner.plan(submitted, null, due)
        val after = CaliforniaDropFollowUpPlanner.plan(submitted, null, due.plusDays(1))

        assertEquals(CaliforniaDropFollowUpState.WAITING_FOR_INITIAL_STATUS, before.state)
        assertEquals(CaliforniaDropFollowUpState.CHECK_RECOMMENDED, onDate.state)
        assertEquals(CaliforniaDropFollowUpState.CHECK_RECOMMENDED, after.state)
        assertTrue(onDate.isCheckRecommended)
        assertTrue(after.isCheckRecommended)
    }

    @Test
    fun anEarlyStatusCheckDoesNotShortenTheInitialNinetyDayWindow() {
        val submitted = LocalDate.parse("2026-06-01")
        val checked = LocalDate.parse("2026-06-20")
        val initial = submitted.plusDays(90)

        val plan = CaliforniaDropFollowUpPlanner.plan(
            submittedOn = submitted,
            lastStatusCheckedOn = checked,
            today = LocalDate.parse("2026-08-01")
        )

        assertEquals(initial, plan.initialStatusCheckOn)
        assertEquals(initial, plan.nextSuggestedCheckOn)
        assertEquals(CaliforniaDropFollowUpState.WAITING_FOR_RECHECK, plan.state)
    }

    @Test
    fun recurringReviewUsesFortyFiveDaysBeforeTheEffectiveDate() {
        val submitted = LocalDate.parse("2026-06-01")
        val checked = LocalDate.parse("2026-11-01")

        val plan = CaliforniaDropFollowUpPlanner.plan(
            submittedOn = submitted,
            lastStatusCheckedOn = checked,
            today = LocalDate.parse("2026-12-01")
        )

        assertEquals(LocalDate.parse("2026-12-16"), plan.nextSuggestedCheckOn)
        assertEquals(CaliforniaDropFollowUpState.WAITING_FOR_RECHECK, plan.state)
        assertFalse(plan.isCheckRecommended)
    }

    @Test
    fun recurringReviewUsesThirtyDaysFromTheEffectiveDate() {
        val submitted = LocalDate.parse("2026-06-01")
        val checked = LocalDate.parse("2027-01-01")

        val plan = CaliforniaDropFollowUpPlanner.plan(
            submittedOn = submitted,
            lastStatusCheckedOn = checked,
            today = LocalDate.parse("2027-01-30")
        )

        assertEquals(LocalDate.parse("2027-01-31"), plan.nextSuggestedCheckOn)
        assertEquals(CaliforniaDropFollowUpState.WAITING_FOR_RECHECK, plan.state)
    }

    @Test
    fun aReminderCrossingTheEffectiveDateUsesTheEarlierThirtyDayTransition() {
        val submitted = LocalDate.parse("2026-06-01")
        val checked = LocalDate.parse("2026-12-20")

        val plan = CaliforniaDropFollowUpPlanner.plan(
            submittedOn = submitted,
            lastStatusCheckedOn = checked,
            today = LocalDate.parse("2027-01-01")
        )

        assertEquals(LocalDate.parse("2027-01-31"), plan.nextSuggestedCheckOn)
        assertTrue(plan.nextSuggestedCheckOn.isBefore(checked.plusDays(45)))
        assertEquals(CaliforniaDropFollowUpState.WAITING_FOR_RECHECK, plan.state)
    }

    @Test
    fun lastCheckOnTheDayBeforeTheChangeStillUsesTheFirstPostChangeCycle() {
        val plan = CaliforniaDropFollowUpPlanner.plan(
            submittedOn = LocalDate.parse("2026-06-01"),
            lastStatusCheckedOn = LocalDate.parse("2026-12-31"),
            today = LocalDate.parse("2027-01-01")
        )

        assertEquals(LocalDate.parse("2027-01-31"), plan.nextSuggestedCheckOn)
    }

    @Test
    fun aCheckOnTheEffectiveDateStartsTheThirtyDayCycle() {
        val plan = CaliforniaDropFollowUpPlanner.plan(
            submittedOn = LocalDate.parse("2026-06-01"),
            lastStatusCheckedOn = CaliforniaDropFollowUpPlanner.UPDATED_PROCESSING_INTERVAL_EFFECTIVE_ON,
            today = LocalDate.parse("2027-02-01")
        )

        assertEquals(LocalDate.parse("2027-01-31"), plan.nextSuggestedCheckOn)
        assertEquals(CaliforniaDropFollowUpState.CHECK_RECOMMENDED, plan.state)
        assertTrue(plan.isCheckRecommended)
    }

    @Test
    fun laterRecurringChecksContinueFromTheLastUserReportedCheckDate() {
        val plan = CaliforniaDropFollowUpPlanner.plan(
            submittedOn = LocalDate.parse("2026-06-01"),
            lastStatusCheckedOn = LocalDate.parse("2027-02-01"),
            today = LocalDate.parse("2027-03-03")
        )

        assertEquals(LocalDate.parse("2027-03-03"), plan.nextSuggestedCheckOn)
        assertTrue(plan.isCheckRecommended)
    }

    @Test
    fun recurringDateIsNotDueOneDayBeforeItsSuggestedDate() {
        val plan = CaliforniaDropFollowUpPlanner.plan(
            submittedOn = LocalDate.parse("2026-06-01"),
            lastStatusCheckedOn = LocalDate.parse("2026-11-01"),
            today = LocalDate.parse("2026-12-15")
        )

        assertEquals(LocalDate.parse("2026-12-16"), plan.nextSuggestedCheckOn)
        assertEquals(CaliforniaDropFollowUpState.WAITING_FOR_RECHECK, plan.state)
        assertFalse(plan.isCheckRecommended)
    }

    @Test
    fun rejectsAStatusCheckDatedBeforeTheSubmission() {
        assertFailsWith<IllegalArgumentException> {
            CaliforniaDropFollowUpPlanner.plan(
                submittedOn = LocalDate.parse("2026-11-10"),
                lastStatusCheckedOn = LocalDate.parse("2026-11-09"),
                today = LocalDate.parse("2026-12-01")
            )
        }
    }

    @Test
    fun rejectsAUserReportedSubmissionDateInTheFuture() {
        assertFailsWith<IllegalArgumentException> {
            CaliforniaDropFollowUpPlanner.plan(
                submittedOn = LocalDate.parse("2026-12-02"),
                lastStatusCheckedOn = null,
                today = LocalDate.parse("2026-12-01")
            )
        }
    }

    @Test
    fun planPreservesEveryUserReportedDateWithoutInventingAStatus() {
        val submitted = LocalDate.parse("2026-10-01")
        val checked = LocalDate.parse("2026-12-15")

        val plan = CaliforniaDropFollowUpPlanner.plan(
            submittedOn = submitted,
            lastStatusCheckedOn = checked,
            today = LocalDate.parse("2026-12-16")
        )

        assertEquals(submitted, plan.submittedOn)
        assertEquals(checked, plan.lastStatusCheckedOn)
        assertEquals(LocalDate.parse("2026-12-30"), plan.nextSuggestedCheckOn)
        assertEquals(CaliforniaDropFollowUpState.WAITING_FOR_RECHECK, plan.state)
    }

    @Test
    fun calendarDayIntervalsCrossMonthAndYearBoundaries() {
        val plan = CaliforniaDropFollowUpPlanner.plan(
            submittedOn = LocalDate.parse("2026-09-01"),
            lastStatusCheckedOn = LocalDate.parse("2026-12-20"),
            today = LocalDate.parse("2027-01-31")
        )

        assertEquals(LocalDate.parse("2027-01-31"), plan.nextSuggestedCheckOn)
        assertEquals(CaliforniaDropFollowUpState.CHECK_RECOMMENDED, plan.state)
    }
}
