package org.privacage.rights

import java.time.LocalDate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class CaliforniaDropFollowUpOverviewTest {
    private val today = LocalDate.parse("2026-12-16")

    private fun entry(
        id: String,
        prepared: String = "2026-01-01",
        submitted: String? = "2026-06-01",
        checked: String? = null
    ) = CaliforniaDropFollowUpEntry(
        recordId = id,
        preparedOn = LocalDate.parse(prepared),
        submittedOn = submitted?.let { LocalDate.parse(it) },
        lastStatusCheckedOn = checked?.let { LocalDate.parse(it) }
    )

    @Test
    fun emptyOverviewHasNoDatesOrActionableRows() {
        val overview = CaliforniaDropFollowUpOverviewBuilder.create(emptyList(), today)

        assertEquals(0, overview.totalRecords)
        assertEquals(0, overview.submittedRecords)
        assertEquals(0, overview.recommendedNow)
        assertEquals(null, overview.nextSuggestedCheckOn)
        assertTrue(overview.items.isEmpty())
        assertFalse(overview.hasActionableEntries)
        assertTrue(CaliforniaDropFollowUpOverviewPresenter.reminderLines(overview).isEmpty())
        assertTrue(CaliforniaDropFollowUpOverviewPresenter.summary(overview).contains("No California DROP"))
    }

    @Test
    fun overviewClassifiesSubmissionWaitingUpcomingDueAndOverdueEntries() {
        val overview = CaliforniaDropFollowUpOverviewBuilder.create(
            listOf(
                entry("awaiting", prepared = "2026-12-01", submitted = null),
                entry("initial", prepared = "2026-09-01", submitted = "2026-10-01"),
                entry("upcoming", checked = "2026-11-15"),
                entry("today", checked = "2026-11-01"),
                entry("overdue", checked = "2026-10-01")
            ),
            today
        )

        assertEquals(5, overview.totalRecords)
        assertEquals(4, overview.submittedRecords)
        assertEquals(1, overview.awaitingSubmissionDate)
        assertEquals(1, overview.waitingForInitialStatus)
        assertEquals(1, overview.upcoming)
        assertEquals(1, overview.dueToday)
        assertEquals(1, overview.overdue)
        assertEquals(2, overview.recommendedNow)
        assertTrue(overview.hasActionableEntries)
        assertEquals(LocalDate.parse("2026-11-15"), overview.nextSuggestedCheckOn)
    }

    @Test
    fun reviewQueueSortsOverdueFirstThenTodayThenFutureDates() {
        val overview = CaliforniaDropFollowUpOverviewBuilder.create(
            listOf(
                entry("awaiting", prepared = "2026-12-01", submitted = null),
                entry("initial", prepared = "2026-09-01", submitted = "2026-10-01"),
                entry("upcoming", checked = "2026-11-15"),
                entry("today", checked = "2026-11-01"),
                entry("overdue", checked = "2026-10-01")
            ),
            today
        )

        assertEquals(
            listOf("overdue", "today", "upcoming", "initial", "awaiting"),
            overview.items.map(CaliforniaDropFollowUpItem::recordId)
        )
        assertEquals(
            listOf("overdue", "today", "upcoming"),
            overview.actionableItems().map(CaliforniaDropFollowUpItem::recordId)
        )
    }

    @Test
    fun earlyStatusCheckDoesNotMoveInitialWindowToALaterCycle() {
        val overview = CaliforniaDropFollowUpOverviewBuilder.create(
            listOf(entry("early", prepared = "2026-09-01", submitted = "2026-10-01", checked = "2026-12-15")),
            today
        )

        val item = overview.items.single()
        assertEquals(LocalDate.parse("2026-12-30"), item.suggestedCheckOn)
        assertEquals(CaliforniaDropFollowUpUrgency.UPCOMING, item.urgency)
    }

    @Test
    fun dueTodayAndOverdueItemsCarrySignedDayOffsets() {
        val overview = CaliforniaDropFollowUpOverviewBuilder.create(
            listOf(entry("due", checked = "2026-11-01"), entry("late", checked = "2026-10-01")),
            today
        )

        assertEquals(0L, overview.find("due")?.daysUntilSuggestedCheck)
        assertEquals(-31L, overview.find("late")?.daysUntilSuggestedCheck)
    }

    @Test
    fun postChangeProcessingCycleUsesThirtyDaysFromJanuaryFirst() {
        val overview = CaliforniaDropFollowUpOverviewBuilder.create(
            listOf(entry("post-change", submitted = "2026-06-01", checked = "2027-01-01")),
            LocalDate.parse("2027-01-31")
        )

        assertEquals(1, overview.dueToday)
        assertEquals(LocalDate.parse("2027-01-31"), overview.nextSuggestedCheckOn)
    }

    @Test
    fun entryLabelsAndSummaryNeverExposeLocalRecordReferences() {
        val overview = CaliforniaDropFollowUpOverviewBuilder.create(
            listOf(entry("internal-reference-should-not-render", checked = "2026-10-01")),
            today
        )
        val rendered = CaliforniaDropFollowUpOverviewPresenter.detailedSummary(overview) +
            CaliforniaDropFollowUpOverviewPresenter.entryLabel(overview.items.single())

        assertTrue(rendered.contains("Checklist prepared"))
        assertTrue(rendered.contains("overdue by 31 days"))
        assertFalse(rendered.contains("internal-reference-should-not-render"))
        assertFalse(rendered.contains("DROP ID"))
        assertFalse(rendered.contains("email"))
    }

    @Test
    fun reminderLinesAreBoundedAndOnlyIncludeActionableEntries() {
        val overview = CaliforniaDropFollowUpOverviewBuilder.create(
            (0 until 8).map { index -> entry("due-$index", checked = "2026-10-01") } +
                entry("waiting", prepared = "2026-09-01", submitted = "2026-10-01"),
            today
        )

        assertEquals(5, CaliforniaDropFollowUpOverviewPresenter.reminderLines(overview).size)
        assertEquals(2, CaliforniaDropFollowUpOverviewPresenter.reminderLines(overview, 2).size)
        assertTrue(CaliforniaDropFollowUpOverviewPresenter.reminderLines(overview, 0).isEmpty())
        assertFailsWith<IllegalArgumentException> {
            CaliforniaDropFollowUpOverviewPresenter.reminderLines(overview, 6)
        }
    }

    @Test
    fun entryLookupDoesNotExposeOrMutateTheOverviewCollection() {
        val overview = CaliforniaDropFollowUpOverviewBuilder.create(
            listOf(
                entry("one", prepared = "2026-09-01", submitted = "2026-10-01"),
                entry("two")
            ),
            today
        )

        assertEquals("one", overview.find("one")?.recordId)
        assertEquals(null, overview.find("missing"))
        assertEquals(2, overview.items.size)
        assertEquals(1, overview.itemsFor(CaliforniaDropFollowUpUrgency.WAITING_FOR_INITIAL_STATUS).size)
    }

    @Test
    fun rejectsDuplicateOrUnboundedLocalReferences() {
        assertFailsWith<IllegalArgumentException> {
            CaliforniaDropFollowUpOverviewBuilder.create(listOf(entry("same"), entry("same")), today)
        }
        assertFailsWith<IllegalArgumentException> {
            CaliforniaDropFollowUpOverviewBuilder.create(listOf(entry("x".repeat(65))), today)
        }
        assertFailsWith<IllegalArgumentException> {
            CaliforniaDropFollowUpOverviewBuilder.create(listOf(entry("bad\nreference")), today)
        }
    }

    @Test
    fun rejectsMoreThanOneHundredEntries() {
        val entries = (0..CaliforniaDropFollowUpOverviewBuilder.MAX_RECORDS).map { index ->
            entry("record-$index")
        }

        assertFailsWith<IllegalArgumentException> {
            CaliforniaDropFollowUpOverviewBuilder.create(entries, today)
        }
    }

    @Test
    fun rejectsSubmissionBeforeChecklistPreparation() {
        assertFailsWith<IllegalArgumentException> {
            CaliforniaDropFollowUpOverviewBuilder.create(
                listOf(entry("invalid", prepared = "2026-06-02", submitted = "2026-06-01")),
                today
            )
        }
    }

    @Test
    fun rejectsFuturePreparationAndSubmissionDates() {
        assertFailsWith<IllegalArgumentException> {
            CaliforniaDropFollowUpOverviewBuilder.create(
                listOf(entry("future-prepared", prepared = "2026-12-17", submitted = null)),
                today
            )
        }
        assertFailsWith<IllegalArgumentException> {
            CaliforniaDropFollowUpOverviewBuilder.create(
                listOf(entry("future-submitted", prepared = "2026-12-01", submitted = "2026-12-17")),
                today
            )
        }
    }

    @Test
    fun rejectsStatusCheckWithoutSubmissionDateOrBeforeSubmission() {
        assertFailsWith<IllegalArgumentException> {
            CaliforniaDropFollowUpOverviewBuilder.create(
                listOf(entry("orphan-check", submitted = null, checked = "2026-12-10")),
                today
            )
        }
        assertFailsWith<IllegalArgumentException> {
            CaliforniaDropFollowUpOverviewBuilder.create(
                listOf(entry("early-check", submitted = "2026-11-10", checked = "2026-11-09")),
                today
            )
        }
    }

    @Test
    fun rejectsFutureStatusCheckDate() {
        assertFailsWith<IllegalArgumentException> {
            CaliforniaDropFollowUpOverviewBuilder.create(
                listOf(entry("future-check", checked = "2026-12-17")),
                today
            )
        }
    }

    @Test
    fun equalDueDatesUsePreparationDateAndReferenceAsStableTieBreakers() {
        val overview = CaliforniaDropFollowUpOverviewBuilder.create(
            listOf(
                entry("b", prepared = "2026-02-01", checked = "2026-11-01"),
                entry("c", prepared = "2026-01-01", checked = "2026-11-01"),
                entry("a", prepared = "2026-01-01", checked = "2026-11-01")
            ),
            today
        )

        assertEquals(listOf("a", "c", "b"), overview.items.map(CaliforniaDropFollowUpItem::recordId))
    }
}
