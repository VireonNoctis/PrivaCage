package org.privacage.rights

import java.time.LocalDate
import java.time.temporal.ChronoUnit

internal enum class CaliforniaDropFollowUpUrgency {
    AWAITING_SUBMISSION_DATE,
    WAITING_FOR_INITIAL_STATUS,
    UPCOMING,
    DUE_TODAY,
    OVERDUE
}

internal data class CaliforniaDropFollowUpEntry(
    val recordId: String,
    val preparedOn: LocalDate,
    val submittedOn: LocalDate?,
    val lastStatusCheckedOn: LocalDate?
)

internal data class CaliforniaDropFollowUpItem(
    val recordId: String,
    val preparedOn: LocalDate,
    val urgency: CaliforniaDropFollowUpUrgency,
    val plan: CaliforniaDropFollowUpPlan?,
    val daysUntilSuggestedCheck: Long?
) {
    val suggestedCheckOn: LocalDate?
        get() = plan?.nextSuggestedCheckOn

    val isRecommendedNow: Boolean
        get() = urgency == CaliforniaDropFollowUpUrgency.DUE_TODAY ||
            urgency == CaliforniaDropFollowUpUrgency.OVERDUE

    val isActionable: Boolean
        get() = isRecommendedNow || urgency == CaliforniaDropFollowUpUrgency.UPCOMING
}

internal data class CaliforniaDropFollowUpOverview(
    val generatedOn: LocalDate,
    val totalRecords: Int,
    val awaitingSubmissionDate: Int,
    val waitingForInitialStatus: Int,
    val upcoming: Int,
    val dueToday: Int,
    val overdue: Int,
    val nextSuggestedCheckOn: LocalDate?,
    val items: List<CaliforniaDropFollowUpItem>
) {
    val submittedRecords: Int
        get() = totalRecords - awaitingSubmissionDate

    val recommendedNow: Int
        get() = dueToday + overdue

    val hasEntries: Boolean
        get() = totalRecords > 0

    val hasActionableEntries: Boolean
        get() = recommendedNow > 0 || upcoming > 0

    fun find(recordId: String): CaliforniaDropFollowUpItem? =
        items.firstOrNull { it.recordId == recordId }

    fun itemsFor(urgency: CaliforniaDropFollowUpUrgency): List<CaliforniaDropFollowUpItem> =
        items.filter { it.urgency == urgency }

    fun actionableItems(): List<CaliforniaDropFollowUpItem> =
        items.filter(CaliforniaDropFollowUpItem::isActionable)
}

/**
 * Builds a bounded, date-only view over records already held by the encrypted tracker.
 * The record ID reconnects a selected row to its local tracker entry; presenters never render it.
 */
internal object CaliforniaDropFollowUpOverviewBuilder {
    const val MAX_RECORDS = 100

    fun create(
        entries: List<CaliforniaDropFollowUpEntry>,
        today: LocalDate = LocalDate.now()
    ): CaliforniaDropFollowUpOverview {
        require(entries.size <= MAX_RECORDS) {
            "The DROP follow-up overview accepts at most $MAX_RECORDS tracker entries."
        }

        val seenIds = HashSet<String>(entries.size)
        val items = entries.map { entry ->
            validate(entry, today, seenIds)
            toItem(entry, today)
        }.sortedWith(
            compareBy<CaliforniaDropFollowUpItem> { urgencyRank(it.urgency) }
                .thenBy { it.suggestedCheckOn ?: LocalDate.MAX }
                .thenBy { it.preparedOn }
                .thenBy { it.recordId }
        )

        val counts = items.groupingBy(CaliforniaDropFollowUpItem::urgency).eachCount()
        val suggestedDates = items.mapNotNull(CaliforniaDropFollowUpItem::suggestedCheckOn)

        return CaliforniaDropFollowUpOverview(
            generatedOn = today,
            totalRecords = items.size,
            awaitingSubmissionDate = count(counts, CaliforniaDropFollowUpUrgency.AWAITING_SUBMISSION_DATE),
            waitingForInitialStatus = count(counts, CaliforniaDropFollowUpUrgency.WAITING_FOR_INITIAL_STATUS),
            upcoming = count(counts, CaliforniaDropFollowUpUrgency.UPCOMING),
            dueToday = count(counts, CaliforniaDropFollowUpUrgency.DUE_TODAY),
            overdue = count(counts, CaliforniaDropFollowUpUrgency.OVERDUE),
            nextSuggestedCheckOn = suggestedDates.minOrNull(),
            items = items
        )
    }

    private fun validate(
        entry: CaliforniaDropFollowUpEntry,
        today: LocalDate,
        seenIds: MutableSet<String>
    ) {
        require(entry.recordId.isNotBlank() && entry.recordId.length <= 64 &&
            entry.recordId.none(Char::isISOControl)
        ) {
            "A DROP follow-up entry must have a bounded local record reference."
        }
        require(seenIds.add(entry.recordId)) {
            "DROP follow-up record references must be unique."
        }
        require(!entry.preparedOn.isAfter(today)) {
            "A DROP checklist preparation date cannot be in the future."
        }

        val submittedOn = entry.submittedOn
        if (submittedOn == null) {
            require(entry.lastStatusCheckedOn == null) {
                "A DROP status-check date requires a user-reported submission date."
            }
            return
        }

        require(!submittedOn.isBefore(entry.preparedOn)) {
            "The user-reported DROP submission date cannot precede checklist preparation."
        }
        CaliforniaDropFollowUpPlanner.requireSubmissionDateNotInFuture(submittedOn, today)
        entry.lastStatusCheckedOn?.let { checkedOn ->
            CaliforniaDropFollowUpPlanner.requireStatusCheckDate(submittedOn, checkedOn, today)
        }
    }

    private fun toItem(
        entry: CaliforniaDropFollowUpEntry,
        today: LocalDate
    ): CaliforniaDropFollowUpItem {
        val submittedOn = entry.submittedOn
            ?: return CaliforniaDropFollowUpItem(
                recordId = entry.recordId,
                preparedOn = entry.preparedOn,
                urgency = CaliforniaDropFollowUpUrgency.AWAITING_SUBMISSION_DATE,
                plan = null,
                daysUntilSuggestedCheck = null
            )

        val plan = CaliforniaDropFollowUpPlanner.plan(
            submittedOn = submittedOn,
            lastStatusCheckedOn = entry.lastStatusCheckedOn,
            today = today
        )
        val urgency = when (plan.state) {
            CaliforniaDropFollowUpState.WAITING_FOR_INITIAL_STATUS ->
                CaliforniaDropFollowUpUrgency.WAITING_FOR_INITIAL_STATUS
            CaliforniaDropFollowUpState.WAITING_FOR_RECHECK ->
                CaliforniaDropFollowUpUrgency.UPCOMING
            CaliforniaDropFollowUpState.CHECK_RECOMMENDED ->
                if (plan.nextSuggestedCheckOn == today) {
                    CaliforniaDropFollowUpUrgency.DUE_TODAY
                } else {
                    CaliforniaDropFollowUpUrgency.OVERDUE
                }
        }

        return CaliforniaDropFollowUpItem(
            recordId = entry.recordId,
            preparedOn = entry.preparedOn,
            urgency = urgency,
            plan = plan,
            daysUntilSuggestedCheck = ChronoUnit.DAYS.between(today, plan.nextSuggestedCheckOn)
        )
    }

    private fun count(
        counts: Map<CaliforniaDropFollowUpUrgency, Int>,
        urgency: CaliforniaDropFollowUpUrgency
    ): Int = counts[urgency] ?: 0

    private fun urgencyRank(urgency: CaliforniaDropFollowUpUrgency): Int = when (urgency) {
        CaliforniaDropFollowUpUrgency.OVERDUE -> 0
        CaliforniaDropFollowUpUrgency.DUE_TODAY -> 1
        CaliforniaDropFollowUpUrgency.UPCOMING -> 2
        CaliforniaDropFollowUpUrgency.WAITING_FOR_INITIAL_STATUS -> 3
        CaliforniaDropFollowUpUrgency.AWAITING_SUBMISSION_DATE -> 4
    }
}

internal object CaliforniaDropFollowUpOverviewPresenter {
    const val MAX_REMINDER_LINES = 5

    fun summary(overview: CaliforniaDropFollowUpOverview): String {
        if (!overview.hasEntries) {
            return "No California DROP checklist entries are saved in the local tracker."
        }

        return buildString {
            append("California DROP follow-up · ").append(overview.totalRecords).append(" entries")
            append("\nAwaiting a user-reported submission date: ").append(overview.awaitingSubmissionDate)
            append("\nWithin the initial status window: ").append(overview.waitingForInitialStatus)
            append("\nFuture status checks: ").append(overview.upcoming)
            append("\nDue today: ").append(overview.dueToday)
            append("\nOverdue: ").append(overview.overdue)
            overview.nextSuggestedCheckOn?.let {
                append("\nEarliest suggested check: ").append(it)
            }
        }
    }

    fun entryLabel(item: CaliforniaDropFollowUpItem): String = buildString {
        append("Checklist prepared ").append(item.preparedOn).append(" — ")
        when (item.urgency) {
            CaliforniaDropFollowUpUrgency.AWAITING_SUBMISSION_DATE ->
                append("submission date not recorded")
            CaliforniaDropFollowUpUrgency.WAITING_FOR_INITIAL_STATUS -> {
                append("initial status check suggested ").append(checkNotNull(item.suggestedCheckOn))
            }
            CaliforniaDropFollowUpUrgency.UPCOMING -> {
                append("next status check suggested ").append(checkNotNull(item.suggestedCheckOn))
            }
            CaliforniaDropFollowUpUrgency.DUE_TODAY ->
                append("status check suggested today")
            CaliforniaDropFollowUpUrgency.OVERDUE -> {
                val overdueDays = -(checkNotNull(item.daysUntilSuggestedCheck))
                append("status check overdue by ").append(dayCount(overdueDays))
            }
        }
    }

    fun reminderLines(
        overview: CaliforniaDropFollowUpOverview,
        limit: Int = MAX_REMINDER_LINES
    ): List<String> {
        require(limit in 0..MAX_REMINDER_LINES) {
            "The DROP reminder view may show between zero and $MAX_REMINDER_LINES entries."
        }
        return overview.actionableItems().take(limit).map(::entryLabel)
    }

    fun detailedSummary(overview: CaliforniaDropFollowUpOverview): String = buildString {
        append(summary(overview))
        if (overview.hasActionableEntries) {
            append("\n\nReview cues")
            reminderLines(overview).forEach { line ->
                append("\n• ").append(line)
            }
            val totalActionable = overview.actionableItems().size
            val remaining = totalActionable - minOf(totalActionable, MAX_REMINDER_LINES)
            if (remaining > 0) {
                append("\nAdditional review cues not shown: ").append(remaining)
            }
        }
        append("\n\nDates are user-reported reminders, not broker results or proof of deletion.")
        append(" Check the official DROP profile for actual status.")
    }

    private fun dayCount(days: Long): String =
        if (days == 1L) "1 day" else "$days days"
}
