package org.privacage.android

import android.app.Activity
import android.app.AlertDialog
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Bundle
import android.os.Build
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

class AppAlternativesActivity : Activity() {
    private val preferences by lazy { getSharedPreferences(PREFERENCES_NAME, MODE_PRIVATE) }
    private val selectedIds = linkedSetOf<String>()
    private val completedIds = linkedSetOf<String>()
    private val sourceSelections = mutableMapOf<String, String>()
    private lateinit var sourceReviewLedger: AppAlternativeReviewLedger

    private var catalog: List<AppAlternative> = emptyList()
    private var activeReplacementFilter: String? = null
    private var stateWarning: String? = null
    private lateinit var catalogContainer: LinearLayout
    private lateinit var filterSpinner: Spinner
    private lateinit var statusView: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        restoreSelectionState()
        sourceReviewLedger = restoreSourceReviewLedger()
        try {
            catalog = AppAlternativeCatalog.load(this)
            val validIds = catalog.mapTo(mutableSetOf()) { it.id }
            selectedIds.retainAll(validIds)
            completedIds.retainAll(validIds)
            sourceSelections.keys.retainAll(validIds)
            sourceReviewLedger.retainCatalog(catalog)
            if (!persistSourceReviewLedger()) {
                stateWarning = listOfNotNull(
                    stateWarning,
                    "Existing source-review records could not be refreshed on disk; source review will be required again if the catalogue changes."
                ).joinToString("\n")
            }
            saveSelectionState()
        } catch (exception: Exception) {
            stateWarning = listOfNotNull(
                stateWarning,
                "Catalogue load failed: " + (exception.message ?: exception.javaClass.simpleName)
            ).joinToString("\n")
            selectedIds.clear()
            completedIds.clear()
            sourceSelections.clear()
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        root.addView(TextView(this).apply { text = "PrivaCage" }, matchWidth())
        root.addView(TextView(this).apply {
            text = "Choose privacy-oriented alternatives to Google apps, pick a trusted source, and process them one at a time. Choices and queue state remain on this device."
        }, matchWidth())

        root.addView(TextView(this).apply {
            text = "INSTALL QUEUE"
            setPadding(0, dp(18), 0, dp(4))
        }, matchWidth())
        root.addView(TextView(this).apply {
            text = "Select the apps you want to replace. When you return from a store, PrivaCage refreshes install status for these explicitly listed packages and skips confirmed installs. Download and installation remain controlled by the selected source and Android."
            textSize = 12f
        }, matchWidth())
        root.addView(Button(this).apply {
            text = "Open next selected source"
            setOnClickListener { openNextQueuedSource() }
        }, matchWidth())
        root.addView(Button(this).apply {
            text = "Clear selections and completion marks"
            setOnClickListener {
                AlertDialog.Builder(this@AppAlternativesActivity)
                    .setTitle("Clear local install queue?")
                    .setMessage("This removes only PrivaCage's saved selections and manual completion ticks. It does not uninstall any apps.")
                    .setNegativeButton("Cancel", null)
                    .setPositiveButton("Clear queue") { _, _ ->
                        selectedIds.clear()
                        completedIds.clear()
                        sourceSelections.clear()
                        saveSelectionState()
                        renderAlternatives()
                        updateQueueStatus()
                    }
                    .show()
            }
        }, matchWidth())

        root.addView(TextView(this).apply {
            text = "ALTERNATIVE CATALOG"
            setPadding(0, dp(18), 0, dp(4))
        }, matchWidth())
        root.addView(TextView(this).apply {
            text = "Read the evidence and trade-offs for each option. A privacy-oriented label is not a certification, and the best choice depends on your threat model and configuration."
            textSize = 12f
        }, matchWidth())

        filterSpinner = Spinner(this).apply {
            adapter = ArrayAdapter(
                this@AppAlternativesActivity,
                android.R.layout.simple_spinner_item,
                listOf("All Google apps") + catalog.map { it.replaces }.distinct().sorted()
            ).also { it.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item) }
            setSelection(0, false)
            onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
                override fun onNothingSelected(parent: AdapterView<*>?) = Unit
                override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                    activeReplacementFilter = if (position == 0) null else (parent?.getItemAtPosition(position) as? String)
                    if (::catalogContainer.isInitialized) renderAlternatives()
                }
            }
        }
        root.addView(filterSpinner, matchWidth())

        catalogContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        root.addView(catalogContainer, matchWidth())

        statusView = TextView(this).apply {
            textSize = 13f
            setPadding(0, dp(12), 0, dp(4))
        }
        root.addView(statusView, matchWidth())

        renderAlternatives()
        updateQueueStatus()
        stateWarning?.let { warning ->
            statusView.text = warning + "\n\n" + statusView.text
        }

        val scroll = ScrollView(this).apply {
            isFillViewport = true
            isVerticalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_NEVER
        }
        PrivaCageDesign.apply(this, root, scroll, statusView)
        scroll.addView(root)
        setContentView(scroll)
        showDirectoryOnboardingIfNeeded()
    }

    private fun renderAlternatives() {
        if (!::catalogContainer.isInitialized) return
        catalogContainer.removeAllViews()
        val visible = catalog.filter { activeReplacementFilter == null || it.replaces == activeReplacementFilter }
        if (visible.isEmpty()) {
            catalogContainer.addView(TextView(this).apply {
                text = if (catalog.isEmpty()) {
                    "No alternative links are available because the bundled catalogue failed validation."
                } else {
                    "No alternatives match this filter."
                }
                setTextColor(Color.LTGRAY)
                setPadding(0, dp(12), 0, dp(12))
            }, matchWidth())
            return
        }

        for (alternative in visible) {
            val card = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(13), dp(12), dp(13), dp(12))
                background = GradientDrawable().apply {
                    setColor(Color.rgb(17, 17, 17))
                    setStroke(dp(1), Color.rgb(50, 50, 50))
                    cornerRadius = dp(14).toFloat()
                }
            }
            val selected = CheckBox(this).apply {
                text = alternative.name + "  ·  replaces " + alternative.replaces
                isChecked = alternative.id in selectedIds
                setTextColor(Color.WHITE)
                textSize = 14f
                typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
                minHeight = dp(48)
                setOnCheckedChangeListener { _, checked ->
                    if (checked) selectedIds.add(alternative.id) else selectedIds.remove(alternative.id)
                    saveSelectionState()
                    updateQueueStatus()
                }
            }
            card.addView(selected, matchWidth())

            card.addView(TextView(this).apply {
                text = alternative.category.uppercase()
                textSize = 10f
                letterSpacing = 0.06f
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                setTextColor(Color.LTGRAY)
                setPadding(dp(2), dp(3), 0, dp(5))
            }, matchWidth())
            card.addView(TextView(this).apply {
                text = alternative.summary
                textSize = 12f
                setTextColor(Color.rgb(220, 220, 220))
                setLineSpacing(dp(2).toFloat(), 1f)
            }, matchWidth())
            val installState = installationStatus(alternative)
            card.addView(TextView(this).apply {
                text = when (installState) {
                    InstallationStatus.INSTALLED -> "INSTALL STATUS  ·  INSTALLED FOR THIS ANDROID USER"
                    InstallationStatus.NOT_INSTALLED -> "INSTALL STATUS  ·  NOT FOUND IN THE CURRENT ANDROID USER"
                    InstallationStatus.UNKNOWN -> "INSTALL STATUS  ·  UNKNOWN — ANDROID DID NOT CONFIRM"
                }
                textSize = 10f
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                setTextColor(
                    if (installState == InstallationStatus.INSTALLED) Color.rgb(175, 210, 190)
                    else Color.LTGRAY
                )
                setPadding(0, dp(6), 0, dp(4))
            }, matchWidth())
            card.addView(TextView(this).apply {
                text = "TRADE-OFFS\n" + alternative.tradeoffs
                textSize = 11f
                setTextColor(Color.rgb(170, 170, 170))
                setPadding(0, dp(7), 0, dp(4))
                setLineSpacing(dp(2).toFloat(), 1f)
            }, matchWidth())

            card.addView(TextView(this).apply {
                text = "INSTALL SOURCE"
                textSize = 10f
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                setTextColor(Color.LTGRAY)
                setPadding(0, dp(5), 0, 0)
            }, matchWidth())

            val sourceSpinner = Spinner(this)
            val labels = alternative.sources.map { it.label }
            sourceSpinner.adapter = ArrayAdapter(
                this,
                android.R.layout.simple_spinner_item,
                labels
            ).also { it.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item) }
            val savedSource = sourceSelections[alternative.id]
            val savedIndex = alternative.sources.indexOfFirst { it.id == savedSource }
            val defaultIndex = alternative.sources.indexOfFirst { it.id == "play" }
                .takeIf { it >= 0 }
                ?: alternative.sources.indexOfFirst { it.id == "fdroid" }
                    .takeIf { it >= 0 }
                ?: 0
            sourceSpinner.setSelection(if (savedIndex >= 0) savedIndex else defaultIndex, false)
            val sourceReviewStatus = TextView(this).apply {
                textSize = 10f
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                setPadding(0, dp(5), 0, dp(2))
            }
            val initialSource = alternative.sources.getOrNull(
                if (savedIndex >= 0) savedIndex else defaultIndex
            ) ?: alternative.sources.first()
            renderSourceReviewStatus(sourceReviewStatus, alternative, initialSource)
            var spinnerReady = false
            sourceSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
                override fun onNothingSelected(parent: AdapterView<*>?) = Unit
                override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                    if (!spinnerReady) return
                    alternative.sources.getOrNull(position)?.let { source ->
                        sourceSelections[alternative.id] = source.id
                        saveSelectionState()
                        renderSourceReviewStatus(sourceReviewStatus, alternative, source)
                    }
                }
            }
            spinnerReady = true
            card.addView(sourceSpinner, matchWidth())
            card.addView(sourceReviewStatus, matchWidth())
            card.addView(Button(this).apply {
                text = "Review selected source"
                setOnClickListener {
                    val source = alternative.sources.getOrNull(sourceSpinner.selectedItemPosition)
                        ?: selectedSource(alternative)
                    sourceSelections[alternative.id] = source.id
                    saveSelectionState()
                    renderSourceReviewStatus(sourceReviewStatus, alternative, source)
                    showSourceReviewDialog(alternative, source, openAfterReview = false)
                }
            }, matchWidth())

            val completion = CheckBox(this).apply {
                text = "Mark complete manually (not verified)"
                isChecked = alternative.id in completedIds
                setTextColor(Color.LTGRAY)
                textSize = 12f
                setOnCheckedChangeListener { _, checked ->
                    if (checked) completedIds.add(alternative.id) else completedIds.remove(alternative.id)
                    saveSelectionState()
                    updateQueueStatus()
                }
            }
            card.addView(completion, matchWidth())

            card.addView(Button(this).apply {
                text = "Open evidence and project information"
                setOnClickListener { openTrustedUrl(alternative.evidenceUrl, "Evidence page opened.") }
            }, matchWidth())

            val params = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(10) }
            catalogContainer.addView(card, params)
        }
    }

    private fun openNextQueuedSource() {
        val next = catalog.firstOrNull {
            it.id in selectedIds &&
                it.id !in completedIds &&
                installationStatus(it) != InstallationStatus.INSTALLED
        }
        if (next == null) {
            val message = if (selectedIds.isEmpty()) {
                "Choose at least one app alternative to start the queue."
            } else {
                "Every selected item is installed or manually marked complete. Untick a manual completion to reopen its source."
            }
            statusView.text = message
            Toast.makeText(this, message, Toast.LENGTH_LONG).show()
            return
        }
        val source = selectedSource(next)
        if (sourceReviewLedger.isReviewed(next, source)) {
            openTrustedUrl(
                source.url,
                "Opened " + source.label + " for " + next.name +
                    ". Return here after installing; Android and the selected source retain control of download and install confirmation."
            )
        } else {
            showSourceReviewDialog(next, source, openAfterReview = true)
        }
    }

    private fun selectedSource(alternative: AppAlternative): AppAlternativeSource {
        val selectedId = sourceSelections[alternative.id]
        return alternative.sources.firstOrNull { it.id == selectedId } ?: alternative.sources.first()
    }

    private fun renderSourceReviewStatus(
        view: TextView,
        alternative: AppAlternative,
        source: AppAlternativeSource
    ) {
        val reviewed = sourceReviewLedger.isReviewed(alternative, source)
        view.text = if (reviewed) {
            "SOURCE REVIEWED · ${source.label}"
        } else {
            "SOURCE REVIEW REQUIRED · ${source.label}"
        }
        view.setTextColor(if (reviewed) Color.rgb(175, 210, 190) else Color.LTGRAY)
    }

    private fun showSourceReviewDialog(
        alternative: AppAlternative,
        source: AppAlternativeSource,
        openAfterReview: Boolean
    ) {
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(8), dp(20), dp(8))
        }
        val reviewScroll = ScrollView(this).apply {
            isFillViewport = true
            isVerticalScrollBarEnabled = true
            addView(content)
        }
        content.addView(TextView(this).apply {
            text = "${alternative.name} replaces ${alternative.replaces} (${alternative.category})."
            textSize = 14f
            setPadding(0, 0, 0, dp(10))
        }, matchWidth())
        content.addView(TextView(this).apply {
            text = "Selected source: ${source.label}\nDestination host: ${Uri.parse(source.url).host ?: "unavailable"}\nURL: ${source.url}"
            textSize = 12f
            setTextIsSelectable(true)
            setPadding(0, 0, 0, dp(10))
        }, matchWidth())
        content.addView(TextView(this).apply {
            text = "Trade-offs\n${alternative.tradeoffs}\n\nEvidence\n${alternative.evidenceUrl}"
            textSize = 12f
            setPadding(0, 0, 0, dp(12))
        }, matchWidth())
        content.addView(Button(this).apply {
            text = "Open evidence page"
            setOnClickListener {
                openTrustedUrl(alternative.evidenceUrl, "Evidence page opened; return to finish the source review.")
            }
        }, matchWidth())
        val acknowledgement = CheckBox(this).apply {
            text = "I reviewed this alternative and the exact source destination."
            setPadding(0, dp(6), 0, dp(6))
        }
        content.addView(acknowledgement, matchWidth())

        val dialog = AlertDialog.Builder(this)
            .setTitle("Review source before leaving PrivaCage")
            .setView(reviewScroll)
            .setNegativeButton("Cancel", null)
            .setPositiveButton(if (openAfterReview) "Review and open source" else "Mark source reviewed", null)
            .create()
        dialog.setOnShowListener {
            val confirm = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
            confirm.isEnabled = false
            acknowledgement.setOnCheckedChangeListener { _, checked -> confirm.isEnabled = checked }
            confirm.setOnClickListener {
                val previousFingerprint = sourceReviewLedger.reviewedFingerprint(alternative.id)
                sourceReviewLedger.markReviewed(alternative, source)
                if (!persistSourceReviewLedger()) {
                    sourceReviewLedger.restoreReviewedFingerprint(alternative.id, previousFingerprint)
                    dialog.dismiss()
                    statusView.text = "Source review could not be saved. The external source was not opened; check available device storage and try again."
                    renderAlternatives()
                    return@setOnClickListener
                }
                dialog.dismiss()
                renderAlternatives()
                updateQueueStatus()
                statusView.text = "Reviewed ${source.label} for ${alternative.name}. Source links do not verify downloads or installation."
                if (openAfterReview) {
                    openTrustedUrl(
                        source.url,
                        "Opened " + source.label + " for " + alternative.name +
                            ". Return here after installing; Android and the selected source retain control of download and install confirmation."
                    )
                }
            }
        }
        dialog.show()
    }

    private fun showDirectoryOnboardingIfNeeded() {
        val seenVersion = try {
            preferences.getInt(KEY_ONBOARDING_VERSION, 0)
        } catch (_: ClassCastException) {
            0
        }
        if (seenVersion >= ONBOARDING_VERSION) return
        AlertDialog.Builder(this)
            .setTitle("Before choosing an alternative")
            .setMessage(
                "These entries are reviewed suggestions, not privacy or security certifications. Read each app's trade-offs and evidence, check the exact publisher and destination, and make sure important data and account recovery are backed up before switching. PrivaCage opens a source link only; the source and Android control downloads, signatures, and installation. Installed status may be unknown when Android does not expose a package."
            )
            .setNegativeButton("Not now", null)
            .setPositiveButton("Continue") { _, _ ->
                if (!preferences.edit().putInt(KEY_ONBOARDING_VERSION, ONBOARDING_VERSION).commit()) {
                    statusView.text = "The onboarding acknowledgement could not be saved; this guidance will be shown again next time."
                }
            }
            .show()
    }

    private fun restoreSourceReviewLedger(): AppAlternativeReviewLedger {
        val saved = preferences.getString(KEY_SOURCE_REVIEWS, null) ?: return AppAlternativeReviewLedger.empty()
        return try {
            AppAlternativeReviewLedger.parse(saved)
        } catch (exception: Exception) {
            stateWarning = listOfNotNull(
                stateWarning,
                "Saved source-review state was invalid; every selected source must be reviewed again."
            ).joinToString("\n")
            AppAlternativeReviewLedger.empty()
        }
    }

    private fun persistSourceReviewLedger(): Boolean =
        preferences.edit().putString(KEY_SOURCE_REVIEWS, sourceReviewLedger.toJson()).commit()

    private fun openTrustedUrl(url: String, statusMessage: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
            statusView.text = statusMessage
        } catch (exception: ActivityNotFoundException) {
            statusView.text = "No installed app can open this HTTPS link. URL was not downloaded: " + url
            Toast.makeText(this, "No browser or store is available to open this link.", Toast.LENGTH_LONG).show()
        } catch (exception: SecurityException) {
            statusView.text = "Android refused to open the selected source: " +
                (exception.message ?: "permission denied")
        }
    }

    private fun updateQueueStatus() {
        if (!::statusView.isInitialized) return
        val selected = catalog.filter { it.id in selectedIds }
        val completed = selected.count {
            it.id in completedIds || installationStatus(it) == InstallationStatus.INSTALLED
        }
        val unknown = selected.count {
            it.id !in completedIds && installationStatus(it) == InstallationStatus.UNKNOWN
        }
        val queued = selected.size
        val reviewed = selected.count { sourceReviewLedger.isReviewed(it, selectedSource(it)) }
        statusView.text = "Selected: " + queued +
            "  /  installed or manually completed: " + completed +
            "  /  status unknown: " + unknown +
            "  /  selected sources reviewed: " + reviewed +
            "\nReturning from a store refreshes package visibility. Unknown never means uninstalled; manual completion is a reminder only. PrivaCage does not download arbitrary APKs or bypass Android install confirmation."
    }

    override fun onResume() {
        super.onResume()
        if (::catalogContainer.isInitialized) {
            renderAlternatives()
            updateQueueStatus()
        }
    }

    private fun installationStatus(alternative: AppAlternative): InstallationStatus {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getPackageInfo(
                    alternative.packageName,
                    PackageManager.PackageInfoFlags.of(0L)
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.getPackageInfo(alternative.packageName, 0)
            }
            InstallationStatus.INSTALLED
        } catch (_: PackageManager.NameNotFoundException) {
            InstallationStatus.NOT_INSTALLED
        } catch (_: SecurityException) {
            InstallationStatus.UNKNOWN
        } catch (_: RuntimeException) {
            InstallationStatus.UNKNOWN
        }
    }

    private enum class InstallationStatus {
        INSTALLED,
        NOT_INSTALLED,
        UNKNOWN
    }

    private fun restoreSelectionState() {
        try {
            val selectedJson = JSONArray(preferences.getString(KEY_SELECTED, "[]") ?: "[]")
            for (index in 0 until selectedJson.length()) {
                selectedJson.optString(index).takeIf { it.matches(ID_PATTERN) }?.let(selectedIds::add)
            }
            val completedJson = JSONArray(preferences.getString(KEY_COMPLETED, "[]") ?: "[]")
            for (index in 0 until completedJson.length()) {
                completedJson.optString(index).takeIf { it.matches(ID_PATTERN) }?.let(completedIds::add)
            }
            val sourcesJson = JSONObject(preferences.getString(KEY_SOURCES, "{}") ?: "{}")
            val iterator = sourcesJson.keys()
            while (iterator.hasNext()) {
                val key = iterator.next()
                val value = sourcesJson.optString(key)
                if (key.matches(ID_PATTERN) && value in setOf("play", "fdroid", "official", "github", "gitlab")) {
                    sourceSelections[key] = value
                }
            }
        } catch (exception: JSONException) {
            stateWarning = "Saved alternative queue was malformed and has been discarded: " +
                (exception.message ?: "invalid local preference data")
            selectedIds.clear()
            completedIds.clear()
            sourceSelections.clear()
            preferences.edit().remove(KEY_SELECTED).remove(KEY_COMPLETED).remove(KEY_SOURCES).apply()
        }
    }

    private fun saveSelectionState() {
        val selectedJson = JSONArray()
        selectedIds.sorted().forEach(selectedJson::put)
        val completedJson = JSONArray()
        completedIds.sorted().forEach(completedJson::put)
        val sourcesJson = JSONObject()
        sourceSelections.toSortedMap().forEach { (key, value) -> sourcesJson.put(key, value) }
        preferences.edit()
            .putString(KEY_SELECTED, selectedJson.toString())
            .putString(KEY_COMPLETED, completedJson.toString())
            .putString(KEY_SOURCES, sourcesJson.toString())
            .apply()
    }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    private fun matchWidth() = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT
    )

    companion object {
        private const val PREFERENCES_NAME = "privacage_alternative_install_queue"
        private const val KEY_SELECTED = "selected_alternative_ids"
        private const val KEY_COMPLETED = "completed_alternative_ids"
        private const val KEY_SOURCES = "alternative_source_selections"
        private const val KEY_SOURCE_REVIEWS = "alternative_source_reviews_v1"
        private const val KEY_ONBOARDING_VERSION = "alternative_directory_onboarding_version"
        private const val ONBOARDING_VERSION = 1
        private val ID_PATTERN = Regex("^[a-z0-9]+(?:-[a-z0-9]+)*$")
    }
}
