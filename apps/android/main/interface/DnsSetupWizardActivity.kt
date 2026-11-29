package org.privacage.android

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.ScrollView
import android.widget.TextView
import org.privacage.dns.DnsPolicyEngine
import java.io.IOException

/** Guided setup for the capabilities the stock Android DNS path actually supports. */
class DnsSetupWizardActivity : Activity() {
    private lateinit var modeGroup: RadioGroup
    private lateinit var recommendedModeButton: RadioButton
    private lateinit var advancedModeButton: RadioButton
    private lateinit var ruleContainer: LinearLayout
    private lateinit var resolverInput: EditText
    private lateinit var dnsOverTlsInput: CheckBox
    private lateinit var resolverHostnameInput: EditText
    private lateinit var manualRulesInput: EditText
    private lateinit var previewText: TextView
    private lateinit var statusText: TextView
    private lateinit var saveButton: Button

    private var catalog: List<TrackerSignature>? = null
    private var mode = DnsSetupMode.RECOMMENDED
    private val selectedDomains = linkedSetOf<String>()
    private var loadComplete = false
    private var saveInProgress = false
    private var suppressModeChange = false
    private var restoredState: Bundle? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        restoredState = savedInstanceState
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(22), dp(24), dp(22), dp(36))
        }
        root.addView(heading("GUIDED DNS SETUP"))
        root.addView(body(
            "Choose a conservative starting set or select active catalogue domains yourself. " +
                "This configures hostname rules for PrivaCage's DNS-only path; it does not control " +
                "other apps' permissions, sensors, clipboard, or arbitrary network traffic."
        ))
        statusText = body("Loading the tracker catalogue and encrypted DNS configuration…")
        statusText.accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        root.addView(statusText, matchWidth())

        root.addView(heading("1 · RULE PROFILE"))
        modeGroup = RadioGroup(this).apply { orientation = LinearLayout.VERTICAL }
        recommendedModeButton = RadioButton(this).apply {
            id = View.generateViewId()
            text = "Recommended · active, high-confidence domain indicators"
            minHeight = dp(48)
        }
        advancedModeButton = RadioButton(this).apply {
            id = View.generateViewId()
            text = "Advanced · choose each active domain indicator"
            minHeight = dp(48)
        }
        modeGroup.addView(recommendedModeButton, matchWidth())
        modeGroup.addView(advancedModeButton, matchWidth())
        modeGroup.setOnCheckedChangeListener { _, checkedId ->
            if (!suppressModeChange && loadComplete) {
                mode = if (checkedId == advancedModeButton.id) DnsSetupMode.ADVANCED else DnsSetupMode.RECOMMENDED
                renderRules()
                updatePreview()
            }
        }
        root.addView(modeGroup, matchWidth())
        root.addView(body(
            "Only active domain indicators can be selected. Review-only and retired entries are excluded. " +
                "SDK class patterns are useful to static APK inspection, not DNS blocking."
        ))
        ruleContainer = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(ruleContainer, matchWidth())

        root.addView(heading("2 · UPSTREAM RESOLVER"))
        root.addView(body(
            "Choose the numeric IPv4 resolver you trust. PrivaCage does not choose a DNS provider for you. " +
                "The selected resolver can still observe DNS names."
        ))
        resolverInput = EditText(this).apply {
            hint = "Numeric IPv4 address"
            inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_FLAG_DECIMAL
            setSingleLine(true)
            minHeight = dp(48)
        }
        root.addView(resolverInput, matchWidth())
        dnsOverTlsInput = CheckBox(this).apply {
            text = "Use DNS-over-TLS for PrivaCage's upstream connection"
            minHeight = dp(48)
        }
        root.addView(dnsOverTlsInput, matchWidth())
        resolverHostnameInput = EditText(this).apply {
            hint = "TLS certificate hostname (required when enabled)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            setSingleLine(true)
            minHeight = dp(48)
        }
        root.addView(resolverHostnameInput, matchWidth())
        root.addView(body(
            "DNS-over-TLS encrypts only the connection from PrivaCage to this resolver. It does not prevent " +
                "app-owned DoH/DoQ, arbitrary DoT, direct-IP connections, or other traffic from bypassing the DNS rules."
        ))

        root.addView(heading("3 · ADDITIONAL MANUAL RULES"))
        root.addView(body(
            "Optional hostnames you entered previously are preserved here and can be edited. These rules are " +
                "separate from the evidence-backed catalogue selection."
        ))
        manualRulesInput = EditText(this).apply {
            hint = "one hostname per line"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            gravity = android.view.Gravity.TOP
            minLines = 3
            maxLines = 8
        }
        root.addView(manualRulesInput, matchWidth())

        root.addView(heading("4 · EXACT RULE PREVIEW"))
        root.addView(body(
            "Review the complete unique hostname list below. A hostname match does not identify an app or prove " +
                "that personal data was sent. Blocking may affect sign-in, analytics, ads, deep links, crash reports, " +
                "or other app features."
        ))
        previewText = body("The exact rule preview will appear after the local configuration is loaded.")
        root.addView(previewText, matchWidth())
        root.addView(Button(this).apply {
            text = "Refresh exact rule preview"
            setOnClickListener { updatePreview() }
        }, matchWidth())
        saveButton = Button(this).apply {
            text = "Review and save encrypted DNS setup"
            isEnabled = false
            setOnClickListener { confirmSave() }
        }
        root.addView(saveButton, matchWidth())
        root.addView(Button(this).apply {
            text = "Cancel"
            setOnClickListener { finish() }
        }, matchWidth())

        val scroll = ScrollView(this).apply {
            isFillViewport = true
            isVerticalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_NEVER
        }
        PrivaCageDesign.apply(this, root, scroll, statusText)
        scroll.addView(root)
        setContentView(scroll)
        setInputsEnabled(false)
        loadLocalState()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        if (::resolverInput.isInitialized) {
            outState.putString(STATE_RESOLVER, resolverInput.text.toString())
            outState.putBoolean(STATE_DOT_ENABLED, dnsOverTlsInput.isChecked)
            outState.putString(STATE_DOT_HOSTNAME, resolverHostnameInput.text.toString())
            outState.putString(STATE_MANUAL_RULES, manualRulesInput.text.toString())
            outState.putString(STATE_MODE, mode.name)
            outState.putStringArrayList(STATE_SELECTED_DOMAINS, ArrayList(selectedDomains))
        }
        super.onSaveInstanceState(outState)
    }

    private fun loadLocalState() {
        Thread({
            var loadedCatalog: List<TrackerSignature>? = null
            var loadedConfiguration: LocalDnsConfiguration? = null
            var failure: String? = null
            try {
                loadedCatalog = TrackerSignatureCatalog.load(this@DnsSetupWizardActivity)
                loadedConfiguration = LocalDnsConfigurationStore.read(this@DnsSetupWizardActivity)
            } catch (exception: Exception) {
                failure = exception.message ?: exception.javaClass.simpleName
            }
            val resultCatalog = loadedCatalog
            val resultConfiguration = loadedConfiguration
            val resultFailure = failure
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                if (resultFailure != null || resultCatalog == null) {
                    statusText.text =
                        "Guided setup is unavailable: ${resultFailure ?: "The tracker catalogue is unavailable."} " +
                            "Existing encrypted settings were not changed. Use the main DNS editor only if you can independently review the rules."
                    previewText.text = "No preview or save is available because the required local inputs could not be validated."
                    setInputsEnabled(false)
                    saveButton.isEnabled = false
                    return@runOnUiThread
                }

                catalog = resultCatalog
                val eligibleDomains = DnsSetupPlanner.eligibleDomainRules(resultCatalog)
                    .mapTo(linkedSetOf()) { it.domain }
                val state = restoredState
                if (state != null) {
                    selectedDomains += state.getStringArrayList(STATE_SELECTED_DOMAINS).orEmpty()
                    resolverInput.setText(state.getString(STATE_RESOLVER).orEmpty())
                    dnsOverTlsInput.isChecked = state.getBoolean(
                        STATE_DOT_ENABLED,
                        resultConfiguration?.dnsOverTlsEnabled ?: false
                    )
                    resolverHostnameInput.setText(
                        state.getString(STATE_DOT_HOSTNAME)
                            ?: resultConfiguration?.dnsOverTlsHostname.orEmpty()
                    )
                    manualRulesInput.setText(
                        state.getString(STATE_MANUAL_RULES)
                            ?: resultConfiguration?.blockedDomains.orEmpty()
                                .filterNot { it in eligibleDomains }.sorted().joinToString("\n")
                    )
                    mode = runCatching {
                        DnsSetupMode.valueOf(state.getString(STATE_MODE).orEmpty())
                    }.getOrDefault(DnsSetupMode.ADVANCED)
                } else {
                    resolverInput.setText(resultConfiguration?.resolverIpv4.orEmpty())
                    dnsOverTlsInput.isChecked = resultConfiguration?.dnsOverTlsEnabled ?: false
                    resolverHostnameInput.setText(resultConfiguration?.dnsOverTlsHostname.orEmpty())
                    manualRulesInput.setText(
                        resultConfiguration?.blockedDomains.orEmpty()
                            .filterNot { it in eligibleDomains }.sorted().joinToString("\n")
                    )
                    if (resultConfiguration == null) {
                        selectedDomains += DnsSetupPlanner.recommended(resultCatalog).blockedDomains
                        mode = DnsSetupMode.RECOMMENDED
                    } else {
                        selectedDomains += resultConfiguration.blockedDomains.intersect(eligibleDomains)
                        mode = DnsSetupMode.ADVANCED
                    }
                }

                selectedDomains.retainAll(eligibleDomains)
                loadComplete = true
                setInputsEnabled(true)
                suppressModeChange = true
                modeGroup.check(
                    if (mode == DnsSetupMode.ADVANCED) advancedModeButton.id else recommendedModeButton.id
                )
                suppressModeChange = false
                renderRules()
                updatePreview()
                statusText.text =
                    "Loaded ${resultCatalog.size} catalogue records and the current encrypted DNS configuration. " +
                        "No settings have been changed."
            }
        }, "PrivaCage-DNS-setup-load").start()
    }

    private fun setInputsEnabled(enabled: Boolean) {
        recommendedModeButton.isEnabled = enabled
        advancedModeButton.isEnabled = enabled
        resolverInput.isEnabled = enabled
        dnsOverTlsInput.isEnabled = enabled
        resolverHostnameInput.isEnabled = enabled
        manualRulesInput.isEnabled = enabled
    }

    private fun renderRules() {
        val records = catalog ?: return
        ruleContainer.removeAllViews()
        if (mode == DnsSetupMode.RECOMMENDED) {
            val plan = DnsSetupPlanner.recommended(records)
            ruleContainer.addView(body(
                "Recommended selection: active, high-confidence domain indicators only. " +
                    "This is a user-reviewed starting point, not a claim that every rule is harmless."
            ), matchWidth())
            if (plan.rules.isEmpty()) {
                ruleContainer.addView(body("No eligible high-confidence domain indicators are bundled."), matchWidth())
            }
            plan.rules.forEach(::addRuleDetails)
            return
        }

        val rules = DnsSetupPlanner.eligibleDomainRules(records)
        if (rules.isEmpty()) {
            ruleContainer.addView(body("No active domain indicators are available for advanced selection."), matchWidth())
            return
        }
        rules.groupBy { it.categories.firstOrNull() ?: "other" }.toSortedMap().forEach { (category, groupedRules) ->
            ruleContainer.addView(heading(category.replace('_', ' ').uppercase()), matchWidth())
            groupedRules.forEach { rule ->
                val checkbox = CheckBox(this).apply {
                    text = rule.domain
                    isChecked = rule.domain in selectedDomains
                    minHeight = dp(48)
                    setOnCheckedChangeListener { _, checked ->
                        if (checked) selectedDomains += rule.domain else selectedDomains -= rule.domain
                        updatePreview()
                    }
                }
                ruleContainer.addView(checkbox, matchWidth())
                addRuleDetails(rule)
            }
        }
    }

    private fun addRuleDetails(rule: DnsSetupDomainRule) {
        val names = rule.indicators.joinToString { it.name }
        val confidence = rule.indicators.map { it.confidence }.distinct().sorted().joinToString(", ")
        val evidence = rule.indicators.flatMap { it.evidence }.distinctBy { it.url }
            .joinToString("\n") { it.url }
        ruleContainer.addView(body(
            "Category: ${rule.categories.joinToString(", ")}\n" +
                "Indicator: $names\nConfidence: $confidence\nEvidence:\n$evidence"
        ), matchWidth())
    }

    private fun selectedPlan(): DnsSetupPlan {
        val records = catalog ?: throw IOException("The tracker catalogue is unavailable.")
        return when (mode) {
            DnsSetupMode.RECOMMENDED -> DnsSetupPlanner.recommended(records)
            DnsSetupMode.ADVANCED -> DnsSetupPlanner.advanced(records, selectedDomains)
        }
    }

    private fun manualRules(): Set<String> = manualRulesInput.text.toString()
        .lineSequence()
        .map(String::trim)
        .filter(String::isNotEmpty)
        .toCollection(linkedSetOf())

    private fun buildConfiguration(): LocalDnsConfiguration {
        val plan = selectedPlan()
        val domains = DnsSetupPlanner.normalizeRules(plan.blockedDomains + manualRules())
        val configuration = LocalDnsConfiguration(
            resolverIpv4 = resolverInput.text.toString().trim(),
            blockedDomains = domains,
            dnsOverTlsEnabled = dnsOverTlsInput.isChecked,
            dnsOverTlsHostname = resolverHostnameInput.text.toString().trim()
        )
        LocalDnsConfigurationStore.encode(configuration)
        return configuration
    }

    private fun updatePreview() {
        if (!::previewText.isInitialized || !loadComplete || saveInProgress) return
        val plan = try {
            selectedPlan()
        } catch (exception: Exception) {
            previewText.text = "The selected tracker rules are invalid: ${exception.message ?: exception.javaClass.simpleName}"
            saveButton.isEnabled = false
            return
        }
        val manual = manualRules()
        val domains = try {
            DnsSetupPlanner.normalizeRules(plan.blockedDomains + manual)
        } catch (exception: Exception) {
            previewText.text = "A manual hostname is invalid: ${exception.message ?: exception.javaClass.simpleName}"
            saveButton.isEnabled = false
            return
        }
        val manualOnly = DnsSetupPlanner.normalizeRules(manual) - plan.blockedDomains
        val validationError = try {
            if (domains.isEmpty()) throw IllegalArgumentException("Select at least one rule or enter a manual hostname.")
            LocalDnsConfigurationStore.encode(
                LocalDnsConfiguration(
                    resolverIpv4 = resolverInput.text.toString().trim(),
                    blockedDomains = domains,
                    dnsOverTlsEnabled = dnsOverTlsInput.isChecked,
                    dnsOverTlsHostname = resolverHostnameInput.text.toString().trim()
                )
            )
            null
        } catch (exception: Exception) {
            exception.message ?: exception.javaClass.simpleName
        }

        val activeSession = isCurrentVpnSessionActive()
        previewText.text = buildString {
            appendLine("PROFILE: ${mode.name}")
            appendLine("TRACKER INDICATORS: ${plan.rules.size}")
            appendLine("MANUAL HOSTNAMES: ${manualOnly.size}")
            appendLine("TOTAL UNIQUE RULES: ${domains.size}")
            appendLine("UPSTREAM RESOLVER: ${resolverInput.text.toString().trim().ifBlank { "not configured" }}")
            appendLine("TLS CERTIFICATE HOSTNAME: " + resolverHostnameInput.text.toString().trim().ifBlank { "not configured" })
            appendLine(
                "UPSTREAM TRANSPORT: " +
                    if (dnsOverTlsInput.isChecked) "DNS-over-TLS (certificate hostname required)"
                    else "plain DNS"
            )
            appendLine()
            appendLine("EXACT HOSTNAME RULES")
            domains.sorted().forEach(::appendLine)
            appendLine()
            if (validationError == null) appendLine("VALIDATION: ready to save")
            else appendLine("VALIDATION: cannot save — $validationError")
            if (activeSession) {
                appendLine("CURRENT SESSION: changes apply only after the DNS service is stopped and started again.")
            } else {
                appendLine("SERVICE: saving does not start DNS filtering; VPN consent and an explicit start remain separate.")
            }
            appendLine()
            append("SCOPE: supported UDP DNS to PrivaCage's virtual endpoints only. ")
            append(DnsVpnDisclosure.COMPACT_SCOPE)
        }
        saveButton.isEnabled = validationError == null && !saveInProgress
    }

    private fun isCurrentVpnSessionActive(): Boolean {
        val prefs = getSharedPreferences(PrivacyDnsVpnService.PREFERENCES_NAME, MODE_PRIVATE)
        return VpnSessionStatus.resolve(
            state = prefs.getString(VpnSessionStatus.KEY_STATE, null),
            message = prefs.getString(VpnSessionStatus.KEY_MESSAGE, null),
            processId = prefs.getString(VpnSessionStatus.KEY_PROCESS_ID, null),
            currentProcessId = PrivacyDnsVpnService.PROCESS_SESSION_ID
        ).state == VpnSessionStatus.STATE_ACTIVE
    }

    private fun confirmSave() {
        if (!loadComplete || saveInProgress) return
        updatePreview()
        val configuration = try {
            buildConfiguration()
        } catch (exception: Exception) {
            statusText.text = "The setup is not valid and was not saved: ${exception.message ?: exception.javaClass.simpleName}"
            updatePreview()
            return
        }
        AlertDialog.Builder(this)
            .setTitle("Save this DNS setup?")
            .setMessage(
                "Save ${configuration.blockedDomains.size} hostname rule(s) and the selected upstream resolver " +
                    "to the encrypted local configuration? The VPN will not be started and no Android permission " +
                    "or device setting will be changed. Review the complete rule list on this screen before continuing."
            )
            .setNegativeButton("Go back", null)
            .setPositiveButton("Save encrypted setup") { _, _ -> saveConfiguration(configuration) }
            .show()
    }

    private fun saveConfiguration(configuration: LocalDnsConfiguration) {
        saveInProgress = true
        saveButton.isEnabled = false
        statusText.text = "Saving and validating the encrypted DNS configuration…"
        Thread({
            var failure: Exception? = null
            try {
                LocalDnsConfigurationStore.save(this@DnsSetupWizardActivity, configuration)
            } catch (exception: Exception) {
                failure = exception
            }
            val saveFailure = failure
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                saveInProgress = false
                if (saveFailure != null) {
                    statusText.text =
                        "The encrypted DNS configuration was not saved: " +
                            (saveFailure.message ?: saveFailure.javaClass.simpleName) +
                            ". Reopen the DNS editor and verify the stored configuration before relying on it."
                    updatePreview()
                } else {
                    statusText.text = "Encrypted DNS setup saved. Filtering has not been started."
                    setResult(Activity.RESULT_OK, Intent().putExtra(EXTRA_SAVED_RULE_COUNT, configuration.blockedDomains.size))
                    finish()
                }
            }
        }, "PrivaCage-DNS-setup-save").start()
    }

    private fun heading(value: String) = TextView(this).apply {
        text = value
        textSize = 15f
        setPadding(0, dp(18), 0, dp(5))
    }

    private fun body(value: String) = TextView(this).apply {
        text = value
        textSize = 13f
        setPadding(0, dp(6), 0, dp(8))
        setTextIsSelectable(true)
    }

    private fun matchWidth() = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT
    )

    private fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()

    companion object {
        const val EXTRA_SAVED_RULE_COUNT = "saved_dns_rule_count"
        private const val STATE_RESOLVER = "dns_setup_resolver"
        private const val STATE_DOT_ENABLED = "dns_setup_dot_enabled"
        private const val STATE_DOT_HOSTNAME = "dns_setup_dot_hostname"
        private const val STATE_MANUAL_RULES = "dns_setup_manual_rules"
        private const val STATE_MODE = "dns_setup_mode"
        private const val STATE_SELECTED_DOMAINS = "dns_setup_selected_domains"
    }
}
