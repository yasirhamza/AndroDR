// app/src/main/java/com/androdr/sigma/SigmaRuleEngine.kt
package com.androdr.sigma

import android.content.Context
import android.util.Log
import androidx.annotation.VisibleForTesting
import com.androdr.data.model.AccessibilityTelemetry
import com.androdr.data.model.AppOpsTelemetry
import com.androdr.data.model.AppTelemetry
import com.androdr.data.model.BatteryDailyEvent
import com.androdr.data.model.DatabasePathObservation
import com.androdr.data.model.DeviceTelemetry
import com.androdr.data.model.DnsEvent
import com.androdr.data.model.FileArtifactTelemetry
import com.androdr.data.model.ImportedDnsEvent
import com.androdr.data.model.NetworkTelemetry
import com.androdr.data.model.PackageInstallHistoryEntry
import com.androdr.data.model.PlatformCompatChange
import com.androdr.data.model.ProcessTelemetry
import com.androdr.data.model.ReceiverTelemetry
import com.androdr.data.model.SecurityLogEvent
import com.androdr.data.model.TombstoneEvent
import com.androdr.data.model.WakelockAcquisition
import com.androdr.R
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
@Suppress("TooManyFunctions") // Each evaluate* method maps a telemetry type to the rule evaluator
class SigmaRuleEngine @Inject constructor(
    @ApplicationContext private val context: Context
) {
    private val ruleLock = Any()
    @Volatile private var rules: List<SigmaRule> = emptyList()
    @Volatile private var bundledRules: List<SigmaRule> = emptyList()
    @Volatile private var iocLookups: Map<String, (Any) -> Boolean> = emptyMap()
    @Volatile private var evidenceProviders: Map<String, EvidenceProvider> = emptyMap()
    @Volatile private var remoteRulesLoaded = false
    private var defaultRemote = SigmaRuleFeed.RuleSet(emptyList(), emptyList())
    private var rejectedRemote: List<SigmaRuleFeed.RejectedRuleFile> = emptyList()
    @Volatile private var correlationRules: List<CorrelationRule> = emptyList()

    fun getCorrelationRules(): List<CorrelationRule> = correlationRules

    /**
     * Validate that every referenced rule ID in [parsedRules] corresponds to a
     * detection rule that has already been loaded, then store the correlation rules.
     * Must be called after detection rules are loaded (bundled and/or remote).
     */
    fun loadCorrelationRules(parsedRules: List<CorrelationRule>) {
        synchronized(ruleLock) {
            val knownIds = rules.map { it.id }.toSet()
            parsedRules.forEach { rule ->
                rule.referencedRuleIds.forEach { ref ->
                    if (ref !in knownIds) {
                        throw CorrelationParseException.UnresolvedRule(rule.id, ref)
                    }
                }
            }
            correlationRules = parsedRules
            Log.i(TAG, "Loaded ${correlationRules.size} correlation rules")
        }
    }

    // Explicit manifest is inherently long but R8-safe;
    // catch-all prevents one bad rule from blocking all others
    @Suppress("LongMethod", "TooGenericExceptionCaught")
    fun loadBundledRules() {
        synchronized(ruleLock) {
            if (bundledRules.isNotEmpty()) return
            val loaded = mutableListOf<SigmaRule>()
            val parsedCorrelations = mutableListOf<CorrelationRule>()
            for (resId in BUNDLED_RULE_IDS) {
                try {
                    val yaml = context.resources.openRawResource(resId)
                        .bufferedReader().use { it.readText() }
                    val detRule = SigmaRuleParser.parse(yaml)
                    if (detRule != null) {
                        loaded.add(detRule)
                    } else if (yaml.contains("correlation:")) {
                        try {
                            parsedCorrelations.add(SigmaRuleParser.parseCorrelation(yaml))
                        } catch (e: Exception) {
                            Log.w(TAG, "Failed to parse correlation rule: ${e.message}")
                        }
                    }
                } catch (e: Exception) {
                    Log.w(TAG, "Failed to load rule resource: ${e.message}")
                }
            }
            bundledRules = loaded
            rules = loaded
            Log.i(TAG, "Loaded ${rules.size} bundled SIGMA rules")
            if (parsedCorrelations.isNotEmpty()) {
                try {
                    val knownIds = rules.map { it.id }.toSet()
                    parsedCorrelations.forEach { rule ->
                        rule.referencedRuleIds.forEach { ref ->
                            if (ref !in knownIds) {
                                throw CorrelationParseException.UnresolvedRule(rule.id, ref)
                            }
                        }
                    }
                    correlationRules = parsedCorrelations
                    Log.i(TAG, "Loaded ${correlationRules.size} correlation rules")
                } catch (e: Exception) {
                    Log.w(TAG, "Failed to register correlation rules: ${e.message}")
                }
            }
        }
    }

    /**
     * For each atom, the set of atom rule IDs whose selection.category matches the atom's
     * category. Atom rules are detection rules with level == "informational" that have a single
     * `selection` with a `category` equals matcher. Used by [SigmaCorrelationEngine] to bind
     * correlation atoms (timeline rows and stored facts, spec §6) to the atom rule IDs referenced
     * by correlation rules. Atoms bound to no rule are left out of the map.
     *
     * Atom rules whose id is in [unevaluableRules] (unresolvable `ioc_lookup`,
     * judged against this engine's own [iocLookups] — the same source
     * [evaluate]-family methods use) are excluded: fail-closed applies to the
     * binding path too, so a rule this binary cannot faithfully evaluate must
     * not silently bind atoms into correlations either.
     *
     * [expired] is the correlation budget's total deadline (spec §5.2), checked every
     * [BINDING_CHECK_EVERY] atoms; once it passes the map built so far is returned and the caller
     * records every rule as not started.
     */
    fun computeAtomBindings(
        atoms: List<TimelineAtom>,
        expired: () -> Boolean = { false },
    ): Map<AtomRef, Set<String>> {
        val atomCategoryByRuleId = atomCategories()
        if (atomCategoryByRuleId.isEmpty() || atoms.isEmpty()) return emptyMap()
        val rulesByCategory = atomCategoryByRuleId.entries.groupBy({ it.value }, { it.key })
            .mapValues { it.value.toSet() }
        val out = HashMap<AtomRef, Set<String>>()
        for ((i, atom) in atoms.withIndex()) {
            if (i % BINDING_CHECK_EVERY == 0 && expired()) break
            rulesByCategory[atom.category]?.let { out[atom.ref] = it }
        }
        return out
    }

    private fun extractAtomCategory(rule: SigmaRule): String? {
        // Atom rules use a single `selection` with a `category` equals matcher.
        val selection = rule.detection.selections["selection"] ?: return null
        val matcher = selection.fieldMatchers.firstOrNull { it.fieldName == ATOM_BINDING_FIELD }
            ?: return null
        return matcher.values.firstOrNull()?.toString()
    }

    /**
     * Installs [remoteRules] as the default-repo set (no custom rules), and the files that same
     * fetch could not read (#288). Production installs a whole fetch with the [SigmaRuleFeed.RemoteRules] overload.
     *
     * Stored together, under one lock, because they describe one rule set. Kept on
     * the feed instead, a later fetch that loads nothing (offline, feed down) would
     * clear the rejections while the engine kept the rule set they described --
     * the rule would stay missing, stop being reported, and History would call it
     * resolved. Callers install only a non-empty fetch, so both halves change
     * together or not at all.
     */
    fun setRemoteRules(
        remoteRules: List<SigmaRule>,
        rejected: List<SigmaRuleFeed.RejectedRuleFile> = emptyList(),
    ) = synchronized(ruleLock) {
        install(SigmaRuleFeed.RuleSet(remoteRules, rejected), SigmaRuleFeed.RuleSet(emptyList(), emptyList()))
    }

    /**
     * Installs one [SigmaRuleFeed.fetch] (#238). The default-repo set is replaced only when the
     * fetch verified some ([SigmaRuleFeed.RemoteRules.default] non-null); otherwise the last
     * verified default set, and its rejections, stay. The custom-URL set is replaced each time.
     * A fetch with neither changes nothing. Custom rules never replace a bundled or default-repo
     * rule id: such a rule is dropped and logged.
     */
    fun setRemoteRules(fetched: SigmaRuleFeed.RemoteRules) = synchronized(ruleLock) {
        if (fetched.default == null && fetched.custom.rules.isEmpty()) return@synchronized
        install(fetched.default ?: defaultRemote, fetched.custom)
    }

    private fun install(default: SigmaRuleFeed.RuleSet, custom: SigmaRuleFeed.RuleSet) {
        defaultRemote = default
        rejectedRemote = default.rejected + custom.rejected
        val defaultById = default.rules.associateBy { it.id }
        val merged = bundledRules.map { defaultById[it.id] ?: it }.toMutableList()
        val ids = merged.mapTo(HashSet()) { it.id }
        for (rule in default.rules) {
            if (ids.add(rule.id)) merged.add(rule)
        }
        for (rule in custom.rules) {
            if (ids.add(rule.id)) {
                merged.add(rule)
            } else {
                Log.w(TAG, "Custom rule ${rule.id} dropped: it would replace a bundled or default-repo rule")
            }
        }
        rules = merged
        remoteRulesLoaded = default.rules.isNotEmpty() || custom.rules.isNotEmpty()
        Log.i(
            TAG,
            "Total rules after merge: ${rules.size} (${defaultById.size} default-repo, ${custom.rules.size} custom)",
        )
    }

    fun hasRemoteRules(): Boolean = remoteRulesLoaded

    /** Remote rule files the installed fetch verified but could not read. */
    fun rejectedRemoteRules(): List<SigmaRuleFeed.RejectedRuleFile> = synchronized(ruleLock) { rejectedRemote }

    // Signature is (fieldValue) -> Boolean. If a future lookup needs the full telemetry
    // record for cross-field correlation, widen to (Any, Map<String, Any?>) -> Boolean.
    fun setIocLookups(lookups: Map<String, (Any) -> Boolean>) {
        iocLookups = lookups
    }

    fun setEvidenceProviders(providers: Map<String, EvidenceProvider>) {
        evidenceProviders = providers
    }

    /**
     * Returns ALL rules, including rules with `enabled: false`.
     *
     * Prefer [getEnabledRules] when iterating for evaluation. This method
     * is intended for diagnostics, UI displays that show "X of Y rules
     * active", and any code path that must account for disabled rules.
     *
     * Callers that iterate this list to produce findings or correlation
     * bindings must filter by `enabled` themselves or use [getEnabledRules].
     */
    fun getRules(): List<SigmaRule> = rules

    /**
     * Returns all rules with `enabled: true`. Use this for evaluation-path
     * code that must not include disabled rules (e.g. correlation lookups,
     * rule-count displays for "active rules").
     *
     * [getRules] returns ALL rules including disabled ones for diagnostic
     * and UI purposes. If a caller cannot tolerate disabled rules in its
     * iteration, it must use this method instead of [getRules].
     *
     * This is a thin public wrapper over the internal [effectiveRules];
     * it exists to give external callers a discoverable API for the
     * enabled-only rule set.
     */
    fun getEnabledRules(): List<SigmaRule> = effectiveRules()

    /**
     * Atom rule id -> the timeline event category it binds to.
     *
     * The one definition of "atom rule", used both to bind events
     * ([computeAtomBindings]) and to tell which legs of a chain rule had nothing to
     * bind to (#370, via [com.androdr.sigma.RuleCoverage]). Two definitions would
     * drift, and the drift is invisible in the direction that matters: a rule the
     * binder rejects but coverage accepts is a chain that silently never fires while
     * the report calls it checked -- the exact silence #370 is about.
     *
     * An atom rule is enabled, `informational` (it observes, it does not judge), and
     * evaluable on this build -- a rule dropped by [unevaluableRules] binds nothing.
     * Pinned by AtomCategoriesMatchBindingsTest.
     */
    fun atomCategories(): Map<String, String> {
        val skippedRuleIds = unevaluableRules().keys
        return rules
            .asSequence()
            .filter { it.enabled }
            .filter { it.level == "informational" }
            .filter { it.id !in skippedRuleIds }
            .mapNotNull { rule -> extractAtomCategory(rule)?.let { rule.id to it } }
            .toMap()
    }

    /** Returns only rules that are enabled. Used internally by all evaluate* methods. */
    private fun effectiveRules(): List<SigmaRule> = getRules().filter { it.enabled }

    /**
     * Rules the CURRENT binary cannot evaluate (unresolvable ioc_lookup),
     * over the full effective rule set, judged against the same iocLookups
     * field evaluate() uses — single source, no observability drift.
     */
    fun unevaluableRules(): Map<String, String> =
        SigmaRuleEvaluator.unevaluableRules(effectiveRules(), iocLookups)

    /**
     * Evaluates [chunk] against the rules for [service]. The record at index `i` has
     * ordinal `firstOrdinal + i`, counting any record an engine-side pre-filter skips,
     * and each finding carries its record's ordinal. The typed `evaluate*` methods
     * delegate here through the `*RecordBuilders`.
     *
     * `file_scanner` rules see only the paths that were actually read.
     * A path the app was refused arrives with `fileExists = false` because nothing
     * was observed, not because the file is known to be absent (#366). Letting such
     * a row reach a rule turns "not allowed to look" into a clean pass. What went
     * unread is declared instead, by [RuleCoverage.unreadableArtifactSkips].
     */
    fun evaluateRecords(service: String, chunk: List<StoreRecord>, firstOrdinal: Int): List<Finding> {
        val maps = chunk.map { it.fields }
        val include: (Int) -> Boolean =
            if (service == LiveRecordBuilders.FILE_SCANNER) {
                { index -> maps[index]["accessible"] != false }
            } else {
                { true }
            }
        return SigmaRuleEvaluator.evaluate(
            effectiveRules(), maps, service, iocLookups, evidenceProviders, firstOrdinal, include
        )
    }

    fun evaluateApps(telemetry: List<AppTelemetry>): List<Finding> =
        evaluateRecords(LiveRecordBuilders.APP_SCANNER, LiveRecordBuilders.apps(telemetry), 0)

    fun evaluateDevice(telemetry: List<DeviceTelemetry>): List<Finding> =
        evaluateRecords(LiveRecordBuilders.DEVICE_AUDITOR, LiveRecordBuilders.device(telemetry), 0)

    fun evaluateProcesses(telemetry: List<ProcessTelemetry>): List<Finding> =
        evaluateRecords(LiveRecordBuilders.PROCESS_MONITOR, LiveRecordBuilders.processes(telemetry), 0)

    fun evaluateDns(events: List<DnsEvent>): List<Finding> =
        evaluateRecords(LiveRecordBuilders.DNS_MONITOR, LiveRecordBuilders.dns(events), 0)

    /** Imported DNS records: the live DNS fields plus `resolved_ips` (D1). */
    fun evaluateImportedDns(events: List<ImportedDnsEvent>): List<Finding> =
        evaluateRecords(LiveRecordBuilders.DNS_MONITOR, IntrusionLogRecordBuilders.importedDns(events), 0)

    /** Unreadable paths are skipped inside [evaluateRecords] (#366) but keep their ordinal. */
    fun evaluateFiles(telemetry: List<FileArtifactTelemetry>): List<Finding> =
        evaluateRecords(LiveRecordBuilders.FILE_SCANNER, LiveRecordBuilders.files(telemetry), 0)

    fun evaluateAccessibility(telemetry: List<AccessibilityTelemetry>): List<Finding> =
        evaluateRecords(
            LiveRecordBuilders.ACCESSIBILITY_AUDIT, LiveRecordBuilders.accessibility(telemetry), 0
        )

    fun evaluateReceivers(telemetry: List<ReceiverTelemetry>): List<Finding> =
        evaluateRecords(LiveRecordBuilders.RECEIVER_AUDIT, LiveRecordBuilders.receivers(telemetry), 0)

    fun evaluateAppOps(telemetry: List<AppOpsTelemetry>): List<Finding> =
        evaluateRecords(LiveRecordBuilders.APPOPS_AUDIT, LiveRecordBuilders.appOps(telemetry), 0)

    fun evaluateTombstones(telemetry: List<TombstoneEvent>): List<Finding> =
        evaluateRecords(
            BugReportRecordBuilders.TOMBSTONE_PARSER, BugReportRecordBuilders.tombstones(telemetry), 0
        )

    fun evaluateWakelocks(telemetry: List<WakelockAcquisition>): List<Finding> =
        evaluateRecords(
            BugReportRecordBuilders.WAKELOCK_PARSER, BugReportRecordBuilders.wakelocks(telemetry), 0
        )

    fun evaluateBatteryDaily(telemetry: List<BatteryDailyEvent>): List<Finding> =
        evaluateRecords(
            BugReportRecordBuilders.BATTERY_DAILY, BugReportRecordBuilders.batteryDaily(telemetry), 0
        )

    fun evaluatePackageInstallHistory(telemetry: List<PackageInstallHistoryEntry>): List<Finding> =
        evaluateRecords(
            BugReportRecordBuilders.PACKAGE_INSTALL_HISTORY,
            BugReportRecordBuilders.packageInstallHistory(telemetry), 0
        )

    fun evaluatePlatformCompat(telemetry: List<PlatformCompatChange>): List<Finding> =
        evaluateRecords(
            BugReportRecordBuilders.PLATFORM_COMPAT, BugReportRecordBuilders.platformCompat(telemetry), 0
        )

    fun evaluateDatabasePathObservations(telemetry: List<DatabasePathObservation>): List<Finding> =
        evaluateRecords(
            BugReportRecordBuilders.DB_INFO, BugReportRecordBuilders.databasePathObservations(telemetry), 0
        )

    fun evaluateNetwork(telemetry: List<NetworkTelemetry>): List<Finding> =
        evaluateRecords(
            IntrusionLogRecordBuilders.NETWORK_MONITOR, IntrusionLogRecordBuilders.network(telemetry), 0
        )

    fun evaluateSecurityLog(telemetry: List<SecurityLogEvent>): List<Finding> =
        evaluateRecords(
            IntrusionLogRecordBuilders.SECURITY_LOG, IntrusionLogRecordBuilders.securityLog(telemetry), 0
        )

    fun evaluateGeneric(records: List<Map<String, Any?>>, service: String): List<Finding> =
        evaluateRecords(service, BugReportRecordBuilders.generic(records), 0)

    /**
     * Returns the total number of loaded rules, **including rules with
     * `enabled: false`**. Callers wanting the count of active (evaluable)
     * rules should filter separately:
     *
     *     getRules().count { it.enabled }
     *
     * This method does NOT use [effectiveRules] because UI and debug paths
     * may want to show "X total, Y disabled" — the distinction is the
     * caller's responsibility.
     */
    fun ruleCount(): Int = rules.size

    companion object {
        private const val TAG = "SigmaRuleEngine"

        /**
         * The single detection field [computeAtomBindings] matches timeline
         * atom rules on. The taxonomy's `timeline` service entry and
         * LogsourceTaxonomyCrossCheckTest build from this constant so the
         * code↔taxonomy link cannot silently drift — if atom binding ever
         * consults more fields, this must become a set and the taxonomy
         * entry must grow with it (tracked as a follow-up to #268).
         */
        const val ATOM_BINDING_FIELD = "category"

        /** How many atoms [computeAtomBindings] binds between two total-deadline checks. */
        const val BINDING_CHECK_EVERY = 256

        /**
         * Explicit manifest of bundled SIGMA rule resources — R8-safe (no reflection). Every
         * `res/raw/sigma_*.yml` must be listed, or it never loads at cold start or offline;
         * BundledRuleRegistrationTest enforces both directions.
         */
        @VisibleForTesting
        internal val BUNDLED_RULE_IDS = listOf(
            R.raw.sigma_androdr_001_package_ioc,
            R.raw.sigma_androdr_002_cert_hash_ioc,
            R.raw.sigma_androdr_003_domain_ioc,
            R.raw.sigma_androdr_004_apk_hash_ioc,
            R.raw.sigma_androdr_010_sideloaded_app,
            R.raw.sigma_androdr_011_surveillance_permissions,
            R.raw.sigma_androdr_012_accessibility_abuse,
            R.raw.sigma_androdr_013_device_admin_abuse,
            R.raw.sigma_androdr_014_app_impersonation,
            R.raw.sigma_androdr_015_firmware_implant,
            R.raw.sigma_androdr_016_system_name_disguise,
            R.raw.sigma_androdr_017_accessibility_surveillance_combo,
            R.raw.sigma_androdr_020_spyware_artifact,
            R.raw.sigma_androdr_040_adb_enabled,
            R.raw.sigma_androdr_041_dev_options,
            R.raw.sigma_androdr_042_unknown_sources,
            R.raw.sigma_androdr_043_no_screen_lock,
            R.raw.sigma_androdr_044_stale_patch,
            R.raw.sigma_androdr_045_bootloader_unlocked,
            R.raw.sigma_androdr_046_wifi_adb,
            R.raw.sigma_androdr_047_cve_exploit,
            R.raw.sigma_androdr_048_pegasus_cves,
            R.raw.sigma_androdr_049_predator_cves,
            R.raw.sigma_androdr_050_graphite_cves,
            R.raw.sigma_androdr_051_cellebrite_cves,
            R.raw.sigma_androdr_052_landfall_cves,
            R.raw.sigma_androdr_060_active_accessibility,
            R.raw.sigma_androdr_061_sms_receiver,
            R.raw.sigma_androdr_062_call_receiver,
            R.raw.sigma_androdr_063_appops_microphone,
            R.raw.sigma_androdr_064_appops_camera,
            R.raw.sigma_androdr_065_appops_install_packages,
            R.raw.sigma_androdr_066_boot_persistence,
            R.raw.sigma_androdr_067_notification_listener,
            R.raw.sigma_androdr_068_hidden_launcher,
            R.raw.sigma_androdr_069_overlay_permission,
            R.raw.sigma_androdr_070_ddns_c2,
            R.raw.sigma_androdr_071_crash_loop_anti_forensics,
            R.raw.sigma_androdr_072_persistent_wakelock,
            R.raw.sigma_androdr_073_battery_daily_pattern,
            R.raw.sigma_androdr_074_package_install_history_pattern,
            R.raw.sigma_androdr_075_platform_compat_override,
            R.raw.sigma_androdr_076_database_path_access,
            R.raw.sigma_androdr_077_popular_app_impersonation,
            R.raw.sigma_androdr_078_meiya_pico_forensics,
            R.raw.sigma_androdr_079_data_broker_outlogic,
            R.raw.sigma_androdr_080_data_broker_venntel,
            R.raw.sigma_androdr_081_data_broker_predicio,
            R.raw.sigma_androdr_082_data_broker_cuebiq,
            R.raw.sigma_androdr_083_broker_sdk_with_location_permission,
            R.raw.sigma_androdr_087_nfc_relay,
            R.raw.sigma_androdr_088_overlay_accessibility_combo,
            R.raw.sigma_androdr_089_sms_notification_otp_theft,
            R.raw.sigma_androdr_092_webapk_brand_impersonation,
            R.raw.sigma_androdr_093_sideloaded_brand_impersonation,
            R.raw.sigma_androdr_094_badbox_admoyu_component,
            R.raw.sigma_androdr_095_manic_mesh_relay,
            R.raw.sigma_androdr_109_midnight_mimosa_enabler,
            R.raw.sigma_androdr_108_predator_artifacts,
            R.raw.sigma_androdr_110_known_bad_package_uninstalled,
            R.raw.sigma_androdr_113_proxyware_bright_sdk,
            R.raw.sigma_androdr_114_intel_integrity,
            // Atom rules — pass-through matchers for raw timeline event categories.
            // Referenced by sprint-75 correlation rules (Task 9); tagged
            // level: informational so they are filtered out of the user-facing
            // findings UI (see ReportFormatter / DashboardScreen / BugReportScreen).
            R.raw.sigma_androdr_atom_package_install,
            R.raw.sigma_androdr_atom_device_admin_grant,
            R.raw.sigma_androdr_atom_permission_use,
            R.raw.sigma_androdr_atom_dns_lookup,
            R.raw.sigma_androdr_atom_app_launch,
            // Correlation rules — parsed via SigmaRuleParser.parseCorrelation
            // (wired in Task 10). The detection parser silently skips these
            // files today because they have no `detection:` block.
            R.raw.sigma_androdr_corr_001_install_then_admin,
            R.raw.sigma_androdr_corr_002_install_then_permission,
            R.raw.sigma_androdr_corr_003_permission_then_c2,
            R.raw.sigma_androdr_corr_004_surveillance_burst,
        )
    }
}
