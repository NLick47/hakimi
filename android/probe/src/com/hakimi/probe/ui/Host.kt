package com.hakimi.probe.ui

import com.hakimi.probe.UpdateState
import org.json.JSONObject

data class DiagnoseOutcome(
    val ok: Boolean,
    val domain: String,
    val state: String,
    val latencyMs: Long?,
    val ip: String,
    val tls: String,
    val error: String,
    val raw: String,
)

/** Everything a screen may ask the activity to do. */
interface Host {
    val core: CoreData
    val probing: Boolean
    /** True between the tap on 开启 and the core reporting running. */
    val startingAcceleration: Boolean
    val caReady: Boolean
    val caLockReady: Boolean
    val caExportName: String
    val refreshingCatalogs: Boolean
    val diagnosing: Boolean
    val loadingLog: Boolean
    val exportingDiagnostics: Boolean
    val savingConfig: Boolean
    val exportingSites: Boolean
    val importingSites: Boolean
    val appVersion: String
    val coreVersion: String
    val updateState: UpdateState

    fun toggleAcceleration()
    fun setGroupEnabled(id: String, enabled: Boolean)
    fun setDownloadMirror(enabled: Boolean)
    fun setDownloadEnabled(enabled: Boolean)
    fun setPrewarmEnabled(enabled: Boolean)
    fun setTunDecoySni(enabled: Boolean)
    fun setDownloadSegments(segments: Int)
    fun setImageRelayFlag(field: String, value: Boolean)
    fun saveGroup(group: JSONObject, isNew: Boolean, done: (Boolean, String?) -> Unit)
    fun deleteGroup(id: String, done: (Boolean, String?) -> Unit)
    fun runProbeSweep()
    fun diagnosePrompt()
    fun runDiagnose(domain: String, done: (DiagnoseOutcome) -> Unit)
    fun applyConfig(next: JSONObject, done: (Boolean, String?) -> Unit)
    fun resetCatalogs()
    fun editSetting(key: String, title: String, subtitle: String, value: String)
    fun chooseMode()
    fun chooseAppScope()
    fun onAppScopeChanged()
    fun openVpnSettings()
    fun requestBatteryExemption()
    fun refreshCatalogs()
    fun showLog()
    fun exportDiagnostics()
    fun openExportSites()
    fun openImportSites()
    fun exportSites(ids: List<String>, includeNetwork: Boolean, done: (Boolean, String?) -> Unit)
    fun importSites(text: String, done: (Boolean, String?) -> Unit)
    fun openCaSetup()
    fun exportCaForInstall()
    fun saveCaForInstall()
    fun exportCaBackup()
    fun openCaInstallSettings()
    fun openCaLockSettings()
    fun recheckCa()
    fun checkUpdate(manual: Boolean)
    fun showUpdateSheet()
    fun openUpdate()
    fun openUrl(url: String)
    fun copy(text: String, label: String)
    fun openUserIps(domain: String? = null)
    fun openSite(id: String)
    fun openEditor(id: String?)
    fun setTab(index: Int)
    fun showSnack(message: String, error: Boolean = false)
}
