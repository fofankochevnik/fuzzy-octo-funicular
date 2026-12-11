package com.poli.ztenetaudit

import android.app.Application
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Environment
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.poli.ztenetaudit.driver.DriverController
import com.poli.ztenetaudit.network.LanAuditor
import com.poli.ztenetaudit.parser.ApEntry
import com.poli.ztenetaudit.parser.AuditAggregator
import com.poli.ztenetaudit.parser.DeauthEntry
import com.poli.ztenetaudit.parser.DriverStatus
import com.poli.ztenetaudit.parser.EapolEntry
import com.poli.ztenetaudit.parser.LanScanSummary
import com.poli.ztenetaudit.parser.ProbeEntry
import com.poli.ztenetaudit.parser.RadioEvent
import com.poli.ztenetaudit.parser.RadioEventParser
import com.poli.ztenetaudit.parser.SavedWifiProfile
import com.poli.ztenetaudit.profiles.AuditReportBuilder
import com.poli.ztenetaudit.profiles.WifiConfigParser
import com.poli.ztenetaudit.root.RootShell
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.io.File

data class MainUiState(
    val rootGranted: Boolean? = null,
    val helperPath: String = "",
    val snackbarMessage: String? = null,
    val sniffRunning: Boolean = false,
    val currentHopChannel: Int = 0,
    val channelsInput: String = "1,6,11,36,48,56",
    val hopMsInput: Int = 450,
    val bandwidthMhz: Int = 20,
    val savePcap: Boolean = true,
    val activePcapPath: String = "",
    val aps: Map<String, ApEntry> = emptyMap(),
    val probes: List<ProbeEntry> = emptyList(),
    val deauths: List<DeauthEntry> = emptyList(),
    val eapols: List<EapolEntry> = emptyList(),
    val lanScanning: Boolean = false,
    val lanProgress: String = "",
    val lanSummary: LanScanSummary = LanScanSummary(),
    val driverLoading: Boolean = false,
    val driverStatus: DriverStatus = DriverStatus(),
    val mcrOffsetInput: String = "00000000",
    val driverLogs: List<String> = emptyList(),
    val profilesLoading: Boolean = false,
    val profiles: List<SavedWifiProfile> = emptyList(),
    val showPasswords: Boolean = false,
    val lastReportPath: String = ""
)

class AuditViewModel(app: Application) : AndroidViewModel(app) {
    private val _ui = MutableStateFlow(MainUiState(helperPath = RootShell.helperBinaryPath(app)))
    val ui: StateFlow<MainUiState> = _ui.asStateFlow()

    private var sniffJob: Job? = null

    init {
        checkRootAndRefreshDriver()
    }

    fun clearSnackbar() {
        _ui.update { it.copy(snackbarMessage = null) }
    }

    fun checkRootAndRefreshDriver() {
        viewModelScope.launch {
            val ok = RootShell.checkRoot()
            _ui.update { it.copy(rootGranted = ok) }
            if (ok) {
                refreshDriverStatus()
            }
        }
    }

    fun updateChannelsInput(value: String) {
        _ui.update { it.copy(channelsInput = value) }
    }

    fun updateHopMs(value: Int) {
        _ui.update { it.copy(hopMsInput = value.coerceIn(150, 5000)) }
    }

    fun updateBandwidth(bw: Int) {
        _ui.update { it.copy(bandwidthMhz = bw) }
    }

    fun updateSavePcap(enabled: Boolean) {
        _ui.update { it.copy(savePcap = enabled) }
    }

    fun startMonitorSniff() {
        if (_ui.value.sniffRunning) return
        val channels = _ui.value.channelsInput.trim().ifBlank { "1,6,11" }
        val hop = _ui.value.hopMsInput
        val bw = _ui.value.bandwidthMhz
        val dlDir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        val pcapPath = if (_ui.value.savePcap) {
            File(dlDir, "zte_ether_${AuditReportBuilder.timestampSlug()}.pcap").absolutePath
        } else {
            ""
        }

        _ui.update {
            it.copy(
                sniffRunning = true,
                activePcapPath = pcapPath,
                currentHopChannel = channels.split(",").firstOrNull()?.toIntOrNull() ?: 1
            )
        }

        sniffJob = viewModelScope.launch {
            val helper = _ui.value.helperPath
            val cmd = if (pcapPath.isNotEmpty()) {
                "\"$helper\" sniff $channels $hop 0 \"$pcapPath\" $bw"
            } else {
                "\"$helper\" sniff $channels $hop 0 \"\" $bw"
            }
            RootShell.streamCommand(
                command = cmd,
                onStdoutLine = { line ->
                    when (val ev = RadioEventParser.parseLine(line)) {
                        is RadioEvent.Status -> _ui.update { s ->
                            s.copy(currentHopChannel = ev.channel)
                        }
                        is RadioEvent.Hop -> _ui.update { s ->
                            s.copy(currentHopChannel = ev.channel)
                        }
                        is RadioEvent.Ap -> _ui.update { s ->
                            s.copy(aps = AuditAggregator.mergeAp(s.aps, ev.entry))
                        }
                        is RadioEvent.Probe -> _ui.update { s ->
                            val updated = (listOf(ev.entry) + s.probes.filterNot {
                                it.sa == ev.entry.sa && it.ssid == ev.entry.ssid
                            }).take(80)
                            s.copy(probes = updated)
                        }
                        is RadioEvent.Deauth -> _ui.update { s ->
                            s.copy(deauths = (listOf(ev.entry) + s.deauths).take(100))
                        }
                        is RadioEvent.Eapol -> _ui.update { s ->
                            s.copy(eapols = (listOf(ev.entry) + s.eapols).take(100))
                        }
                        is RadioEvent.Error -> _ui.update { s ->
                            s.copy(snackbarMessage = ev.message)
                        }
                        null -> {}
                    }
                },
                onStderrLine = { err ->
                    if (err.isNotBlank()) {
                        _ui.update { it.copy(snackbarMessage = err.take(120)) }
                    }
                }
            )
            _ui.update { it.copy(sniffRunning = false) }
            if (pcapPath.isNotEmpty()) {
                RootShell.exec("chmod 664 \"$pcapPath\"; true", timeoutMs = 2000)
            }
        }
    }

    fun stopMonitorSniff() {
        viewModelScope.launch {
            RootShell.stopSniff(_ui.value.helperPath)
            sniffJob?.cancel()
            sniffJob = null
            val msg = if (_ui.value.activePcapPath.isNotBlank()) {
                "Мониторинг остановлен. PCAP: ${_ui.value.activePcapPath}"
            } else {
                "Мониторинг остановлен, radiotap0 выключен"
            }
            _ui.update { it.copy(sniffRunning = false, snackbarMessage = msg) }
            refreshDriverStatus()
        }
    }

    fun clearEtherData() {
        _ui.update {
            it.copy(
                aps = emptyMap(),
                probes = emptyList(),
                deauths = emptyList(),
                eapols = emptyList()
            )
        }
    }

    fun runLanAudit() {
        if (_ui.value.lanScanning) return
        viewModelScope.launch {
            _ui.update { it.copy(lanScanning = true, lanProgress = "Запуск...") }
            val summary = LanAuditor.scanWlanSubnet { step ->
                _ui.update { it.copy(lanProgress = step) }
            }
            _ui.update {
                it.copy(
                    lanScanning = false,
                    lanProgress = "Готово (${summary.hosts.size} узлов)",
                    lanSummary = summary
                )
            }
        }
    }

    fun refreshDriverStatus() {
        viewModelScope.launch {
            _ui.update { it.copy(driverLoading = true) }
            val prevCam = _ui.value.driverStatus.camEnabled
            val st = DriverController.readStatus(_ui.value.helperPath)
            _ui.update { it.copy(driverLoading = false, driverStatus = st.copy(camEnabled = st.camEnabled ?: prevCam)) }
        }
    }

    fun toggleCam(enable: Boolean) {
        viewModelScope.launch {
            val res = DriverController.setCamMode(enable)
            if (res.exitCode == 0) {
                _ui.update { it.copy(driverStatus = it.driverStatus.copy(camEnabled = enable)) }
            }
            appendDriverLog("setCAM=${if (enable) 1 else 0}", res.stdout.ifBlank { if (res.exitCode == 0) "OK" else res.stderr })
            refreshDriverStatus()
        }
    }

    fun setCountry(code: String) {
        viewModelScope.launch {
            val res = DriverController.setCountry(_ui.value.helperPath, code)
            appendDriverLog("COUNTRY $code", res.stdout.ifBlank { res.stderr })
            refreshDriverStatus()
        }
    }

    fun setBand(mode: Int) {
        viewModelScope.launch {
            val res = DriverController.setBand(_ui.value.helperPath, mode)
            val label = when (mode) {
                1 -> "2.4 GHz"
                2 -> "5 GHz"
                else -> "Auto"
            }
            appendDriverLog("SETBAND $label", res.stdout.ifBlank { res.stderr })
            refreshDriverStatus()
        }
    }

    fun updateMcrOffset(offset: String) {
        _ui.update { it.copy(mcrOffsetInput = offset) }
    }

    fun readMcr() {
        viewModelScope.launch {
            val res = DriverController.readMcr(_ui.value.mcrOffsetInput)
            appendDriverLog("MCR ${_ui.value.mcrOffsetInput}", res.stdout.ifBlank { res.stderr })
            refreshDriverStatus()
        }
    }

    fun testMgmtProbe(freqMhz: Int) {
        viewModelScope.launch {
            val res = DriverController.testMgmtProbe(_ui.value.helperPath, freqMhz)
            appendDriverLog("NL80211_CMD_FRAME ($freqMhz MHz)", res.stdout.ifBlank { res.stderr })
        }
    }

    fun toggleRadiotapDirect(enable: Boolean) {
        viewModelScope.launch {
            val res = DriverController.toggleRadiotap(
                _ui.value.helperPath,
                enable,
                6,
                _ui.value.bandwidthMhz
            )
            appendDriverLog("monitor ${if (enable) 1 else 0}", res.stdout.ifBlank { res.stderr })
            refreshDriverStatus()
        }
    }

    private fun appendDriverLog(cmd: String, out: String) {
        val entry = "$cmd -> ${out.ifBlank { "OK" }}"
        _ui.update { it.copy(driverLogs = (listOf(entry) + it.driverLogs).take(30)) }
    }

    fun loadSavedProfiles() {
        viewModelScope.launch {
            _ui.update { it.copy(profilesLoading = true) }
            val res = RootShell.exec("cat /data/misc/wifi/WifiConfigStore.xml", timeoutMs = 5000)
            val parsed = WifiConfigParser.parseXml(res.stdout)
            _ui.update {
                it.copy(
                    profilesLoading = false,
                    profiles = parsed,
                    snackbarMessage = if (parsed.isEmpty()) "Профили не найдены или нет root" else null
                )
            }
        }
    }

    fun toggleShowPasswords() {
        _ui.update { it.copy(showPasswords = !it.showPasswords) }
    }

    fun copyToClipboard(label: String, text: String) {
        val cm = getApplication<Application>().getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        _ui.update { it.copy(snackbarMessage = "Скопировано: $label") }
    }

    fun exportFullReport() {
        viewModelScope.launch {
            val s = _ui.value
            val slug = AuditReportBuilder.timestampSlug()
            val dlDir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
            val mdFile = File(dlDir, "zte_netaudit_$slug.md")
            val jsonFile = File(dlDir, "zte_netaudit_$slug.json")

            val md = AuditReportBuilder.buildMarkdown(s.aps.values.toList(), s.lanSummary, s.driverStatus, s.profiles)
            val json = AuditReportBuilder.buildJson(s.aps.values.toList(), s.lanSummary, s.driverStatus, s.profiles)

            val savedDirect = runCatching {
                dlDir.mkdirs()
                mdFile.writeText(md, Charsets.UTF_8)
                jsonFile.writeText(json, Charsets.UTF_8)
                true
            }.getOrDefault(false)

            if (!savedDirect) {
                val tmpMd = "/data/local/tmp/zte_netaudit_$slug.md"
                val tmpJson = "/data/local/tmp/zte_netaudit_$slug.json"
                val appCacheMd = File(getApplication<Application>().cacheDir, "report.md")
                val appCacheJson = File(getApplication<Application>().cacheDir, "report.json")
                appCacheMd.writeText(md, Charsets.UTF_8)
                appCacheJson.writeText(json, Charsets.UTF_8)
                RootShell.exec(
                    "cp \"${appCacheMd.absolutePath}\" \"${mdFile.absolutePath}\" && cp \"${appCacheJson.absolutePath}\" \"${jsonFile.absolutePath}\" && chmod 664 \"${mdFile.absolutePath}\" \"${jsonFile.absolutePath}\" && rm -f \"$tmpMd\" \"$tmpJson\"",
                    timeoutMs = 4000
                )
            }
            _ui.update {
                it.copy(
                    lastReportPath = mdFile.absolutePath,
                    snackbarMessage = "Отчеты сохранены в Download/zte_netaudit_$slug.{md,json}"
                )
            }
        }
    }

    override fun onCleared() {
        super.onCleared()
        if (_ui.value.sniffRunning) {
            Thread {
                runCatching {
                    ProcessBuilder("su", "-c", "pkill -INT -f zte_wifi_tool; \"${_ui.value.helperPath}\" monitor 0 6 20").start()
                }
            }.start()
        }
    }
}
