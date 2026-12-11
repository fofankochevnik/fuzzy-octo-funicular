package com.poli.ztenetaudit.parser

enum class AuditSeverity {
    HIGH,
    MEDIUM,
    LOW
}

data class ApEntry(
    val bssid: String,
    val ssid: String,
    val hidden: Boolean,
    val decloakedSsid: String? = null,
    val channel: Int,
    val freqMhz: Int,
    val rssi: Int,
    val security: String,
    val cipher: String,
    val pmf: String,
    val wps: Boolean,
    val beaconCount: Int = 1,
    val lastSeenMs: Long = System.currentTimeMillis(),
    val evilTwinWarning: Boolean = false
) {
    val displaySsid: String
        get() = when {
            ssid.isNotBlank() -> ssid
            !decloakedSsid.isNullOrBlank() -> "$decloakedSsid (раскрыт)"
            else -> "<скрытый SSID>"
        }

    val riskFlags: List<String>
        get() = buildList {
            if (security == "OPEN" || security == "WEP") add("NO_ENC")
            if (security == "WPA-TKIP" || cipher.contains("TKIP")) add("TKIP")
            if (wps) add("WPS")
            if (pmf == "None" && security != "OPEN") add("NO_PMF")
            if (evilTwinWarning) add("EVIL_TWIN")
        }

    val severity: AuditSeverity
        get() = when {
            evilTwinWarning || security == "OPEN" || security == "WEP" || wps -> AuditSeverity.HIGH
            cipher.contains("TKIP") || pmf == "None" -> AuditSeverity.MEDIUM
            else -> AuditSeverity.LOW
        }
}

data class ProbeEntry(
    val sa: String,
    val ssid: String,
    val rssi: Int,
    val channel: Int,
    val lastSeenMs: Long = System.currentTimeMillis()
)

data class DeauthEntry(
    val subType: String,
    val bssid: String,
    val da: String,
    val sa: String,
    val reason: Int,
    val channel: Int,
    val timestampMs: Long = System.currentTimeMillis()
)

data class EapolEntry(
    val kind: String,
    val bssid: String,
    val da: String,
    val sa: String,
    val msgNum: Int,
    val timestampMs: Long = System.currentTimeMillis()
)

data class LanHost(
    val ip: String,
    val mac: String,
    val isRandomizedMac: Boolean,
    val isGateway: Boolean,
    val isSelf: Boolean,
    val openPorts: List<Int>,
    val serviceBanners: Map<Int, String>,
    val deviceRole: String,
    val warnings: List<String>
)

data class LanScanSummary(
    val wlanIp: String = "",
    val cidr: String = "",
    val prefixLen: Int = 24,
    val gatewayIp: String = "",
    val selfMac: String = "",
    val isolationHint: String = "Не проверено",
    val hosts: List<LanHost> = emptyList(),
    val scannedAtMs: Long = 0L
)

data class DriverStatus(
    val wlan0Up: Boolean = false,
    val p2p0Up: Boolean = false,
    val radiotap0Up: Boolean = false,
    val wifiType: String = "-",
    val linkSpeed: String = "-",
    val countryCode: String = "-",
    val camEnabled: Boolean? = null,
    val mcrSample: String = "-",
    val pktDelay: String = "-",
    val concurrencySummary: String = "-",
    val interfacesRaw: String = ""
)

data class SavedWifiProfile(
    val ssid: String,
    val preSharedKey: String,
    val keyMgmt: String,
    val hiddenSsid: Boolean,
    val weakReasons: List<String>,
    val strengthLabel: String
)
