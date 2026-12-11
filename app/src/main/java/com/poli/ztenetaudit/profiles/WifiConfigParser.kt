package com.poli.ztenetaudit.profiles

import com.poli.ztenetaudit.parser.ApEntry
import com.poli.ztenetaudit.parser.DriverStatus
import com.poli.ztenetaudit.parser.LanScanSummary
import com.poli.ztenetaudit.parser.SavedWifiProfile
import org.json.JSONArray
import org.json.JSONObject
import org.w3c.dom.Element
import org.w3c.dom.Node
import java.io.ByteArrayInputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import javax.xml.parsers.DocumentBuilderFactory

object WifiConfigParser {
    private val weakPasswords = setOf(
        "12345678", "123456789", "1234567890", "00000000", "11111111",
        "87654321", "password", "qwerty123", "qwertyui", "admin123",
        "school123", "pass1234", "asdfghjk"
    )

    fun parseXml(xmlText: String): List<SavedWifiProfile> {
        if (xmlText.isBlank()) return emptyList()
        return runCatching {
            val factory = DocumentBuilderFactory.newInstance()
            val builder = factory.newDocumentBuilder()
            val doc = builder.parse(ByteArrayInputStream(xmlText.toByteArray(Charsets.UTF_8)))
            val networkNodes = doc.getElementsByTagName("Network")
            val result = mutableListOf<SavedWifiProfile>()
            for (i in 0 until networkNodes.length) {
                val netEl = networkNodes.item(i) as? Element ?: continue
                val cfgEl = findFirstChildElement(netEl, "WifiConfiguration") ?: continue
                var ssid = ""
                var psk = ""
                var hidden = false
                var keyMgmt = "NONE"

                val children = cfgEl.childNodes
                for (c in 0 until children.length) {
                    val node = children.item(c)
                    if (node.nodeType != Node.ELEMENT_NODE) continue
                    val el = node as Element
                    when (el.getAttribute("name")) {
                        "SSID" -> ssid = el.textContent.trim().trim('"')
                        "PreSharedKey" -> psk = el.textContent.trim().trim('"')
                        "HiddenSSID" -> hidden = el.getAttribute("value") == "true"
                        "AllowedKeyMgmt" -> {
                            val hex = el.textContent.trim().lowercase()
                            keyMgmt = decodeKeyMgmt(hex)
                        }
                    }
                }
                if (ssid.isBlank()) continue
                val warnings = evaluatePassword(ssid, psk, keyMgmt)
                val strength = when {
                    keyMgmt == "OPEN" -> "Без шифрования"
                    warnings.isNotEmpty() -> "Слабый"
                    psk.length >= 12 -> "Надежный"
                    else -> "Нормальный"
                }
                result.add(
                    SavedWifiProfile(
                        ssid = ssid,
                        preSharedKey = psk,
                        keyMgmt = keyMgmt,
                        hiddenSsid = hidden,
                        weakReasons = warnings,
                        strengthLabel = strength
                    )
                )
            }
            result
        }.getOrDefault(emptyList())
    }

    private fun decodeKeyMgmt(hexValue: String): String {
        val bits = hexValue.toIntOrNull(16) ?: return "WPA/WPA2"
        return when {
            bits == 0 -> "OPEN"
            (bits and 0x100) != 0 -> "WPA3-SAE"
            (bits and 0x0C) != 0 -> "WPA2-EAP"
            (bits and 0x02) != 0 -> "WPA-PSK"
            else -> "OPEN"
        }
    }

    fun evaluatePassword(ssid: String, psk: String, keyMgmt: String): List<String> = buildList {
        if (keyMgmt == "OPEN") {
            add("Открытая сеть (без пароля)")
            return@buildList
        }
        if (keyMgmt.contains("EAP")) return@buildList
        if (psk.isEmpty()) {
            add("Пароль пустой")
            return@buildList
        }
        if (psk.length < 8) add("Длина меньше 8 символов")
        if (psk.all { it.isDigit() }) add("Только цифры (уязвимо к быстрому перебору)")
        if (psk.lowercase() in weakPasswords) add("Словарный/типовой пароль")
        if (psk.equals(ssid, ignoreCase = true)) add("Пароль совпадает с SSID")
        val hasRepeat = psk.length >= 4 && psk.toSet().size <= 2
        if (hasRepeat) add("Слишком мало уникальных символов")
    }

    private fun findFirstChildElement(parent: Element, tagName: String): Element? {
        val list = parent.childNodes
        for (i in 0 until list.length) {
            val n = list.item(i)
            if (n.nodeType == Node.ELEMENT_NODE && n.nodeName == tagName) {
                return n as Element
            }
        }
        return null
    }
}

object AuditReportBuilder {
    fun timestampSlug(): String =
        SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())

    fun buildMarkdown(
        aps: List<ApEntry>,
        lan: LanScanSummary,
        driver: DriverStatus,
        profiles: List<SavedWifiProfile>
    ): String = buildString {
        appendLine("# Отчет сетевого аудита ZTE Blade 20 Smart")
        appendLine("Дата: ${SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())}")
        appendLine()
        appendLine("## 1. Драйвер CONSYS_6771 / wlan_drv_gen3")
        appendLine("- Тип Wi-Fi: ${driver.wifiType}")
        appendLine("- Страна: ${driver.countryCode}, CAM: ${driver.camEnabled}")
        appendLine("- LinkSpeed: ${driver.linkSpeed}")
        appendLine("- Ограничения iw list: ${driver.concurrencySummary.replace("\n", " | ")}")
        appendLine()
        appendLine("## 2. Радиоэфир (Monitor Mode: ${aps.size} точек)")
        aps.sortedByDescending { it.rssi }.forEach { ap ->
            val flags = if (ap.riskFlags.isEmpty()) "OK" else ap.riskFlags.joinToString(", ")
            appendLine("- **${ap.displaySsid}** (`${ap.bssid}`) | ch ${ap.channel} | ${ap.rssi} dBm | ${ap.security} (${ap.cipher}) | PMF: ${ap.pmf} | WPS: ${if (ap.wps) "ДА" else "нет"} | Риски: $flags")
        }
        appendLine()
        appendLine("## 3. Локальная сеть (${lan.cidr}, шлюз ${lan.gatewayIp})")
        appendLine("- Изоляция клиентов: ${lan.isolationHint}")
        lan.hosts.forEach { h ->
            val ports = if (h.openPorts.isEmpty()) "-" else h.openPorts.joinToString(",")
            val warns = if (h.warnings.isEmpty()) "" else " | ВНИМАНИЕ: ${h.warnings.joinToString("; ")}"
            appendLine("- `${h.ip}` (`${h.mac}`) | ${h.deviceRole} | Порты: $ports$warns")
        }
        appendLine()
        appendLine("## 4. Сохраненные Wi-Fi профили (${profiles.size})")
        profiles.forEach { p ->
            val w = if (p.weakReasons.isEmpty()) "OK" else p.weakReasons.joinToString("; ")
            appendLine("- **${p.ssid}** | ${p.keyMgmt} | Оценка: ${p.strengthLabel} ($w)")
        }
    }

    fun buildJson(
        aps: List<ApEntry>,
        lan: LanScanSummary,
        driver: DriverStatus,
        profiles: List<SavedWifiProfile>
    ): String {
        val root = JSONObject()
        root.put("generatedAt", System.currentTimeMillis())
        root.put("driver", JSONObject().apply {
            put("wifiType", driver.wifiType)
            put("country", driver.countryCode)
            put("cam", driver.camEnabled)
            put("linkSpeed", driver.linkSpeed)
        })
        root.put("aps", JSONArray().apply {
            aps.forEach { ap ->
                put(JSONObject().apply {
                    put("bssid", ap.bssid)
                    put("ssid", ap.displaySsid)
                    put("channel", ap.channel)
                    put("rssi", ap.rssi)
                    put("security", ap.security)
                    put("cipher", ap.cipher)
                    put("pmf", ap.pmf)
                    put("wps", ap.wps)
                    put("riskFlags", JSONArray(ap.riskFlags))
                })
            }
        })
        root.put("lan", JSONObject().apply {
            put("cidr", lan.cidr)
            put("gateway", lan.gatewayIp)
            put("isolationHint", lan.isolationHint)
            put("hosts", JSONArray().apply {
                lan.hosts.forEach { h ->
                    put(JSONObject().apply {
                        put("ip", h.ip)
                        put("mac", h.mac)
                        put("randomizedMac", h.isRandomizedMac)
                        put("role", h.deviceRole)
                        put("openPorts", JSONArray(h.openPorts))
                        put("warnings", JSONArray(h.warnings))
                    })
                }
            })
        })
        root.put("savedProfiles", JSONArray().apply {
            profiles.forEach { p ->
                put(JSONObject().apply {
                    put("ssid", p.ssid)
                    put("keyMgmt", p.keyMgmt)
                    put("strength", p.strengthLabel)
                    put("warnings", JSONArray(p.weakReasons))
                })
            }
        })
        return root.toString(2)
    }
}
