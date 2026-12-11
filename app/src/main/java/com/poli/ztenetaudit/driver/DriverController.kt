package com.poli.ztenetaudit.driver

import com.poli.ztenetaudit.parser.DriverStatus
import com.poli.ztenetaudit.root.CommandResult
import com.poli.ztenetaudit.root.RootShell

object DriverController {
    suspend fun readStatus(helperPath: String): DriverStatus {
        val iwDev = RootShell.exec("iw dev", timeoutMs = 4000).stdout
        val iwReg = RootShell.exec("iw reg get", timeoutMs = 4000).stdout
        val iwList = RootShell.exec("iw list", timeoutMs = 5000).stdout
        val camRes = RootShell.exec("cat /proc/net/wlan/setCAM", timeoutMs = 3000).stdout.trim()
        val mcrRes = RootShell.exec("cat /proc/net/wlan/mcr", timeoutMs = 3000).stdout.trim()
        val delayRes = RootShell.exec("cat /proc/net/wlan/pktDelay", timeoutMs = 3000).stdout.trim()
        val typeRes = RootShell.exec("\"$helperPath\" priv wlan0 GET_WIFI_TYPE", timeoutMs = 4000).stdout.trim()
        val speedRes = RootShell.exec("\"$helperPath\" priv wlan0 LINKSPEED", timeoutMs = 4000).stdout.trim()

        val country = Regex("""country\s+([A-Z0-9]{2})""").find(iwReg)?.groupValues?.get(1) ?: "-"
        val comboLines = iwList.lineSequence()
            .dropWhile { !it.contains("valid interface combinations") }
            .drop(1)
            .takeWhile { it.startsWith("\t") || it.startsWith(" ") }
            .joinToString("\n") { it.trim() }
            .ifBlank { "-" }

        val camBool = when {
            camRes.contains("1") || camRes.contains("enable", ignoreCase = true) -> true
            camRes.contains("0") || camRes.contains("disable", ignoreCase = true) -> false
            else -> null
        }

        return DriverStatus(
            wlan0Up = iwDev.contains("Interface wlan0"),
            p2p0Up = iwDev.contains("Interface p2p0"),
            radiotap0Up = iwDev.contains("Interface radiotap0"),
            wifiType = typeRes.ifBlank { "-" },
            linkSpeed = speedRes.ifBlank { "-" },
            countryCode = country,
            camEnabled = camBool,
            mcrSample = mcrRes.ifBlank { "-" },
            pktDelay = delayRes.ifBlank { "-" },
            concurrencySummary = comboLines,
            interfacesRaw = iwDev.ifBlank { "Нет вывода iw dev" }
        )
    }

    suspend fun setCamMode(enable: Boolean): CommandResult {
        val v = if (enable) "1" else "0"
        return RootShell.exec("echo $v > /proc/net/wlan/setCAM && cat /proc/net/wlan/setCAM", timeoutMs = 4000)
    }

    suspend fun setCountry(helperPath: String, code: String): CommandResult {
        val clean = code.uppercase().replace(Regex("[^A-Z0-9]"), "").take(2)
        if (clean.length != 2) return CommandResult(-1, "", "Неверный код страны")
        return RootShell.exec(
            "\"$helperPath\" priv wlan0 COUNTRY $clean && iw reg set $clean && iw reg get | head -n 5",
            timeoutMs = 5000
        )
    }

    suspend fun setBand(helperPath: String, bandMode: Int): CommandResult {
        val safe = bandMode.coerceIn(0, 2)
        return RootShell.exec("\"$helperPath\" priv wlan0 SETBAND $safe", timeoutMs = 4000)
    }

    suspend fun readMcr(hexOffset: String): CommandResult {
        val clean = hexOffset.trim().removePrefix("0x").removePrefix("0X").replace(Regex("[^0-9a-fA-F]"), "")
        if (clean.isEmpty()) return CommandResult(-1, "", "Укажи hex адрес, например 00000000")
        val addr = "0x" + clean.take(8)
        return RootShell.exec("echo $addr > /proc/net/wlan/mcr && cat /proc/net/wlan/mcr", timeoutMs = 4000)
    }

    suspend fun testMgmtProbe(helperPath: String, freqMhz: Int): CommandResult {
        return RootShell.exec("\"$helperPath\" probe-mgmt wlan0 $freqMhz", timeoutMs = 5000)
    }

    suspend fun toggleRadiotap(helperPath: String, enable: Boolean, channel: Int, bw: Int): CommandResult {
        val e = if (enable) 1 else 0
        return RootShell.exec("\"$helperPath\" monitor $e $channel $bw", timeoutMs = 5000)
    }

    suspend fun runCustomPriv(helperPath: String, cmd: String): CommandResult {
        val sanitized = cmd.replace(Regex("[^A-Za-z0-9_\\- ]"), "").trim()
        if (sanitized.isEmpty()) return CommandResult(-1, "", "Пустая команда")
        return RootShell.exec("\"$helperPath\" priv wlan0 $sanitized", timeoutMs = 5000)
    }
}
