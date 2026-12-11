package com.poli.ztenetaudit.driver

import com.poli.ztenetaudit.parser.DriverStatus
import com.poli.ztenetaudit.root.CommandResult
import com.poli.ztenetaudit.root.RootShell

object DriverController {
    private const val TERMUX_IW = "/data/data/com.termux/files/usr/bin/iw"

    suspend fun readStatus(helperPath: String): DriverStatus {
        val sysCmd = """
            echo "WLAN0=$(cat /sys/class/net/wlan0/operstate 2>/dev/null || echo none)"
            echo "P2P0=$([ -d /sys/class/net/p2p0 ] && echo present || echo none)"
            echo "RTAP=$([ -d /sys/class/net/radiotap0 ] && echo present || echo none)"
        """.trimIndent()
        val sysRes = RootShell.exec(sysCmd, timeoutMs = 4000).stdout
        val mcrRes = RootShell.exec("cat /proc/net/wlan/mcr 2>/dev/null", timeoutMs = 3000).stdout.trim()
        val delayRaw = RootShell.exec("cat /proc/net/wlan/pktDelay 2>/dev/null", timeoutMs = 3000).stdout
        val typeRes = RootShell.exec("\"$helperPath\" priv wlan0 GET_WIFI_TYPE", timeoutMs = 4000).stdout.trim()
        val speedRes = RootShell.exec("\"$helperPath\" priv wlan0 LINKSPEED", timeoutMs = 4000).stdout.trim()

        val iwInfo = RootShell.exec(
            "if [ -x $TERMUX_IW ]; then $TERMUX_IW reg get | head -n 4; echo '---'; $TERMUX_IW list | sed -n '/valid interface combinations/,/HT Capability/p' | head -n 6; fi",
            timeoutMs = 5000
        ).stdout

        val country = Regex("""country\s+([A-Z0-9]{2})""").find(iwInfo)?.groupValues?.get(1) ?: "-"
        val comboLines = iwInfo.substringAfter("---", "")
            .lineSequence()
            .drop(1)
            .map { it.trim() }
            .filter { it.isNotBlank() && !it.startsWith("HT ") && !it.startsWith("Band ") }
            .joinToString("\n")
            .ifBlank { "managed/AP <= 1, P2P <= 1, #channels <= 2" }

        val delaySummary = delayRaw.lineSequence()
            .map { it.trim() }
            .filter { it.isNotBlank() }
            .lastOrNull() ?: "-"

        return DriverStatus(
            wlan0Up = sysRes.contains("WLAN0=up"),
            p2p0Up = sysRes.contains("P2P0=present"),
            radiotap0Up = sysRes.contains("RTAP=present"),
            wifiType = typeRes.ifBlank { "-" },
            linkSpeed = speedRes.ifBlank { "-" },
            countryCode = country,
            camEnabled = null,
            mcrSample = mcrRes.ifBlank { "-" },
            pktDelay = delaySummary,
            concurrencySummary = comboLines,
            interfacesRaw = sysRes
        )
    }

    suspend fun setCamMode(enable: Boolean): CommandResult {
        val v = if (enable) "1" else "0"
        return RootShell.exec("echo $v > /proc/net/wlan/setCAM", timeoutMs = 4000)
    }

    suspend fun setCountry(helperPath: String, code: String): CommandResult {
        val clean = code.uppercase().replace(Regex("[^A-Z0-9]"), "").take(2)
        if (clean.length != 2) return CommandResult(-1, "", "Неверный код страны")
        return RootShell.exec(
            "\"$helperPath\" priv wlan0 COUNTRY $clean; [ -x $TERMUX_IW ] && $TERMUX_IW reg set $clean && $TERMUX_IW reg get | head -n 3 || echo OK",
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
