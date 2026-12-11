package com.poli.ztenetaudit.network

import com.poli.ztenetaudit.parser.LanHost
import com.poli.ztenetaudit.parser.LanScanSummary
import com.poli.ztenetaudit.root.RootShell
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import java.security.cert.X509Certificate

object LanAuditor {
    private val auditPorts = listOf(4352, 41794, 631, 9100, 515, 80, 443, 8080, 8443, 22, 23)

    suspend fun scanWlanSubnet(onProgress: (String) -> Unit = {}): LanScanSummary =
        withContext(Dispatchers.IO) {
            onProgress("Чтение параметров wlan0...")
            val addrRes = RootShell.exec("ip -4 -o addr show dev wlan0", timeoutMs = 4000)
            val routeRes = RootShell.exec("ip -4 route show table all dev wlan0", timeoutMs = 4000)
            val linkRes = RootShell.exec("cat /sys/class/net/wlan0/address", timeoutMs = 3000)

            val cidrMatch = Regex("""inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)""").find(addrRes.stdout)
            if (cidrMatch == null) {
                return@withContext LanScanSummary(
                    isolationHint = "wlan0 не подключен к IPv4-сети",
                    scannedAtMs = System.currentTimeMillis()
                )
            }
            val selfIp = cidrMatch.groupValues[1]
            val prefixLen = cidrMatch.groupValues[2].toIntOrNull()?.coerceIn(16, 30) ?: 24
            val gwMatch = Regex("""default\s+via\s+(\d+\.\d+\.\d+\.\d+)""").find(routeRes.stdout)
            val gatewayIp = gwMatch?.groupValues?.get(1) ?: ""
            val selfMac = linkRes.stdout.trim().lowercase()
            val targets = enumerateSubnetIps(selfIp, prefixLen)

            onProgress("Проверка ${targets.size} IP на целевых портах...")
            val portHits = ConcurrentHashMap<String, MutableList<Int>>()
            val bannersMap = ConcurrentHashMap<String, MutableMap<Int, String>>()

            val sem = Semaphore(48)
            coroutineScope {
                targets.map { ip ->
                    async {
                        sem.withPermit {
                            val open = mutableListOf<Int>()
                            val banners = mutableMapOf<Int, String>()
                            for (port in auditPorts) {
                                val banner = probePort(ip, port)
                                if (banner != null) {
                                    open.add(port)
                                    if (banner.isNotBlank()) banners[port] = banner
                                }
                            }
                            if (open.isNotEmpty()) {
                                portHits[ip] = open
                                bannersMap[ip] = banners
                            }
                        }
                    }
                }.awaitAll()
            }

            onProgress("Чтение ARP-таблицы ядра...")
            val arpRes = RootShell.exec("cat /proc/net/arp", timeoutMs = 3000)
            val arpEntries = parseArpTable(arpRes.stdout)

            val allIps = (arpEntries.keys + portHits.keys + listOfNotNull(
                gatewayIp.takeIf { it.isNotBlank() },
                selfIp
            )).distinct().sortedBy { ipToInt(it).toUInt() }

            val hosts = allIps.map { ip ->
                val mac = if (ip == selfIp && selfMac.isNotBlank()) selfMac else (arpEntries[ip] ?: "")
                val randomized = isLocallyAdministeredMac(mac)
                val openPorts = portHits[ip]?.sorted() ?: emptyList()
                val banners = bannersMap[ip] ?: emptyMap()
                val isGw = ip == gatewayIp
                val isSelf = ip == selfIp
                val role = classifyDevice(openPorts, banners, isGw, isSelf)
                val warnings = buildWarnings(openPorts, banners, randomized, isGw)
                LanHost(
                    ip = ip,
                    mac = mac.ifBlank { "-" },
                    isRandomizedMac = randomized,
                    isGateway = isGw,
                    isSelf = isSelf,
                    openPorts = openPorts,
                    serviceBanners = banners,
                    deviceRole = role,
                    warnings = warnings
                )
            }

            val peerCount = hosts.count { !it.isGateway && !it.isSelf && it.mac != "-" }
            val isolationHint = when {
                peerCount == 0 -> "Виден только шлюз (вероятна Client Isolation или пустая сеть)"
                else -> "Client Isolation отключена: видно $peerCount клиентских узлов в L2/L3"
            }

            LanScanSummary(
                wlanIp = selfIp,
                cidr = "$selfIp/$prefixLen",
                prefixLen = prefixLen,
                gatewayIp = gatewayIp,
                selfMac = selfMac,
                isolationHint = isolationHint,
                hosts = hosts,
                scannedAtMs = System.currentTimeMillis()
            )
        }

    fun isLocallyAdministeredMac(mac: String): Boolean {
        val clean = mac.trim().split(":")
        if (clean.size != 6) return false
        val firstByte = clean[0].toIntOrNull(16) ?: return false
        return (firstByte and 0x02) != 0 && (firstByte and 0x01) == 0
    }

    fun parseArpTable(raw: String): Map<String, String> {
        val result = linkedMapOf<String, String>()
        raw.lineSequence().drop(1).forEach { line ->
            val parts = line.trim().split(Regex("\\s+"))
            if (parts.size >= 4) {
                val ip = parts[0]
                val flags = parts[2]
                val mac = parts[3].lowercase()
                if (flags != "0x0" && mac != "00:00:00:00:00:00" && mac.contains(":")) {
                    result[ip] = mac
                }
            }
        }
        return result
    }

    private fun enumerateSubnetIps(ip: String, prefixLen: Int): List<String> {
        val effectivePrefix = if (prefixLen < 22) 24 else prefixLen
        val addr = ipToInt(ip)
        val mask = if (effectivePrefix == 0) 0 else (-1 shl (32 - effectivePrefix))
        val network = addr and mask
        val broadcast = network or mask.inv()
        val list = mutableListOf<String>()
        var cur = network + 1
        while (cur < broadcast && list.size < 1022) {
            list.add(intToIp(cur))
            cur++
        }
        return list
    }

    private fun ipToInt(ip: String): Int {
        val parts = ip.split(".")
        if (parts.size != 4) return 0
        return parts.fold(0) { acc, p -> (acc shl 8) or (p.toIntOrNull()?.and(0xFF) ?: 0) }
    }

    private fun intToIp(v: Int): String {
        return "${(v ushr 24) and 0xFF}.${(v ushr 16) and 0xFF}.${(v ushr 8) and 0xFF}.${v and 0xFF}"
    }

    private fun probePort(ip: String, port: Int): String? {
        return runCatching {
            when (port) {
                443, 8443 -> probeHttps(ip, port)
                80, 8080 -> probeHttp(ip, port)
                4352 -> probePjLink(ip, port)
                22 -> probeBanner(ip, port)
                else -> probeTcpConnect(ip, port)
            }
        }.getOrNull()
    }

    private fun probeTcpConnect(ip: String, port: Int): String? {
        Socket().use { s ->
            s.connect(InetSocketAddress(ip, port), 260)
            return when (port) {
                23 -> "Telnet открыт"
                631 -> "IPP Printer"
                9100 -> "JetDirect RAW"
                515 -> "LPD Printer"
                41794 -> "Crestron CIP"
                else -> ""
            }
        }
    }

    private fun probeBanner(ip: String, port: Int): String? {
        Socket().use { s ->
            s.connect(InetSocketAddress(ip, port), 300)
            s.soTimeout = 350
            val reader = BufferedReader(InputStreamReader(s.getInputStream()))
            val line = runCatching { reader.readLine() }.getOrNull().orEmpty().trim()
            return line.take(80)
        }
    }

    private fun probePjLink(ip: String, port: Int): String? {
        Socket().use { s ->
            s.connect(InetSocketAddress(ip, port), 350)
            s.soTimeout = 450
            val reader = BufferedReader(InputStreamReader(s.getInputStream()))
            val line = runCatching { reader.readLine() }.getOrNull().orEmpty().trim()
            return when {
                line.startsWith("PJLINK 0") -> "PJLINK 0 (без пароля)"
                line.startsWith("PJLINK 1") -> "PJLINK 1 (с паролем)"
                line.isNotEmpty() -> line.take(64)
                else -> "PJLink порт открыт"
            }
        }
    }

    private fun probeHttp(ip: String, port: Int): String? {
        Socket().use { s ->
            s.connect(InetSocketAddress(ip, port), 300)
            s.soTimeout = 450
            val writer = OutputStreamWriter(s.getOutputStream(), Charsets.US_ASCII)
            writer.write("GET / HTTP/1.0\r\nHost: $ip\r\nConnection: close\r\n\r\n")
            writer.flush()
            val text = readSmallResponse(s.getInputStream())
            return extractHttpSummary(text, "HTTP")
        }
    }

    private fun probeHttps(ip: String, port: Int): String? {
        val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        })
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, trustAll, java.security.SecureRandom())
        ctx.socketFactory.createSocket().use { raw ->
            raw.connect(InetSocketAddress(ip, port), 350)
            val ssl = raw as javax.net.ssl.SSLSocket
            ssl.soTimeout = 500
            ssl.startHandshake()
            val writer = OutputStreamWriter(ssl.outputStream, Charsets.US_ASCII)
            writer.write("GET / HTTP/1.0\r\nHost: $ip\r\nConnection: close\r\n\r\n")
            writer.flush()
            val text = readSmallResponse(ssl.inputStream)
            return extractHttpSummary(text, "HTTPS")
        }
    }

    private fun readSmallResponse(stream: java.io.InputStream): String {
        val buf = ByteArray(2048)
        val sb = StringBuilder()
        var total = 0
        runCatching {
            while (total < 4096) {
                val n = stream.read(buf)
                if (n <= 0) break
                sb.append(String(buf, 0, n, Charsets.UTF_8))
                total += n
            }
        }
        return sb.toString()
    }

    private fun extractHttpSummary(raw: String, proto: String): String {
        val title = Regex("""<title[^>]*>(.*?)</title>""", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
            .find(raw)?.groupValues?.get(1)?.replace(Regex("""\s+"""), " ")?.trim()
        val code = Regex("""HTTP/\d\.\d\s+(\d{3})""").find(raw)?.groupValues?.get(1)
        return when {
            !title.isNullOrBlank() -> "$proto ${code ?: ""} | ${title.take(48)}".trim()
            !code.isNullOrBlank() -> "$proto $code"
            else -> "$proto открыт"
        }
    }

    private fun classifyDevice(
        ports: List<Int>,
        banners: Map<Int, String>,
        isGw: Boolean,
        isSelf: Boolean
    ): String {
        if (isSelf) return "Этот ZTE (wlan0)"
        if (ports.contains(4352)) return "Проектор / Доска (PJLink)"
        if (ports.contains(41794)) return "Контроллер AV (Crestron)"
        if (ports.any { it == 631 || it == 9100 || it == 515 }) return "Сетевой принтер"
        if (isGw) return "Шлюз / Роутер"
        val httpText = banners.values.joinToString(" ").lowercase()
        if (httpText.contains("benq") || httpText.contains("epson") || httpText.contains("smart")) {
            return "Проектор / Веб-панель"
        }
        if (ports.any { it == 80 || it == 443 || it == 8080 || it == 8443 }) return "Веб-узел / Панель"
        if (ports.contains(22) || ports.contains(23)) return "Сетевой хост (SSH/Telnet)"
        return "Клиент L2"
    }

    private fun buildWarnings(
        ports: List<Int>,
        banners: Map<Int, String>,
        randomizedMac: Boolean,
        isGw: Boolean
    ): List<String> = buildList {
        if (banners[4352]?.contains("PJLINK 0") == true) {
            add("PJLink без пароля (удаленное управление проектором)")
        }
        if (ports.contains(23)) add("Открыт Telnet (нешифрованный порт 23)")
        if (ports.contains(9100)) add("Открыт JetDirect RAW (9100)")
        if (randomizedMac && !isGw) add("Рандомизированный MAC")
    }
}
