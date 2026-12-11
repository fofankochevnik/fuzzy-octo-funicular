package com.poli.ztenetaudit.parser

import org.json.JSONObject

sealed class RadioEvent {
    data class Status(val state: String, val channel: Int, val bw: Int) : RadioEvent()
    data class Hop(val channel: Int) : RadioEvent()
    data class Ap(val entry: ApEntry) : RadioEvent()
    data class Probe(val entry: ProbeEntry) : RadioEvent()
    data class Deauth(val entry: DeauthEntry) : RadioEvent()
    data class Eapol(val entry: EapolEntry) : RadioEvent()
    data class Error(val message: String) : RadioEvent()
}

data class RsnDecoded(
    val security: String,
    val cipher: String,
    val pmf: String,
    val hasRsn: Boolean,
    val hasPsk: Boolean,
    val hasSae: Boolean,
    val hasEap: Boolean
)

object RadioEventParser {
    fun parseLine(line: String, nowMs: Long = System.currentTimeMillis()): RadioEvent? {
        val trimmed = line.trim()
        if (!trimmed.startsWith("{")) return null
        return runCatching {
            val obj = JSONObject(trimmed)
            when (obj.optString("ev")) {
                "status" -> RadioEvent.Status(
                    state = obj.optString("state", "unknown"),
                    channel = obj.optInt("ch", 0),
                    bw = obj.optInt("bw", 20)
                )
                "hop" -> RadioEvent.Hop(obj.optInt("ch", 0))
                "ap" -> {
                    val bssid = obj.optString("bssid").lowercase()
                    val ssid = obj.optString("ssid", "")
                    val hidden = obj.optInt("hidden", 0) == 1 || ssid.isEmpty()
                    RadioEvent.Ap(
                        ApEntry(
                            bssid = bssid,
                            ssid = ssid,
                            hidden = hidden,
                            decloakedSsid = if (!hidden) ssid else null,
                            channel = obj.optInt("ch", 0),
                            freqMhz = obj.optInt("freq", 0),
                            rssi = obj.optInt("rssi", -99),
                            security = obj.optString("sec", "OPEN"),
                            cipher = obj.optString("cipher", "NONE"),
                            pmf = obj.optString("pmf", "None"),
                            wps = obj.optInt("wps", 0) == 1,
                            beaconCount = 1,
                            lastSeenMs = nowMs
                        )
                    )
                }
                "probe" -> RadioEvent.Probe(
                    ProbeEntry(
                        sa = obj.optString("sa").lowercase(),
                        ssid = obj.optString("ssid", ""),
                        rssi = obj.optInt("rssi", -99),
                        channel = obj.optInt("ch", 0),
                        lastSeenMs = nowMs
                    )
                )
                "deauth" -> RadioEvent.Deauth(
                    DeauthEntry(
                        subType = obj.optString("sub", "deauth"),
                        bssid = obj.optString("bssid").lowercase(),
                        da = obj.optString("da").lowercase(),
                        sa = obj.optString("sa").lowercase(),
                        reason = obj.optInt("reason", 0),
                        channel = obj.optInt("ch", 0),
                        timestampMs = nowMs
                    )
                )
                "eapol" -> RadioEvent.Eapol(
                    EapolEntry(
                        kind = obj.optString("kind", "EAPOL"),
                        bssid = obj.optString("bssid").lowercase(),
                        da = obj.optString("da").lowercase(),
                        sa = obj.optString("sa").lowercase(),
                        msgNum = obj.optInt("msg", 0),
                        timestampMs = nowMs
                    )
                )
                "error" -> RadioEvent.Error(obj.optString("msg", "unknown error"))
                else -> null
            }
        }.getOrNull()
    }
}

object RsnDecoder {
    fun decodeRsnIe(rsnValue: ByteArray): RsnDecoded {
        if (rsnValue.size < 8) {
            return RsnDecoded("OPEN", "NONE", "None", false, false, false, false)
        }
        var hasCcmp = false
        var hasTkip = false
        var hasPsk = false
        var hasSae = false
        var hasEap = false
        var mfpc = false
        var mfpr = false

        if (rsnValue[2].toInt() == 0x00 && rsnValue[3].toInt() == 0x0f && (rsnValue[4].toInt() and 0xFF) == 0xac) {
            when (rsnValue[5].toInt() and 0xFF) {
                4 -> hasCcmp = true
                2 -> hasTkip = true
            }
        }
        var off = 6
        val pc = ((rsnValue[off].toInt() and 0xFF) or ((rsnValue[off + 1].toInt() and 0xFF) shl 8))
        off += 2
        for (i in 0 until pc) {
            if (off + 4 > rsnValue.size) break
            if (rsnValue[off].toInt() == 0x00 && rsnValue[off + 1].toInt() == 0x0f && (rsnValue[off + 2].toInt() and 0xFF) == 0xac) {
                when (rsnValue[off + 3].toInt() and 0xFF) {
                    4 -> hasCcmp = true
                    2 -> hasTkip = true
                }
            }
            off += 4
        }
        if (off + 2 <= rsnValue.size) {
            val ac = ((rsnValue[off].toInt() and 0xFF) or ((rsnValue[off + 1].toInt() and 0xFF) shl 8))
            off += 2
            for (i in 0 until ac) {
                if (off + 4 > rsnValue.size) break
                if (rsnValue[off].toInt() == 0x00 && rsnValue[off + 1].toInt() == 0x0f && (rsnValue[off + 2].toInt() and 0xFF) == 0xac) {
                    when (rsnValue[off + 3].toInt() and 0xFF) {
                        2, 4, 6 -> hasPsk = true
                        8, 9, 18, 24 -> hasSae = true
                        1, 3, 5, 12 -> hasEap = true
                    }
                }
                off += 4
            }
        }
        if (off + 2 <= rsnValue.size) {
            val cap = ((rsnValue[off].toInt() and 0xFF) or ((rsnValue[off + 1].toInt() and 0xFF) shl 8))
            mfpr = (cap and 0x0040) != 0
            mfpc = (cap and 0x0080) != 0
        }
        val sec = when {
            hasSae && hasPsk -> "WPA2/WPA3"
            hasSae -> "WPA3-SAE"
            hasEap -> "WPA2/3-ENT"
            else -> "WPA2-PSK"
        }
        val cipher = when {
            hasCcmp && hasTkip -> "CCMP+TKIP"
            hasCcmp -> "CCMP"
            hasTkip -> "TKIP"
            else -> "NONE"
        }
        val pmf = when {
            mfpr -> "Required"
            mfpc -> "Capable"
            else -> "None"
        }
        return RsnDecoded(sec, cipher, pmf, true, hasPsk, hasSae, hasEap)
    }

    fun scanPcapBeacons(pcapBytes: ByteArray): List<ApEntry> {
        if (pcapBytes.size < 24) return emptyList()
        val linkType = readLe32(pcapBytes, 20)
        if (linkType != 127L) return emptyList()
        val found = linkedMapOf<String, ApEntry>()
        var off = 24
        while (off + 16 <= pcapBytes.size) {
            val inclLen = readLe32(pcapBytes, off + 8).toInt()
            off += 16
            if (inclLen <= 0 || off + inclLen > pcapBytes.size) break
            val pkt = pcapBytes.copyOfRange(off, off + inclLen)
            off += inclLen
            parseRadiotapBeacon(pkt)?.let { ap ->
                val prev = found[ap.bssid]
                if (prev == null) {
                    found[ap.bssid] = ap
                } else {
                    found[ap.bssid] = prev.copy(
                        beaconCount = prev.beaconCount + 1,
                        ssid = if (ap.ssid.isNotBlank()) ap.ssid else prev.ssid,
                        rssi = ap.rssi
                    )
                }
            }
        }
        return found.values.toList()
    }

    private fun parseRadiotapBeacon(pkt: ByteArray): ApEntry? {
        if (pkt.size < 8) return null
        val rtLen = ((pkt[2].toInt() and 0xFF) or ((pkt[3].toInt() and 0xFF) shl 8))
        if (rtLen < 8 || rtLen >= pkt.size) return null
        val fLen = pkt.size - rtLen
        if (fLen < 36) return null
        val fc0 = pkt[rtLen].toInt() and 0xFF
        val type = (fc0 shr 2) and 0x3
        val subtype = (fc0 shr 4) and 0xF
        if (type != 0 || (subtype != 8 && subtype != 5)) return null
        val bssid = fmtMac(pkt, rtLen + 16)
        val cap = (pkt[rtLen + 34].toInt() and 0xFF) or ((pkt[rtLen + 35].toInt() and 0xFF) shl 8)
        val privacy = (cap and 0x0010) != 0
        var ssid = ""
        var dsCh = 0
        var rsn: RsnDecoded? = null
        var hasWpa = false
        var hasWps = false
        var ie = rtLen + 36
        while (ie + 2 <= pkt.size) {
            val id = pkt[ie].toInt() and 0xFF
            val l = pkt[ie + 1].toInt() and 0xFF
            if (ie + 2 + l > pkt.size) break
            val start = ie + 2
            when (id) {
                0 -> {
                    val raw = pkt.copyOfRange(start, start + l)
                    if (raw.any { it.toInt() != 0 }) {
                        ssid = String(raw, Charsets.UTF_8)
                    }
                }
                3 -> if (l >= 1) dsCh = pkt[start].toInt() and 0xFF
                48 -> rsn = decodeRsnIe(pkt.copyOfRange(start, start + l))
                221 -> if (l >= 4 && pkt[start].toInt() == 0x00 && pkt[start + 1].toInt() == 0x50 && (pkt[start + 2].toInt() and 0xFF) == 0xf2) {
                    val kind = pkt[start + 3].toInt() and 0xFF
                    if (kind == 1) hasWpa = true
                    if (kind == 4) hasWps = true
                }
            }
            ie += 2 + l
        }
        val sec = when {
            !privacy -> "OPEN"
            rsn != null && hasWpa && rsn.security == "WPA2-PSK" -> "WPA/WPA2"
            rsn != null -> rsn.security
            hasWpa -> "WPA-TKIP"
            else -> "WEP"
        }
        return ApEntry(
            bssid = bssid,
            ssid = ssid,
            hidden = ssid.isEmpty(),
            channel = dsCh,
            freqMhz = 0,
            rssi = -60,
            security = sec,
            cipher = rsn?.cipher ?: if (hasWpa) "TKIP" else "NONE",
            pmf = rsn?.pmf ?: "None",
            wps = hasWps
        )
    }

    private fun readLe32(b: ByteArray, off: Int): Long {
        return ((b[off].toLong() and 0xFFL) or
            ((b[off + 1].toLong() and 0xFFL) shl 8) or
            ((b[off + 2].toLong() and 0xFFL) shl 16) or
            ((b[off + 3].toLong() and 0xFFL) shl 24))
    }

    private fun fmtMac(b: ByteArray, off: Int): String {
        return (0 until 6).joinToString(":") { "%02x".format(b[off + it].toInt() and 0xFF) }
    }
}

object AuditAggregator {
    fun mergeAp(current: Map<String, ApEntry>, incoming: ApEntry): Map<String, ApEntry> {
        val next = current.toMutableMap()
        val prev = next[incoming.bssid]
        val merged = if (prev == null) {
            incoming
        } else {
            val resolvedSsid = when {
                incoming.ssid.isNotBlank() -> incoming.ssid
                prev.ssid.isNotBlank() -> prev.ssid
                else -> ""
            }
            val resolvedDecloaked = incoming.decloakedSsid ?: prev.decloakedSsid
            prev.copy(
                ssid = resolvedSsid,
                hidden = resolvedSsid.isEmpty(),
                decloakedSsid = resolvedDecloaked,
                channel = if (incoming.channel > 0) incoming.channel else prev.channel,
                freqMhz = if (incoming.freqMhz > 0) incoming.freqMhz else prev.freqMhz,
                rssi = incoming.rssi,
                security = incoming.security,
                cipher = incoming.cipher,
                pmf = incoming.pmf,
                wps = prev.wps || incoming.wps,
                beaconCount = prev.beaconCount + 1,
                lastSeenMs = incoming.lastSeenMs
            )
        }
        next[incoming.bssid] = merged
        return markEvilTwins(next)
    }

    fun markEvilTwins(aps: Map<String, ApEntry>): Map<String, ApEntry> {
        val bySsid = aps.values
            .filter { it.ssid.isNotBlank() }
            .groupBy { it.ssid }
        val flaggedSsids = bySsid.filter { (_, group) ->
            val secs = group.map { it.security }.distinct()
            secs.size > 1
        }.keys
        return aps.mapValues { (_, ap) ->
            ap.copy(evilTwinWarning = ap.ssid.isNotBlank() && ap.ssid in flaggedSsids)
        }
    }
}
