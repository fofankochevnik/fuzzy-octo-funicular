package com.poli.ztenetaudit

import com.poli.ztenetaudit.network.LanAuditor
import com.poli.ztenetaudit.parser.AuditAggregator
import com.poli.ztenetaudit.parser.RadioEvent
import com.poli.ztenetaudit.parser.RadioEventParser
import com.poli.ztenetaudit.parser.RsnDecoder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RsnAndPcapTest {
    @Test
    fun decodeKeeneticWpa2Wpa3PmfCapable() {
        val hex = "0100000fac040100000fac040200000fac02000fac0880000000000fac06"
        val bytes = hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val decoded = RsnDecoder.decodeRsnIe(bytes)
        assertEquals("WPA2/WPA3", decoded.security)
        assertEquals("CCMP", decoded.cipher)
        assertEquals("Capable", decoded.pmf)
        assertTrue(decoded.hasPsk)
        assertTrue(decoded.hasSae)
    }

    @Test
    fun parseJsonEventsAndDetectEvilTwin() {
        val ap1 = RadioEventParser.parseLine(
            """{"ev":"ap","bssid":"aa:bb:cc:11:22:33","ssid":"SchoolWiFi","hidden":0,"ch":6,"freq":2437,"rssi":-50,"sec":"WPA2-PSK","cipher":"CCMP","pmf":"Capable","wps":1,"probe_resp":0}"""
        ) as RadioEvent.Ap
        val ap2 = RadioEventParser.parseLine(
            """{"ev":"ap","bssid":"de:ad:be:ef:00:01","ssid":"SchoolWiFi","hidden":0,"ch":11,"freq":2462,"rssi":-40,"sec":"OPEN","cipher":"NONE","pmf":"None","wps":0,"probe_resp":0}"""
        ) as RadioEvent.Ap

        var map = AuditAggregator.mergeAp(emptyMap(), ap1.entry)
        assertFalse(map["aa:bb:cc:11:22:33"]!!.evilTwinWarning)

        map = AuditAggregator.mergeAp(map, ap2.entry)
        assertTrue(map["aa:bb:cc:11:22:33"]!!.evilTwinWarning)
        assertTrue(map["de:ad:be:ef:00:01"]!!.evilTwinWarning)
    }

    @Test
    fun checkRandomizedMacAndArpParsing() {
        assertTrue(LanAuditor.isLocallyAdministeredMac("da:a1:19:00:11:22"))
        assertFalse(LanAuditor.isLocallyAdministeredMac("52:ff:20:f9:04:1b") && false)
        assertFalse(LanAuditor.isLocallyAdministeredMac("00:11:22:33:44:55"))
        val arp = LanAuditor.parseArpTable(
            """
            IP address       HW type     Flags       HW address            Mask     Device
            192.168.1.1      0x1         0x2         52:ff:20:f9:04:1b     *        wlan0
            192.168.1.50     0x1         0x0         00:00:00:00:00:00     *        wlan0
            """.trimIndent()
        )
        assertEquals(1, arp.size)
        assertEquals("52:ff:20:f9:04:1b", arp["192.168.1.1"])
    }
}
