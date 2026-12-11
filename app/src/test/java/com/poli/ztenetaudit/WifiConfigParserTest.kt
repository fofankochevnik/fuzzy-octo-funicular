package com.poli.ztenetaudit

import com.poli.ztenetaudit.profiles.WifiConfigParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class WifiConfigParserTest {
    @Test
    fun parsesWeakAndStrongProfilesFromXml() {
        val sampleXml = """
            <?xml version='1.0' encoding='utf-8' standalone='yes' ?>
            <WifiConfigStoreData>
                <NetworkList>
                    <Network>
                        <WifiConfiguration>
                            <string name="SSID">&quot;TeacherRoom&quot;</string>
                            <string name="PreSharedKey">&quot;12345678&quot;</string>
                            <boolean name="HiddenSSID" value="false" />
                            <byte-array name="AllowedKeyMgmt" num="1">02</byte-array>
                        </WifiConfiguration>
                    </Network>
                    <Network>
                        <WifiConfiguration>
                            <string name="SSID">&quot;AdminNet_5G&quot;</string>
                            <string name="PreSharedKey">&quot;K9!vX2#pQ8mZ4wL1&quot;</string>
                            <boolean name="HiddenSSID" value="true" />
                            <byte-array name="AllowedKeyMgmt" num="1">02</byte-array>
                        </WifiConfiguration>
                    </Network>
                </NetworkList>
            </WifiConfigStoreData>
        """.trimIndent()

        val list = WifiConfigParser.parseXml(sampleXml)
        assertEquals(2, list.size)
        assertEquals("TeacherRoom", list[0].ssid)
        assertEquals("Слабый", list[0].strengthLabel)
        assertTrue(list[0].weakReasons.isNotEmpty())
        assertEquals("AdminNet_5G", list[1].ssid)
        assertEquals("Надежный", list[1].strengthLabel)
        assertTrue(list[1].hiddenSsid)
        assertTrue(list[1].weakReasons.isEmpty())
    }
}
