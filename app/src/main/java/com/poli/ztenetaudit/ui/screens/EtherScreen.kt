package com.poli.ztenetaudit.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.poli.ztenetaudit.MainUiState
import com.poli.ztenetaudit.parser.ApEntry
import com.poli.ztenetaudit.parser.AuditSeverity
import com.poli.ztenetaudit.ui.theme.MonoStyle

@OptIn(ExperimentalLayoutApi::class, ExperimentalMaterial3Api::class)
@Composable
fun EtherScreen(
    state: MainUiState,
    onChannelsChange: (String) -> Unit,
    onBandwidthChange: (Int) -> Unit,
    onSavePcapChange: (Boolean) -> Unit,
    onStart: () -> Unit,
    onStop: () -> Unit,
    onClear: () -> Unit
) {
    var subTab by remember { mutableIntStateOf(0) }
    val sortedAps = remember(state.aps) {
        state.aps.values.sortedWith(
            compareByDescending<ApEntry> { it.severity == AuditSeverity.HIGH }
                .thenByDescending { it.rssi }
        )
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            ElevatedCard(
                colors = CardDefaults.elevatedCardColors(
                    containerColor = MaterialTheme.colorScheme.surfaceContainerLow
                )
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column {
                            Text(
                                text = if (state.sniffRunning) "radiotap0 активен" else "radiotap0 остановлен",
                                style = MaterialTheme.typography.titleMedium,
                                color = if (state.sniffRunning) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = if (state.sniffRunning) {
                                    "Текущий канал хоппинга: ${state.currentHopChannel}"
                                } else {
                                    "Захват RSN, PMF, WPS, EAPOL и Deauth"
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        if (state.sniffRunning) {
                            Surface(
                                color = MaterialTheme.colorScheme.secondaryContainer,
                                shape = RoundedCornerShape(20.dp)
                            ) {
                                Text(
                                    text = "LIVE CH ${state.currentHopChannel}",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSecondaryContainer,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                                )
                            }
                        }
                    }

                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        val presets = listOf(
                            "2.4G (1,6,11)" to "1,6,11",
                            "2.4G Все" to "1,2,3,4,5,6,7,8,9,10,11,12,13",
                            "5G Основные" to "36,40,44,48,52,56,60,64,149,153,157,161",
                            "Комбо" to "1,6,11,36,48,56"
                        )
                        presets.forEach { (label, valStr) ->
                            FilterChip(
                                selected = state.channelsInput == valStr,
                                onClick = { if (!state.sniffRunning) onChannelsChange(valStr) },
                                label = { Text(label) }
                            )
                        }
                    }

                    OutlinedTextField(
                        value = state.channelsInput,
                        onValueChange = onChannelsChange,
                        enabled = !state.sniffRunning,
                        label = { Text("Каналы через запятую") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf(20, 40, 80).forEach { bw ->
                                FilterChip(
                                    selected = state.bandwidthMhz == bw,
                                    onClick = { if (!state.sniffRunning) onBandwidthChange(bw) },
                                    label = { Text("${bw}MHz") }
                                )
                            }
                        }
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text("PCAP", style = MaterialTheme.typography.labelMedium)
                            Spacer(Modifier.width(6.dp))
                            Switch(
                                checked = state.savePcap,
                                onCheckedChange = onSavePcapChange,
                                enabled = !state.sniffRunning
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Button(
                            onClick = if (state.sniffRunning) onStop else onStart,
                            modifier = Modifier.weight(1f),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = if (state.sniffRunning) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
                                contentColor = if (state.sniffRunning) MaterialTheme.colorScheme.onError else MaterialTheme.colorScheme.onPrimary
                            )
                        ) {
                            Icon(
                                imageVector = if (state.sniffRunning) Icons.Default.Stop else Icons.Default.PlayArrow,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(if (state.sniffRunning) "Стоп и восстановить wlan0" else "Запустить Monitor Mode")
                        }
                        IconButton(onClick = onClear, enabled = !state.sniffRunning) {
                            Icon(Icons.Default.DeleteSweep, contentDescription = "Очистить")
                        }
                    }
                }
            }
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                MetricTile("Точки AP", state.aps.size.toString(), Modifier.weight(1f), MaterialTheme.colorScheme.primary)
                MetricTile(
                    "EAPOL",
                    state.eapols.size.toString(),
                    Modifier.weight(1f),
                    if (state.eapols.isNotEmpty()) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.onSurfaceVariant
                )
                MetricTile(
                    "Deauth",
                    state.deauths.size.toString(),
                    Modifier.weight(1f),
                    if (state.deauths.isNotEmpty()) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant
                )
                MetricTile("Probes", state.probes.size.toString(), Modifier.weight(1f), MaterialTheme.colorScheme.tertiary)
            }
        }

        item {
            val labels = listOf("AP (${sortedAps.size})", "События (${state.eapols.size + state.deauths.size})", "Probes (${state.probes.size})")
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                labels.forEachIndexed { idx, title ->
                    SegmentedButton(
                        selected = subTab == idx,
                        onClick = { subTab = idx },
                        shape = SegmentedButtonDefaults.itemShape(idx, labels.size)
                    ) {
                        Text(title, maxLines = 1)
                    }
                }
            }
        }

        when (subTab) {
            0 -> {
                if (sortedAps.isEmpty()) {
                    item { EmptyHintCard("Нажми «Запустить Monitor Mode», чтобы увидеть RSN/PMF/WPS точек вокруг.") }
                } else {
                    items(sortedAps, key = { it.bssid }) { ap ->
                        ApCard(ap)
                    }
                }
            }
            1 -> {
                if (state.eapols.isEmpty() && state.deauths.isEmpty()) {
                    item { EmptyHintCard("Пока не зафиксировано EAPOL-фреймов или Deauth/Disassoc атак.") }
                } else {
                    items(state.eapols) { ev ->
                        ElevatedCard(
                            colors = CardDefaults.elevatedCardColors(
                                containerColor = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.45f)
                            )
                        ) {
                            Column(modifier = Modifier.padding(12.dp)) {
                                Text("${ev.kind} (M${ev.msgNum}) | AP ${ev.bssid}", fontWeight = FontWeight.SemiBold)
                                Text("SA ${ev.sa} -> DA ${ev.da}", style = MonoStyle, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                    items(state.deauths) { d ->
                        ElevatedCard(
                            colors = CardDefaults.elevatedCardColors(
                                containerColor = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.55f)
                            )
                        ) {
                            Column(modifier = Modifier.padding(12.dp)) {
                                Text("${d.subType.uppercase()} | reason=${d.reason} | ch ${d.channel}", fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.error)
                                Text("BSSID ${d.bssid} | SA ${d.sa} -> DA ${d.da}", style = MonoStyle)
                            }
                        }
                    }
                }
            }
            else -> {
                if (state.probes.isEmpty()) {
                    item { EmptyHintCard("Probe-запросы клиентов появятся здесь по мере сканирования.") }
                } else {
                    items(state.probes) { p ->
                        ElevatedCard(
                            colors = CardDefaults.elevatedCardColors(
                                containerColor = MaterialTheme.colorScheme.surfaceContainer
                            )
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(12.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column {
                                    Text(p.ssid, fontWeight = FontWeight.Medium)
                                    Text("${p.sa} | ch ${p.channel}", style = MonoStyle, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                                Text("${p.rssi} dBm", style = MonoStyle, color = MaterialTheme.colorScheme.primary)
                            }
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ApCard(ap: ApEntry) {
    val container = when (ap.severity) {
        AuditSeverity.HIGH -> MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.35f)
        AuditSeverity.MEDIUM -> MaterialTheme.colorScheme.surfaceContainerHigh
        AuditSeverity.LOW -> MaterialTheme.colorScheme.surfaceContainerLow
    }
    ElevatedCard(colors = CardDefaults.elevatedCardColors(containerColor = container)) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.Top
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = ap.displaySsid,
                        style = MaterialTheme.typography.titleMedium,
                        color = if (ap.hidden) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.onSurface
                    )
                    Text(
                        text = "${ap.bssid}  |  beacons: ${ap.beaconCount}",
                        style = MonoStyle,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Column(horizontalAlignment = Alignment.End) {
                    Text("${ap.rssi} dBm", style = MonoStyle, color = rssiColor(ap.rssi), fontWeight = FontWeight.Bold)
                    Text("CH ${ap.channel}", style = MonoStyle, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                AuditBadge(ap.security, if (ap.security == "OPEN") MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary)
                AuditBadge(ap.cipher, if (ap.cipher.contains("TKIP")) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.secondary)
                AuditBadge("PMF: ${ap.pmf}", if (ap.pmf == "None") MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.secondary)
                if (ap.wps) AuditBadge("WPS ON", MaterialTheme.colorScheme.error)
                if (ap.evilTwinWarning) AuditBadge("EVIL TWIN?", MaterialTheme.colorScheme.error)
            }
        }
    }
}

@Composable
private fun MetricTile(label: String, value: String, modifier: Modifier, accent: Color) {
    Surface(
        modifier = modifier,
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainerLow
    ) {
        Column(
            modifier = Modifier.padding(vertical = 10.dp, horizontal = 8.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(value, style = MaterialTheme.typography.titleLarge, color = accent)
            Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
fun AuditBadge(text: String, color: Color) {
    Box(
        modifier = Modifier
            .background(color.copy(alpha = 0.16f), RoundedCornerShape(8.dp))
            .padding(horizontal = 8.dp, vertical = 3.dp)
    ) {
        Text(text, style = MaterialTheme.typography.labelMedium, color = color)
    }
}

@Composable
fun EmptyHintCard(text: String) {
    ElevatedCard(
        colors = CardDefaults.elevatedCardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.fillMaxWidth().padding(16.dp)
        )
    }
}

private fun rssiColor(rssi: Int): Color = when {
    rssi >= -55 -> Color(0xFF7CE69B)
    rssi >= -72 -> Color(0xFFFFB77C)
    else -> Color(0xFFFFB4AB)
}
