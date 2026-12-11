package com.poli.ztenetaudit.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.poli.ztenetaudit.MainUiState
import com.poli.ztenetaudit.ui.theme.MonoStyle

@OptIn(ExperimentalLayoutApi::class, ExperimentalMaterial3Api::class)
@Composable
fun DriverScreen(
    state: MainUiState,
    onRefresh: () -> Unit,
    onToggleCam: (Boolean) -> Unit,
    onSetCountry: (String) -> Unit,
    onSetBand: (Int) -> Unit,
    onToggleRadiotap: (Boolean) -> Unit,
    onTestMgmtProbe: (Int) -> Unit,
    onMcrOffsetChange: (String) -> Unit,
    onReadMcr: () -> Unit
) {
    val ds = state.driverStatus
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            ElevatedCard(
                colors = CardDefaults.elevatedCardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("CONSYS_6771 / wlan_drv_gen3.ko", style = MaterialTheme.typography.titleMedium)
                        IconButton(onClick = onRefresh, enabled = !state.driverLoading) {
                            Icon(Icons.Default.Refresh, contentDescription = "Обновить")
                        }
                    }

                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        AuditBadge("wlan0: ${if (ds.wlan0Up) "UP" else "DOWN"}", if (ds.wlan0Up) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.error)
                        AuditBadge("p2p0: ${if (ds.p2p0Up) "UP" else "DOWN"}", if (ds.p2p0Up) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.onSurfaceVariant)
                        AuditBadge("radiotap0: ${if (ds.radiotap0Up) "UP" else "OFF"}", if (ds.radiotap0Up) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)
                    }

                    Text(
                        text = "TYPE: ${ds.wifiType}\nLINKSPEED: ${ds.linkSpeed}\nCOUNTRY: ${ds.countryCode}  |  CAM: ${ds.camEnabled ?: "-"}\npktDelay: ${ds.pktDelay}\nMCR: ${ds.mcrSample}",
                        style = MonoStyle,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        item {
            ElevatedCard(
                colors = CardDefaults.elevatedCardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Режим радиочипа и tx/rx тесты", style = MaterialTheme.typography.titleMedium)

                    Text("Питание радио (setCAM)", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                        SegmentedButton(
                            selected = ds.camEnabled == true,
                            onClick = { onToggleCam(true) },
                            shape = SegmentedButtonDefaults.itemShape(0, 2)
                        ) {
                            Text("CAM=1 (без сна)", maxLines = 1)
                        }
                        SegmentedButton(
                            selected = ds.camEnabled == false,
                            onClick = { onToggleCam(false) },
                            shape = SegmentedButtonDefaults.itemShape(1, 2)
                        ) {
                            Text("CAM=0 (PowerSave)", maxLines = 1)
                        }
                    }

                    Text("Регион (COUNTRY / iw reg)", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf("RU", "US", "00").forEach { c ->
                            FilterChip(
                                selected = ds.countryCode == c,
                                onClick = { onSetCountry(c) },
                                label = { Text(c) }
                            )
                        }
                    }

                    Text("Диапазон (SETBAND)", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = { onSetBand(0) }) { Text("Auto") }
                        OutlinedButton(onClick = { onSetBand(1) }) { Text("2.4 GHz") }
                        OutlinedButton(onClick = { onSetBand(2) }) { Text("5 GHz") }
                    }

                    Text("Интерфейс radiotap0 и тест NL80211_CMD_FRAME", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedButton(onClick = { onToggleRadiotap(!ds.radiotap0Up) }) {
                            Text(if (ds.radiotap0Up) "Выкл radiotap0" else "Вкл radiotap0")
                        }
                        Button(onClick = { onTestMgmtProbe(2437) }) {
                            Text("Probe TX 2437MHz")
                        }
                        Button(onClick = { onTestMgmtProbe(5280) }) {
                            Text("Probe TX 5280MHz")
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedTextField(
                            value = state.mcrOffsetInput,
                            onValueChange = onMcrOffsetChange,
                            label = { Text("MCR offset (hex)") },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                        Spacer(Modifier.width(8.dp))
                        Button(onClick = onReadMcr) { Text("Чтение") }
                    }
                }
            }
        }

        item {
            ElevatedCard(
                colors = CardDefaults.elevatedCardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Ограничения phy0 (iw list)", style = MaterialTheme.typography.titleMedium)
                    Text(ds.concurrencySummary, style = MonoStyle, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }

        if (state.driverLogs.isNotEmpty()) {
            item {
                Text("Журнал команд драйвера", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            items(state.driverLogs) { line ->
                ElevatedCard(
                    colors = CardDefaults.elevatedCardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
                ) {
                    Text(line, style = MonoStyle, modifier = Modifier.fillMaxWidth().padding(10.dp))
                }
            }
        }
    }
}
