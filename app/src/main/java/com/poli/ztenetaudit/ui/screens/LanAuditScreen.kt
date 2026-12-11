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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material3.Button
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.poli.ztenetaudit.MainUiState
import com.poli.ztenetaudit.parser.LanHost
import com.poli.ztenetaudit.ui.theme.MonoStyle

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun LanAuditScreen(
    state: MainUiState,
    onScan: () -> Unit
) {
    var onlyServices by remember { mutableStateOf(false) }
    val summary = state.lanSummary
    val filteredHosts = remember(summary.hosts, onlyServices) {
        if (onlyServices) {
            summary.hosts.filter { it.openPorts.isNotEmpty() || it.warnings.isNotEmpty() || it.isGateway }
        } else {
            summary.hosts
        }
    }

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
                    Text("Аудит подсети wlan0 (BenQ, SMART, принтеры, ARP)", style = MaterialTheme.typography.titleMedium)
                    if (summary.cidr.isNotBlank()) {
                        Text(
                            text = "IP: ${summary.cidr}  |  Шлюз: ${summary.gatewayIp.ifBlank { "-" }}\nMAC: ${summary.selfMac}",
                            style = MonoStyle,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Text(
                        text = summary.isolationHint,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (summary.isolationHint.contains("отключена")) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.secondary
                    )
                    if (state.lanProgress.isNotBlank()) {
                        Text(state.lanProgress, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Button(
                            onClick = onScan,
                            enabled = !state.lanScanning,
                            modifier = Modifier.weight(1f)
                        ) {
                            if (state.lanScanning) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(18.dp),
                                    strokeWidth = 2.dp,
                                    color = MaterialTheme.colorScheme.onPrimary
                                )
                            } else {
                                Icon(Icons.Default.Radar, contentDescription = null, modifier = Modifier.size(18.dp))
                            }
                            Spacer(Modifier.width(8.dp))
                            Text(if (state.lanScanning) "Сканирование..." else "Сканировать подсеть")
                        }
                        FilterChip(
                            selected = onlyServices,
                            onClick = { onlyServices = !onlyServices },
                            label = { Text("Сервисы") }
                        )
                    }
                }
            }
        }

        if (filteredHosts.isEmpty()) {
            item {
                EmptyHintCard("Подключи ZTE к проверяемой Wi-Fi сети и нажми «Сканировать подсеть». Порты: 4352 PJLink, 41794 Crestron, 631/9100/515 принтеры, 80/443/8080/8443 веб, 22/23 SSH/Telnet.")
            }
        } else {
            items(filteredHosts, key = { it.ip }) { host ->
                HostCard(host)
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun HostCard(host: LanHost) {
    val hasCritical = host.warnings.any { it.contains("PJLink без пароля") || it.contains("Telnet") }
    val bg = when {
        hasCritical -> MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.35f)
        host.openPorts.isNotEmpty() -> MaterialTheme.colorScheme.surfaceContainerHigh
        else -> MaterialTheme.colorScheme.surfaceContainerLow
    }
    ElevatedCard(colors = CardDefaults.elevatedCardColors(containerColor = bg)) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text(host.ip, style = MaterialTheme.typography.titleMedium)
                    Text(host.mac, style = MonoStyle, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                AuditBadge(
                    host.deviceRole,
                    if (hasCritical) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
                )
            }

            if (host.openPorts.isNotEmpty()) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    host.openPorts.forEach { port ->
                        AuditBadge(
                            "TCP/$port",
                            if (port == 4352 || port == 23 || port == 9100) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.secondary
                        )
                    }
                }
            }

            host.serviceBanners.forEach { (port, banner) ->
                Text(
                    text = "[$port] $banner",
                    style = MonoStyle,
                    color = MaterialTheme.colorScheme.onSurface
                )
            }

            host.warnings.forEach { w ->
                Text(
                    text = "! $w",
                    style = MaterialTheme.typography.bodySmall,
                    color = if (w.contains("без пароля") || w.contains("Telnet")) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.tertiary
                )
            }
        }
    }
}
