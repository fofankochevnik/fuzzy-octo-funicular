package com.poli.ztenetaudit.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.poli.ztenetaudit.MainUiState
import com.poli.ztenetaudit.parser.SavedWifiProfile
import com.poli.ztenetaudit.ui.theme.MonoStyle

@Composable
fun ProfilesScreen(
    state: MainUiState,
    onLoadProfiles: () -> Unit,
    onTogglePasswords: () -> Unit,
    onCopy: (String, String) -> Unit,
    onExportReport: () -> Unit
) {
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
                    Text("Профили WifiConfigStore.xml и отчет", style = MaterialTheme.typography.titleMedium)
                    Text(
                        text = "Проверка сохраненных паролей на слабые паттерны (только цифры, длина < 8, словарные) и выгрузка сводного аудита в /sdcard/Download.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Button(
                            onClick = onLoadProfiles,
                            enabled = !state.profilesLoading,
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Default.Key, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(if (state.profilesLoading) "Чтение..." else "Прочитать профили")
                        }
                        IconButton(onClick = onTogglePasswords) {
                            Icon(
                                imageVector = if (state.showPasswords) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                                contentDescription = "Показать пароли"
                            )
                        }
                    }

                    OutlinedButton(
                        onClick = onExportReport,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Download, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Сохранить отчет (.md + .json) в Download")
                    }

                    if (state.lastReportPath.isNotBlank()) {
                        Text("Последний отчет: ${state.lastReportPath}", style = MonoStyle, color = MaterialTheme.colorScheme.secondary)
                    }
                }
            }
        }

        if (state.profiles.isEmpty()) {
            item {
                EmptyHintCard("Нажми «Прочитать профили», чтобы проанализировать /data/misc/wifi/WifiConfigStore.xml под root.")
            }
        } else {
            items(state.profiles, key = { "${it.ssid}_${it.keyMgmt}" }) { p ->
                ProfileCard(
                    profile = p,
                    reveal = state.showPasswords,
                    onCopy = onCopy
                )
            }
        }
    }
}

@Composable
private fun ProfileCard(
    profile: SavedWifiProfile,
    reveal: Boolean,
    onCopy: (String, String) -> Unit
) {
    val isWeak = profile.weakReasons.isNotEmpty()
    ElevatedCard(
        colors = CardDefaults.elevatedCardColors(
            containerColor = if (isWeak) MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.28f) else MaterialTheme.colorScheme.surfaceContainerLow
        )
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(profile.ssid, style = MaterialTheme.typography.titleMedium)
                    Text(
                        text = "${profile.keyMgmt}${if (profile.hiddenSsid) " | Скрытая" else ""}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                AuditBadge(
                    profile.strengthLabel,
                    when (profile.strengthLabel) {
                        "Без шифрования", "Слабый" -> MaterialTheme.colorScheme.error
                        "Надежный" -> MaterialTheme.colorScheme.secondary
                        else -> MaterialTheme.colorScheme.primary
                    }
                )
            }

            if (profile.preSharedKey.isNotEmpty()) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = if (reveal) profile.preSharedKey else "*".repeat(profile.preSharedKey.length.coerceAtLeast(8)),
                        style = MonoStyle,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    IconButton(onClick = { onCopy(profile.ssid, profile.preSharedKey) }) {
                        Icon(Icons.Default.ContentCopy, contentDescription = "Копировать пароль", modifier = Modifier.size(18.dp))
                    }
                }
            }

            profile.weakReasons.forEach { reason ->
                Text("! $reason", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            }
        }
    }
}
