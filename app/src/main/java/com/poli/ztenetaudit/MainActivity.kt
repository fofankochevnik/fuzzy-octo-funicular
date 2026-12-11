package com.poli.ztenetaudit

import android.Manifest
import android.content.pm.PackageManager
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lan
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.WifiFind
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AssistChipDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.core.content.ContextCompat
import androidx.lifecycle.viewmodel.compose.viewModel
import com.poli.ztenetaudit.ui.screens.DriverScreen
import com.poli.ztenetaudit.ui.screens.EtherScreen
import com.poli.ztenetaudit.ui.screens.LanAuditScreen
import com.poli.ztenetaudit.ui.screens.ProfilesScreen
import com.poli.ztenetaudit.ui.theme.ZteAuditTheme

class MainActivity : ComponentActivity() {
    private val storagePermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) {}

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.WRITE_EXTERNAL_STORAGE)
            != PackageManager.PERMISSION_GRANTED
        ) {
            storagePermLauncher.launch(Manifest.permission.WRITE_EXTERNAL_STORAGE)
        }
        setContent {
            ZteAuditTheme {
                ZteAuditRoot()
            }
        }
    }
}

private data class NavDest(val title: String, val icon: ImageVector)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ZteAuditRoot(vm: AuditViewModel = viewModel()) {
    val state by vm.ui.collectAsState()
    val snackbarHostState = remember { SnackbarHostState() }
    var selectedTab by remember { mutableIntStateOf(0) }

    val navItems = remember {
        listOf(
            NavDest("Эфир", Icons.Default.WifiFind),
            NavDest("Сеть", Icons.Default.Lan),
            NavDest("Драйвер", Icons.Default.Memory),
            NavDest("Профили", Icons.Default.Key)
        )
    }

    LaunchedEffect(state.snackbarMessage) {
        val msg = state.snackbarMessage
        if (!msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(msg)
            vm.clearSnackbar()
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("ZTE NetAudit") },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surfaceContainerLow
                ),
                actions = {
                    val rootOk = state.rootGranted
                    AssistChip(
                        onClick = { vm.checkRootAndRefreshDriver() },
                        label = {
                            Text(
                                when (rootOk) {
                                    true -> "Root OK"
                                    false -> "Нет Root"
                                    null -> "Root..."
                                }
                            )
                        },
                        colors = AssistChipDefaults.assistChipColors(
                            labelColor = when (rootOk) {
                                true -> MaterialTheme.colorScheme.secondary
                                false -> MaterialTheme.colorScheme.error
                                null -> MaterialTheme.colorScheme.onSurfaceVariant
                            }
                        )
                    )
                }
            )
        },
        bottomBar = {
            NavigationBar(containerColor = MaterialTheme.colorScheme.surfaceContainerLow) {
                navItems.forEachIndexed { idx, dest ->
                    NavigationBarItem(
                        selected = selectedTab == idx,
                        onClick = { selectedTab = idx },
                        icon = { Icon(dest.icon, contentDescription = dest.title) },
                        label = { Text(dest.title) }
                    )
                }
            }
        },
        snackbarHost = { SnackbarHost(snackbarHostState) }
    ) { padding ->
        Box(modifier = Modifier.padding(padding)) {
            when (selectedTab) {
                0 -> EtherScreen(
                    state = state,
                    onChannelsChange = vm::updateChannelsInput,
                    onBandwidthChange = vm::updateBandwidth,
                    onSavePcapChange = vm::updateSavePcap,
                    onStart = vm::startMonitorSniff,
                    onStop = vm::stopMonitorSniff,
                    onClear = vm::clearEtherData
                )
                1 -> LanAuditScreen(
                    state = state,
                    onScan = vm::runLanAudit
                )
                2 -> DriverScreen(
                    state = state,
                    onRefresh = vm::refreshDriverStatus,
                    onToggleCam = vm::toggleCam,
                    onSetCountry = vm::setCountry,
                    onSetBand = vm::setBand,
                    onToggleRadiotap = vm::toggleRadiotapDirect,
                    onTestMgmtProbe = vm::testMgmtProbe,
                    onMcrOffsetChange = vm::updateMcrOffset,
                    onReadMcr = vm::readMcr
                )
                else -> ProfilesScreen(
                    state = state,
                    onLoadProfiles = vm::loadSavedProfiles,
                    onTogglePasswords = vm::toggleShowPasswords,
                    onCopy = vm::copyToClipboard,
                    onExportReport = vm::exportFullReport
                )
            }
        }
    }
}
