package org.dconn.mesh.windows

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.dconn.mesh.DConnSharedInfo
import org.dconn.mesh.ble.WindowsBleCapabilities
import org.dconn.mesh.ble.WindowsBleCapabilityProbe
import org.dconn.mesh.ble.WindowsBleTransport
import org.dconn.mesh.messaging.DConnMeshNode
import org.dconn.mesh.messaging.DConnMeshRuntime
import org.dconn.mesh.platform.DesktopPlatformLogger
import org.dconn.mesh.platform.DesktopSystemClock
import org.dconn.mesh.storage.EncryptedMessageRepository
import org.dconn.mesh.storage.WindowsDpapiSecretStore

fun main() = application {
    Window(
        onCloseRequest = ::exitApplication,
        title = "${DConnSharedInfo.APP_NAME} Desktop (${DConnSharedInfo.MIGRATION_PHASE})",
    ) {
        val runtimeScope = remember { CoroutineScope(SupervisorJob() + Dispatchers.Default) }
        val logger = remember { DesktopPlatformLogger() }
        val keyStore = remember { WindowsDpapiSecretStore() }
        val repository = remember { EncryptedMessageRepository(secretStore = keyStore) }
        val meshRuntime = remember {
            val node = DConnMeshNode(
                label = "DConn-Windows",
                secretStore = keyStore,
                clock = DesktopSystemClock,
            )
            val transport = WindowsBleTransport(clock = DesktopSystemClock, logger = logger)
            DConnMeshRuntime(
                meshNode = node,
                transport = transport,
                logger = logger,
                messageRepository = repository,
                scope = runtimeScope,
            )
        }

        DisposableEffect(Unit) {
            onDispose {
                runtimeScope.launch { meshRuntime.stop() }
                runtimeScope.cancel()
            }
        }

        MaterialTheme(colorScheme = darkColorScheme()) {
            val snapshot by meshRuntime.snapshot.collectAsState()
            val messages by repository.messages.collectAsState()
            var selectedTab by remember { mutableIntStateOf(0) }
            var publicDraft by remember { mutableStateOf("") }
            var privateDraft by remember { mutableStateOf("") }
            var selectedPeerFingerprintHex by remember { mutableStateOf<String?>(null) }
            var currentCaps by remember {
                mutableStateOf(
                    WindowsBleCapabilities(
                        isWindowsHost = WindowsDpapiSecretStore.isWindowsHost(),
                        bridgeAvailable = false,
                        diagnosticMessage = "Probing WinRT Bluetooth hardware...",
                    ),
                )
            }
            var isProbing by remember { mutableStateOf(false) }
            val uiScope = rememberCoroutineScope()

            LaunchedEffect(Unit) {
                isProbing = true
                currentCaps = withContext(Dispatchers.IO) { WindowsBleCapabilityProbe.probe() }
                isProbing = false
            }

            Surface(modifier = Modifier.fillMaxSize()) {
                Column(
                    modifier = Modifier.padding(20.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text(
                        text = "${DConnSharedInfo.APP_NAME} — Windows 11 BLE Mesh",
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                    )

                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Text("Radio: ${snapshot.radioState} | Active: ${snapshot.isRunning} | Wiped: ${snapshot.isWiped}")
                            Text("Epoch ${snapshot.activeEpoch} | wireID: ${snapshot.activeWireIDHex} | Fingerprint: ${snapshot.shortFingerprintHex}")
                            Text("Peers: ${snapshot.connectedPeerHandles.size} conn / ${snapshot.discoveredPeerHandles.size} disc / ${snapshot.authenticatedPeerCount} auth | Blind relays: ${snapshot.blindlyRelayedCount}")
                            Text("WinRT: available=${currentCaps.bridgeAvailable} LE=${currentCaps.isLowEnergySupported} Central=${currentCaps.isCentralSupported} Peripheral=${currentCaps.isPeripheralSupported} (${currentCaps.radioName.ifBlank { currentCaps.diagnosticMessage }})")
                            Text("Last Event: ${snapshot.lastEventSummary}")
                        }
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { uiScope.launch { meshRuntime.start() } },
                            enabled = !snapshot.isWiped,
                        ) { Text("Start BLE") }
                        OutlinedButton(onClick = { uiScope.launch { meshRuntime.stop() } }) { Text("Stop BLE") }
                        OutlinedButton(
                            onClick = {
                                if (!isProbing) {
                                    isProbing = true
                                    uiScope.launch {
                                        currentCaps = withContext(Dispatchers.IO) { WindowsBleCapabilityProbe.probe() }
                                        isProbing = false
                                    }
                                }
                            },
                            enabled = !isProbing,
                        ) { Text(if (isProbing) "Probing..." else "Probe Hardware") }
                        OutlinedButton(
                            onClick = { uiScope.launch { meshRuntime.sendRestrictedAnnouncement() } },
                            enabled = !snapshot.isWiped,
                        ) { Text("Announce") }
                        OutlinedButton(
                            onClick = { uiScope.launch { meshRuntime.rotateEpochAndBroadcastUpdates() } },
                            enabled = !snapshot.isWiped,
                        ) { Text("Rotate Epoch") }
                        OutlinedButton(
                            onClick = { uiScope.launch { meshRuntime.panicWipe() } },
                            enabled = !snapshot.isWiped,
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                        ) { Text("Panic Wipe") }
                    }

                    PrimaryTabRow(selectedTabIndex = selectedTab) {
                        Tab(selected = selectedTab == 0, onClick = { selectedTab = 0 }, text = { Text("Mode A: Public Mesh") })
                        Tab(selected = selectedTab == 1, onClick = { selectedTab = 1 }, text = { Text("Mode B: Private P2P (${snapshot.authenticatedPeerCount})") })
                        Tab(selected = selectedTab == 2, onClick = { selectedTab = 2 }, text = { Text("Privacy & Diagnostics") })
                    }

                    when (selectedTab) {
                        0 -> {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                OutlinedTextField(
                                    value = publicDraft,
                                    onValueChange = { publicDraft = it },
                                    modifier = Modifier.weight(1f).semantics { contentDescription = "Mode A Public Mesh Input" },
                                    label = { Text("Mode A Public Mesh broadcast") },
                                    singleLine = true,
                                )
                                Button(
                                    onClick = {
                                        val text = publicDraft.trim()
                                        if (text.isNotEmpty()) {
                                            publicDraft = ""
                                            uiScope.launch { meshRuntime.broadcastPublicMessage(text) }
                                        }
                                    },
                                    enabled = publicDraft.isNotBlank() && !snapshot.isWiped,
                                ) { Text("Send") }
                            }
                            LazyColumn(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                items(messages.filter { !it.isPrivate }, key = { it.id }) { msg ->
                                    Card(modifier = Modifier.fillMaxWidth()) {
                                        Column(modifier = Modifier.padding(10.dp)) {
                                            Text(
                                                text = "${if (msg.isOutgoing) "Self" else "Peer"} [${msg.senderWireIdHex}]",
                                                style = MaterialTheme.typography.labelMedium,
                                                fontWeight = FontWeight.SemiBold,
                                            )
                                            Text(msg.content)
                                        }
                                    }
                                }
                            }
                        }
                        1 -> {
                            Text("Discovered Wire Peers (${snapshot.discoveredWirePeers.size})", fontWeight = FontWeight.SemiBold)
                            for (wp in snapshot.discoveredWirePeers) {
                                Card(modifier = Modifier.fillMaxWidth()) {
                                    Row(
                                        modifier = Modifier.padding(8.dp).fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                    ) {
                                        Text("wireID=${wp.wireIDHex} | epoch=${wp.epoch}")
                                        Button(onClick = { uiScope.launch { meshRuntime.initiatePrivateSession(wp.wireIDHex) } }) {
                                            Text("Pair (Noise XX)")
                                        }
                                    }
                                }
                            }
                            Text("Authenticated Peers (${snapshot.authenticatedPeers.size})", fontWeight = FontWeight.SemiBold)
                            for (peer in snapshot.authenticatedPeers) {
                                val fpHex = peer.fingerprint.hexString
                                val selected = selectedPeerFingerprintHex == fpHex
                                Card(modifier = Modifier.fillMaxWidth()) {
                                    Row(
                                        modifier = Modifier.padding(8.dp).fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text("${peer.fingerprint.shortPrefixHex} (${peer.trustTier})", fontWeight = FontWeight.SemiBold)
                                            Text("wire=${peer.activeWireID.hexString} | ep=${peer.lastVerifiedEpoch} | established=${peer.isSessionEstablished}")
                                        }
                                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            OutlinedButton(onClick = { selectedPeerFingerprintHex = fpHex }) {
                                                Text(if (selected) "Selected" else "Select")
                                            }
                                            OutlinedButton(onClick = { uiScope.launch { meshRuntime.verifyPeerOutOfBand(fpHex) } }) {
                                                Text("Verify OOB")
                                            }
                                        }
                                    }
                                }
                            }
                            val targetFp = selectedPeerFingerprintHex ?: snapshot.authenticatedPeers.firstOrNull()?.fingerprint?.hexString
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                OutlinedTextField(
                                    value = privateDraft,
                                    onValueChange = { privateDraft = it },
                                    modifier = Modifier.weight(1f),
                                    label = { Text("Mode B Encrypted P2P DM") },
                                    singleLine = true,
                                )
                                Button(
                                    onClick = {
                                        val text = privateDraft.trim()
                                        if (text.isNotEmpty() && targetFp != null) {
                                            privateDraft = ""
                                            uiScope.launch { meshRuntime.sendPrivateMessage(text, targetFp) }
                                        }
                                    },
                                    enabled = targetFp != null && privateDraft.isNotBlank() && !snapshot.isWiped,
                                ) { Text("Send Encrypted") }
                            }
                            LazyColumn(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                items(messages.filter { it.isPrivate }, key = { it.id }) { msg ->
                                    Card(modifier = Modifier.fillMaxWidth()) {
                                        Column(modifier = Modifier.padding(10.dp)) {
                                            Text(
                                                text = "${if (msg.isOutgoing) "To peer" else "From"} [${msg.senderWireIdHex}]",
                                                style = MaterialTheme.typography.labelMedium,
                                                fontWeight = FontWeight.SemiBold,
                                            )
                                            Text(msg.content)
                                        }
                                    }
                                }
                            }
                        }
                        else -> {
                            val rep = snapshot.observerReport
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(
                                    modifier = Modifier.padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    Text("Live Passive Observer Evaluation (Phase G)", fontWeight = FontWeight.Bold)
                                    Text("Captured Wire Frames: ${rep.totalFrames}")
                                    Text("Distinct Sender Wire IDs: ${rep.distinctSenderWireIDs}")
                                    Text("Observed Bucket Sizes (B): ${rep.distinctFrameByteLengths.sorted()}")
                                    Text("Observed Origin TTLs: ${rep.observedOriginTTLs.sorted()}")
                                    Text("Exposed Neighbor Edges: ${rep.exposedNeighborEdges}")
                                    Text("Permanent Secret Leaks: ${rep.permanentSecretLeakCount}")
                                    Text("Cross-Epoch Direct ID Reuse Rate: ${rep.crossEpochDirectIDMatchRate}")
                                    Text("DPAPI Encrypted History Healthy: ${repository.lastPersistenceHealthy}")
                                    Text("GATT Service UUID: ${DConnSharedInfo.BLE_SERVICE_UUID}")
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
