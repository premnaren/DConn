package org.dconn.mesh.android

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.IBinder
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.core.content.ContextCompat
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import org.dconn.mesh.DConnSharedInfo
import org.dconn.mesh.ble.AndroidBleCapabilities
import org.dconn.mesh.ble.AndroidBleCapabilityChecker
import org.dconn.mesh.messaging.MeshRuntimeSnapshot
import org.dconn.mesh.platform.StoredMeshMessage

class MainActivity : ComponentActivity() {

    private val binderFlow = MutableStateFlow<DConnBleForegroundService.LocalBinder?>(null)
    private val capabilitiesFlow = MutableStateFlow<AndroidBleCapabilities?>(null)
    private var isBound = false

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) { _ ->
        refreshCapabilitiesAndStartIfReady()
    }

    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            binderFlow.value = service as? DConnBleForegroundService.LocalBinder
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            binderFlow.value = null
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        refreshCapabilitiesAndStartIfReady()

        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                val binder by binderFlow.collectAsState()
                val caps by capabilitiesFlow.collectAsState()
                val snapshot by (binder?.runtime?.snapshot ?: MutableStateFlow(MeshRuntimeSnapshot())).collectAsState()
                val messages by (binder?.messageRepository?.messages ?: MutableStateFlow(emptyList<StoredMeshMessage>())).collectAsState()
                var selectedTab by remember { mutableIntStateOf(0) }
                var publicDraft by remember { mutableStateOf("") }
                var privateDraft by remember { mutableStateOf("") }
                var selectedPeerFingerprintHex by remember { mutableStateOf<String?>(null) }
                val uiScope = rememberCoroutineScope()

                Surface(modifier = Modifier.fillMaxSize()) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text(
                            text = "${DConnSharedInfo.APP_NAME} — Offline Privacy Mesh",
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold,
                        )

                        Card(modifier = Modifier.fillMaxWidth()) {
                            Column(
                                modifier = Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(3.dp),
                            ) {
                                Text("Radio: ${snapshot.radioState} | Active: ${snapshot.isRunning} | Wiped: ${snapshot.isWiped}")
                                Text("Epoch ${snapshot.activeEpoch} | wireID: ${snapshot.activeWireIDHex.ifEmpty { "—" }}")
                                Text("Fingerprint: ${snapshot.shortFingerprintHex.ifEmpty { "—" }} | Peers: ${snapshot.connectedPeerHandles.size} conn / ${snapshot.authenticatedPeerCount} auth")
                                Text("Blind Relays: ${snapshot.blindlyRelayedCount} | ${snapshot.lastEventSummary}")
                                caps?.let { c ->
                                    if (c.missingPermissions.isNotEmpty()) {
                                        Text(
                                            text = "Grant BLE permissions: ${c.missingPermissions.joinToString { it.substringAfterLast('.') }}",
                                            color = MaterialTheme.colorScheme.error,
                                        )
                                    } else if (!c.hasBleHardware) {
                                        Text("BLE hardware unsupported", color = MaterialTheme.colorScheme.error)
                                    } else if (!c.isBluetoothEnabled) {
                                        Text("Bluetooth is powered off", color = MaterialTheme.colorScheme.error)
                                    }
                                }
                            }
                        }

                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (caps?.missingPermissions?.isNotEmpty() == true) {
                                Button(onClick = { requestRequiredPermissions() }) { Text("Permissions") }
                            }
                            Button(
                                onClick = { startAndBindMeshService() },
                                enabled = !snapshot.isWiped,
                            ) { Text("Start") }
                            OutlinedButton(onClick = { binder?.stopMesh() }) { Text("Stop") }
                            OutlinedButton(
                                onClick = { uiScope.launch { binder?.runtime?.rotateEpochAndBroadcastUpdates() } },
                                enabled = binder != null && !snapshot.isWiped,
                            ) { Text("Rotate") }
                            OutlinedButton(
                                onClick = { uiScope.launch { binder?.runtime?.panicWipe() } },
                                enabled = binder != null && !snapshot.isWiped,
                                colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                            ) { Text("Wipe") }
                        }

                        PrimaryTabRow(selectedTabIndex = selectedTab) {
                            Tab(selected = selectedTab == 0, onClick = { selectedTab = 0 }, text = { Text("Public") })
                            Tab(selected = selectedTab == 1, onClick = { selectedTab = 1 }, text = { Text("Private (${snapshot.authenticatedPeerCount})") })
                            Tab(selected = selectedTab == 2, onClick = { selectedTab = 2 }, text = { Text("Privacy") })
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
                                        modifier = Modifier.weight(1f).semantics { contentDescription = "Mode A Public Message Input" },
                                        label = { Text("Mode A Public Mesh") },
                                        singleLine = true,
                                    )
                                    Button(
                                        onClick = {
                                            val text = publicDraft.trim()
                                            if (text.isNotEmpty()) {
                                                publicDraft = ""
                                                uiScope.launch { binder?.runtime?.broadcastPublicMessage(text) }
                                            }
                                        },
                                        enabled = binder != null && publicDraft.isNotBlank() && !snapshot.isWiped,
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
                                            Text("wire=${wp.wireIDHex} (ep ${wp.epoch})")
                                            Button(onClick = { uiScope.launch { binder?.runtime?.initiatePrivateSession(wp.wireIDHex) } }) {
                                                Text("Pair Noise XX")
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
                                                Text("wire=${peer.activeWireID.hexString} | ep=${peer.lastVerifiedEpoch}")
                                            }
                                            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                                OutlinedButton(onClick = { selectedPeerFingerprintHex = fpHex }) {
                                                    Text(if (selected) "Selected" else "Chat")
                                                }
                                                OutlinedButton(onClick = { uiScope.launch { binder?.runtime?.verifyPeerOutOfBand(fpHex) } }) {
                                                    Text("Verify")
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
                                        label = { Text("Mode B Private E2EE DM") },
                                        singleLine = true,
                                    )
                                    Button(
                                        onClick = {
                                            val text = privateDraft.trim()
                                            if (text.isNotEmpty() && targetFp != null) {
                                                privateDraft = ""
                                                uiScope.launch { binder?.runtime?.sendPrivateMessage(text, targetFp) }
                                            }
                                        },
                                        enabled = binder != null && targetFp != null && privateDraft.isNotBlank() && !snapshot.isWiped,
                                    ) { Text("Send DM") }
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
                                        Text("Live Passive Observer Evaluation", fontWeight = FontWeight.Bold)
                                        Text("Observed Wire Frames: ${rep.totalFrames}")
                                        Text("Distinct Sender Wire IDs: ${rep.distinctSenderWireIDs}")
                                        Text("Frame Byte Buckets: ${rep.distinctFrameByteLengths.sorted()}")
                                        Text("Observed Origin TTLs: ${rep.observedOriginTTLs.sorted()}")
                                        Text("Exposed Neighbor Edges: ${rep.exposedNeighborEdges}")
                                        Text("Permanent Secret Leaks: ${rep.permanentSecretLeakCount}")
                                        Text("Cross-Epoch ID Match Rate: ${rep.crossEpochDirectIDMatchRate}")
                                        Text("Encrypted History Store Healthy: ${binder?.messageRepository?.lastPersistenceHealthy ?: false}")
                                        Text("GATT Service: ${DConnSharedInfo.BLE_SERVICE_UUID}")
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        val intent = Intent(this, DConnBleForegroundService::class.java)
        bindService(intent, serviceConnection, Context.BIND_AUTO_CREATE)
        isBound = true
        refreshCapabilitiesAndStartIfReady()
    }

    override fun onStop() {
        if (isBound) {
            unbindService(serviceConnection)
            isBound = false
        }
        super.onStop()
    }

    private fun refreshCapabilitiesAndStartIfReady() {
        val caps = AndroidBleCapabilityChecker.probe(this)
        capabilitiesFlow.value = caps
        if (caps.missingPermissions.isEmpty() && caps.hasBleHardware) {
            startAndBindMeshService()
        }
    }

    private fun requestRequiredPermissions() {
        val perms = (
            AndroidBleCapabilityChecker.requiredBlePermissions() +
                AndroidBleCapabilityChecker.optionalForegroundNotificationPermissions()
            ).distinct().toTypedArray()
        permissionLauncher.launch(perms)
    }

    private fun startAndBindMeshService() {
        val intent = Intent(this, DConnBleForegroundService::class.java).apply {
            action = DConnBleForegroundService.ACTION_START_MESH
        }
        ContextCompat.startForegroundService(this, intent)
        if (!isBound) {
            bindService(intent, serviceConnection, Context.BIND_AUTO_CREATE)
            isBound = true
        }
    }
}
