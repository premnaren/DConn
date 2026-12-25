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
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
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
                var draftMessage by remember { mutableStateOf("") }
                val uiScope = rememberCoroutineScope()

                Surface(modifier = Modifier.fillMaxSize()) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Text(
                            text = "${DConnSharedInfo.APP_NAME} — Android BLE Mesh",
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold,
                        )

                        Card(modifier = Modifier.fillMaxWidth()) {
                            Column(
                                modifier = Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Text("Radio: ${snapshot.radioState} | Active: ${snapshot.isRunning}")
                                Text("Epoch: ${snapshot.activeEpoch} | wireID: ${snapshot.activeWireIDHex.ifEmpty { "—" }}")
                                Text("Fingerprint: ${snapshot.shortFingerprintHex.ifEmpty { "—" }}")
                                Text("Peers: ${snapshot.connectedPeerHandles.size} connected / ${snapshot.discoveredPeerHandles.size} discovered")
                                Text("Relayed Blindly: ${snapshot.blindlyRelayedCount} | Last: ${snapshot.lastEventSummary}")
                                caps?.let { c ->
                                    if (c.missingPermissions.isNotEmpty()) {
                                        Text(
                                            text = "Missing permissions: ${c.missingPermissions.joinToString { it.substringAfterLast('.') }}",
                                            color = MaterialTheme.colorScheme.error,
                                        )
                                    } else if (!c.hasBleHardware) {
                                        Text("BLE hardware unsupported on this device", color = MaterialTheme.colorScheme.error)
                                    } else if (!c.isBluetoothEnabled) {
                                        Text("Enable Bluetooth in Android Settings", color = MaterialTheme.colorScheme.error)
                                    }
                                }
                            }
                        }

                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (caps?.missingPermissions?.isNotEmpty() == true) {
                                Button(onClick = { requestRequiredPermissions() }) {
                                    Text("Grant BLE")
                                }
                            }
                            Button(onClick = { startAndBindMeshService() }) {
                                Text("Start BLE")
                            }
                            OutlinedButton(onClick = { binder?.stopMesh() }) {
                                Text("Stop")
                            }
                            OutlinedButton(
                                onClick = {
                                    uiScope.launch { binder?.runtime?.rotateEpochAndBroadcastUpdates() }
                                },
                                enabled = binder != null,
                            ) {
                                Text("Rotate")
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            OutlinedTextField(
                                value = draftMessage,
                                onValueChange = { draftMessage = it },
                                modifier = Modifier.weight(1f),
                                label = { Text("Mode A Public Mesh message") },
                                singleLine = true,
                            )
                            Button(
                                onClick = {
                                    val text = draftMessage.trim()
                                    if (text.isNotEmpty()) {
                                        draftMessage = ""
                                        uiScope.launch { binder?.runtime?.broadcastPublicMessage(text) }
                                    }
                                },
                                enabled = binder != null && draftMessage.isNotBlank(),
                            ) {
                                Text("Send")
                            }
                        }

                        LazyColumn(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            items(messages, key = { it.id }) { msg ->
                                Card(modifier = Modifier.fillMaxWidth()) {
                                    Column(modifier = Modifier.padding(10.dp)) {
                                        Text(
                                            text = "${if (msg.isPrivate) "[Private]" else "[Public]"} ${msg.senderWireIdHex}",
                                            style = MaterialTheme.typography.labelMedium,
                                            fontWeight = FontWeight.SemiBold,
                                        )
                                        Text(text = msg.content)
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
