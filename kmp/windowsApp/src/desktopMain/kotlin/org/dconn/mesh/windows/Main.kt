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
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import org.dconn.mesh.DConnSharedInfo
import org.dconn.mesh.ble.WindowsBleCapabilityProbe
import org.dconn.mesh.ble.WindowsBleTransport
import org.dconn.mesh.messaging.DConnMeshNode
import org.dconn.mesh.messaging.DConnMeshRuntime
import org.dconn.mesh.platform.DesktopPlatformLogger
import org.dconn.mesh.platform.DesktopSystemClock
import org.dconn.mesh.storage.InMemoryMessageRepository
import org.dconn.mesh.storage.WindowsDpapiSecretStore

fun main() = application {
    Window(
        onCloseRequest = ::exitApplication,
        title = "${DConnSharedInfo.APP_NAME} Desktop (Windows BLE)",
    ) {
        val runtimeScope = remember { CoroutineScope(SupervisorJob() + Dispatchers.Default) }
        val repository = remember { InMemoryMessageRepository() }
        val logger = remember { DesktopPlatformLogger() }
        val capabilities = remember { WindowsBleCapabilityProbe.probe() }
        val meshRuntime = remember {
            val store = WindowsDpapiSecretStore()
            val node = DConnMeshNode(
                label = "DConn-Windows",
                secretStore = store,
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
            var draftMessage by remember { mutableStateOf("") }
            var currentCaps by remember { mutableStateOf(capabilities) }
            val uiScope = rememberCoroutineScope()

            Surface(modifier = Modifier.fillMaxSize()) {
                Column(
                    modifier = Modifier.padding(20.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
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
                            Text("Radio: ${snapshot.radioState} | Active: ${snapshot.isRunning}")
                            Text("Epoch: ${snapshot.activeEpoch} | wireID: ${snapshot.activeWireIDHex}")
                            Text("Fingerprint: ${snapshot.shortFingerprintHex} | GATT: ${DConnSharedInfo.BLE_SERVICE_UUID}")
                            Text("Peers: ${snapshot.connectedPeerHandles.size} connected / ${snapshot.discoveredPeerHandles.size} discovered | Blind relays: ${snapshot.blindlyRelayedCount}")
                            Text(
                                text = "WinRT Bridge: available=${currentCaps.bridgeAvailable} LE=${currentCaps.isLowEnergySupported} Central=${currentCaps.isCentralSupported} Peripheral=${currentCaps.isPeripheralSupported} (${currentCaps.radioName.ifBlank { currentCaps.diagnosticMessage }})",
                            )
                            Text("Last Event: ${snapshot.lastEventSummary}")
                        }
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = { uiScope.launch { meshRuntime.start() } }) {
                            Text("Start BLE")
                        }
                        OutlinedButton(onClick = { uiScope.launch { meshRuntime.stop() } }) {
                            Text("Stop BLE")
                        }
                        OutlinedButton(onClick = { currentCaps = WindowsBleCapabilityProbe.probe() }) {
                            Text("Probe Hardware")
                        }
                        OutlinedButton(onClick = { uiScope.launch { meshRuntime.rotateEpochAndBroadcastUpdates() } }) {
                            Text("Rotate Epoch")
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
                            label = { Text("Mode A Public Mesh broadcast") },
                            singleLine = true,
                        )
                        Button(
                            onClick = {
                                val text = draftMessage.trim()
                                if (text.isNotEmpty()) {
                                    draftMessage = ""
                                    uiScope.launch { meshRuntime.broadcastPublicMessage(text) }
                                }
                            },
                            enabled = draftMessage.isNotBlank(),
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
