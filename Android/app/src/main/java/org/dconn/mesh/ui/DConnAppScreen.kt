package org.dconn.mesh.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.dconn.mesh.ble.DConnBleMeshManager

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DConnAppScreen(
    meshManager: DConnBleMeshManager,
    onRequestBlePermissionsAndStart: () -> Unit
) {
    val state by meshManager.uiState.collectAsState()
    var selectedTab by remember { mutableIntStateOf(0) }
    var aliasDraft by remember { mutableStateOf(state.deviceAlias) }
    var publicDraft by remember { mutableStateOf("") }
    var privateDraft by remember { mutableStateOf("") }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("DConn — ${state.deviceAlias}", fontWeight = FontWeight.Bold)
                        Text(
                            "wireID: ${state.wireIdHex} • Epoch ${state.epoch} • ${state.peers.size} peers",
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                }
            )
        },
        bottomBar = {
            NavigationBar {
                listOf("Public", "Private", "Peers", "Observer").forEachIndexed { index, label ->
                    NavigationBarItem(
                        selected = selectedTab == index,
                        onClick = { selectedTab = index },
                        icon = { Text(label.take(1), fontWeight = FontWeight.Bold) },
                        label = { Text(label) }
                    )
                }
            }
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(12.dp)
        ) {
            // Transport Controls (BLE + Wi-Fi LAN Bridge)
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
            ) {
                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(state.statusText, style = MaterialTheme.typography.bodySmall)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = {
                                if (state.bleRunning) meshManager.stopBle()
                                else onRequestBlePermissionsAndStart()
                            },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(if (state.bleRunning) "Stop BLE" else "Start BLE")
                        }
                        OutlinedButton(
                            onClick = {
                                if (state.lanRunning) meshManager.stopLanBridge()
                                else meshManager.startLanBridge()
                            },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(if (state.lanRunning) "Stop Wi-Fi LAN" else "Start Wi-Fi LAN")
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(10.dp))

            when (selectedTab) {
                0 -> {
                    // Mode A: Public Mesh
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = publicDraft,
                            onValueChange = { publicDraft = it },
                            label = { Text("Mode A Public Broadcast") },
                            modifier = Modifier.weight(1f)
                        )
                        Button(onClick = {
                            meshManager.sendPublicMessage(publicDraft)
                            publicDraft = ""
                        }) { Text("Send") }
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        items(state.publicMessages) { msg ->
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(10.dp)) {
                                    Text(
                                        "${if (msg.isLocal) "You" else msg.senderWireId} (TTL ${msg.ttl})",
                                        style = MaterialTheme.typography.labelSmall,
                                        fontFamily = FontFamily.Monospace
                                    )
                                    Text(msg.content)
                                }
                            }
                        }
                    }
                }

                1 -> {
                    // Mode B: Private P2P Encrypted
                    val selectedPeer = state.peers.firstOrNull { it.wireIdHex == state.selectedPeerWireId }
                    Text(
                        if (selectedPeer != null) {
                            "Recipient: ${selectedPeer.wireIdHex} (${if (selectedPeer.hasSharedKey) "E2E X25519 Paired" else "Tap Pair in Peers tab"})"
                        } else {
                            "No peer selected — discover & tap a peer in the Peers tab"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = privateDraft,
                            onValueChange = { privateDraft = it },
                            label = { Text("Mode B Encrypted DM (ChaCha20-Poly1305)") },
                            modifier = Modifier.weight(1f)
                        )
                        Button(onClick = {
                            meshManager.sendPrivateMessage(state.selectedPeerWireId, privateDraft)
                            privateDraft = ""
                        }) { Text("Send") }
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        items(state.privateMessages) { msg ->
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(10.dp)) {
                                    Text(
                                        "${if (msg.isLocal) "Encrypted TX ->" else "Decrypted RX <-"} ${msg.senderWireId}",
                                        style = MaterialTheme.typography.labelSmall,
                                        fontFamily = FontFamily.Monospace
                                    )
                                    Text(msg.content)
                                }
                            }
                        }
                    }
                }

                2 -> {
                    // Identity + Interactive Peer Picker
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = aliasDraft,
                            onValueChange = { aliasDraft = it },
                            label = { Text("Device Display Name") },
                            modifier = Modifier.weight(1f)
                        )
                        Button(onClick = { meshManager.setDeviceAlias(aliasDraft) }) { Text("Save") }
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text("Epoch: ${state.epoch} | wireID: ${state.wireIdHex}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                            Text("ID(i,e): ${state.appIdentityHex}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.labelSmall)
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(onClick = { meshManager.rotateEpochPlusOneHour() }) { Text("Rotate (+1h)") }
                                Button(
                                    onClick = { meshManager.panicWipe() },
                                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFDC2626))
                                ) { Text("Panic Wipe") }
                            }
                        }
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    Text("Discovered Mesh Peers (${state.peers.size})", fontWeight = FontWeight.Bold)
                    LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        items(state.peers) { peer ->
                            val isSelected = peer.wireIdHex == state.selectedPeerWireId
                            Card(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { meshManager.selectPeer(peer.wireIdHex) },
                                colors = CardDefaults.cardColors(
                                    containerColor = if (isSelected) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant
                                )
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(10.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Column {
                                        Text(peer.wireIdHex, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
                                        Text("${peer.transport} • ${if (peer.hasSharedKey) "E2E Paired" else "Unpaired"}", style = MaterialTheme.typography.labelSmall)
                                    }
                                    Button(onClick = {
                                        meshManager.selectPeer(peer.wireIdHex)
                                        meshManager.initiateKeyExchange(peer.wireIdHex)
                                    }) {
                                        Text(if (peer.hasSharedKey) "Re-Pair" else "Pair")
                                    }
                                }
                            }
                        }
                    }
                }

                3 -> {
                    Text("Captured Over-The-Air Frames (${state.observedFrames.size})", fontWeight = FontWeight.Bold)
                    Spacer(modifier = Modifier.height(6.dp))
                    LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        items(state.observedFrames) { frame ->
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Text(
                                    "[${frame.direction}] ${frame.type} ${frame.bytes}B TTL=${frame.ttl} src=${frame.senderWireId} leak=${frame.leaksPermanentKey}",
                                    modifier = Modifier.padding(8.dp),
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
