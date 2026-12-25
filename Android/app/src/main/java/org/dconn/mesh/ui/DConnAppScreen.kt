package org.dconn.mesh.ui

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
    var publicDraft by remember { mutableStateOf("") }
    var recipientDraft by remember { mutableStateOf("") }
    var privateDraft by remember { mutableStateOf("") }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("DConn Mesh", fontWeight = FontWeight.Bold)
                        Text(
                            "wireID: ${state.wireIdHex} • Epoch ${state.epoch}",
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                }
            )
        },
        bottomBar = {
            NavigationBar {
                listOf("Public", "Private", "Identity", "Observer").forEachIndexed { index, label ->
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
            // Radio Status Bar
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(10.dp),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(state.bleStatus, style = MaterialTheme.typography.bodySmall)
                        Text(
                            "Peers: ${state.connectedPeers.size} connected / ${state.discoveredPeers.size} seen",
                            style = MaterialTheme.typography.labelSmall
                        )
                    }
                    Button(
                        onClick = {
                            if (state.radioRunning) meshManager.stopBle()
                            else onRequestBlePermissionsAndStart()
                        }
                    ) {
                        Text(if (state.radioRunning) "Stop BLE" else "Start BLE")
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
                    // Mode B: Private P2P
                    OutlinedTextField(
                        value = recipientDraft,
                        onValueChange = { recipientDraft = it },
                        label = { Text("Recipient 16-hex wireID (optional)") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = privateDraft,
                            onValueChange = { privateDraft = it },
                            label = { Text("Mode B Private P2P Message") },
                            modifier = Modifier.weight(1f)
                        )
                        Button(onClick = {
                            meshManager.sendPrivateMessage(recipientDraft, privateDraft)
                            privateDraft = ""
                        }) { Text("Send") }
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        items(state.privateMessages) { msg ->
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(10.dp)) {
                                    Text(
                                        "${if (msg.isLocal) "Encrypted TX" else "RX"} • ${msg.senderWireId}",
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
                    // Dynamic Identity & Epoch Inspector
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text("Epoch: ${state.epoch}", fontWeight = FontWeight.Bold)
                            Text("ID(i,e): ${state.appIdentityHex}", fontFamily = FontFamily.Monospace)
                            Text("wireID(i,e): ${state.wireIdHex}", fontFamily = FontFamily.Monospace)
                            Spacer(modifier = Modifier.height(6.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(onClick = { meshManager.rotateEpochPlusOneHour() }) {
                                    Text("Rotate Epoch (+1h)")
                                }
                                Button(
                                    onClick = { meshManager.panicWipe() },
                                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFDC2626))
                                ) {
                                    Text("Panic Wipe")
                                }
                            }
                        }
                    }
                }

                3 -> {
                    // Passive Observer Frame Inspector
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
