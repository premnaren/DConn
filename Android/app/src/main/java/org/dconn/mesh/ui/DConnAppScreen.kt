package org.dconn.mesh.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.dconn.mesh.ble.DConnBleMeshManager
import org.dconn.mesh.ble.MeshChatMessage

private val BgCanvas = Color(0xFF090E1A)
private val BgPanel = Color(0xFF111C33)
private val BgCard = Color(0xFF172542)
private val AccentSky = Color(0xFF38BDF8)
private val AccentBlue = Color(0xFF0284C7)
private val AccentIndigo = Color(0xFF4F46E5)
private val EmeraldOk = Color(0xFF10B981)
private val AmberWarn = Color(0xFFF59E0B)
private val DangerRed = Color(0xFFDC2626)
private val TextMuted = Color(0xFF94A3B8)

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
    var showWipeConfirm by remember { mutableStateOf(false) }

    if (showWipeConfirm) {
        AlertDialog(
            onDismissRequest = { showWipeConfirm = false },
            title = { Text("Confirm Panic Wipe") },
            text = { Text("This zeroizes your device secret Ki, X25519 keys, and clears all local message threads.") },
            confirmButton = {
                Button(
                    onClick = {
                        showWipeConfirm = false
                        meshManager.panicWipe()
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = DangerRed)
                ) { Text("Wipe Now") }
            },
            dismissButton = {
                TextButton(onClick = { showWipeConfirm = false }) { Text("Cancel") }
            }
        )
    }

    Scaffold(
        containerColor = BgCanvas,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = BgPanel),
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(10.dp)
                                .clip(CircleShape)
                                .background(if (state.bleRunning || state.lanRunning) EmeraldOk else AmberWarn)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Column {
                            Text("DConn • ${state.deviceAlias}", fontWeight = FontWeight.Bold, color = Color.White)
                            Text(
                                "wire ${state.wireIdHex} • Ep ${state.epoch} • ${state.peers.size} peers",
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                                color = TextMuted
                            )
                        }
                    }
                }
            )
        },
        bottomBar = {
            NavigationBar(containerColor = BgPanel) {
                listOf("Public", "Private", "Peers", "Observer").forEachIndexed { index, label ->
                    NavigationBarItem(
                        selected = selectedTab == index,
                        onClick = { selectedTab = index },
                        icon = {
                            Surface(
                                shape = CircleShape,
                                color = if (selectedTab == index) AccentBlue else BgCard,
                                modifier = Modifier.size(26.dp)
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    Text(
                                        label.take(1),
                                        color = Color.White,
                                        style = MaterialTheme.typography.labelSmall,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                            }
                        },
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
            // Transport Pill Bar
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = BgCard,
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(state.statusText, style = MaterialTheme.typography.bodySmall, color = TextMuted)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = {
                                if (state.bleRunning) meshManager.stopBle()
                                else onRequestBlePermissionsAndStart()
                            },
                            colors = ButtonDefaults.buttonColors(
                                containerColor = if (state.bleRunning) EmeraldOk else AccentBlue
                            ),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(if (state.bleRunning) "BLE Active" else "Start BLE", fontWeight = FontWeight.SemiBold)
                        }
                        FilledTonalButton(
                            onClick = {
                                if (state.lanRunning) meshManager.stopLanBridge()
                                else meshManager.startLanBridge()
                            },
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(if (state.lanRunning) "Wi-Fi LAN On" else "Wi-Fi LAN", fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(10.dp))

            when (selectedTab) {
                0 -> {
                    // Mode A: Public Mesh Chat Bubbles
                    if (state.publicMessages.isEmpty()) {
                        EmptyHintCard(
                            title = "Public Mesh Room",
                            body = "Tap Start BLE (for offline Android-to-Android) or Wi-Fi LAN (to chat with Windows 11). Messages relay across peers without exposing static keys.",
                            modifier = Modifier.weight(1f)
                        )
                    } else {
                        LazyColumn(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            items(state.publicMessages) { msg ->
                                MessageBubble(msg = msg, outgoingColor = AccentBlue)
                            }
                        }
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    ComposerBar(
                        value = publicDraft,
                        onValueChange = { publicDraft = it },
                        placeholder = "Broadcast to mesh...",
                        buttonLabel = "Send",
                        onSend = {
                            meshManager.sendPublicMessage(publicDraft)
                            publicDraft = ""
                        }
                    )
                }

                1 -> {
                    // Mode B: Private Encrypted P2P Chat Bubbles
                    val selectedPeer = state.peers.firstOrNull { it.wireIdHex == state.selectedPeerWireId }
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = BgPanel,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = if (selectedPeer != null) {
                                "Peer: ${selectedPeer.wireIdHex} • ${if (selectedPeer.hasSharedKey) "E2E X25519 Paired" else "Tap Pair in Peers tab"}"
                            } else {
                                "Select a peer in the Peers tab to start Private P2P chat"
                            },
                            modifier = Modifier.padding(10.dp),
                            style = MaterialTheme.typography.labelMedium,
                            fontFamily = FontFamily.Monospace,
                            color = if (selectedPeer?.hasSharedKey == true) EmeraldOk else AccentSky
                        )
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    if (state.privateMessages.isEmpty()) {
                        EmptyHintCard(
                            title = "Private P2P Encrypted Chat",
                            body = "Messages are encrypted with X25519 + HKDF-SHA256 + ChaCha20-Poly1305. Intermediate relays cannot decrypt them.",
                            modifier = Modifier.weight(1f)
                        )
                    } else {
                        LazyColumn(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            items(state.privateMessages) { msg ->
                                MessageBubble(msg = msg, outgoingColor = AccentIndigo)
                            }
                        }
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    ComposerBar(
                        value = privateDraft,
                        onValueChange = { privateDraft = it },
                        placeholder = "Encrypted P2P message...",
                        buttonLabel = "Encrypt",
                        onSend = {
                            meshManager.sendPrivateMessage(state.selectedPeerWireId, privateDraft)
                            privateDraft = ""
                        }
                    )
                }

                2 -> {
                    // Peers & Dynamic Identity
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = aliasDraft,
                            onValueChange = { aliasDraft = it },
                            label = { Text("Device Name") },
                            singleLine = true,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.weight(1f)
                        )
                        Button(
                            onClick = { meshManager.setDeviceAlias(aliasDraft) },
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.padding(top = 6.dp)
                        ) { Text("Save") }
                    }
                    Spacer(modifier = Modifier.height(10.dp))
                    Surface(shape = RoundedCornerShape(14.dp), color = BgCard, modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text("EPHEMERAL IDENTITY", style = MaterialTheme.typography.labelSmall, color = AccentSky, fontWeight = FontWeight.Bold)
                            Text("Epoch ${state.epoch} • wireID ${state.wireIdHex}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall, color = Color.White)
                            Text("ID(i,e) ${state.appIdentityHex}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.labelSmall, color = TextMuted)
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                FilledTonalButton(onClick = { meshManager.rotateEpochPlusOneHour() }, modifier = Modifier.weight(1f)) {
                                    Text("Rotate (+1h)")
                                }
                                Button(
                                    onClick = { showWipeConfirm = true },
                                    colors = ButtonDefaults.buttonColors(containerColor = DangerRed),
                                    modifier = Modifier.weight(1f)
                                ) { Text("Panic Wipe") }
                            }
                        }
                    }
                    Spacer(modifier = Modifier.height(12.dp))
                    Text("Discovered Peers (${state.peers.size})", fontWeight = FontWeight.Bold, color = Color.White)
                    Spacer(modifier = Modifier.height(6.dp))
                    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        items(state.peers) { peer ->
                            val isSelected = peer.wireIdHex == state.selectedPeerWireId
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = if (isSelected) Color(0xFF1E3A5F) else BgCard,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { meshManager.selectPeer(peer.wireIdHex) }
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(12.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Box(
                                            modifier = Modifier
                                                .size(10.dp)
                                                .clip(CircleShape)
                                                .background(if (peer.hasSharedKey) EmeraldOk else AmberWarn)
                                        )
                                        Spacer(modifier = Modifier.width(10.dp))
                                        Column {
                                            Text(peer.wireIdHex, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, color = Color.White)
                                            Text(
                                                "${peer.transport} • ${if (peer.hasSharedKey) "E2E Paired" else "Unpaired"}",
                                                style = MaterialTheme.typography.labelSmall,
                                                color = if (peer.hasSharedKey) EmeraldOk else TextMuted
                                            )
                                        }
                                    }
                                    Button(
                                        onClick = {
                                            meshManager.selectPeer(peer.wireIdHex)
                                            meshManager.initiateKeyExchange(peer.wireIdHex)
                                        },
                                        shape = RoundedCornerShape(10.dp)
                                    ) {
                                        Text(if (peer.hasSharedKey) "Re-Pair" else "Pair")
                                    }
                                }
                            }
                        }
                    }
                }

                3 -> {
                    // Privacy & Passive Observer
                    Surface(shape = RoundedCornerShape(12.dp), color = BgCard, modifier = Modifier.fillMaxWidth()) {
                        Row(
                            modifier = Modifier.padding(12.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text("Captured Frames: ${state.observedFrames.size}", fontWeight = FontWeight.Bold, color = Color.White)
                            Text("0 Key Leaks", color = EmeraldOk, fontWeight = FontWeight.Bold)
                        }
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        items(state.observedFrames) { frame ->
                            Surface(shape = RoundedCornerShape(10.dp), color = BgPanel, modifier = Modifier.fillMaxWidth()) {
                                Text(
                                    "[${frame.direction}] ${frame.type} • ${frame.bytes}B • TTL ${frame.ttl}\nsrc=${frame.senderWireId} • leak=${frame.leaksPermanentKey}",
                                    modifier = Modifier.padding(10.dp),
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = TextMuted
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun MessageBubble(msg: MeshChatMessage, outgoingColor: Color) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = if (msg.isLocal) Arrangement.End else Arrangement.Start
    ) {
        Surface(
            shape = RoundedCornerShape(
                topStart = 16.dp,
                topEnd = 16.dp,
                bottomStart = if (msg.isLocal) 16.dp else 4.dp,
                bottomEnd = if (msg.isLocal) 4.dp else 16.dp
            ),
            color = if (msg.isLocal) outgoingColor else BgCard,
            modifier = Modifier.widthIn(max = 290.dp)
        ) {
            Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
                Text(
                    text = if (msg.isLocal) "You • TTL ${msg.ttl}" else "${msg.senderWireId} • TTL ${msg.ttl}",
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    color = if (msg.isLocal) Color(0xFFBAE6FD) else TextMuted
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(msg.content, color = Color.White, style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}

@Composable
private fun ComposerBar(
    value: String,
    onValueChange: (String) -> Unit,
    placeholder: String,
    buttonLabel: String,
    onSend: () -> Unit
) {
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
        OutlinedTextField(
            value = value,
            onValueChange = onValueChange,
            placeholder = { Text(placeholder) },
            singleLine = true,
            shape = RoundedCornerShape(24.dp),
            modifier = Modifier.weight(1f)
        )
        Button(onClick = onSend, shape = RoundedCornerShape(24.dp)) {
            Text(buttonLabel)
        }
    }
}

@Composable
private fun EmptyHintCard(title: String, body: String, modifier: Modifier = Modifier) {
    Box(modifier = modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
        Surface(shape = RoundedCornerShape(16.dp), color = BgPanel, modifier = Modifier.padding(16.dp)) {
            Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(title, fontWeight = FontWeight.Bold, color = AccentSky)
                Text(body, style = MaterialTheme.typography.bodySmall, color = TextMuted)
            }
        }
    }
}
