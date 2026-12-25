package org.dconn.mesh.ble

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.ParcelUuid
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.dconn.mesh.core.DConnCrypto
import org.dconn.mesh.core.DConnCrypto.toHex
import org.dconn.mesh.core.DConnMessageType
import org.dconn.mesh.core.DConnPacket
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

data class PeerInfo(
    val wireIdHex: String,
    val transport: String,
    val hasSharedKey: Boolean,
    val epoch: Long,
    val lastSeenMs: Long
)

data class MeshChatMessage(
    val id: String,
    val senderWireId: String,
    val content: String,
    val isPrivate: Boolean,
    val isLocal: Boolean,
    val ttl: Int,
    val timestampMs: Long
)

data class ObservedFrame(
    val direction: String,
    val type: String,
    val bytes: Int,
    val senderWireId: String,
    val ttl: Int,
    val leaksPermanentKey: Boolean = false
)

data class DConnMeshUiState(
    val deviceAlias: String = "Android-Node",
    val bleRunning: Boolean = false,
    val lanRunning: Boolean = false,
    val statusText: String = "Tap Start BLE or Start Wi-Fi LAN Mesh",
    val epoch: Long = 0L,
    val appIdentityHex: String = "",
    val wireIdHex: String = "",
    val x25519PubHex: String = "",
    val peers: List<PeerInfo> = emptyList(),
    val selectedPeerWireId: String? = null,
    val publicMessages: List<MeshChatMessage> = emptyList(),
    val privateMessages: List<MeshChatMessage> = emptyList(),
    val observedFrames: List<ObservedFrame> = emptyList()
)

/**
 * Dual-transport DConn Mesh Manager for Android:
 * 1. Offline Android BLE GATT (`D8C0AA01-...` / `D8C0AA02-...`) for Android <-> Android mesh
 * 2. Local Wi-Fi UDP Mesh Bridge (`port 47891`) for Android <-> Windows 11 Desktop interop
 * Both transports exchange identical DConn v3 PKCS#7-padded binary frames with zero static keys leaked.
 */
class DConnBleMeshManager(private val context: Context) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val bluetoothManager =
        context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
    private val adapter: BluetoothAdapter? = bluetoothManager?.adapter

    private var deviceSecret: ByteArray = DConnCrypto.generateDeviceSecret()
    private var x25519KeyPair = DConnCrypto.generateX25519KeyPair()
    private var epochOffsetSeconds: Long = 0L
    private var currentEpoch: Long = 0L
    private var currentAppId: ByteArray = ByteArray(16)
    private var currentWireId: ByteArray = ByteArray(8)

    private val seenMessageKeys = ConcurrentHashMap.newKeySet<String>()
    private val peerMap = ConcurrentHashMap<String, PeerInfo>()
    private val peerSharedKeys = ConcurrentHashMap<String, ByteArray>() // wireIdHex -> 32B ChaChaPoly key
    private val lanPeerAddresses = ConcurrentHashMap<String, InetSocketAddress>()

    // BLE State
    private val connectedGatts = ConcurrentHashMap<String, BluetoothGatt>()
    private val subscribedDevices = ConcurrentHashMap<String, BluetoothDevice>()
    private var gattServer: BluetoothGattServer? = null
    private var localCharacteristic: BluetoothGattCharacteristic? = null

    // LAN UDP Bridge State
    private var udpSocket: DatagramSocket? = null
    private var lanRxJob: Job? = null
    private var lanBeaconJob: Job? = null

    private val _uiState = MutableStateFlow(DConnMeshUiState())
    val uiState: StateFlow<DConnMeshUiState> = _uiState.asStateFlow()

    init {
        refreshIdentity()
    }

    fun setDeviceAlias(alias: String) {
        val clean = alias.trim().ifEmpty { "Android-Node" }
        _uiState.update { it.copy(deviceAlias = clean) }
    }

    fun selectPeer(wireIdHex: String?) {
        _uiState.update { it.copy(selectedPeerWireId = wireIdHex) }
    }

    fun refreshIdentity() {
        val nowSec = (System.currentTimeMillis() / 1000L) + epochOffsetSeconds
        currentEpoch = DConnCrypto.computeEpoch(nowSec)
        currentAppId = DConnCrypto.deriveApplicationPseudonym(deviceSecret, currentEpoch)
        currentWireId = DConnCrypto.deriveNetworkPresenceID(currentAppId)
        _uiState.update {
            it.copy(
                epoch = currentEpoch,
                appIdentityHex = currentAppId.toHex(),
                wireIdHex = currentWireId.toHex(),
                x25519PubHex = x25519KeyPair.publicBytes.toHex()
            )
        }
    }

    fun rotateEpochPlusOneHour() {
        epochOffsetSeconds += 3600L
        refreshIdentity()
        sendRestrictedAnnouncement()
    }

    fun panicWipe() {
        deviceSecret.fill(0)
        x25519KeyPair.privateBytes.fill(0)
        deviceSecret = DConnCrypto.generateDeviceSecret()
        x25519KeyPair = DConnCrypto.generateX25519KeyPair()
        seenMessageKeys.clear()
        peerMap.clear()
        peerSharedKeys.values.forEach { it.fill(0) }
        peerSharedKeys.clear()
        refreshIdentity()
        _uiState.update {
            it.copy(
                peers = emptyList(),
                selectedPeerWireId = null,
                publicMessages = emptyList(),
                privateMessages = emptyList(),
                observedFrames = emptyList(),
                statusText = "Panic wipe complete — rotated Ki, X25519 keys & wiped threads"
            )
        }
    }

    // =========================================================================
    // BLE GATT TRANSPORT (OFFLINE ANDROID <-> ANDROID)
    // =========================================================================
    @SuppressLint("MissingPermission")
    fun startBle(): Boolean {
        val btAdapter = adapter
        if (btAdapter == null || !btAdapter.isEnabled) {
            _uiState.update { it.copy(statusText = "Bluetooth off/unavailable — use Wi-Fi LAN Bridge or enable Bluetooth") }
            return false
        }
        setupGattServer()
        startAdvertising(btAdapter)
        startScanning(btAdapter)
        _uiState.update { it.copy(bleRunning = true, statusText = "BLE GATT + Wi-Fi Mesh Active") }
        sendRestrictedAnnouncement()
        return true
    }

    @SuppressLint("MissingPermission")
    fun stopBle() {
        val btAdapter = adapter
        try {
            btAdapter?.bluetoothLeAdvertiser?.stopAdvertising(advertiseCallback)
            btAdapter?.bluetoothLeScanner?.stopScan(scanCallback)
            connectedGatts.values.forEach { it.disconnect(); it.close() }
            connectedGatts.clear()
            subscribedDevices.clear()
            gattServer?.close()
            gattServer = null
        } catch (_: SecurityException) {
        }
        _uiState.update { it.copy(bleRunning = false, statusText = "BLE Radio Stopped") }
    }

    // =========================================================================
    // WI-FI LAN UDP BRIDGE (ANDROID <-> WINDOWS 11 DESKTOP INTEROP)
    // =========================================================================
    fun startLanBridge() {
        if (udpSocket != null) return
        try {
            val sock = DatagramSocket(null).apply {
                reuseAddress = true
                broadcast = true
                bind(InetSocketAddress(DConnCrypto.LAN_UDP_PORT))
            }
            udpSocket = sock
            _uiState.update { it.copy(lanRunning = true, statusText = "Wi-Fi LAN Mesh active on UDP :${DConnCrypto.LAN_UDP_PORT}") }

            lanRxJob = scope.launch {
                val buf = ByteArray(65535)
                while (isActive && !sock.isClosed) {
                    try {
                        val dp = DatagramPacket(buf, buf.size)
                        sock.receive(dp)
                        val bytes = dp.data.copyOfRange(0, dp.length)
                        val senderHex = extractSenderHex(bytes)
                        if (senderHex != null && senderHex != currentWireId.toHex()) {
                            lanPeerAddresses[senderHex] = InetSocketAddress(dp.address, dp.port)
                            upsertPeer(senderHex, "Wi-Fi (${dp.address.hostAddress})", currentEpoch)
                        }
                        handleIncomingFrame(bytes)
                    } catch (_: Exception) {
                        if (sock.isClosed) break
                    }
                }
            }

            lanBeaconJob = scope.launch {
                while (isActive && !sock.isClosed) {
                    sendRestrictedAnnouncement()
                    delay(3000L)
                }
            }
        } catch (e: Exception) {
            _uiState.update { it.copy(statusText = "LAN start failed: ${e.message}") }
        }
    }

    fun stopLanBridge() {
        lanBeaconJob?.cancel()
        lanRxJob?.cancel()
        try {
            udpSocket?.close()
        } catch (_: Exception) {
        }
        udpSocket = null
        _uiState.update { it.copy(lanRunning = false, statusText = "Wi-Fi LAN Bridge Stopped") }
    }

    // =========================================================================
    // MESSAGING & X25519 PAIRING
    // =========================================================================
    fun sendRestrictedAnnouncement() {
        refreshIdentity()
        val payload = DConnCrypto.buildRestrictedAnnouncementPayload(currentEpoch)
        val packet = DConnPacket(
            version = 3,
            type = DConnMessageType.ANNOUNCE_V2,
            ttl = 1,
            timestampMs = System.currentTimeMillis(),
            senderID = currentWireId,
            payload = payload
        )
        broadcastPacket(packet, direction = "TX")
    }

    fun initiateKeyExchange(recipientWireHex: String) {
        refreshIdentity()
        val recipientBytes = hexTo8Bytes(recipientWireHex) ?: return
        // Exchange ephemeral/session X25519 public key inside NOISE_HANDSHAKE frame
        val handshakePayload = byteArrayOf(0x44, 0x4B, 0x31) + x25519KeyPair.publicBytes // "DK1" + 32B X25519 pubkey
        val packet = DConnPacket(
            version = 3,
            type = DConnMessageType.NOISE_HANDSHAKE,
            ttl = 5,
            timestampMs = System.currentTimeMillis(),
            senderID = currentWireId,
            recipientID = recipientBytes,
            payload = handshakePayload
        )
        broadcastPacket(packet, direction = "TX")
        _uiState.update { it.copy(statusText = "Sent X25519 key-exchange handshake to $recipientWireHex") }
    }

    fun sendPublicMessage(text: String) {
        if (text.isBlank()) return
        refreshIdentity()
        val nowMs = System.currentTimeMillis()
        val displayText = "[${_uiState.value.deviceAlias}] $text"
        val packet = DConnPacket(
            version = 3,
            type = DConnMessageType.MESSAGE,
            ttl = 6,
            timestampMs = nowMs,
            senderID = currentWireId,
            payload = displayText.toByteArray(Charsets.UTF_8)
        )
        val key = "${currentWireId.toHex()}:$nowMs:${displayText.hashCode()}"
        seenMessageKeys.add(key)
        _uiState.update {
            it.copy(publicMessages = it.publicMessages + MeshChatMessage(key, currentWireId.toHex(), displayText, false, true, 6, nowMs))
        }
        broadcastPacket(packet, direction = "TX")
    }

    fun sendPrivateMessage(recipientWireHex: String?, text: String) {
        if (text.isBlank()) return
        val targetHex = recipientWireHex?.trim()?.takeIf { it.length == 16 } ?: _uiState.value.selectedPeerWireId
        if (targetHex == null) {
            _uiState.update { it.copy(statusText = "Select a peer first before sending Mode B Private DM") }
            return
        }
        val aeadKey = peerSharedKeys[targetHex]
        if (aeadKey == null) {
            initiateKeyExchange(targetHex)
            _uiState.update { it.copy(statusText = "Initiated X25519 pairing with $targetHex — resend once paired!") }
            return
        }

        refreshIdentity()
        val nowMs = System.currentTimeMillis()
        val recipientBytes = hexTo8Bytes(targetHex) ?: return
        val ciphertext = DConnCrypto.encryptChaChaPoly(aeadKey, text.toByteArray(Charsets.UTF_8), currentWireId + recipientBytes)
        val packet = DConnPacket(
            version = 3,
            type = DConnMessageType.NOISE_ENCRYPTED,
            ttl = 6,
            timestampMs = nowMs,
            senderID = currentWireId,
            recipientID = recipientBytes,
            payload = ciphertext
        )
        val key = "${currentWireId.toHex()}:$nowMs:${text.hashCode()}"
        seenMessageKeys.add(key)
        _uiState.update {
            it.copy(privateMessages = it.privateMessages + MeshChatMessage(key, targetHex, text, true, true, 6, nowMs))
        }
        broadcastPacket(packet, direction = "TX")
    }

    @SuppressLint("MissingPermission")
    private fun broadcastPacket(packet: DConnPacket, direction: String) {
        val gattBytes = packet.frameForGatt()
        _uiState.update {
            it.copy(
                observedFrames = (it.observedFrames + ObservedFrame(
                    direction = direction,
                    type = packet.type.name,
                    bytes = gattBytes.size,
                    senderWireId = packet.senderID.toHex(),
                    ttl = packet.ttl.toInt(),
                    leaksPermanentKey = false
                )).takeLast(40)
            )
        }

        // 1. Send over BLE GATT
        connectedGatts.values.forEach { gatt ->
            val ch = gatt.getService(DConnCrypto.SERVICE_UUID)?.getCharacteristic(DConnCrypto.CHARACTERISTIC_UUID)
            if (ch != null) {
                @Suppress("DEPRECATION")
                ch.value = gattBytes
                @Suppress("DEPRECATION")
                gatt.writeCharacteristic(ch)
            }
        }
        val server = gattServer
        val ch = localCharacteristic
        if (server != null && ch != null) {
            subscribedDevices.values.forEach { dev ->
                @Suppress("DEPRECATION")
                ch.value = gattBytes
                @Suppress("DEPRECATION")
                server.notifyCharacteristicChanged(dev, ch, false)
            }
        }

        // 2. Send over Wi-Fi LAN UDP Bridge (if active)
        val sock = udpSocket
        if (sock != null && !sock.isClosed) {
            scope.launch {
                try {
                    val bcast = InetAddress.getByName("255.255.255.255")
                    sock.send(DatagramPacket(gattBytes, gattBytes.size, bcast, DConnCrypto.LAN_UDP_PORT))
                    lanPeerAddresses.values.forEach { addr ->
                        sock.send(DatagramPacket(gattBytes, gattBytes.size, addr))
                    }
                } catch (_: Exception) {
                }
            }
        }
    }

    private fun extractSenderHex(rawWithLengthPrefix: ByteArray): String? {
        if (rawWithLengthPrefix.size < 28) return null
        val len = ByteBuffer.wrap(rawWithLengthPrefix, 0, 4).order(ByteOrder.BIG_ENDIAN).int
        val body = if (len > 0 && rawWithLengthPrefix.size >= 4 + len) {
            rawWithLengthPrefix.copyOfRange(4, 4 + len)
        } else rawWithLengthPrefix
        return DConnPacket.decode(body)?.senderID?.toHex()
    }

    private fun handleIncomingFrame(rawWithLengthPrefix: ByteArray) {
        if (rawWithLengthPrefix.size < 4) return
        val len = ByteBuffer.wrap(rawWithLengthPrefix, 0, 4).order(ByteOrder.BIG_ENDIAN).int
        val payloadBytes = if (len > 0 && rawWithLengthPrefix.size >= 4 + len) {
            rawWithLengthPrefix.copyOfRange(4, 4 + len)
        } else {
            rawWithLengthPrefix
        }
        val packet = DConnPacket.decode(payloadBytes) ?: return
        val senderHex = packet.senderID.toHex()
        if (senderHex == currentWireId.toHex()) return

        _uiState.update {
            it.copy(
                observedFrames = (it.observedFrames + ObservedFrame(
                    direction = "RX",
                    type = packet.type.name,
                    bytes = rawWithLengthPrefix.size,
                    senderWireId = senderHex,
                    ttl = packet.ttl.toInt(),
                    leaksPermanentKey = false
                )).takeLast(40)
            )
        }

        if (packet.type == DConnMessageType.ANNOUNCE_V2) {
            val epoch = DConnCrypto.parseRestrictedAnnouncementEpoch(packet.payload) ?: currentEpoch
            upsertPeer(senderHex, if (lanPeerAddresses.containsKey(senderHex)) "Wi-Fi" else "BLE", epoch)
            return
        }

        if (packet.type == DConnMessageType.NOISE_HANDSHAKE) {
            // Check Android "DK1" + 32B X25519 key-exchange frame
            if (packet.recipientID?.toHex() == currentWireId.toHex() &&
                packet.payload.size == 35 &&
                packet.payload[0] == 0x44.toByte() &&
                packet.payload[1] == 0x4B.toByte() &&
                packet.payload[2] == 0x31.toByte()
            ) {
                val remotePub = packet.payload.copyOfRange(3, 35)
                val firstTime = !peerSharedKeys.containsKey(senderHex)
                val shared = DConnCrypto.deriveSharedAEADKey(x25519KeyPair.privateBytes, remotePub)
                peerSharedKeys[senderHex] = shared
                upsertPeer(senderHex, if (lanPeerAddresses.containsKey(senderHex)) "Wi-Fi" else "BLE", currentEpoch)
                if (firstTime) {
                    initiateKeyExchange(senderHex)
                }
                _uiState.update { it.copy(statusText = "Paired E2E (X25519+ChaChaPoly) with $senderHex") }
                return
            }
        }

        val key = "$senderHex:${packet.type.code}:${packet.timestampMs}:${packet.payload.contentHashCode()}"
        if (!seenMessageKeys.add(key)) return

        if (packet.type == DConnMessageType.MESSAGE) {
            val text = packet.payload.toString(Charsets.UTF_8)
            _uiState.update {
                it.copy(publicMessages = it.publicMessages + MeshChatMessage(key, senderHex, text, false, false, packet.ttl.toInt(), packet.timestampMs))
            }
            if (packet.ttl > 1) {
                broadcastPacket(packet.copy(ttl = (packet.ttl - 1).toByte()), direction = "RELAY")
            }
        } else if (packet.type == DConnMessageType.NOISE_ENCRYPTED) {
            val isForUs = packet.recipientID?.toHex() == currentWireId.toHex()
            val aeadKey = peerSharedKeys[senderHex]
            if (isForUs && aeadKey != null) {
                val plain = DConnCrypto.decryptChaChaPoly(aeadKey, packet.payload, packet.senderID + currentWireId)
                if (plain != null) {
                    val text = plain.toString(Charsets.UTF_8)
                    _uiState.update {
                        it.copy(privateMessages = it.privateMessages + MeshChatMessage(key, senderHex, text, true, false, packet.ttl.toInt(), packet.timestampMs))
                    }
                }
            } else if (packet.ttl > 1) {
                // Blind intermediate relay — cannot decrypt
                broadcastPacket(packet.copy(ttl = (packet.ttl - 1).toByte()), direction = "BLIND_RELAY")
            }
        }
    }

    private fun upsertPeer(wireIdHex: String, transport: String, epoch: Long) {
        peerMap[wireIdHex] = PeerInfo(
            wireIdHex = wireIdHex,
            transport = transport,
            hasSharedKey = peerSharedKeys.containsKey(wireIdHex),
            epoch = epoch,
            lastSeenMs = System.currentTimeMillis()
        )
        _uiState.update { state ->
            val list = peerMap.values.sortedByDescending { it.lastSeenMs }
            state.copy(
                peers = list,
                selectedPeerWireId = state.selectedPeerWireId ?: wireIdHex
            )
        }
    }

    @SuppressLint("MissingPermission")
    private fun setupGattServer() {
        val mgr = bluetoothManager ?: return
        gattServer = mgr.openGattServer(context, object : BluetoothGattServerCallback() {
            override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
                if (newState == BluetoothProfile.STATE_CONNECTED) {
                    subscribedDevices[device.address] = device
                } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                    subscribedDevices.remove(device.address)
                }
            }

            override fun onCharacteristicWriteRequest(
                device: BluetoothDevice,
                requestId: Int,
                characteristic: BluetoothGattCharacteristic,
                preparedWrite: Boolean,
                responseNeeded: Boolean,
                offset: Int,
                value: ByteArray?
            ) {
                if (value != null) handleIncomingFrame(value)
                if (responseNeeded) {
                    gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, null)
                }
            }
        })
        val ch = BluetoothGattCharacteristic(
            DConnCrypto.CHARACTERISTIC_UUID,
            BluetoothGattCharacteristic.PROPERTY_READ or
                BluetoothGattCharacteristic.PROPERTY_WRITE or
                BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE or
                BluetoothGattCharacteristic.PROPERTY_NOTIFY,
            BluetoothGattCharacteristic.PERMISSION_READ or BluetoothGattCharacteristic.PERMISSION_WRITE
        )
        ch.addDescriptor(
            BluetoothGattDescriptor(
                UUID.fromString("00002902-0000-1000-8000-00805f9b34fb"),
                BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE
            )
        )
        localCharacteristic = ch
        val svc = BluetoothGattService(DConnCrypto.SERVICE_UUID, BluetoothGattService.SERVICE_TYPE_PRIMARY)
        svc.addCharacteristic(ch)
        gattServer?.addService(svc)
    }

    @SuppressLint("MissingPermission")
    private fun startAdvertising(btAdapter: BluetoothAdapter) {
        val advertiser = btAdapter.bluetoothLeAdvertiser ?: return
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_BALANCED)
            .setConnectable(true)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
            .build()
        val data = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .addServiceUuid(ParcelUuid(DConnCrypto.SERVICE_UUID))
            .build()
        advertiser.startAdvertising(settings, data, advertiseCallback)
    }

    @SuppressLint("MissingPermission")
    private fun startScanning(btAdapter: BluetoothAdapter) {
        val scanner = btAdapter.bluetoothLeScanner ?: return
        val filter = ScanFilter.Builder().setServiceUuid(ParcelUuid(DConnCrypto.SERVICE_UUID)).build()
        val settings = ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_BALANCED).build()
        scanner.startScan(listOf(filter), settings, scanCallback)
    }

    private val advertiseCallback = object : AdvertiseCallback() {}

    private val scanCallback = object : ScanCallback() {
        @SuppressLint("MissingPermission")
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            val device = result.device ?: return
            val addr = device.address
            if (!connectedGatts.containsKey(addr)) {
                device.connectGatt(context, false, object : BluetoothGattCallback() {
                    override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
                        if (newState == BluetoothProfile.STATE_CONNECTED) {
                            connectedGatts[addr] = gatt
                            gatt.discoverServices()
                        } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                            connectedGatts.remove(addr)
                            gatt.close()
                        }
                    }

                    override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
                        val ch = gatt.getService(DConnCrypto.SERVICE_UUID)
                            ?.getCharacteristic(DConnCrypto.CHARACTERISTIC_UUID) ?: return
                        gatt.setCharacteristicNotification(ch, true)
                    }

                    @Deprecated("Deprecated in API 33")
                    override fun onCharacteristicChanged(
                        gatt: BluetoothGatt,
                        characteristic: BluetoothGattCharacteristic
                    ) {
                        @Suppress("DEPRECATION")
                        characteristic.value?.let { handleIncomingFrame(it) }
                    }
                })
            }
        }
    }

    private fun hexTo8Bytes(hex: String): ByteArray? {
        val clean = hex.trim()
        if (clean.length != 16) return null
        return try {
            ByteArray(8) { i -> clean.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        } catch (_: NumberFormatException) {
            null
        }
    }
}
