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
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import org.dconn.mesh.core.DConnCrypto
import org.dconn.mesh.core.DConnCrypto.toHex
import org.dconn.mesh.core.DConnMessageType
import org.dconn.mesh.core.DConnPacket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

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
    val radioRunning: Boolean = false,
    val bleStatus: String = "Idle (tap Start BLE Radio or test locally)",
    val epoch: Long = 0L,
    val appIdentityHex: String = "",
    val wireIdHex: String = "",
    val discoveredPeers: List<String> = emptyList(),
    val connectedPeers: List<String> = emptyList(),
    val publicMessages: List<MeshChatMessage> = emptyList(),
    val privateMessages: List<MeshChatMessage> = emptyList(),
    val observedFrames: List<ObservedFrame> = emptyList()
)

/**
 * Real Android BLE GATT Central + Peripheral Mesh Manager using DConn's isolated UUIDs
 * (`D8C0AA01-...` / `D8C0AA02-...`) and restricted identity-free advertisements.
 */
class DConnBleMeshManager(private val context: Context) {
    private val bluetoothManager =
        context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
    private val adapter: BluetoothAdapter? = bluetoothManager?.adapter

    private var deviceSecret: ByteArray = DConnCrypto.generateDeviceSecret()
    private var epochOffsetSeconds: Long = 0L
    private var currentEpoch: Long = 0L
    private var currentAppId: ByteArray = ByteArray(16)
    private var currentWireId: ByteArray = ByteArray(8)

    private val seenMessageKeys = ConcurrentHashMap.newKeySet<String>()
    private val connectedGatts = ConcurrentHashMap<String, BluetoothGatt>()
    private val subscribedDevices = ConcurrentHashMap<String, BluetoothDevice>()
    private var gattServer: BluetoothGattServer? = null
    private var localCharacteristic: BluetoothGattCharacteristic? = null

    private val _uiState = MutableStateFlow(DConnMeshUiState())
    val uiState: StateFlow<DConnMeshUiState> = _uiState.asStateFlow()

    init {
        refreshIdentity()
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
                wireIdHex = currentWireId.toHex()
            )
        }
    }

    fun rotateEpochPlusOneHour() {
        epochOffsetSeconds += 3600L
        refreshIdentity()
    }

    fun panicWipe() {
        deviceSecret.fill(0)
        deviceSecret = DConnCrypto.generateDeviceSecret()
        seenMessageKeys.clear()
        refreshIdentity()
        _uiState.update {
            it.copy(
                publicMessages = emptyList(),
                privateMessages = emptyList(),
                observedFrames = emptyList(),
                bleStatus = "Panic wipe complete — rotated Ki & cleared local history"
            )
        }
    }

    @SuppressLint("MissingPermission")
    fun startBle(): Boolean {
        val btAdapter = adapter
        if (btAdapter == null || !btAdapter.isEnabled) {
            _uiState.update { it.copy(bleStatus = "Bluetooth unavailable/off — Local Simulation Mode active") }
            return false
        }

        setupGattServer()
        startAdvertising(btAdapter)
        startScanning(btAdapter)
        _uiState.update { it.copy(radioRunning = true, bleStatus = "BLE Advertising & Scanning (D8C0AA01-...)") }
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
        _uiState.update { it.copy(radioRunning = false, bleStatus = "BLE Radio Stopped", connectedPeers = emptyList()) }
    }

    fun sendPublicMessage(text: String) {
        if (text.isBlank()) return
        refreshIdentity()
        val nowMs = System.currentTimeMillis()
        val packet = DConnPacket(
            version = 3,
            type = DConnMessageType.MESSAGE,
            ttl = 6,
            timestampMs = nowMs,
            senderID = currentWireId,
            payload = text.toByteArray(Charsets.UTF_8)
        )
        val key = "${currentWireId.toHex()}:$nowMs:${text.hashCode()}"
        seenMessageKeys.add(key)

        val msg = MeshChatMessage(
            id = key,
            senderWireId = currentWireId.toHex(),
            content = text,
            isPrivate = false,
            isLocal = true,
            ttl = 6,
            timestampMs = nowMs
        )
        _uiState.update { it.copy(publicMessages = it.publicMessages + msg) }
        broadcastPacket(packet, direction = "TX")
    }

    fun sendPrivateMessage(recipientWireHex: String, text: String) {
        if (text.isBlank()) return
        refreshIdentity()
        val nowMs = System.currentTimeMillis()
        val recipientBytes = hexTo8Bytes(recipientWireHex) ?: currentWireId
        val packet = DConnPacket(
            version = 3,
            type = DConnMessageType.NOISE_ENCRYPTED,
            ttl = 6,
            timestampMs = nowMs,
            senderID = currentWireId,
            recipientID = recipientBytes,
            payload = text.toByteArray(Charsets.UTF_8)
        )
        val key = "${currentWireId.toHex()}:$nowMs:${text.hashCode()}"
        seenMessageKeys.add(key)

        val msg = MeshChatMessage(
            id = key,
            senderWireId = currentWireId.toHex(),
            content = text,
            isPrivate = true,
            isLocal = true,
            ttl = 6,
            timestampMs = nowMs
        )
        _uiState.update { it.copy(privateMessages = it.privateMessages + msg) }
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

        // Write to connected peripheral GATTs
        connectedGatts.values.forEach { gatt ->
            val ch = gatt.getService(DConnCrypto.SERVICE_UUID)?.getCharacteristic(DConnCrypto.CHARACTERISTIC_UUID)
            if (ch != null) {
                @Suppress("DEPRECATION")
                ch.value = gattBytes
                @Suppress("DEPRECATION")
                gatt.writeCharacteristic(ch)
            }
        }
        // Notify subscribed centrals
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
        val text = packet.payload.toString(Charsets.UTF_8)
        val senderHex = packet.senderID.toHex()
        if (senderHex == currentWireId.toHex()) return

        val key = "$senderHex:${packet.timestampMs}:${text.hashCode()}"
        if (!seenMessageKeys.add(key)) return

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

        val msg = MeshChatMessage(
            id = key,
            senderWireId = senderHex,
            content = text,
            isPrivate = packet.type == DConnMessageType.NOISE_ENCRYPTED,
            isLocal = false,
            ttl = packet.ttl.toInt(),
            timestampMs = packet.timestampMs
        )
        _uiState.update {
            if (msg.isPrivate) it.copy(privateMessages = it.privateMessages + msg)
            else it.copy(publicMessages = it.publicMessages + msg)
        }

        // Multi-hop relay if TTL > 1
        if (packet.ttl > 1) {
            broadcastPacket(packet.copy(ttl = (packet.ttl - 1).toByte()), direction = "RELAY")
        }
    }

    @SuppressLint("MissingPermission")
    private fun setupGattServer() {
        val mgr = bluetoothManager ?: return
        gattServer = mgr.openGattServer(context, object : BluetoothGattServerCallback() {
            override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
                if (newState == BluetoothProfile.STATE_CONNECTED) {
                    subscribedDevices[device.address] = device
                    _uiState.update { it.copy(connectedPeers = (it.connectedPeers + device.address).distinct()) }
                } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                    subscribedDevices.remove(device.address)
                    _uiState.update { it.copy(connectedPeers = it.connectedPeers - device.address) }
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
        // Restricted announcement: ONLY DConn service UUID (no device name or permanent key).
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
            _uiState.update { it.copy(discoveredPeers = (it.discoveredPeers + addr).distinct()) }
            if (!connectedGatts.containsKey(addr)) {
                device.connectGatt(context, false, object : BluetoothGattCallback() {
                    override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
                        if (newState == BluetoothProfile.STATE_CONNECTED) {
                            connectedGatts[addr] = gatt
                            _uiState.update { it.copy(connectedPeers = (it.connectedPeers + addr).distinct()) }
                            gatt.discoverServices()
                        } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                            connectedGatts.remove(addr)
                            gatt.close()
                            _uiState.update { it.copy(connectedPeers = it.connectedPeers - addr) }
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
