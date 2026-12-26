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
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.ParcelUuid
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import org.dconn.mesh.networking.DConnBLEConstants
import org.dconn.mesh.networking.linklayer.BLEConnectDecision
import org.dconn.mesh.networking.linklayer.BLEConnectionScheduler
import org.dconn.mesh.networking.linklayer.BLEInboundWriteBuffer
import org.dconn.mesh.networking.linklayer.BLEOutboundNotificationBuffer
import org.dconn.mesh.networking.linklayer.BLEOutboundWriteBuffer
import org.dconn.mesh.networking.linklayer.BLEOutboundWritePriority
import org.dconn.mesh.platform.Clock
import org.dconn.mesh.platform.LogLevel
import org.dconn.mesh.platform.PlatformLogger
import org.dconn.mesh.platform.BleLinkEvent
import org.dconn.mesh.platform.BleRadioState
import org.dconn.mesh.platform.BleTransport
import java.util.UUID
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * Dual-role native Android BLE GATT central + peripheral transport implementing [BleTransport].
 *
 * Uses [BLEConnectionScheduler], [BLEInboundWriteBuffer], [BLEOutboundWriteBuffer], and
 * [BLEOutboundNotificationBuffer] from `commonMain` while isolating all Android Bluetooth APIs
 * onto a dedicated single-threaded BLE executor.
 */
class AndroidBleTransport(
    private val context: Context,
    private val clock: Clock,
    private val logger: PlatformLogger,
) : BleTransport {

    companion object {
        val SERVICE_UUID: UUID = UUID.fromString(DConnBLEConstants.SERVICE_UUID_STRING)
        val CHARACTERISTIC_UUID: UUID = UUID.fromString(DConnBLEConstants.CHARACTERISTIC_UUID_STRING)
        val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
        private const val REQUESTED_MTU = 512
        private const val DEFAULT_CHUNK_MTU = 20
        private const val TAG = "AndroidBleTransport"
    }

    private val appContext = context.applicationContext
    private val bleExecutor: ExecutorService = Executors.newSingleThreadExecutor { r ->
        Thread(r, "dconn-android-ble").apply { isDaemon = true }
    }

    private val scheduler = BLEConnectionScheduler(clock = clock)
    private val inboundBuffer = BLEInboundWriteBuffer(clock = clock)
    private val outboundWrites = BLEOutboundWriteBuffer(clock = clock)
    private val outboundNotifications = BLEOutboundNotificationBuffer()

    private val _radioState = MutableStateFlow(BleRadioState.UNKNOWN)
    override val radioState: StateFlow<BleRadioState> = _radioState.asStateFlow()

    private val _events = MutableSharedFlow<BleLinkEvent>(extraBufferCapacity = 256)
    override val events: Flow<BleLinkEvent> = _events.asSharedFlow()

    private data class InFlightWrite(val frame: ByteArray, var offset: Int)

    // Strictly confined to `bleExecutor`:
    private var isStarted = false
    private var bluetoothManager: BluetoothManager? = null
    private var bluetoothAdapter: BluetoothAdapter? = null
    private var scanner: BluetoothLeScanner? = null
    private var advertiser: BluetoothLeAdvertiser? = null
    private var gattServer: BluetoothGattServer? = null
    private var localCharacteristic: BluetoothGattCharacteristic? = null
    private var receiverRegistered = false

    private val connectedGatts = mutableMapOf<String, BluetoothGatt>()
    private val writeCharacteristics = mutableMapOf<String, BluetoothGattCharacteristic>()
    private val readyClientPeers = mutableSetOf<String>()
    private val peerMtuPayloadLimits = mutableMapOf<String, Int>()
    private val inFlightClientWrites = mutableMapOf<String, InFlightWrite>()
    private val inFlightServerNotifs = mutableMapOf<String, InFlightWrite>()
    private val subscribedCentrals = mutableMapOf<String, BluetoothDevice>()

    private val adapterStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context?, intent: Intent?) {
            if (intent?.action != BluetoothAdapter.ACTION_STATE_CHANGED) return
            val state = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR)
            bleExecutor.execute {
                when (state) {
                    BluetoothAdapter.STATE_ON -> {
                        updateRadioStateLocked()
                        if (isStarted) {
                            startGattServerLocked()
                            startScanningLocked()
                        }
                    }
                    BluetoothAdapter.STATE_OFF, BluetoothAdapter.STATE_TURNING_OFF -> {
                        stopActiveBleHandlesLocked()
                        updateRadioStateLocked()
                    }
                }
            }
        }
    }

    override suspend fun start() {
        bleExecutor.execute {
            if (isStarted) return@execute
            isStarted = true
            registerStateReceiverLocked()

            bluetoothManager = appContext.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
            bluetoothAdapter = bluetoothManager?.adapter
            val resolved = updateRadioStateLocked()
            if (resolved != BleRadioState.POWERED_ON) {
                logger.log(LogLevel.WARN, TAG, "BLE radio not ready at start: $resolved")
                return@execute
            }

            startGattServerLocked()
            startScanningLocked()
        }
    }

    override suspend fun stop() {
        bleExecutor.execute {
            if (!isStarted) return@execute
            isStarted = false
            stopActiveBleHandlesLocked()
            unregisterStateReceiverLocked()
            updateRadioStateLocked()
        }
    }

    override suspend fun sendFrame(frameBytes: ByteArray, toPeerHandle: String?): Boolean {
        if (frameBytes.isEmpty()) return false
        val framed = BLEInboundWriteBuffer.frameForGATTWrite(frameBytes)
        bleExecutor.execute {
            if (!isStarted) return@execute
            if (toPeerHandle != null) {
                enqueueToPeerLocked(framed, toPeerHandle, BLEOutboundWritePriority.NORMAL)
            } else {
                for (peerHandle in connectedGatts.keys.toList()) {
                    enqueueToPeerLocked(framed, peerHandle, BLEOutboundWritePriority.NORMAL)
                }
                for (centralHandle in subscribedCentrals.keys.toList()) {
                    if (!connectedGatts.containsKey(centralHandle)) {
                        outboundNotifications.enqueue(framed, centralHandle)
                    }
                }
                drainServerNotificationsLocked()
            }
        }
        return true
    }

    private fun enqueueToPeerLocked(
        framed: ByteArray,
        peerHandle: String,
        priority: BLEOutboundWritePriority,
    ) {
        when {
            connectedGatts.containsKey(peerHandle) -> {
                outboundWrites.enqueue(framed, peerHandle, priority)
                if (writeCharacteristics.containsKey(peerHandle)) {
                    drainClientWriteLocked(peerHandle)
                }
            }
            subscribedCentrals.containsKey(peerHandle) -> {
                outboundNotifications.enqueue(framed, peerHandle)
                drainServerNotificationsLocked()
            }
        }
    }

    private fun updateRadioStateLocked(): BleRadioState {
        val caps = AndroidBleCapabilityChecker.probe(appContext)
        val mapped = when {
            !caps.hasBleHardware -> BleRadioState.UNSUPPORTED
            caps.missingPermissions.isNotEmpty() -> BleRadioState.UNAUTHORIZED
            !caps.isBluetoothEnabled -> BleRadioState.POWERED_OFF
            else -> BleRadioState.POWERED_ON
        }
        if (_radioState.value != mapped) {
            _radioState.value = mapped
            emitEvent(BleLinkEvent.RadioStateChanged(mapped))
        }
        return mapped
    }

    @SuppressLint("MissingPermission")
    private fun startGattServerLocked() {
        val caps = AndroidBleCapabilityChecker.probe(appContext)
        if (!caps.canScanAndConnect) return
        if (gattServer != null) return

        val server = bluetoothManager?.openGattServer(appContext, gattServerCallback) ?: return
        val characteristic = BluetoothGattCharacteristic(
            CHARACTERISTIC_UUID,
            BluetoothGattCharacteristic.PROPERTY_READ or
                BluetoothGattCharacteristic.PROPERTY_WRITE or
                BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE or
                BluetoothGattCharacteristic.PROPERTY_NOTIFY,
            BluetoothGattCharacteristic.PERMISSION_READ or BluetoothGattCharacteristic.PERMISSION_WRITE,
        )
        val cccd = BluetoothGattDescriptor(
            CCCD_UUID,
            BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE,
        )
        characteristic.addDescriptor(cccd)

        val service = BluetoothGattService(SERVICE_UUID, BluetoothGattService.SERVICE_TYPE_PRIMARY)
        service.addCharacteristic(characteristic)

        localCharacteristic = characteristic
        gattServer = server
        server.addService(service)
    }

    @SuppressLint("MissingPermission")
    private fun startAdvertisingLocked() {
        val caps = AndroidBleCapabilityChecker.probe(appContext)
        if (!caps.canOperateFullMesh) return
        val adv = bluetoothAdapter?.bluetoothLeAdvertiser ?: return
        advertiser = adv

        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_POWER)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
            .setConnectable(true)
            .setTimeout(0)
            .build()

        // Privacy rule: strictly advertise DConn service UUID only; never device name or permanent IDs.
        val data = AdvertiseData.Builder()
            .addServiceUuid(ParcelUuid(SERVICE_UUID))
            .setIncludeDeviceName(false)
            .setIncludeTxPowerLevel(false)
            .build()

        try {
            adv.startAdvertising(settings, data, advertiseCallback)
        } catch (e: Exception) {
            logger.log(LogLevel.WARN, TAG, "startAdvertising failed: ${e.message}")
        }
    }

    @SuppressLint("MissingPermission")
    private fun startScanningLocked() {
        val caps = AndroidBleCapabilityChecker.probe(appContext)
        if (!caps.canScanAndConnect) return
        val bleScanner = bluetoothAdapter?.bluetoothLeScanner ?: return
        scanner = bleScanner

        val filter = ScanFilter.Builder()
            .setServiceUuid(ParcelUuid(SERVICE_UUID))
            .build()
        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_POWER)
            .build()

        try {
            bleScanner.startScan(listOf(filter), settings, scanCallback)
        } catch (e: Exception) {
            logger.log(LogLevel.WARN, TAG, "startScan failed: ${e.message}")
        }
    }

    @SuppressLint("MissingPermission")
    private fun stopActiveBleHandlesLocked() {
        try {
            scanner?.stopScan(scanCallback)
        } catch (_: Exception) {
        }
        try {
            advertiser?.stopAdvertising(advertiseCallback)
        } catch (_: Exception) {
        }
        for (gatt in connectedGatts.values) {
            try {
                gatt.disconnect()
                gatt.close()
            } catch (_: Exception) {
            }
        }
        try {
            gattServer?.clearServices()
            gattServer?.close()
        } catch (_: Exception) {
        }
        scanner = null
        advertiser = null
        gattServer = null
        localCharacteristic = null
        connectedGatts.clear()
        writeCharacteristics.clear()
        readyClientPeers.clear()
        peerMtuPayloadLimits.clear()
        inFlightClientWrites.clear()
        inFlightServerNotifs.clear()
        subscribedCentrals.clear()
    }

    private fun registerStateReceiverLocked() {
        if (receiverRegistered) return
        val filter = IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            appContext.registerReceiver(adapterStateReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("DEPRECATION")
            appContext.registerReceiver(adapterStateReceiver, filter)
        }
        receiverRegistered = true
    }

    private fun unregisterStateReceiverLocked() {
        if (!receiverRegistered) return
        try {
            appContext.unregisterReceiver(adapterStateReceiver)
        } catch (_: Exception) {
        }
        receiverRegistered = false
    }

    private val advertiseCallback = object : AdvertiseCallback() {
        override fun onStartSuccess(settingsInEffect: AdvertiseSettings?) {
            logger.log(LogLevel.INFO, TAG, "BLE advertising active (service UUID only)")
        }

        override fun onStartFailure(errorCode: Int) {
            logger.log(LogLevel.WARN, TAG, "BLE advertising failed: errorCode=$errorCode")
        }
    }

    private val scanCallback = object : ScanCallback() {
        @SuppressLint("MissingPermission")
        override fun onScanResult(callbackType: Int, result: ScanResult?) {
            val device = result?.device ?: return
            val address = device.address ?: return
            val rssi = result.rssi
            bleExecutor.execute {
                if (!isStarted) return@execute
                emitEvent(BleLinkEvent.PeerDiscovered(address, rssi))
                when (val decision = scheduler.evaluateDiscovery(address, rssi)) {
                    is BLEConnectDecision.Connect -> {
                        decision.evictPeerHandle?.let { evict ->
                            connectedGatts.remove(evict)?.let { evictedGatt ->
                                try {
                                    evictedGatt.disconnect()
                                    evictedGatt.close()
                                } catch (_: Exception) {
                                }
                            }
                        }
                        try {
                            device.connectGatt(appContext, false, gattClientCallback, BluetoothDevice.TRANSPORT_LE)
                        } catch (e: Exception) {
                            scheduler.markConnectFailed(address)
                            logger.log(LogLevel.WARN, TAG, "connectGatt($address) failed: ${e.message}")
                        }
                    }
                    BLEConnectDecision.AlreadyConnectedOrPending,
                    BLEConnectDecision.RejectBelowRSSI,
                    BLEConnectDecision.RejectBudgetFull,
                    is BLEConnectDecision.DeferCooldown -> Unit
                }
            }
        }
    }

    private val gattClientCallback = object : BluetoothGattCallback() {
        @SuppressLint("MissingPermission")
        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
            val address = gatt.device?.address ?: return
            bleExecutor.execute {
                if (newState == BluetoothProfile.STATE_CONNECTED && status == BluetoothGatt.GATT_SUCCESS && isStarted) {
                    connectedGatts[address] = gatt
                    peerMtuPayloadLimits[address] = DEFAULT_CHUNK_MTU
                    scheduler.markConnected(address, -70)
                    if (!gatt.requestMtu(REQUESTED_MTU)) {
                        gatt.discoverServices()
                    }
                } else {
                    val wasReady = readyClientPeers.remove(address)
                    connectedGatts.remove(address)
                    writeCharacteristics.remove(address)
                    peerMtuPayloadLimits.remove(address)
                    inFlightClientWrites.remove(address)
                    outboundWrites.clear(address)
                    inboundBuffer.clear(address)
                    if (status != BluetoothGatt.GATT_SUCCESS && newState != BluetoothProfile.STATE_DISCONNECTED) {
                        scheduler.markConnectFailed(address)
                    } else {
                        scheduler.markDisconnected(address)
                    }
                    try {
                        gatt.close()
                    } catch (_: Exception) {
                    }
                    if (wasReady) {
                        emitEvent(BleLinkEvent.PeerDisconnected(address))
                    }
                }
            }
        }

        @SuppressLint("MissingPermission")
        override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
            val address = gatt.device?.address ?: return
            bleExecutor.execute {
                if (status == BluetoothGatt.GATT_SUCCESS) {
                    peerMtuPayloadLimits[address] = (mtu - 3).coerceIn(DEFAULT_CHUNK_MTU, REQUESTED_MTU)
                }
                gatt.discoverServices()
            }
        }

        @SuppressLint("MissingPermission")
        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
            val address = gatt.device?.address ?: return
            bleExecutor.execute {
                if (status != BluetoothGatt.GATT_SUCCESS) return@execute
                val ch = gatt.getService(SERVICE_UUID)?.getCharacteristic(CHARACTERISTIC_UUID) ?: return@execute
                writeCharacteristics[address] = ch
                gatt.setCharacteristicNotification(ch, true)
                val cccd = ch.getDescriptor(CCCD_UUID)
                if (cccd != null) {
                    if (!writeDescriptorCompat(gatt, cccd, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)) {
                        markClientReadyLocked(address)
                    }
                } else {
                    markClientReadyLocked(address)
                }
            }
        }

        override fun onDescriptorWrite(gatt: BluetoothGatt, descriptor: BluetoothGattDescriptor, status: Int) {
            val address = gatt.device?.address ?: return
            bleExecutor.execute {
                markClientReadyLocked(address)
            }
        }

        override fun onCharacteristicWrite(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, status: Int) {
            val address = gatt.device?.address ?: return
            bleExecutor.execute {
                if (status != BluetoothGatt.GATT_SUCCESS) {
                    inFlightClientWrites.remove(address)
                    return@execute
                }
                val active = inFlightClientWrites[address]
                if (active != null && active.offset < active.frame.size) {
                    sendNextClientChunkLocked(gatt, characteristic, address, active)
                } else {
                    inFlightClientWrites.remove(address)
                    drainClientWriteLocked(address)
                }
            }
        }

        @Deprecated("Deprecated in API 33")
        override fun onCharacteristicChanged(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) return
            @Suppress("DEPRECATION")
            val value = characteristic.value ?: return
            val address = gatt.device?.address ?: return
            bleExecutor.execute { handleInboundBytesLocked(address, value) }
        }

        override fun onCharacteristicChanged(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
        ) {
            val address = gatt.device?.address ?: return
            bleExecutor.execute { handleInboundBytesLocked(address, value) }
        }
    }

    private val gattServerCallback = object : BluetoothGattServerCallback() {
        override fun onServiceAdded(status: Int, service: BluetoothGattService?) {
            bleExecutor.execute {
                if (status == BluetoothGatt.GATT_SUCCESS && service?.uuid == SERVICE_UUID && isStarted) {
                    startAdvertisingLocked()
                }
            }
        }

        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            val address = device.address ?: return
            bleExecutor.execute {
                if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                    subscribedCentrals.remove(address)
                    inFlightServerNotifs.remove(address)
                    outboundNotifications.clear(address)
                    inboundBuffer.clear(address)
                    emitEvent(BleLinkEvent.PeerDisconnected(address))
                }
            }
        }

        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
            val address = device.address ?: return
            bleExecutor.execute {
                peerMtuPayloadLimits[address] = (mtu - 3).coerceIn(DEFAULT_CHUNK_MTU, REQUESTED_MTU)
            }
        }

        @SuppressLint("MissingPermission")
        override fun onDescriptorWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            descriptor: BluetoothGattDescriptor,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?,
        ) {
            val address = device.address ?: return
            bleExecutor.execute {
                if (descriptor.uuid == CCCD_UUID) {
                    val enableNotify = value != null && (
                        value.contentEquals(BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE) ||
                            value.contentEquals(BluetoothGattDescriptor.ENABLE_INDICATION_VALUE)
                        )
                    if (enableNotify) {
                        subscribedCentrals[address] = device
                        emitEvent(BleLinkEvent.PeerConnected(address))
                    } else {
                        subscribedCentrals.remove(address)
                        outboundNotifications.clear(address)
                    }
                }
                if (responseNeeded) {
                    gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, value)
                }
            }
        }

        @SuppressLint("MissingPermission")
        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?,
        ) {
            val address = device.address ?: return
            bleExecutor.execute {
                if (responseNeeded) {
                    gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, null)
                }
                if (value != null && value.isNotEmpty() && characteristic.uuid == CHARACTERISTIC_UUID) {
                    handleInboundBytesLocked(address, value)
                }
            }
        }

        override fun onNotificationSent(device: BluetoothDevice, status: Int) {
            val address = device.address ?: return
            bleExecutor.execute {
                if (status != BluetoothGatt.GATT_SUCCESS) {
                    inFlightServerNotifs.remove(address)
                    outboundNotifications.recordRetryOrDropFront()
                }
                drainServerNotificationsLocked()
            }
        }
    }

    private fun markClientReadyLocked(address: String) {
        if (readyClientPeers.add(address)) {
            emitEvent(BleLinkEvent.PeerConnected(address))
        }
        drainClientWriteLocked(address)
    }

    private fun handleInboundBytesLocked(fromAddress: String, chunk: ByteArray) {
        val completeFrames = inboundBuffer.appendChunk(chunk, fromAddress) ?: return
        for (frame in completeFrames) {
            emitEvent(BleLinkEvent.FrameReceived(fromAddress, frame))
        }
    }

    private fun drainClientWriteLocked(peerHandle: String) {
        if (inFlightClientWrites.containsKey(peerHandle)) return
        val gatt = connectedGatts[peerHandle] ?: return
        val characteristic = writeCharacteristics[peerHandle] ?: return
        val nextFrame = outboundWrites.dequeueNext(peerHandle) ?: return
        val transfer = InFlightWrite(nextFrame, 0)
        inFlightClientWrites[peerHandle] = transfer
        sendNextClientChunkLocked(gatt, characteristic, peerHandle, transfer)
    }

    private fun sendNextClientChunkLocked(
        gatt: BluetoothGatt,
        characteristic: BluetoothGattCharacteristic,
        peerHandle: String,
        transfer: InFlightWrite,
    ) {
        val mtu = peerMtuPayloadLimits[peerHandle] ?: DEFAULT_CHUNK_MTU
        val end = minOf(transfer.offset + mtu, transfer.frame.size)
        val chunk = transfer.frame.copyOfRange(transfer.offset, end)
        transfer.offset = end
        if (!writeCharacteristicCompat(gatt, characteristic, chunk)) {
            inFlightClientWrites.remove(peerHandle)
        }
    }

    @SuppressLint("MissingPermission")
    private fun drainServerNotificationsLocked() {
        val server = gattServer ?: return
        val characteristic = localCharacteristic ?: return

        while (true) {
            val activeCentral = inFlightServerNotifs.entries.firstOrNull()
            if (activeCentral != null) {
                val (centralHandle, transfer) = activeCentral
                val central = subscribedCentrals[centralHandle]
                if (central == null) {
                    inFlightServerNotifs.remove(centralHandle)
                    continue
                }
                val mtu = peerMtuPayloadLimits[centralHandle] ?: DEFAULT_CHUNK_MTU
                val end = minOf(transfer.offset + mtu, transfer.frame.size)
                val chunk = transfer.frame.copyOfRange(transfer.offset, end)
                val sent = notifyCharacteristicCompat(server, central, characteristic, chunk)
                if (!sent) break
                transfer.offset = end
                if (transfer.offset >= transfer.frame.size) {
                    inFlightServerNotifs.remove(centralHandle)
                } else {
                    break // wait for onNotificationSent before sending next chunk
                }
                continue
            }

            val next = outboundNotifications.peek() ?: break
            val central = subscribedCentrals[next.centralHandle]
            if (central == null) {
                outboundNotifications.popFront()
                continue
            }
            outboundNotifications.popFront()
            inFlightServerNotifs[next.centralHandle] = InFlightWrite(next.data, 0)
        }
    }

    @SuppressLint("MissingPermission")
    private fun writeCharacteristicCompat(
        gatt: BluetoothGatt,
        characteristic: BluetoothGattCharacteristic,
        value: ByteArray,
    ): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            gatt.writeCharacteristic(
                characteristic,
                value,
                BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT,
            ) == BluetoothStatusCodes.SUCCESS
        } else {
            @Suppress("DEPRECATION")
            characteristic.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
            @Suppress("DEPRECATION")
            characteristic.value = value
            @Suppress("DEPRECATION")
            gatt.writeCharacteristic(characteristic)
        }
    }

    @SuppressLint("MissingPermission")
    private fun writeDescriptorCompat(
        gatt: BluetoothGatt,
        descriptor: BluetoothGattDescriptor,
        value: ByteArray,
    ): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            gatt.writeDescriptor(descriptor, value) == BluetoothStatusCodes.SUCCESS
        } else {
            @Suppress("DEPRECATION")
            descriptor.value = value
            @Suppress("DEPRECATION")
            gatt.writeDescriptor(descriptor)
        }
    }

    @SuppressLint("MissingPermission")
    private fun notifyCharacteristicCompat(
        server: BluetoothGattServer,
        device: BluetoothDevice,
        characteristic: BluetoothGattCharacteristic,
        value: ByteArray,
    ): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            server.notifyCharacteristicChanged(device, characteristic, false, value) == BluetoothStatusCodes.SUCCESS
        } else {
            @Suppress("DEPRECATION")
            characteristic.value = value
            @Suppress("DEPRECATION")
            server.notifyCharacteristicChanged(device, characteristic, false)
        }
    }

    private fun emitEvent(event: BleLinkEvent) {
        _events.tryEmit(event)
    }
}
