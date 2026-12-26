package org.dconn.mesh.ble

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import org.dconn.mesh.networking.DConnBLEConstants
import org.dconn.mesh.networking.linklayer.BLEConnectDecision
import org.dconn.mesh.networking.linklayer.BLEConnectionScheduler
import org.dconn.mesh.networking.linklayer.BLEInboundWriteBuffer
import org.dconn.mesh.networking.linklayer.BLEOutboundWriteBuffer
import org.dconn.mesh.networking.linklayer.BLEOutboundWritePriority
import org.dconn.mesh.platform.BleLinkEvent
import org.dconn.mesh.platform.BleRadioState
import org.dconn.mesh.platform.BleTransport
import org.dconn.mesh.platform.Clock
import org.dconn.mesh.platform.LogLevel
import org.dconn.mesh.platform.PlatformLock
import org.dconn.mesh.platform.PlatformLogger
import java.io.BufferedWriter
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/**
 * Windows 10/11 desktop [BleTransport] communicating with the isolated C#/.NET 8 WinRT bridge
 * (`windows-ble-host`) over narrow NDJSON stdin/stdout IPC while keeping all DConn framing,
 * `BLEConnectionScheduler` (5+1 slot budget), and `BLEInboundWriteBuffer` inside Kotlin `shared`.
 */
class WindowsBleTransport(
    private val clock: Clock,
    private val logger: PlatformLogger,
    private val explicitBridgeDllPath: String? = null,
) : BleTransport {

    companion object {
        private const val TAG = "WindowsBleTransport"
    }

    private val lock = PlatformLock()
    private val scheduler = BLEConnectionScheduler(clock = clock)
    private val inboundBuffer = BLEInboundWriteBuffer(clock = clock)
    private val outboundWrites = BLEOutboundWriteBuffer(clock = clock)

    private val _radioState = MutableStateFlow(BleRadioState.UNKNOWN)
    override val radioState: StateFlow<BleRadioState> = _radioState.asStateFlow()

    private val _events = MutableSharedFlow<BleLinkEvent>(extraBufferCapacity = 256)
    override val events: Flow<BleLinkEvent> = _events.asSharedFlow()

    private var process: Process? = null
    private var stdinWriter: BufferedWriter? = null
    private var readerThread: Thread? = null
    private var initialRadioLatch: CountDownLatch? = null
    private var isStarted = false
    private val connectedHandles = mutableSetOf<String>()

    override suspend fun start() {
        val spec = lock.withLock {
            if (isStarted) return@withLock null
            val resolved = WindowsBleCapabilityProbe.resolveLaunchSpec(explicitBridgeDllPath)
            if (resolved == null) {
                val probed = WindowsBleCapabilityProbe.probe(explicitBridgeDllPath)
                updateRadioState(probed.radioState)
                logger.log(LogLevel.WARN, TAG, "Windows BLE bridge unavailable: ${probed.diagnosticMessage}")
                return@withLock null
            }
            isStarted = true
            resolved
        } ?: return

        val proc = try {
            ProcessBuilder(spec.dotnetExecutable, spec.bridgeDllPath)
                .redirectErrorStream(false)
                .start()
        } catch (e: Exception) {
            lock.withLock { isStarted = false }
            logger.log(LogLevel.ERROR, TAG, "Failed starting windows-ble-host: ${e.message}")
            updateRadioState(BleRadioState.UNSUPPORTED)
            return
        }

        val writer = proc.outputStream.bufferedWriter(Charsets.UTF_8)
        val latch = CountDownLatch(1)
        lock.withLock {
            process = proc
            stdinWriter = writer
            initialRadioLatch = latch
        }

        readerThread = thread(isDaemon = true, name = "dconn-win-ble-ipc") {
            try {
                proc.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
                    while (true) {
                        val line = reader.readLine() ?: break
                        val evt = WindowsBleIpcCodec.parseEvent(line, isWindowsHost = true) ?: continue
                        handleIpcEvent(evt)
                    }
                }
            } catch (e: Exception) {
                logger.log(LogLevel.WARN, TAG, "IPC reader stopped: ${e.message}")
            } finally {
                latch.countDown()
                val unexpected = lock.withLock { isStarted }
                if (unexpected) {
                    cleanupDisconnectedState()
                    updateRadioState(BleRadioState.UNKNOWN)
                }
            }
        }

        writeCommand(
            WindowsBleIpcCodec.encodeStartCommand(
                DConnBLEConstants.SERVICE_UUID_STRING,
                DConnBLEConstants.CHARACTERISTIC_UUID_STRING,
            ),
        )
        withContext(Dispatchers.IO) {
            latch.await(3, TimeUnit.SECONDS)
        }
    }

    override suspend fun stop() {
        val (wasRunning, procToStop) = lock.withLock {
            if (!isStarted) {
                false to null
            } else {
                isStarted = false
                val p = process
                process = null
                true to p
            }
        }
        if (!wasRunning) return

        try {
            writeCommand(WindowsBleIpcCodec.encodeStopCommand())
        } catch (_: Exception) {
        }
        try {
            stdinWriter?.close()
        } catch (_: Exception) {
        }
        stdinWriter = null

        if (procToStop != null) {
            try {
                if (!procToStop.waitFor(2, TimeUnit.SECONDS)) {
                    procToStop.destroyForcibly()
                }
            } catch (_: Exception) {
                procToStop.destroyForcibly()
            }
        }
        cleanupDisconnectedState()
        updateRadioState(BleRadioState.POWERED_OFF)
    }

    override suspend fun sendFrame(frameBytes: ByteArray, toPeerHandle: String?): Boolean {
        if (frameBytes.isEmpty()) return false
        val active = lock.withLock { isStarted && stdinWriter != null }
        if (!active) return false

        val framed = BLEInboundWriteBuffer.frameForGATTWrite(frameBytes)
        if (toPeerHandle != null) {
            val isConnected = lock.withLock { connectedHandles.contains(toPeerHandle) }
            if (!isConnected) {
                outboundWrites.enqueue(framed, toPeerHandle, BLEOutboundWritePriority.NORMAL)
                return true
            }
        }
        return writeCommand(WindowsBleIpcCodec.encodeSendCommand(toPeerHandle, framed))
    }

    private fun handleIpcEvent(evt: WindowsBleIpcEvent) {
        when (evt) {
            is WindowsBleIpcEvent.Capabilities -> updateRadioState(evt.capabilities.radioState)
            is WindowsBleIpcEvent.RadioStateChanged -> updateRadioState(evt.state)
            is WindowsBleIpcEvent.PeerDiscovered -> {
                _events.tryEmit(BleLinkEvent.PeerDiscovered(evt.peerHandle, evt.rssi))
                when (val decision = scheduler.evaluateDiscovery(evt.peerHandle, evt.rssi)) {
                    is BLEConnectDecision.Connect -> {
                        decision.evictPeerHandle?.let { evict ->
                            writeCommand(WindowsBleIpcCodec.encodeDisconnectCommand(evict))
                        }
                        writeCommand(WindowsBleIpcCodec.encodeConnectCommand(evt.peerHandle))
                    }
                    BLEConnectDecision.AlreadyConnectedOrPending,
                    BLEConnectDecision.RejectBelowRSSI,
                    BLEConnectDecision.RejectBudgetFull,
                    is BLEConnectDecision.DeferCooldown -> Unit
                }
            }
            is WindowsBleIpcEvent.PeerConnected -> {
                lock.withLock { connectedHandles.add(evt.peerHandle) }
                scheduler.markConnected(evt.peerHandle, -70)
                _events.tryEmit(BleLinkEvent.PeerConnected(evt.peerHandle))
                while (true) {
                    val queued = outboundWrites.dequeueNext(evt.peerHandle) ?: break
                    writeCommand(WindowsBleIpcCodec.encodeSendCommand(evt.peerHandle, queued))
                }
            }
            is WindowsBleIpcEvent.PeerDisconnected -> {
                lock.withLock { connectedHandles.remove(evt.peerHandle) }
                scheduler.markDisconnected(evt.peerHandle)
                inboundBuffer.clear(evt.peerHandle)
                outboundWrites.clear(evt.peerHandle)
                _events.tryEmit(BleLinkEvent.PeerDisconnected(evt.peerHandle))
            }
            is WindowsBleIpcEvent.ChunkReceived -> {
                val completeFrames = inboundBuffer.appendChunk(evt.chunkBytes, evt.peerHandle) ?: return
                for (frame in completeFrames) {
                    _events.tryEmit(BleLinkEvent.FrameReceived(evt.peerHandle, frame))
                }
            }
            is WindowsBleIpcEvent.BridgeError -> {
                logger.log(LogLevel.WARN, TAG, "[${evt.code}] ${evt.message}")
            }
        }
    }

    private fun writeCommand(jsonLine: String): Boolean = lock.withLock {
        val writer = stdinWriter ?: return@withLock false
        return@withLock try {
            writer.write(jsonLine)
            writer.newLine()
            writer.flush()
            true
        } catch (e: Exception) {
            logger.log(LogLevel.WARN, TAG, "IPC write failed: ${e.message}")
            false
        }
    }

    private fun updateRadioState(newState: BleRadioState) {
        if (_radioState.value != newState) {
            _radioState.value = newState
            _events.tryEmit(BleLinkEvent.RadioStateChanged(newState))
        }
        lock.withLock { initialRadioLatch }?.countDown()
    }

    private fun cleanupDisconnectedState() {
        val peers = lock.withLock {
            val copy = connectedHandles.toList()
            connectedHandles.clear()
            copy
        }
        for (p in peers) {
            scheduler.markDisconnected(p)
            inboundBuffer.clear(p)
            outboundWrites.clear(p)
            _events.tryEmit(BleLinkEvent.PeerDisconnected(p))
        }
    }
}
