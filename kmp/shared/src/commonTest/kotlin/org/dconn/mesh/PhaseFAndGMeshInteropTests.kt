package org.dconn.mesh

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.test.runTest
import org.dconn.mesh.identity.EpochConfiguration
import org.dconn.mesh.identity.PeerTrustTier
import org.dconn.mesh.messaging.DConnMeshNode
import org.dconn.mesh.messaging.DConnMeshRuntime
import org.dconn.mesh.networking.linklayer.BLEInboundWriteBuffer
import org.dconn.mesh.platform.BleLinkEvent
import org.dconn.mesh.platform.BleRadioState
import org.dconn.mesh.platform.BleTransport
import org.dconn.mesh.platform.LogLevel
import org.dconn.mesh.platform.PlatformLogger
import org.dconn.mesh.security.platformCryptoProvider
import org.dconn.mesh.storage.EncryptedMessageRepository
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PhaseFAndGMeshInteropTests {
    private val crypto = platformCryptoProvider()

    /**
     * Simulates an MTU-chunked GATT transport (`mtuBytes = 20` or `247`) over `BLEInboundWriteBuffer`
     * matching real Windows WinRT <-> Android BLE GATT chunking boundaries across N linked neighbors.
     */
    private class ChunkedMeshBleTransport(
        val handle: String,
        private val mtuBytes: Int,
        private val clock: TestClock,
    ) : BleTransport {
        val neighbors = mutableListOf<ChunkedMeshBleTransport>()
        private val inbound = BLEInboundWriteBuffer(clock = clock)
        private val _radioState = MutableStateFlow(BleRadioState.POWERED_ON)
        override val radioState: StateFlow<BleRadioState> = _radioState.asStateFlow()
        private val _events = MutableSharedFlow<BleLinkEvent>(extraBufferCapacity = 256)
        override val events: Flow<BleLinkEvent> = _events.asSharedFlow()
        private var started = false

        override suspend fun start() {
            started = true
            _events.emit(BleLinkEvent.RadioStateChanged(BleRadioState.POWERED_ON))
            for (n in neighbors) {
                _events.emit(BleLinkEvent.PeerConnected(n.handle))
                if (n.started) {
                    n._events.emit(BleLinkEvent.PeerConnected(handle))
                }
            }
        }

        override suspend fun stop() {
            started = false
            for (n in neighbors) {
                inbound.clear(n.handle)
            }
        }

        override suspend fun sendFrame(frameBytes: ByteArray, toPeerHandle: String?): Boolean {
            if (!started || frameBytes.isEmpty()) return false
            val gattWrapped = BLEInboundWriteBuffer.frameForGATTWrite(frameBytes)
            val targets = if (toPeerHandle == null) neighbors else neighbors.filter { it.handle == toPeerHandle }
            for (target in targets) {
                if (!target.started) continue
                var offset = 0
                while (offset < gattWrapped.size) {
                    val end = minOf(offset + mtuBytes, gattWrapped.size)
                    val chunk = gattWrapped.copyOfRange(offset, end)
                    offset = end
                    val completed = target.inbound.appendChunk(chunk, handle) ?: continue
                    for (complete in completed) {
                        target._events.emit(BleLinkEvent.FrameReceived(handle, complete))
                    }
                }
            }
            return true
        }
    }

    private val silentLogger = object : PlatformLogger {
        override fun log(level: LogLevel, category: String, message: String) = Unit
    }

    @Test
    fun fourNodeMixedMtuMultiHopMeshAndLiveObserverTelemetry() = runTest {
        val clock = TestClock(100 * 3_600_000L)
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)

        // Topology: WindowsHost (20B MTU) <-> AndroidRelay1 (247B) <-> AndroidRelay2 (247B) <-> AndroidTarget (20B)
        val winLink = ChunkedMeshBleTransport("WIN-AABBCCDDEEFF", mtuBytes = 20, clock = clock)
        val relay1Link = ChunkedMeshBleTransport("DROID-R1", mtuBytes = 247, clock = clock)
        val relay2Link = ChunkedMeshBleTransport("DROID-R2", mtuBytes = 247, clock = clock)
        val targetLink = ChunkedMeshBleTransport("DROID-TARGET", mtuBytes = 20, clock = clock)

        winLink.neighbors.add(relay1Link)
        relay1Link.neighbors.addAll(listOf(winLink, relay2Link))
        relay2Link.neighbors.addAll(listOf(relay1Link, targetLink))
        targetLink.neighbors.add(relay2Link)

        val winStore = InMemorySecureKeyStore()
        val targetStore = InMemorySecureKeyStore()
        val winRepo = EncryptedMessageRepository(winStore)
        val targetRepo = EncryptedMessageRepository(targetStore)

        val winNode = DConnMeshNode("WindowsNode", winStore, EpochConfiguration.balanced, clock = clock, crypto = crypto)
        val relay1Node = DConnMeshNode("AndroidRelay1", InMemorySecureKeyStore(), EpochConfiguration.balanced, clock = clock, crypto = crypto)
        val relay2Node = DConnMeshNode("AndroidRelay2", InMemorySecureKeyStore(), EpochConfiguration.balanced, clock = clock, crypto = crypto)
        val targetNode = DConnMeshNode("AndroidTarget", targetStore, EpochConfiguration.balanced, clock = clock, crypto = crypto)

        val winRuntime = DConnMeshRuntime(winNode, winLink, silentLogger, winRepo, scope)
        val r1Runtime = DConnMeshRuntime(relay1Node, relay1Link, silentLogger, null, scope)
        val r2Runtime = DConnMeshRuntime(relay2Node, relay2Link, silentLogger, null, scope)
        val targetRuntime = DConnMeshRuntime(targetNode, targetLink, silentLogger, targetRepo, scope)

        try {
            targetRuntime.start()
            r2Runtime.start()
            r1Runtime.start()
            winRuntime.start()
            delay(50)

            // 1. Mode A multi-hop public broadcast Windows -> R1 -> R2 -> AndroidTarget
            winRuntime.broadcastPublicMessage("Emergency Alert across 3 hops!")
            delay(50)
            assertTrue(targetRepo.messages.value.any { !it.isPrivate && it.content == "Emergency Alert across 3 hops!" })
            assertEquals(1, relay1Node.recordedPublicMessages().size)
            assertEquals(1, relay2Node.recordedPublicMessages().size)

            // 2. Mode B Noise_XX + Proof + Fragmented DM (>650B) across 3 hops with 20B BLE MTU chunking
            val targetWireHex = targetRuntime.snapshot.value.activeWireIDHex
            assertTrue(winRuntime.initiatePrivateSession(targetWireHex))
            delay(50)

            assertEquals(1, winRuntime.snapshot.value.authenticatedPeerCount)
            assertEquals(1, targetRuntime.snapshot.value.authenticatedPeerCount)

            val oversizedBody = "Private multi-hop Windows->Android E2EE payload. " + "Z".repeat(650)
            val dm = winRuntime.sendPrivateMessage(oversizedBody, targetNode.longTermPublicIdentity().fingerprint.hexString)
            delay(50)
            assertTrue(targetRepo.messages.value.any { it.isPrivate && it.content == oversizedBody })
            assertTrue(winRuntime.verifyPeerOutOfBand(targetNode.longTermPublicIdentity().fingerprint.hexString))
            delay(50)
            assertEquals(
                PeerTrustTier.OUT_OF_BAND_VERIFIED,
                winNode.peerAuthentication.credential(targetNode.longTermPublicIdentity().fingerprint)?.trustTier,
            )

            // Relays forwarded ciphertext blindly and never decrypted private messages
            assertEquals(0, relay1Node.recordedPrivateMessages().size)
            assertEquals(0, relay2Node.recordedPrivateMessages().size)
            assertTrue(r1Runtime.snapshot.value.blindlyRelayedCount > 0uL)
            assertTrue(r2Runtime.snapshot.value.blindlyRelayedCount > 0uL)

            // 3. Epoch Rotation (+3600s) -> wireID rotates, DM continues seamlessly
            clock.advanceSeconds(3600.0)
            winRuntime.rotateEpochAndBroadcastUpdates()
            delay(50)
            targetRuntime.sendPrivateMessage("Rotated ACK across 3 hops", winNode.longTermPublicIdentity().fingerprint.hexString)
            delay(50)
            assertTrue(winRepo.messages.value.any { it.isPrivate && it.content == "Rotated ACK across 3 hops" })
            assertFalse(dm!!.id.isBlank())

            // 4. Live Passive Observer telemetry verifies zero key leaks, zero neighbor edges, zero cross-epoch reuse
            val winReport = winRuntime.evaluatePassivePrivacy()
            assertTrue(winReport.totalFrames > 0)
            assertEquals(0, winReport.permanentSecretLeakCount)
            assertEquals(0, winReport.exposedNeighborEdges)
            assertEquals(0.0, winReport.crossEpochDirectIDMatchRate)
            assertTrue(winReport.observedOriginTTLs.isNotEmpty())
            assertTrue(winReport.observedOriginTTLs.all { it in 1u..7u })
            assertTrue(winReport.observedOriginTTLs.any { it in 4u..7u })

            // 5. Panic Wipe clears identity material AND encrypted message repository
            assertTrue(winRuntime.panicWipe())
            assertTrue(winRuntime.snapshot.value.isWiped)
            assertEquals(0, winRepo.messages.value.size)
            assertEquals(0, winNode.knownPeerSummaries().size)
        } finally {
            winRuntime.stop()
            r1Runtime.stop()
            r2Runtime.stop()
            targetRuntime.stop()
            scope.cancel()
        }
    }
}
