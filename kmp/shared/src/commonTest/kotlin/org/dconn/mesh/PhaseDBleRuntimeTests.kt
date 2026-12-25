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
import org.dconn.mesh.messaging.DConnMeshNode
import org.dconn.mesh.messaging.DConnMeshRuntime
import org.dconn.mesh.platform.BleLinkEvent
import org.dconn.mesh.platform.BleRadioState
import org.dconn.mesh.platform.BleTransport
import org.dconn.mesh.platform.LogLevel
import org.dconn.mesh.platform.PlatformLogger
import org.dconn.mesh.security.platformCryptoProvider
import org.dconn.mesh.storage.InMemoryMessageRepository
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class PhaseDBleRuntimeTests {
    private val crypto = platformCryptoProvider()

    private class FakeBleLinkEndpoint(private val localHandle: String) : BleTransport {
        var peer: FakeBleLinkEndpoint? = null
        private val _radioState = MutableStateFlow(BleRadioState.POWERED_ON)
        override val radioState: StateFlow<BleRadioState> = _radioState.asStateFlow()
        private val _events = MutableSharedFlow<BleLinkEvent>(extraBufferCapacity = 64)
        override val events: Flow<BleLinkEvent> = _events.asSharedFlow()
        var started = false

        override suspend fun start() {
            started = true
            _events.emit(BleLinkEvent.RadioStateChanged(BleRadioState.POWERED_ON))
            peer?.let { remote ->
                _events.emit(BleLinkEvent.PeerConnected(remote.localHandle))
            }
        }

        override suspend fun stop() {
            started = false
        }

        override suspend fun sendFrame(frameBytes: ByteArray, toPeerHandle: String?): Boolean {
            val remote = peer ?: return false
            if (toPeerHandle != null && toPeerHandle != remote.localHandle) return false
            remote._events.emit(BleLinkEvent.FrameReceived(localHandle, frameBytes.copyOf()))
            return true
        }
    }

    private val silentLogger = object : PlatformLogger {
        override fun log(level: LogLevel, category: String, message: String) = Unit
    }

    @Test
    fun runtimeCoordinatesDiscoveryPublicMeshNoiseHandshakeDmAndEpochRotationOverBleTransport() = runTest {
        val clock = TestClock(100 * 3_600_000L)
        val aliceNode = DConnMeshNode("Alice", InMemorySecureKeyStore(), EpochConfiguration.balanced, clock = clock, crypto = crypto)
        val bobNode = DConnMeshNode("Bob", InMemorySecureKeyStore(), EpochConfiguration.balanced, clock = clock, crypto = crypto)

        val aliceLink = FakeBleLinkEndpoint("AA:BB:CC:DD:00:01")
        val bobLink = FakeBleLinkEndpoint("AA:BB:CC:DD:00:02")
        aliceLink.peer = bobLink
        bobLink.peer = aliceLink

        val runtimeScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val aliceRepo = InMemoryMessageRepository()
        val bobRepo = InMemoryMessageRepository()

        val aliceRuntime = DConnMeshRuntime(aliceNode, aliceLink, silentLogger, aliceRepo, runtimeScope)
        val bobRuntime = DConnMeshRuntime(bobNode, bobLink, silentLogger, bobRepo, runtimeScope)

        try {
            bobRuntime.start()
            aliceRuntime.start()
            delay(50)

            assertTrue(aliceRuntime.snapshot.value.isRunning)
            assertTrue(bobRuntime.snapshot.value.connectedPeerHandles.contains("AA:BB:CC:DD:00:01"))

            // Mode A broadcast over BleTransport
            aliceRuntime.broadcastPublicMessage("Mesh BLE live hello")
            delay(50)
            assertTrue(bobRepo.messages.value.any { !it.isPrivate && it.content == "Mesh BLE live hello" })

            // Mode B Noise_XX + encrypted DM + epoch rotation over BleTransport
            val bobWireID = bobNode.activeIdentity().networkPresenceID
            aliceRuntime.initiatePrivateSession(bobWireID)
            delay(50)
            assertEquals(1, aliceNode.knownPeerSummaries().size)
            assertEquals(1, bobNode.knownPeerSummaries().size)

            aliceRuntime.sendPrivateMessage("Secret over BLE", bobNode.longTermPublicIdentity().fingerprint)
            delay(50)
            assertTrue(bobRepo.messages.value.any { it.isPrivate && it.content == "Secret over BLE" })

            clock.advanceSeconds(3600.0)
            aliceRuntime.rotateEpochAndBroadcastUpdates()
            delay(50)
            assertEquals(101uL, aliceRuntime.snapshot.value.activeEpoch)

            bobRuntime.sendPrivateMessage("Post-rotation BLE ACK", aliceNode.longTermPublicIdentity().fingerprint)
            delay(50)
            assertTrue(aliceRepo.messages.value.any { it.isPrivate && it.content == "Post-rotation BLE ACK" })
        } finally {
            aliceRuntime.stop()
            bobRuntime.stop()
            runtimeScope.cancel()
        }
    }
}
