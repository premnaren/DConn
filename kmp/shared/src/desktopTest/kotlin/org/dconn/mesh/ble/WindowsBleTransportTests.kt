package org.dconn.mesh.ble

import kotlinx.coroutines.delay
import kotlinx.coroutines.test.runTest
import org.dconn.mesh.networking.linklayer.BLEInboundWriteBuffer
import org.dconn.mesh.platform.BleRadioState
import org.dconn.mesh.platform.LogLevel
import org.dconn.mesh.platform.PlatformLogger
import org.dconn.mesh.platform.DesktopSystemClock
import org.dconn.mesh.storage.WindowsDpapiSecretStore
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class WindowsBleTransportTests {
    private val silentLogger = object : PlatformLogger {
        override fun log(level: LogLevel, category: String, message: String) = Unit
    }

    @Test
    fun ipcCodecRoundTripsCommandsAndParsesWinRtEvents() {
        assertTrue(WindowsBleIpcCodec.encodeProbeCommand().contains("\"op\":\"probe\""))
        assertTrue(WindowsBleIpcCodec.encodeStartCommand("S", "C").contains("\"serviceUuid\":\"S\""))
        assertTrue(WindowsBleIpcCodec.encodeConnectCommand("AABBCCDDEEFF").contains("\"peerHandle\":\"AABBCCDDEEFF\""))
        assertTrue(WindowsBleIpcCodec.encodeStopCommand().contains("\"op\":\"stop\""))

        val sendCmd = WindowsBleIpcCodec.encodeSendCommand(null, byteArrayOf(1, 2, 3))
        assertTrue(sendCmd.contains("\"frameBase64\":\"AQID\""))

        val capsEvt = WindowsBleIpcCodec.parseEvent(
            """{"v":1,"event":"capabilities","hasAdapter":true,"hasLe":true,"hasCentral":true,"hasPeripheral":true,"hasExtendedAdv":true,"maxAdvLen":160,"radioName":"Intel Bluetooth","radioState":"POWERED_ON"}""",
        ) as WindowsBleIpcEvent.Capabilities
        assertTrue(capsEvt.capabilities.canOperateFullMesh)
        assertEquals(160, capsEvt.capabilities.maxAdvDataLength)
        assertEquals(BleRadioState.POWERED_ON, capsEvt.capabilities.radioState)

        val disc = WindowsBleIpcCodec.parseEvent(
            """{"v":1,"event":"peer_discovered","peerHandle":"001122334455","rssi":-62}""",
        ) as WindowsBleIpcEvent.PeerDiscovered
        assertEquals("001122334455", disc.peerHandle)
        assertEquals(-62, disc.rssi)

        val chunk = WindowsBleIpcCodec.parseEvent(
            """{"v":1,"event":"chunk_received","peerHandle":"001122334455","chunkBase64":"AQID"}""",
        ) as WindowsBleIpcEvent.ChunkReceived
        assertContentEquals(byteArrayOf(1, 2, 3), chunk.chunkBytes)

        assertNull(WindowsBleIpcCodec.parseEvent("""{"v":2,"event":"radio_state","state":"POWERED_ON"}"""))
        assertNull(WindowsBleIpcCodec.parseEvent("not-json"))

        // Verify split IPC Base64 chunks reassemble deterministically via BLEInboundWriteBuffer
        val payload = "Windows-WinRT-to-Kotlin-chunked-frame".encodeToByteArray()
        val gattFramed = BLEInboundWriteBuffer.frameForGATTWrite(payload)
        val part1 = gattFramed.copyOfRange(0, 12)
        val part2 = gattFramed.copyOfRange(12, gattFramed.size)
        val b64Part1 = java.util.Base64.getEncoder().encodeToString(part1)
        val b64Part2 = java.util.Base64.getEncoder().encodeToString(part2)

        val evt1 = WindowsBleIpcCodec.parseEvent("""{"v":1,"event":"chunk_received","peerHandle":"001122334455","chunkBase64":"$b64Part1"}""") as WindowsBleIpcEvent.ChunkReceived
        val evt2 = WindowsBleIpcCodec.parseEvent("""{"v":1,"event":"chunk_received","peerHandle":"001122334455","chunkBase64":"$b64Part2"}""") as WindowsBleIpcEvent.ChunkReceived
        val inbound = BLEInboundWriteBuffer(clock = DesktopSystemClock)
        assertEquals(emptyList(), inbound.appendChunk(evt1.chunkBytes, evt1.peerHandle))
        val reassembled = inbound.appendChunk(evt2.chunkBytes, evt2.peerHandle)!!
        assertEquals(1, reassembled.size)
        assertContentEquals(payload, reassembled[0])
    }

    @Test
    fun hardwareCapabilityProbeAndBridgeLifecycleMatchHostEnvironment() = runTest {
        val caps = WindowsBleCapabilityProbe.probe()
        if (!WindowsDpapiSecretStore.isWindowsHost()) {
            assertEquals(false, caps.isWindowsHost)
            assertEquals(BleRadioState.UNSUPPORTED, caps.radioState)
            return@runTest
        }

        assertTrue(caps.isWindowsHost)
        val launchSpec = WindowsBleCapabilityProbe.resolveLaunchSpec()
        if (launchSpec != null && caps.bridgeAvailable) {
            assertNotNull(caps.radioState)

            val transport = WindowsBleTransport(DesktopSystemClock, silentLogger, launchSpec.bridgeDllPath)
            transport.start()
            assertTrue(transport.radioState.value != BleRadioState.UNKNOWN || !caps.hasAdapter)
            if (caps.hasAdapter) {
                assertEquals(caps.radioState, transport.radioState.value)
            }
            transport.stop()
            assertEquals(BleRadioState.POWERED_OFF, transport.radioState.value)
        } else {
            if (launchSpec != null) {
                assertTrue(
                    caps.diagnosticMessage.contains("0x800711C7") ||
                        caps.diagnosticMessage.contains("Application Control", ignoreCase = true) ||
                        caps.diagnosticMessage.contains("timed out", ignoreCase = true),
                    "Unexpected probe failure with existing bridge DLL: ${caps.diagnosticMessage}",
                )
                assertEquals(BleRadioState.UNSUPPORTED, caps.radioState)
            }
            val transport = WindowsBleTransport(DesktopSystemClock, silentLogger)
            transport.start()
            transport.stop()
        }
    }
}
