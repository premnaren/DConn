package org.dconn.mesh

import kotlinx.coroutines.test.runTest
import org.dconn.mesh.platform.Clock
import org.dconn.mesh.platform.StoredMeshMessage
import org.dconn.mesh.storage.InMemoryMessageRepository
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals

class PhaseAFoundationTest {
    private class FakeClock(private var nowSec: Long) : Clock {
        override fun currentEpochSeconds(): Long = nowSec
        override fun currentTimeMillis(): Long = nowSec * 1000L
        fun advance(seconds: Long) { nowSec += seconds }
    }

    @Test
    fun gattIdentifiersAndDomainConstantsMatchSpec() {
        assertEquals("D8C0AA01-7B2E-4F19-9A3C-5E7D2B8F1001", DConnSharedInfo.BLE_SERVICE_UUID)
        assertEquals("D8C0AA02-7B2E-4F19-9A3C-5E7D2B8F1002", DConnSharedInfo.BLE_CHARACTERISTIC_UUID)
        assertNotEquals("F47B5E2D-4A9E-4C5A-9B3F-8E1D2C3A4B5A", DConnSharedInfo.BLE_SERVICE_UUID)
        assertEquals("dconn-app-identity-v1", DConnSharedInfo.CONTEXT_APP_IDENTITY)
        assertEquals("dconn-wire-presence-v1", DConnSharedInfo.CONTEXT_WIRE_PRESENCE)
        assertEquals("dconn-identity-transition-v1", DConnSharedInfo.CONTEXT_IDENTITY_TRANSITION)
        assertEquals(32, DConnSharedInfo.DEVICE_SECRET_BYTES)
        assertEquals(16, DConnSharedInfo.APPLICATION_PSEUDONYM_BYTES)
        assertEquals(8, DConnSharedInfo.NETWORK_PRESENCE_ID_BYTES)
        assertEquals(3.toByte(), DConnSharedInfo.PROTOCOL_VERSION_PRIVACY_V3)
    }

    @Test
    fun messageRepositoryDeduplicatesAndClearsCleanly() = runTest {
        val repo = InMemoryMessageRepository()
        val msg = StoredMeshMessage(
            id = "m-1",
            senderWireIdHex = "a61dc2dcf366b869",
            content = "Phase A check",
            isPrivate = false,
            isOutgoing = true,
            timestampMillis = 1_700_000_000_000L,
        )
        repo.append(msg)
        repo.append(msg)
        assertEquals(1, repo.messages.value.size)

        repo.clearAll()
        assertEquals(0, repo.messages.value.size)
    }

    @Test
    fun fakeClockAdvancesDeterministically() {
        val clock = FakeClock(1_700_000_000L)
        assertEquals(1_700_000_000L, clock.currentEpochSeconds())
        clock.advance(3600L)
        assertEquals(1_700_003_600L, clock.currentEpochSeconds())
    }
}
