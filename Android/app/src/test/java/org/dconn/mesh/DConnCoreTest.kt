package org.dconn.mesh

import org.dconn.mesh.core.DConnCrypto
import org.dconn.mesh.core.DConnCrypto.toHex
import org.dconn.mesh.core.DConnMessageType
import org.dconn.mesh.core.DConnPacket
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test

class DConnCoreTest {
    @Test
    fun referenceVectorMatchesSwiftAndPython() {
        val ki = ByteArray(32) { (it + 1).toByte() }
        val appId = DConnCrypto.deriveApplicationPseudonym(ki, epoch = 0L)
        val wireId = DConnCrypto.deriveNetworkPresenceID(appId)

        assertEquals("97f2744899ac647352bd44f14bfdef26", appId.toHex())
        assertEquals("a61dc2dcf366b869", wireId.toHex())
    }

    @Test
    fun packetRoundTripPreservesFields() {
        val sender = ByteArray(8) { (it + 0x10).toByte() }
        val pkt = DConnPacket(
            version = 3,
            type = DConnMessageType.MESSAGE,
            ttl = 6,
            timestampMs = 1_700_000_000_000L,
            senderID = sender,
            payload = "hello-android-mesh".toByteArray(Charsets.UTF_8)
        )
        val decoded = DConnPacket.decode(pkt.encode())
        assertNotNull(decoded)
        assertEquals("hello-android-mesh", decoded!!.payload.toString(Charsets.UTF_8))
        assertEquals(6.toByte(), decoded.ttl)
        assertEquals(sender.toHex(), decoded.senderID.toHex())
    }
}
