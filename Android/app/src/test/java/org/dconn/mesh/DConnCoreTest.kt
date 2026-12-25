package org.dconn.mesh

import org.dconn.mesh.core.DConnCrypto
import org.dconn.mesh.core.DConnCrypto.toHex
import org.dconn.mesh.core.DConnMessageType
import org.dconn.mesh.core.DConnPacket
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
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
    fun packetV3BucketPaddingAndAnnounceV2MatchSwiftCodec() {
        val sender = ByteArray(8) { (it + 0x10).toByte() }
        val annPayload = DConnCrypto.buildRestrictedAnnouncementPayload(epoch = 499502L)
        val pkt = DConnPacket(
            version = 3,
            type = DConnMessageType.ANNOUNCE_V2,
            ttl = 1,
            timestampMs = 1_700_000_000_000L,
            senderID = sender,
            payload = annPayload
        )
        val paddedWire = pkt.encode(applyPadding = true)
        assertEquals(256, paddedWire.size)

        val decoded = DConnPacket.decode(paddedWire)
        assertNotNull(decoded)
        assertEquals(DConnMessageType.ANNOUNCE_V2, decoded!!.type)
        assertEquals(499502L, DConnCrypto.parseRestrictedAnnouncementEpoch(decoded.payload))
    }

    @Test
    fun x25519AndChaChaPolyRoundTripAndTamperRejection() {
        val alice = DConnCrypto.generateX25519KeyPair()
        val bob = DConnCrypto.generateX25519KeyPair()

        val kAlice = DConnCrypto.deriveSharedAEADKey(alice.privateBytes, bob.publicBytes)
        val kBob = DConnCrypto.deriveSharedAEADKey(bob.privateBytes, alice.publicBytes)
        assertTrue(kAlice.contentEquals(kBob))

        val aad = "alice->bob".toByteArray()
        val ciphertext = DConnCrypto.encryptChaChaPoly(kAlice, "Secret Android P2P".toByteArray(), aad)
        val decrypted = DConnCrypto.decryptChaChaPoly(kBob, ciphertext, aad)
        assertNotNull(decrypted)
        assertEquals("Secret Android P2P", decrypted!!.toString(Charsets.UTF_8))

        // Tamper bit fails AEAD authentication
        val tampered = ciphertext.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0xFF).toByte() }
        assertNull(DConnCrypto.decryptChaChaPoly(kBob, tampered, aad))
    }
}
