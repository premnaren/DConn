package org.dconn.mesh

import org.dconn.mesh.identity.DConnIdentityConstants
import org.dconn.mesh.identity.DynamicIdentityManager
import org.dconn.mesh.identity.EpochConfiguration
import org.dconn.mesh.identity.IdentityDerivationService
import org.dconn.mesh.identity.IdentityTransitionManager
import org.dconn.mesh.identity.dconnHexString
import org.dconn.mesh.security.DConnAuthenticatedPeerStatePayload
import org.dconn.mesh.security.DConnNoiseCipherState
import org.dconn.mesh.security.DConnNoiseException
import org.dconn.mesh.security.DConnNoiseHandshakeState
import org.dconn.mesh.security.DConnNoisePayload
import org.dconn.mesh.security.DConnNoisePayloadCodec
import org.dconn.mesh.security.DConnNoisePayloadException
import org.dconn.mesh.security.DConnNoisePattern
import org.dconn.mesh.security.DConnNoiseRole
import org.dconn.mesh.security.DConnNoiseSession
import org.dconn.mesh.security.DConnNoiseSessionState
import org.dconn.mesh.security.DConnPeerCapabilities
import org.dconn.mesh.security.DConnPrivateMessagePayload
import org.dconn.mesh.security.DConnVerifyChallengePayload
import org.dconn.mesh.security.DConnVerifyResponsePayload
import org.dconn.mesh.security.DynamicIdentityNoiseKeyProvider
import org.dconn.mesh.security.RawCurve25519StaticKeyProvider
import org.dconn.mesh.security.platformCryptoProvider
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class PhaseBSecurityTests {
    private val crypto = platformCryptoProvider()

    @Test
    fun noiseXXHandshakeAndBoundTransitionProofSucceed() {
        val clock = TestClock(100 * 3_600_000L)
        val alice = DynamicIdentityManager(InMemorySecureKeyStore(), clock = clock, crypto = crypto)
        val bob = DynamicIdentityManager(InMemorySecureKeyStore(), clock = clock, crypto = crypto)

        val aliceSession = DConnNoiseSession(
            role = DConnNoiseRole.INITIATOR,
            staticKeyProvider = DynamicIdentityNoiseKeyProvider(alice),
            clock = clock,
            crypto = crypto,
        )
        val bobSession = DConnNoiseSession(
            role = DConnNoiseRole.RESPONDER,
            staticKeyProvider = DynamicIdentityNoiseKeyProvider(bob),
            clock = clock,
            crypto = crypto,
        )

        val msg1 = aliceSession.startHandshake()
        val msg2 = bobSession.processHandshakeMessage(msg1)!!
        val msg3 = aliceSession.processHandshakeMessage(msg2)!!
        assertEquals(null, bobSession.processHandshakeMessage(msg3))

        assertTrue(aliceSession.isEstablished)
        assertTrue(bobSession.isEstablished)
        assertEquals(DConnNoiseSessionState.ESTABLISHED, aliceSession.currentState)

        val aliceHash = aliceSession.handshakeHash!!
        val bobHash = bobSession.handshakeHash!!
        assertEquals(32, aliceHash.size)
        assertContentEquals(aliceHash, bobHash)
        assertContentEquals(bob.longTermPublicIdentity.noiseStaticPublicKey, aliceSession.remoteStaticPublicKeyData)
        assertContentEquals(alice.longTermPublicIdentity.noiseStaticPublicKey, bobSession.remoteStaticPublicKeyData)

        // Exchange handshake-hash-bound IdentityTransitionProof inside Noise session
        val proof = alice.signTransitionProof(bindingContext = aliceHash)
        val ctProof = aliceSession.encryptPayload(DConnNoisePayload.TransitionProof(proof))
        val decodedProofPayload = bobSession.decryptPayload(ctProof)
        assertTrue(decodedProofPayload is DConnNoisePayload.TransitionProof)

        val txMgr = IdentityTransitionManager(EpochConfiguration.balanced, crypto)
        val verified = txMgr.verifyAndApplyTransitionProof(
            proof = decodedProofPayload.proof,
            expectedSessionNoisePublicKey = bobSession.remoteStaticPublicKeyData!!,
            expectedBindingContext = bobHash,
            atMillis = clock.currentTimeMillis(),
        )
        assertEquals(alice.longTermPublicIdentity.fingerprint, verified.record.fingerprint)

        // Cross-session private message + delivery receipt roundtrip
        val pm = DConnPrivateMessagePayload.create("msg-1", "Offline BLE mesh hello!")!!
        val ctMsg = aliceSession.encryptPayload(DConnNoisePayload.PrivateMessage(pm))
        val decMsg = bobSession.decryptPayload(ctMsg)
        assertEquals(DConnNoisePayload.PrivateMessage(pm), decMsg)

        val ctAck = bobSession.encryptPayload(DConnNoisePayload.Delivered("msg-1"))
        val decAck = aliceSession.decryptPayload(ctAck)
        assertEquals(DConnNoisePayload.Delivered("msg-1"), decAck)
    }

    @Test
    fun noiseXPatternRejectsMismatchedResponderStaticKey() {
        val aliceProvider = RawCurve25519StaticKeyProvider(crypto.generateX25519PrivateKey(), crypto)
        val bobProvider = RawCurve25519StaticKeyProvider(crypto.generateX25519PrivateKey(), crypto)
        val malloryProvider = RawCurve25519StaticKeyProvider(crypto.generateX25519PrivateKey(), crypto)

        val initiator = DConnNoiseHandshakeState(
            role = DConnNoiseRole.INITIATOR,
            pattern = DConnNoisePattern.X,
            staticKeyProvider = aliceProvider,
            remoteStaticPublicKey = bobProvider.localStaticPublicKeyData,
            crypto = crypto,
        )
        val responder = DConnNoiseHandshakeState(
            role = DConnNoiseRole.RESPONDER,
            pattern = DConnNoisePattern.X,
            staticKeyProvider = bobProvider,
            crypto = crypto,
        )
        val wrongResponder = DConnNoiseHandshakeState(
            role = DConnNoiseRole.RESPONDER,
            pattern = DConnNoisePattern.X,
            staticKeyProvider = malloryProvider,
            crypto = crypto,
        )

        val wire = initiator.writeMessage("secret-X-payload".encodeToByteArray())
        assertFailsWith<DConnNoiseException.AuthenticationFailure> {
            wrongResponder.readMessage(wire)
        }
        val plaintext = responder.readMessage(wire)
        assertEquals("secret-X-payload", plaintext.decodeToString())
        assertContentEquals(aliceProvider.localStaticPublicKeyData, responder.remoteStaticKeyData)
    }

    @Test
    fun replayWindow1024AndSessionTimeoutEnforced() {
        val key = ByteArray(32) { (it + 11).toByte() }
        val sender = DConnNoiseCipherState(key, useExtractedNonce = true, crypto = crypto)
        val receiver = DConnNoiseCipherState(key, useExtractedNonce = true, crypto = crypto)

        val frames = (0 until 1030).map { idx ->
            sender.encrypt("msg-$idx".encodeToByteArray())
        }

        // Deliver frame #1029 first to advance highestReceivedNonce to 1029
        assertEquals("msg-1029", receiver.decrypt(frames[1029]).decodeToString())

        // Out-of-order delivery within 1024-message window succeeds (1029 - 60 = 969 < 1024)
        assertEquals("msg-60", receiver.decrypt(frames[60]).decodeToString())

        // Replay of #60 must fail closed
        assertFailsWith<DConnNoiseException.ReplayDetected> {
            receiver.decrypt(frames[60])
        }

        // Frame #0 is >= 1024 behind 1029 -> stale window rejection
        assertFailsWith<DConnNoiseException.ReplayDetected> {
            receiver.decrypt(frames[0])
        }

        // Corrupted ciphertext triggers ChaCha20-Poly1305 authentication failure
        val tampered = frames[100].copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0xFF).toByte() }
        assertFailsWith<DConnNoiseException.AuthenticationFailure> {
            receiver.decrypt(tampered)
        }

        // Session timeout enforced after 24h + 1ms
        val clock = TestClock(1_784_000_000_000L)
        val a = DynamicIdentityManager(InMemorySecureKeyStore(), clock = clock, crypto = crypto)
        val b = DynamicIdentityManager(InMemorySecureKeyStore(), clock = clock, crypto = crypto)
        val sA = DConnNoiseSession(DConnNoiseRole.INITIATOR, DynamicIdentityNoiseKeyProvider(a), clock = clock, crypto = crypto)
        val sB = DConnNoiseSession(DConnNoiseRole.RESPONDER, DynamicIdentityNoiseKeyProvider(b), clock = clock, crypto = crypto)
        val m1 = sA.startHandshake()
        val m2 = sB.processHandshakeMessage(m1)!!
        val m3 = sA.processHandshakeMessage(m2)!!
        sB.processHandshakeMessage(m3)

        clock.advanceSeconds(86_401.0)
        assertTrue(sA.needsRenegotiation())
        assertFailsWith<DConnNoiseException.SessionExpired> {
            sA.encrypt("too-late".encodeToByteArray())
        }
    }

    @Test
    fun payloadCodecCoversAllTypesAndRejectsMalformedInputs() {
        val alice = DynamicIdentityManager(InMemorySecureKeyStore(), clock = TestClock(), crypto = crypto)
        val longText = "A".repeat(400) // triggers TAG_EXTENDED_CONTENT (> 255B)
        val nonce = crypto.secureRandomBytes(16)
        val hexPub = IdentityDerivationService.validateX25519PublicKey(
            alice.longTermPublicIdentity.noiseStaticPublicKey,
        ).dconnHexString()

        val challenge = DConnVerifyChallengePayload.create(hexPub, nonce)!!
        val respMsg = DConnVerifyResponsePayload.signedMessage(hexPub, nonce)!!
        val sig = alice.signVerificationChallengeMessage(respMsg)
        val response = DConnVerifyResponsePayload.create(hexPub, nonce, sig)!!
        assertTrue(response.verifySignature(alice.longTermPublicIdentity.signingPublicKey, crypto))

        val statePayload = DConnAuthenticatedPeerStatePayload.create(
            DConnPeerCapabilities.DCONN_DEFAULT,
            alice.longTermPublicIdentity.signingPublicKey,
            crypto,
        )!!
        val txProof = alice.signTransitionProof(ByteArray(32) { 0x55 })

        val samples = listOf(
            DConnNoisePayload.PrivateMessage(DConnPrivateMessagePayload.create("m1", "short")!!),
            DConnNoisePayload.PrivateMessage(DConnPrivateMessagePayload.create("m2", longText)!!),
            DConnNoisePayload.ReadReceipt("m1"),
            DConnNoisePayload.Delivered("m2"),
            DConnNoisePayload.VerifyChallenge(challenge),
            DConnNoisePayload.VerifyResponse(response),
            DConnNoisePayload.AuthenticatedPeerState(statePayload),
            DConnNoisePayload.TransitionProof(txProof),
        )
        for (sample in samples) {
            val encoded = DConnNoisePayloadCodec.encode(sample)
            val decoded = DConnNoisePayloadCodec.decode(encoded)
            assertEquals(sample, decoded)
        }

        // Empty, unknown type, and compact limit check
        assertFailsWith<DConnNoisePayloadException.EmptyPayload> {
            DConnNoisePayloadCodec.decode(ByteArray(0))
        }
        assertFailsWith<DConnNoisePayloadException.UnsupportedType> {
            DConnNoisePayloadCodec.decode(byteArrayOf(0x7F, 0x01))
        }
        assertFailsWith<DConnNoisePayloadException.EncodingFailed> {
            DConnNoisePayloadCodec.encode(
                DConnNoisePayload.PrivateMessage(DConnPrivateMessagePayload.create("m2", longText)!!),
                allowExtendedPrivateMessage = false,
            )
        }
    }
}
