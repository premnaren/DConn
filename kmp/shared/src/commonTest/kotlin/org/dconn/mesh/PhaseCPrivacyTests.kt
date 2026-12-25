package org.dconn.mesh

import org.dconn.mesh.identity.DynamicIdentityManager
import org.dconn.mesh.identity.EpochConfiguration
import org.dconn.mesh.identity.NetworkPresenceID
import org.dconn.mesh.identity.PeerAuthenticationManager
import org.dconn.mesh.identity.PeerTrustTier
import org.dconn.mesh.privacy.AnnouncementPrivacyMode
import org.dconn.mesh.privacy.DConnAnnouncementCapabilities
import org.dconn.mesh.privacy.DConnMessagePadding
import org.dconn.mesh.privacy.DConnObserverCapture
import org.dconn.mesh.privacy.DConnRestrictedAnnouncement
import org.dconn.mesh.privacy.MetadataPrivacyManager
import org.dconn.mesh.privacy.PassiveObserverEvaluator
import org.dconn.mesh.privacy.PrivacyPolicySnapshot
import org.dconn.mesh.privacy.RestrictedAnnouncementEvaluation
import org.dconn.mesh.privacy.RestrictedAnnouncementPolicy
import org.dconn.mesh.security.platformCryptoProvider
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PhaseCPrivacyTests {
    private val crypto = platformCryptoProvider()

    @Test
    fun bucketPaddingRoundTripsAndRejectsTamperedPadding() {
        assertEquals(256, DConnMessagePadding.optimalBlockSize(1))
        assertEquals(256, DConnMessagePadding.optimalBlockSize(256))
        assertEquals(512, DConnMessagePadding.optimalBlockSize(257))
        assertEquals(2048, DConnMessagePadding.optimalBlockSize(2048))
        assertEquals(2500, DConnMessagePadding.optimalBlockSize(2500))

        val payload = "DConn-bucket-padding-check".encodeToByteArray()
        val target = DConnMessagePadding.optimalBlockSize(payload.size)
        val padded = DConnMessagePadding.pad(payload, target)
        assertEquals(256, padded.size)
        assertContentEquals(payload, DConnMessagePadding.unpad(padded))

        val bad = padded.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0x01).toByte() }
        assertNull(DConnMessagePadding.unpaddedCount(bad))
    }

    @Test
    fun metadataPrivacyTtlRandomizationAndSecretLeakScan() {
        val mgr = MetadataPrivacyManager(PrivacyPolicySnapshot.dconnDefault, crypto)
        assertTrue(mgr.shouldPadFrame(isNoiseFrame = true))
        assertTrue(mgr.shouldPadFrame(isNoiseFrame = false))

        val observed = (0..63).map { idx ->
            mgr.selectOriginTTL(randomByteGenerator = { idx.toUByte() })
        }.toSet()
        assertEquals(setOf(4u.toUByte(), 5u.toUByte(), 6u.toUByte(), 7u.toUByte()), observed)

        val noRand = MetadataPrivacyManager(
            PrivacyPolicySnapshot(
                announcementMode = AnnouncementPrivacyMode.RESTRICTED,
                padNonNoiseFrames = false,
                randomizeOriginTTL = false,
                metadataMinimizationEnabled = false,
            ),
            crypto,
        )
        assertEquals(7u.toUByte(), noRand.selectOriginTTL())

        val secret = ByteArray(32) { (it + 0x50).toByte() }
        val cleanFrame = ByteArray(64) { 0x11 }
        val leakyFrame = ByteArray(10) + secret + ByteArray(8)
        assertFalse(mgr.containsSensitiveIdentityMaterial(cleanFrame, listOf(secret)))
        assertTrue(mgr.containsSensitiveIdentityMaterial(leakyFrame, listOf(secret)))
    }

    @Test
    fun restrictedAnnouncementCodecAndPolicyRejectLegacyAndRecognizeMutualPeer() {
        val clock = TestClock(100 * 3_600_000L)
        val alice = DynamicIdentityManager(InMemorySecureKeyStore(), clock = clock, crypto = crypto)
        val bob = DynamicIdentityManager(InMemorySecureKeyStore(), clock = clock, crypto = crypto)

        val aliceAuth = PeerAuthenticationManager(EpochConfiguration.balanced, crypto)
        val bobAuth = PeerAuthenticationManager(EpochConfiguration.balanced, crypto)
        aliceAuth.registerTrustedPeer(bob.longTermPublicIdentity.noiseStaticPublicKey, bob.longTermPublicIdentity.signingPublicKey, alice, true)
        bobAuth.registerTrustedPeer(alice.longTermPublicIdentity.noiseStaticPublicKey, alice.longTermPublicIdentity.signingPublicKey, bob, true)

        val policy = RestrictedAnnouncementPolicy(AnnouncementPrivacyMode.RESTRICTED, crypto)
        val aliceId = alice.currentIdentity()
        val ann = policy.buildRestrictedAnnouncement(aliceId, alice.longTermPublicIdentity.noiseStaticPublicKey, aliceAuth)
        val encoded = ann.encode()!!
        assertEquals(ann, DConnRestrictedAnnouncement.decode(encoded))
        assertEquals(DConnAnnouncementCapabilities.DCONN_DEFAULT, ann.capabilities)

        // Forbidden legacy TLV tag (0x12) must be rejected
        assertNull(DConnRestrictedAnnouncement.decode(encoded + byteArrayOf(0x12, 0x02, 0x41, 0x42)))

        assertEquals(
            RestrictedAnnouncementEvaluation.RejectedLegacyCleartextDisabled,
            policy.evaluateIncoming(true, encoded, aliceId.networkPresenceID, bob.longTermPublicIdentity.noiseStaticPublicKey, bobAuth, clock.currentTimeMillis()),
        )

        val eval = policy.evaluateIncoming(false, encoded, aliceId.networkPresenceID, bob.longTermPublicIdentity.noiseStaticPublicKey, bobAuth, clock.currentTimeMillis())
        assertTrue(eval is RestrictedAnnouncementEvaluation.RecognizedPeerHint)
        assertEquals(alice.longTermPublicIdentity.fingerprint, eval.match.fingerprint)
        assertEquals(PeerTrustTier.RECOGNIZED_HINT, eval.match.resultingTrustTier)
    }

    @Test
    fun passiveObserverEvaluatorDetectsBaselineLinkageVsDConnZeroLeakage() {
        val wireE1 = NetworkPresenceID.fromHex("1111111111111111")!!
        val wireE2 = NetworkPresenceID.fromHex("2222222222222222")!!
        val secret = ByteArray(32) { 0x7E }

        val dconnReport = PassiveObserverEvaluator.evaluate(
            captures = listOf(
                DConnObserverCapture("alice", 1uL, 0x2Cu, 0u, wireE1, null, ByteArray(256)),
                DConnObserverCapture("alice", 2uL, 0x2Cu, 0u, wireE2, null, ByteArray(256)),
            ),
            forbiddenSecrets = listOf(secret),
        )
        assertEquals(0.0, dconnReport.crossEpochDirectIDMatchRate)
        assertEquals(0, dconnReport.exposedNeighborEdges)
        assertEquals(0, dconnReport.permanentSecretLeakCount)
        assertEquals(setOf(256), dconnReport.distinctFrameByteLengths)

        val baselineReport = PassiveObserverEvaluator.evaluate(
            captures = listOf(
                DConnObserverCapture("alice", 1uL, 0x01u, 7u, wireE1, null, ByteArray(77), declaredNeighborListCount = 3),
                DConnObserverCapture("alice", 2uL, 0x01u, 7u, wireE1, null, ByteArray(77) + secret, declaredNeighborListCount = 2),
            ),
            forbiddenSecrets = listOf(secret),
        )
        assertEquals(1.0, baselineReport.crossEpochDirectIDMatchRate)
        assertEquals(5, baselineReport.exposedNeighborEdges)
        assertEquals(1, baselineReport.permanentSecretLeakCount)
    }
}
