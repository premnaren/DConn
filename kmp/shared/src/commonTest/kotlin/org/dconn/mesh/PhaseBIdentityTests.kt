package org.dconn.mesh

import kotlinx.serialization.json.Json
import org.dconn.mesh.identity.ApplicationPseudonym
import org.dconn.mesh.identity.DConnIdentityConstants
import org.dconn.mesh.identity.DynamicIdentityException
import org.dconn.mesh.identity.DynamicIdentityManager
import org.dconn.mesh.identity.EpochConfiguration
import org.dconn.mesh.identity.EpochConfigurationException
import org.dconn.mesh.identity.EpochManager
import org.dconn.mesh.identity.IdentityDerivationException
import org.dconn.mesh.identity.IdentityDerivationService
import org.dconn.mesh.identity.IdentityEpochTransitionEvent
import org.dconn.mesh.identity.IdentityFingerprint
import org.dconn.mesh.identity.IdentityTransitionException
import org.dconn.mesh.identity.IdentityTransitionManager
import org.dconn.mesh.identity.IdentityTransitionProof
import org.dconn.mesh.identity.NetworkPresenceID
import org.dconn.mesh.identity.PeerAuthenticationException
import org.dconn.mesh.identity.PeerAuthenticationManager
import org.dconn.mesh.identity.PeerTrustTier
import org.dconn.mesh.identity.PersistedIdentityMetadata
import org.dconn.mesh.identity.dconnHexString
import org.dconn.mesh.identity.decodeDConnHex
import org.dconn.mesh.security.platformCryptoProvider
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PhaseBIdentityTests {
    private val secretA = ByteArray(32) { (it + 1).toByte() }
    private val secretB = ByteArray(32) { (0xA0 + it).toByte() }
    private val crypto = platformCryptoProvider()

    @Test
    fun canonicalReferenceVectorsMatchBitForBit() {
        val cases = listOf(
            Triple(secretA, 0uL, "97f2744899ac647352bd44f14bfdef26" to "a61dc2dcf366b869"),
            Triple(secretA, 1uL, "ea122fe2d25d32b34e832364ee8a5b85" to "257d823cf862380b"),
            Triple(secretA, 100uL, "d4f754516c1f52483e76fc54620dfdc1" to "936b4ca8fea137db"),
            Triple(secretA, 101uL, "18afb324d296af000756ee245edefec0" to "f44191f70ab031e2"),
            Triple(secretA, 495_555uL, "5c4bf15299d395150e471bd9e34ce429" to "672efd0a85c7f5b0"),
            Triple(secretA, (1uL shl 32) + 7uL, "66d978d460cc1812c9591ded97978871" to "c1b201e9b1eb1c6f"),
            Triple(secretB, 100uL, "c33bcd8c455ae5d969ee07c8adc131ae" to "2dfdb8da3423add8"),
        )
        for ((ki, epoch, expected) in cases) {
            val pseudo = IdentityDerivationService.deriveApplicationPseudonym(ki, epoch, crypto = crypto)
            val wire = IdentityDerivationService.deriveNetworkPresenceID(pseudo, crypto)
            assertEquals(16, pseudo.rawData.size)
            assertEquals(8, wire.rawData.size)
            assertEquals(expected.first, pseudo.hexString)
            assertEquals(expected.second, wire.hexString)
        }

        val challengeCtx = IdentityDerivationService.challengeBindingContext(
            verifierNoiseStaticPublicKey = ByteArray(32) { 0x12 },
            challengeNonce = ByteArray(16) { 0x34 },
            crypto = crypto,
        )
        assertEquals(
            "f94774386f5ca4a68e77b9c59654599064f2c2bd3cd0ba0a11c8748d15bbafba",
            challengeCtx.dconnHexString(),
        )

        val idA100 = IdentityDerivationService.deriveApplicationPseudonym(secretA, 100uL, crypto = crypto)
        val wireA100 = IdentityDerivationService.deriveNetworkPresenceID(idA100, crypto)
        val preimage = IdentityDerivationService.canonicalTransitionBindingMessage(
            epoch = 100uL,
            wirePresenceID = wireA100,
            applicationPseudonym = idA100,
            noiseStaticPublicKey = ByteArray(32) { 0x0A },
            bindingContext = challengeCtx,
        )
        assertEquals(124, preimage.size)
        assertEquals(
            "ddfde5fafdbdeddc1d09c99ae6b0d8861b1ca9569d9da346651b09b11a3f7dea",
            crypto.sha256(preimage).dconnHexString(),
        )

        val recognitionKey = crypto.hkdfSha256(
            ikm = ByteArray(32) { 0x42 },
            info = DConnIdentityConstants.RECOGNITION_KEY_INFO,
            outputLength = 32,
        )
        assertEquals(
            "5835f9af5f3124f56735f85b50a05607f8a9f2f7aafbea569d7699ea6db4eaf1",
            recognitionKey.dconnHexString(),
        )

        val pubA = ByteArray(32) { 0x0A }
        val pubB = ByteArray(32) { 0x0B }
        val wireA = NetworkPresenceID.fromBytes(ByteArray(8) { 0xA1.toByte() })!!
        val tagAB = IdentityDerivationService.deriveRecognitionTag(recognitionKey, 100uL, pubA, pubB, wireA, crypto)
        val tagBA = IdentityDerivationService.deriveRecognitionTag(recognitionKey, 100uL, pubB, pubA, wireA, crypto)
        assertEquals("2acb0a12c53facc4", tagAB.dconnHexString())
        assertEquals("3f02d74cf5ad586e", tagBA.dconnHexString())
        assertFalse(tagAB.contentEquals(tagBA))
    }

    @Test
    fun allFifteenLowOrderCurve25519AndMalformedEd25519KeysRejected() {
        fun filled(b: Int) = ByteArray(32) { b.toByte() }
        fun pfxSfx(prefix: IntArray, fill: Int, tail: Int): ByteArray {
            val out = ByteArray(32) { fill.toByte() }
            for (i in prefix.indices) out[i] = prefix[i].toByte()
            out[31] = tail.toByte()
            return out
        }

        val lowOrderPoints = listOf(
            filled(0x00),
            pfxSfx(intArrayOf(0x01), 0x00, 0x00),
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800".decodeDConnHex()!!,
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157".decodeDConnHex()!!,
            pfxSfx(intArrayOf(0xec), 0xff, 0x7f),
            pfxSfx(intArrayOf(0xed), 0xff, 0x7f),
            pfxSfx(intArrayOf(0xee), 0xff, 0x7f),
            pfxSfx(intArrayOf(0x00), 0x00, 0x80),
            pfxSfx(intArrayOf(0x01), 0x00, 0x80),
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880".decodeDConnHex()!!,
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7".decodeDConnHex()!!,
            pfxSfx(intArrayOf(0xec), 0xff, 0xff),
            pfxSfx(intArrayOf(0xed), 0xff, 0xff),
            pfxSfx(intArrayOf(0xee), 0xff, 0xff),
            filled(0xff),
        )
        assertEquals(15, lowOrderPoints.size)

        val localPriv = crypto.generateX25519PrivateKey()
        for (bad in lowOrderPoints) {
            assertFailsWith<IdentityDerivationException.InvalidPublicKey> {
                IdentityDerivationService.validateX25519PublicKey(bad)
            }
            assertFailsWith<IdentityDerivationException.InvalidPublicKey> {
                IdentityDerivationService.derivePairwiseRecognitionKey(localPriv, bad, crypto)
            }
        }
        assertFailsWith<IdentityDerivationException.InvalidPublicKey> {
            IdentityDerivationService.validateEd25519PublicKey(ByteArray(32), crypto)
        }
        assertFailsWith<IdentityDerivationException.InvalidPublicKey> {
            IdentityDerivationService.validateEd25519PublicKey(ByteArray(16) { 1 }, crypto)
        }
        assertFailsWith<IdentityDerivationException.InvalidPublicKey> {
            IdentityDerivationService.validateEd25519PublicKey(ByteArray(32) { 0xFF.toByte() }, crypto)
        }

        // Valid generated Ed25519 & X25519 keys succeed
        val validEdPub = crypto.ed25519PublicFromPrivate(crypto.generateEd25519PrivateKey())
        assertContentEquals(validEdPub, IdentityDerivationService.validateEd25519PublicKey(validEdPub, crypto))
        assertTrue(IdentityDerivationService.constantTimeEquals(validEdPub, validEdPub.copyOf()))
        assertFalse(IdentityDerivationService.constantTimeEquals(validEdPub, validEdPub.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }))
    }

    @Test
    fun epochManagerQuantizationRollbackClampingAndJsonValidation() {
        val e8 = EpochManager.encodeEpochBigEndian(0x0102030405060708uL)
        assertContentEquals(byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8), e8)
        assertEquals(0x0102030405060708uL, EpochManager.decodeEpochBigEndian(e8))
        assertNull(EpochManager.decodeEpochBigEndian(byteArrayOf(1, 2, 3)))

        assertFailsWith<EpochConfigurationException.InvalidRotationInterval> {
            EpochConfiguration(rotationIntervalSeconds = 0.5)
        }
        assertFailsWith<EpochConfigurationException.InvalidGraceWindow> {
            EpochConfiguration(rotationIntervalSeconds = 60.0, graceWindowSeconds = -1.0)
        }
        assertFailsWith<EpochConfigurationException.InvalidBoundaryTolerance> {
            EpochConfiguration(rotationIntervalSeconds = 60.0, boundaryToleranceEpochs = 13uL)
        }
        val clamped = EpochConfiguration.create(rotationIntervalSeconds = 30.0, graceWindowSeconds = 600.0)
        assertEquals(15.0, clamped.effectiveGraceWindowSeconds)

        // Tampered JSON config must fail validation on decode
        assertFailsWith<EpochConfigurationException> {
            Json.decodeFromString<PersistedIdentityMetadata>(
                """{"lastIssuedEpoch":5,"secretGeneration":1,"configuration":{"rotationIntervalSeconds":0.1}}""",
            )
        }

        val mgr = EpochManager(EpochConfiguration(rotationIntervalSeconds = 3600.0, graceWindowSeconds = 60.0))
        val obs10 = mgr.observeClockEpoch(36_000.0)
        assertEquals(10uL, obs10.effectiveEpoch)
        assertFalse(obs10.didDetectRollback)

        // Clock moves backwards -> monotonic protection keeps epoch 10 & flags rollback
        val obsBack = mgr.observeClockEpoch(7_200.0)
        assertEquals(2uL, obsBack.wallClockEpoch)
        assertEquals(10uL, obsBack.effectiveEpoch)
        assertTrue(obsBack.didDetectRollback)

        val candidatesAt0 = EpochManager.candidateEpochs(aroundUnixSeconds = 0.0, configuration = EpochConfiguration.balanced)
        assertEquals(listOf(0uL, 1uL), candidatesAt0)

        val hugeRange = EpochManager.candidateEpochRange(aroundUnixSeconds = 1e30, configuration = EpochConfiguration.balanced)
        assertEquals(ULong.MAX_VALUE, hugeRange.second)
    }

    @Test
    fun dynamicIdentityManagerProvisioningGraceWindowRollbackAndWipe() {
        val store = InMemorySecureKeyStore()
        val clock = TestClock(1_000_000L) // epoch 0 at 3600s balanced

        // Locked store fails closed before generating duplicate secrets
        store.simulateTemporarilyUnavailable = true
        assertFailsWith<DynamicIdentityException.SecretStoreUnavailable> {
            DynamicIdentityManager(secretStore = store, clock = clock, crypto = crypto)
        }
        assertTrue(store.rawKeys().isEmpty())
        store.simulateTemporarilyUnavailable = false

        val manager = DynamicIdentityManager(secretStore = store, clock = clock, crypto = crypto)
        val events = mutableListOf<IdentityEpochTransitionEvent>()
        manager.addEpochTransitionObserver { events.add(it) }

        val id0 = manager.currentIdentity()
        assertEquals(0uL, id0.epoch)
        // Stored secrets never contain raw pseudonym strings
        for (raw in store.rawKeys()) {
            assertFalse(raw.contains(id0.applicationPseudonym.hexString))
        }

        // Advance +1 epoch -> retiring alias kept inside 60s grace window, evicted afterwards
        clock.setSeconds(3610.0)
        val id1 = manager.currentIdentity()
        assertEquals(1uL, id1.epoch)
        assertEquals(1, events.size)
        assertEquals(listOf(id1.networkPresenceID, id0.networkPresenceID), manager.acceptedLocalPresenceIDs())

        clock.advanceSeconds(65.0)
        assertEquals(listOf(id1.networkPresenceID), manager.acceptedLocalPresenceIDs())

        // Multi-epoch jump (+3 epochs) must not retain stale retiring alias
        clock.setSeconds(4 * 3600.0 + 5.0)
        val id4 = manager.currentIdentity()
        assertEquals(4uL, id4.epoch)
        assertEquals(listOf(id4.networkPresenceID), manager.acceptedLocalPresenceIDs())

        // Re-key rollback if metadata save fails preserves original Ki & generation
        store.failNextSaveKey = DynamicIdentityManager.StorageKeys.METADATA
        assertFailsWith<DynamicIdentityException.SecretStoreWriteFailed> {
            manager.rotateDeviceRootSecret()
        }
        assertEquals(1uL, manager.secretGeneration)
        assertEquals(id4.applicationPseudonym, manager.currentIdentity().applicationPseudonym)

        // Successful re-key increments generation and changes pseudonym
        manager.rotateDeviceRootSecret()
        assertEquals(2uL, manager.secretGeneration)
        assertNotEquals(id4.applicationPseudonym, manager.currentIdentity().applicationPseudonym)

        // Partial delete failure reports false on panic wipe while still wiping memory
        store.failDeleteForKey = DynamicIdentityManager.StorageKeys.DEVICE_PSEUDONYM_SECRET
        assertFalse(manager.wipeAllIdentityMaterial())
        assertTrue(manager.isWiped)
        assertFailsWith<DynamicIdentityException.IdentityWiped> {
            manager.currentIdentity()
        }
    }

    @Test
    fun identityTransitionManagerEnforcesContinuityAndSecurityInvariants() {
        val storeAlice = InMemorySecureKeyStore()
        val clock = TestClock(100 * 3_600_000L)
        val alice = DynamicIdentityManager(secretStore = storeAlice, clock = clock, crypto = crypto)
        val mgr = IdentityTransitionManager(EpochConfiguration.balanced, crypto)

        val ctx100 = crypto.sha256("session-hash-100".encodeToByteArray())
        val proof100 = alice.signTransitionProof(ctx100)
        val wireBytes = proof100.encode()!!
        assertEquals(193, wireBytes.size)
        assertEquals(proof100, IdentityTransitionProof.decode(wireBytes))
        assertNull(IdentityTransitionProof.decode(wireBytes.copyOfRange(0, 192)))

        val res100 = mgr.verifyAndApplyTransitionProof(
            proof = proof100,
            expectedSessionNoisePublicKey = alice.longTermPublicIdentity.noiseStaticPublicKey,
            expectedBindingContext = ctx100,
            atMillis = clock.currentTimeMillis(),
        )
        assertTrue(res100.isFirstAuthenticatedBinding)
        assertFalse(res100.isEpochRotation)
        assertEquals(alice.longTermPublicIdentity.fingerprint, res100.record.fingerprint)

        // Replayed exact proof rejected
        assertFailsWith<IdentityTransitionException.ReplayedProof> {
            mgr.verifyAndApplyTransitionProof(proof100, alice.longTermPublicIdentity.noiseStaticPublicKey, ctx100, clock.currentTimeMillis())
        }

        // Wrong bindingContext or static key rejected
        assertFailsWith<IdentityTransitionException.BindingContextMismatch> {
            mgr.verifyAndApplyTransitionProof(proof100, alice.longTermPublicIdentity.noiseStaticPublicKey, ByteArray(32) { 9 }, clock.currentTimeMillis())
        }
        assertFailsWith<IdentityTransitionException.StaticKeyMismatch> {
            mgr.verifyAndApplyTransitionProof(proof100, ByteArray(32) { 7 }, ctx100, clock.currentTimeMillis())
        }

        // Forged signature rejected
        val forgedSig = proof100.signature.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertFailsWith<IdentityTransitionException.InvalidSignature> {
            mgr.verifyAndApplyTransitionProof(
                proof100.copy(signature = forgedSig),
                alice.longTermPublicIdentity.noiseStaticPublicKey,
                ctx100,
                clock.currentTimeMillis(),
            )
        }

        // Signing key swap against pinned identity rejected
        val otherEdPub = crypto.ed25519PublicFromPrivate(crypto.generateEd25519PrivateKey())
        assertFailsWith<IdentityTransitionException.SigningKeyMismatch> {
            mgr.pinSigningKey(otherEdPub, alice.longTermPublicIdentity.fingerprint)
        }

        // Rotate to epoch 101: fingerprint stays constant, retiring alias valid within grace window
        clock.advanceSeconds(3600.0)
        val ctx101 = crypto.sha256("session-hash-101".encodeToByteArray())
        val proof101 = alice.signTransitionProof(ctx101)
        val res101 = mgr.verifyAndApplyTransitionProof(
            proof = proof101,
            expectedSessionNoisePublicKey = alice.longTermPublicIdentity.noiseStaticPublicKey,
            expectedBindingContext = ctx101,
            atMillis = clock.currentTimeMillis(),
        )
        assertTrue(res101.isEpochRotation)
        assertEquals(res100.record.fingerprint, res101.record.fingerprint)
        assertEquals(proof100.wirePresenceID, mgr.resolveFingerprint(proof100.wirePresenceID, clock.currentTimeMillis() + 10_000L)?.let { proof100.wirePresenceID })
        assertEquals(alice.longTermPublicIdentity.fingerprint, mgr.resolveFingerprint(proof100.wirePresenceID, clock.currentTimeMillis() + 10_000L))
        assertNull(mgr.resolveFingerprint(proof100.wirePresenceID, clock.currentTimeMillis() + 70_000L))

        // Removal scrubs all state
        mgr.removePeer(alice.longTermPublicIdentity.fingerprint)
        assertNull(mgr.continuityRecord(alice.longTermPublicIdentity.fingerprint))
    }

    @Test
    fun peerAuthenticationManagerFairRotationAndUnilateralSuppression() {
        val clock = TestClock(1_784_000_000_000L)
        val alice = DynamicIdentityManager(InMemorySecureKeyStore(), clock = clock, crypto = crypto)
        val auth = PeerAuthenticationManager(EpochConfiguration.balanced, crypto)

        // Cannot register self
        assertFailsWith<PeerAuthenticationException.CannotRegisterSelf> {
            auth.registerTrustedPeer(
                peerNoiseStaticPublicKey = alice.longTermPublicIdentity.noiseStaticPublicKey,
                peerSigningPublicKey = alice.longTermPublicIdentity.signingPublicKey,
                identityManager = alice,
                isMutualTrust = true,
            )
        }

        // Unilateral peer never emits tags
        val unilateral = DynamicIdentityManager(InMemorySecureKeyStore(), clock = clock, crypto = crypto)
        auth.registerTrustedPeer(
            peerNoiseStaticPublicKey = unilateral.longTermPublicIdentity.noiseStaticPublicKey,
            peerSigningPublicKey = unilateral.longTermPublicIdentity.signingPublicKey,
            identityManager = alice,
            isMutualTrust = false,
        )
        assertTrue(auth.mutualPeersForAnnouncement(cycleIndex = 0uL, epoch = 10uL).isEmpty())

        // Register 12 mutual peers and verify fair rotation across cycles (no starvation)
        for (n in listOf(10, 12, 17, 20)) {
            val testAuth = PeerAuthenticationManager(EpochConfiguration.balanced, crypto)
            val allPeers = (0 until n).map {
                DynamicIdentityManager(InMemorySecureKeyStore(), clock = clock, crypto = crypto)
            }
            for (p in allPeers) {
                testAuth.registerTrustedPeer(
                    peerNoiseStaticPublicKey = p.longTermPublicIdentity.noiseStaticPublicKey,
                    peerSigningPublicKey = p.longTermPublicIdentity.signingPublicKey,
                    identityManager = alice,
                    isMutualTrust = true,
                )
            }
            val appearances = mutableMapOf<IdentityFingerprint, Int>()
            for (cycle in 0UL until n.toULong()) {
                val chosen = testAuth.mutualPeersForAnnouncement(cycleIndex = cycle, epoch = 42uL, maxSlots = 8)
                assertEquals(8, chosen.size)
                for (c in chosen) {
                    appearances[c.fingerprint] = (appearances[c.fingerprint] ?: 0) + 1
                }
            }
            assertEquals(n, appearances.size, "Every peer in N=$n must be included across cycle")
            for (count in appearances.values) {
                assertEquals(8, count, "Each peer in N=$n must appear exactly 8 times per full cycle")
            }
        }

        // Mutual peer recognition match across Bob <-> Alice restricted tagBlock
        val bobAuth = PeerAuthenticationManager(EpochConfiguration.balanced, crypto)
        val bob = DynamicIdentityManager(InMemorySecureKeyStore(), clock = clock, crypto = crypto)
        auth.registerTrustedPeer(
            bob.longTermPublicIdentity.noiseStaticPublicKey,
            bob.longTermPublicIdentity.signingPublicKey,
            alice,
            isMutualTrust = true,
        )
        bobAuth.registerTrustedPeer(
            alice.longTermPublicIdentity.noiseStaticPublicKey,
            alice.longTermPublicIdentity.signingPublicKey,
            bob,
            isMutualTrust = true,
        )
        val aliceNow = alice.currentIdentity()
        val tagBlock = auth.buildRestrictedTagBlock(
            epoch = aliceNow.epoch,
            localNoiseStaticPublicKey = alice.longTermPublicIdentity.noiseStaticPublicKey,
            localWirePresenceID = aliceNow.networkPresenceID,
        )
        assertEquals(64, tagBlock.size)
        val match = bobAuth.matchRestrictedTagBlock(
            tagBlock = tagBlock,
            announcedWirePresenceID = aliceNow.networkPresenceID,
            localNoiseStaticPublicKey = bob.longTermPublicIdentity.noiseStaticPublicKey,
            atMillis = clock.currentTimeMillis(),
        )
        assertNotNull(match)
        assertEquals(alice.longTermPublicIdentity.fingerprint, match.fingerprint)
        assertEquals(PeerTrustTier.RECOGNIZED_HINT, match.resultingTrustTier)
    }
}
