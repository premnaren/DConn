package org.dconn.mesh

import org.dconn.mesh.identity.EpochConfiguration
import org.dconn.mesh.identity.IdentityDerivationService
import org.dconn.mesh.identity.NetworkPresenceID
import org.dconn.mesh.identity.PeerTrustTier
import org.dconn.mesh.messaging.DConnDeliveryState
import org.dconn.mesh.messaging.DConnMeshIngressResult
import org.dconn.mesh.messaging.DConnMeshNode
import org.dconn.mesh.messaging.DConnMessageDeduplicator
import org.dconn.mesh.messaging.DConnPublicMessage
import org.dconn.mesh.networking.DConnMessageType
import org.dconn.mesh.networking.DConnPacketCodec
import org.dconn.mesh.privacy.DConnObserverCapture
import org.dconn.mesh.privacy.PassiveObserverEvaluator
import org.dconn.mesh.privacy.RestrictedAnnouncementEvaluation
import org.dconn.mesh.security.DConnNoisePayloadType
import org.dconn.mesh.security.platformCryptoProvider
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PhaseCMessagingTests {
    private val crypto = platformCryptoProvider()

    @Test
    fun deduplicatorAndPublicMessageIdsBehaveDeterministically() {
        val wire = NetworkPresenceID.fromHex("a61dc2dcf366b869")!!
        val id1 = DConnPublicMessage.deterministicID(wire, 1_784_000_000_000uL, "Emergency alert", crypto)
        val id2 = DConnPublicMessage.deterministicID(wire, 1_784_000_000_000uL, "Emergency alert", crypto)
        assertEquals(32, id1.length)
        assertEquals(id1, id2)

        val clock = TestClock(1_000_000L)
        val dedup = DConnMessageDeduplicator(maxEntries = 3, ttlSeconds = 10.0, clock = clock)
        assertFalse(dedup.recordIfNew(""))
        assertTrue(dedup.recordIfNew("m1"))
        assertFalse(dedup.recordIfNew("m1"))
        assertTrue(dedup.recordIfNew("m2"))
        assertTrue(dedup.recordIfNew("m3"))
        assertTrue(dedup.recordIfNew("m4")) // evicts oldest m1
        assertFalse(dedup.contains("m1"))
        clock.advanceSeconds(11.0)
        assertEquals(0, dedup.activeCount)
    }

    @Test
    fun threeNodeOfflineMeshModeAModeBFragmentationOobAndEpochRotation() {
        val clock = TestClock(100 * 3_600_000L)
        val aliceStore = InMemorySecureKeyStore()
        val bobStore = InMemorySecureKeyStore()
        val charlieStore = InMemorySecureKeyStore()

        val alice = DConnMeshNode("Alice", aliceStore, EpochConfiguration.balanced, clock = clock, crypto = crypto)
        val bobRelay = DConnMeshNode("BobRelay", bobStore, EpochConfiguration.balanced, clock = clock, crypto = crypto)
        val charlie = DConnMeshNode("Charlie", charlieStore, EpochConfiguration.balanced, clock = clock, crypto = crypto)

        val airCaptures = mutableListOf<DConnObserverCapture>()
        fun recordCapture(node: String, epoch: ULong, frame: ByteArray) {
            val pkt = DConnPacketCodec.decode(frame)
            airCaptures.add(
                DConnObserverCapture(
                    logicalNodeID = node,
                    epoch = epoch,
                    packetTypeByte = pkt.type.rawValue,
                    ttl = pkt.ttl,
                    senderWireID = pkt.senderID,
                    recipientWireID = pkt.recipientID,
                    wireFrameBytes = frame,
                ),
            )
        }

        // Pump frames through Alice <-> BobRelay <-> Charlie (no direct Alice <-> Charlie link)
        fun relayAliceToCharlie(frames: List<ByteArray>): List<DConnMeshIngressResult> {
            val charlieResults = mutableListOf<DConnMeshIngressResult>()
            for (f in frames) {
                recordCapture("Alice", alice.activeIdentity().epoch, f)
                val bobRes = bobRelay.receiveWireFrame(f)
                val toCharlie = when (bobRes) {
                    is DConnMeshIngressResult.RelayedBlindly -> bobRes.forwardedFrames
                    is DConnMeshIngressResult.PublicMessageReceived -> bobRes.relayFrames
                    is DConnMeshIngressResult.FragmentBuffered -> bobRes.relayFrames
                    else -> emptyList()
                }
                for (rf in toCharlie) {
                    recordCapture("BobRelay", bobRelay.activeIdentity().epoch, rf)
                    charlieResults.add(charlie.receiveWireFrame(rf))
                }
            }
            return charlieResults
        }

        fun relayCharlieToAlice(frames: List<ByteArray>): List<DConnMeshIngressResult> {
            val aliceResults = mutableListOf<DConnMeshIngressResult>()
            for (f in frames) {
                recordCapture("Charlie", charlie.activeIdentity().epoch, f)
                val bobRes = bobRelay.receiveWireFrame(f)
                val toAlice = when (bobRes) {
                    is DConnMeshIngressResult.RelayedBlindly -> bobRes.forwardedFrames
                    is DConnMeshIngressResult.PublicMessageReceived -> bobRes.relayFrames
                    is DConnMeshIngressResult.FragmentBuffered -> bobRes.relayFrames
                    else -> emptyList()
                }
                for (rf in toAlice) {
                    recordCapture("BobRelay", bobRelay.activeIdentity().epoch, rf)
                    aliceResults.add(alice.receiveWireFrame(rf))
                }
            }
            return aliceResults
        }

        // 1. Restricted announcements (link-local: not relayed)
        val annAlice = alice.buildRestrictedAnnouncementFrame()
        recordCapture("Alice", alice.activeIdentity().epoch, annAlice)
        val bobAnn = bobRelay.receiveWireFrame(annAlice)
        assertTrue(bobAnn is DConnMeshIngressResult.AnnouncementProcessed)
        assertTrue(bobAnn.evaluation is RestrictedAnnouncementEvaluation.UnrecognizedPresence)

        // 2. Mode A Public Mesh broadcast Alice -> BobRelay -> Charlie (+ duplicate ignored)
        val (_, pubFrames) = alice.publishPublicMessage("Water station open at North Hall")
        val cPub = relayAliceToCharlie(pubFrames)
        assertTrue(cPub.any { it is DConnMeshIngressResult.PublicMessageReceived && it.message.content == "Water station open at North Hall" })
        assertEquals(1, bobRelay.recordedPublicMessages().size)
        assertEquals(1, charlie.recordedPublicMessages().size)
        assertEquals(DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid, charlie.receiveWireFrame(pubFrames[0]))

        // 3. Mode B Noise_XX Handshake + TransitionProofs across BobRelay
        val f1 = alice.initiatePrivateSession(toTargetWireID = charlie.activeIdentity().networkPresenceID)
        val c1 = relayAliceToCharlie(f1)
        val f2 = (c1.single() as DConnMeshIngressResult.NoiseHandshakeProgressed).outboundFrames
        val a2 = relayCharlieToAlice(f2)
        val f3AndAliceProof = (a2.single() as DConnMeshIngressResult.NoiseHandshakeProgressed).outboundFrames
        val c3 = relayAliceToCharlie(f3AndAliceProof)
        val charlieHandshakeDone = c3.filterIsInstance<DConnMeshIngressResult.NoiseHandshakeProgressed>().single()
        assertEquals(alice.longTermPublicIdentity().fingerprint, charlieHandshakeDone.establishedPeer)
        assertTrue(c3.any { it is DConnMeshIngressResult.TransitionProofAccepted })
        val aProof = relayCharlieToAlice(charlieHandshakeDone.outboundFrames)
        assertTrue(aProof.any { it is DConnMeshIngressResult.TransitionProofAccepted })
        assertTrue(alice.knownPeerSummaries().any { it.fingerprint == charlie.longTermPublicIdentity().fingerprint && it.isSessionEstablished })
        assertTrue(charlie.knownPeerSummaries().any { it.fingerprint == alice.longTermPublicIdentity().fingerprint && it.isSessionEstablished })

        // 4. Send Mode B Private DM (including fragmented > 600B message) & receipt ACK
        val longSecretMsg = "Meet behind library at 18:00. " + "X".repeat(620)
        val (dm, dmFrames) = alice.sendPrivateMessage(longSecretMsg, toRecipientFingerprint = charlie.longTermPublicIdentity().fingerprint)
        assertTrue(dmFrames.size >= 2, "Oversized DM must fragment across BLE frames")
        val cDmRes = relayAliceToCharlie(dmFrames)
        val rx = cDmRes.filterIsInstance<DConnMeshIngressResult.PrivateMessageReceived>().single()
        assertEquals(longSecretMsg, rx.message.content)
        val aAck = relayCharlieToAlice(rx.outboundReceiptFrames)
        assertTrue(aAck.any { it is DConnMeshIngressResult.DeliveryReceiptReceived && it.receiptType == DConnNoisePayloadType.DELIVERED && it.messageID == dm.id })
        assertTrue(alice.recordedPrivateMessages().single { it.id == dm.id }.deliveryState is DConnDeliveryState.Delivered)

        // 5. Out-of-band key verification promotes peer to OUT_OF_BAND_VERIFIED
        val chalFrames = alice.initiateOutOfBandVerification(charlie.longTermPublicIdentity().fingerprint)
        val cChal = relayAliceToCharlie(chalFrames).filterIsInstance<DConnMeshIngressResult.VerificationChallengeProcessed>().single()
        val aVer = relayCharlieToAlice(cChal.outboundResponseFrames)
        assertTrue(aVer.any { it is DConnMeshIngressResult.PeerOutOfBandVerified && it.fingerprint == charlie.longTermPublicIdentity().fingerprint })
        assertEquals(PeerTrustTier.OUT_OF_BAND_VERIFIED, alice.peerAuthentication.credential(charlie.longTermPublicIdentity().fingerprint)?.trustTier)

        // 6. Advance +1h epoch -> wireIDs rotate, peers recognize restricted announce & exchange encrypted reply
        clock.advanceSeconds(3600.0)
        val aliceUpdates = alice.emitEpochUpdatesForActiveSessions()
        val charlieUpdates = charlie.emitEpochUpdatesForActiveSessions()

        // Charlie evaluates Alice's rotated restricted announceV2 (leaks zero static keys, hints Alice)
        val annEval = charlie.receiveWireFrame(aliceUpdates.announceFrame)
        assertTrue(annEval is DConnMeshIngressResult.AnnouncementProcessed)
        assertTrue(annEval.evaluation is RestrictedAnnouncementEvaluation.RecognizedPeerHint)

        // Deliver transition proofs & send post-rotation encrypted reply Charlie -> BobRelay -> Alice
        relayAliceToCharlie(aliceUpdates.transitionProofFrames)
        relayCharlieToAlice(charlieUpdates.transitionProofFrames)

        val (_, replyFrames) = charlie.sendPrivateMessage("Rotated seamlessly!", alice.longTermPublicIdentity().fingerprint)
        val aReply = relayCharlieToAlice(replyFrames).filterIsInstance<DConnMeshIngressResult.PrivateMessageReceived>().single()
        assertEquals("Rotated seamlessly!", aReply.message.content)

        // 7. BobRelay never decrypted private DMs and forwarded ciphertexts blindly; 0 leaks in air frames
        assertEquals(0, bobRelay.recordedPrivateMessages().size)
        assertTrue(bobRelay.blindlyRelayedPacketCount >= 8uL)

        val secrets = listOf(
            aliceStore.readSecret("dconn.identity.pseudonymRootSecret.v1").let { (it as org.dconn.mesh.platform.SecretStoreReadResult.Success).data },
            alice.longTermPublicIdentity().noiseStaticPublicKey,
            alice.longTermPublicIdentity().signingPublicKey,
            charlie.longTermPublicIdentity().noiseStaticPublicKey,
        )
        val observerReport = PassiveObserverEvaluator.evaluate(airCaptures, secrets)
        assertEquals(0, observerReport.permanentSecretLeakCount)
        assertEquals(0, observerReport.exposedNeighborEdges)
        assertEquals(0.0, observerReport.crossEpochDirectIDMatchRate)
        assertTrue(IdentityDerivationService.constantTimeEquals(alice.longTermPublicIdentity().noiseStaticPublicKey, alice.longTermPublicIdentity().noiseStaticPublicKey))
    }
}
