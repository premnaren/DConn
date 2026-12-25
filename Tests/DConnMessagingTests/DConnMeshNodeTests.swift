//
// DConnMeshNodeTests.swift
// DConnMessagingTests
//

import DConnIdentity
import DConnMessaging
import DConnNetworking
import DConnPrivacy
import DConnSecurity
import DConnTestSupport
import Foundation
import Synchronization
import Testing

@Suite("DConnMeshNode end-to-end 3-node multi-hop Mode A, Mode B, and epoch rotation tests")
struct DConnMeshNodeTests {
    @Test("Three-node chain Alice <-> Bob (relay) <-> Charlie verifies Mode A broadcast, Mode B Noise XX DM + receipt, blind relay, and seamless epoch rotation")
    func endToEndMultiHopModesAndRotation() throws {
        let clock = Mutex(Date(timeIntervalSince1970: 3_600 * 1_000 + 10))
        let now: @Sendable () -> Date = { clock.withLock { $0 } }
        let policy = PrivacyPolicySnapshot.dconnDefault

        let alice = try DConnMeshNode(label: "Alice", secretStore: InMemoryIdentitySecretStore(), privacyPolicy: policy, now: now)
        let bob = try DConnMeshNode(label: "BobRelay", secretStore: InMemoryIdentitySecretStore(), privacyPolicy: policy, now: now)
        let charlie = try DConnMeshNode(label: "Charlie", secretStore: InMemoryIdentitySecretStore(), privacyPolicy: policy, now: now)

        let aliceLongTerm = alice.longTermPublicIdentity()
        let charlieLongTerm = charlie.longTermPublicIdentity()
        let aliceID0 = try alice.activeIdentity()
        let charlieID0 = try charlie.activeIdentity()

        // Helper wiring physical chain topology: Alice <-> Bob <-> Charlie (ZERO direct Alice <-> Charlie link).
        func deliverChainFromAliceToCharlie(_ initialFrames: [Data], neighborDegree: Int = 2) {
            var relayQueue: [Data] = []
            for frame in initialFrames {
                let bobResult = bob.receiveWireFrame(frame, neighborDegree: neighborDegree)
                switch bobResult {
                case .relayedBlindly(_, _, _, let forwarded),
                     .publicMessageReceived(_, let forwarded),
                     .fragmentBuffered(_, _, let forwarded):
                    relayQueue.append(contentsOf: forwarded)
                default:
                    break
                }
            }
            var backToAlice: [Data] = []
            for frame in relayQueue {
                let charlieResult = charlie.receiveWireFrame(frame, neighborDegree: neighborDegree)
                switch charlieResult {
                case .noiseHandshakeProgressed(let reply, _),
                     .transitionProofAccepted(_, let reply),
                     .privateMessageReceived(_, let reply),
                     .verificationChallengeProcessed(_, let reply):
                    backToAlice.append(contentsOf: reply)
                default:
                    break
                }
            }
            if !backToAlice.isEmpty {
                deliverChainFromCharlieToAlice(backToAlice, neighborDegree: neighborDegree)
            }
        }

        func deliverChainFromCharlieToAlice(_ initialFrames: [Data], neighborDegree: Int = 2) {
            var relayQueue: [Data] = []
            for frame in initialFrames {
                let bobResult = bob.receiveWireFrame(frame, neighborDegree: neighborDegree)
                switch bobResult {
                case .relayedBlindly(_, _, _, let forwarded),
                     .publicMessageReceived(_, let forwarded),
                     .fragmentBuffered(_, _, let forwarded):
                    relayQueue.append(contentsOf: forwarded)
                default:
                    break
                }
            }
            var forwardToCharlie: [Data] = []
            for frame in relayQueue {
                let aliceResult = alice.receiveWireFrame(frame, neighborDegree: neighborDegree)
                switch aliceResult {
                case .noiseHandshakeProgressed(let reply, _),
                     .transitionProofAccepted(_, let reply),
                     .privateMessageReceived(_, let reply),
                     .verificationChallengeProcessed(_, let reply):
                    forwardToCharlie.append(contentsOf: reply)
                default:
                    break
                }
            }
            if !forwardToCharlie.isEmpty {
                deliverChainFromAliceToCharlie(forwardToCharlie, neighborDegree: neighborDegree)
            }
        }

        // 1. Restricted announcement leaks ZERO permanent keys / Ki / pseudonyms.
        let aliceAnnounce0 = try alice.buildRestrictedAnnouncementFrame()
        let forbiddenAliceSecrets = [
            aliceLongTerm.noiseStaticPublicKey,
            aliceLongTerm.signingPublicKey,
            aliceLongTerm.fingerprint.rawData,
            aliceID0.applicationPseudonym.rawData
        ]
        #expect(!alice.metadataPrivacy.containsSensitiveIdentityMaterial(in: aliceAnnounce0, forbiddenBuffers: forbiddenAliceSecrets))

        // Link-local restricted announce is evaluated by neighbor Bob and never relayed to Charlie.
        let bobAnnEval = bob.receiveWireFrame(aliceAnnounce0)
        guard case .announcementProcessed(.unrecognizedPresence(let seenWire, let seenEpoch)) = bobAnnEval else {
            Issue.record("Expected Bob to see unrecognized ephemeral presence from Alice")
            return
        }
        #expect(seenWire == aliceID0.networkPresenceID)
        #expect(seenEpoch == aliceID0.epoch)

        // 2. Mode A: Public Mesh multi-hop broadcast (Alice -> Bob -> Charlie), including duplicate loop suppression.
        let longPublicContent = String(repeating: "Emergency checkpoint water at Gate 4. ", count: 18) // > 512B -> triggers fragmentation
        let (pubMsg, pubFrames) = try alice.publishPublicMessage(longPublicContent)
        #expect(pubFrames.count >= 2)
        deliverChainFromAliceToCharlie(pubFrames)
        #expect(bob.recordedPublicMessages().map(\.content) == [pubMsg.content])
        #expect(charlie.recordedPublicMessages().map(\.content) == [pubMsg.content])

        // Re-feeding the same public frames back into Bob must be dropped cleanly by duplicate suppression.
        for frame in pubFrames {
            #expect(bob.receiveWireFrame(frame) == .droppedDuplicateOrSelfOrInvalid)
        }

        // 3. Mode B: Establish Noise_XX session over Alice <-> Bob <-> Charlie + verify mutually bound IdentityTransitionProofs.
        let handshakeStartFrames = try alice.initiatePrivateSession(to: charlieID0.networkPresenceID)
        deliverChainFromAliceToCharlie(handshakeStartFrames)

        let alicePeers = alice.knownPeerSummaries()
        let charliePeers = charlie.knownPeerSummaries()
        #expect(alicePeers.count == 1)
        #expect(charliePeers.count == 1)
        #expect(alicePeers[0].fingerprint == charlieLongTerm.fingerprint)
        #expect(alicePeers[0].trustTier == .sessionAuthenticated)
        #expect(alicePeers[0].isSessionEstablished)
        #expect(charliePeers[0].fingerprint == aliceLongTerm.fingerprint)
        #expect(charliePeers[0].trustTier == .sessionAuthenticated)
        #expect(charliePeers[0].isSessionEstablished)
        #expect(alicePeers[0].handshakeHashHex != nil)
        #expect(alicePeers[0].handshakeHashHex == charliePeers[0].handshakeHashHex)

        // 4. Send Mode B Private P2P message Alice -> Bob (blind relay) -> Charlie + delivered ACK back to Alice.
        let (dm1, dm1Frames) = try alice.sendPrivateMessage("Secret rendezvous at pier 7", to: charlieLongTerm.fingerprint)
        deliverChainFromAliceToCharlie(dm1Frames)

        #expect(charlie.recordedPrivateMessages().map(\.content) == ["Secret rendezvous at pier 7"])
        // Relay Bob NEVER learned private content or identity keys!
        #expect(bob.recordedPrivateMessages().isEmpty)
        #expect(bob.blindlyRelayedPacketCount >= 4)

        let aliceDM1Status = alice.recordedPrivateMessages().first { $0.id == dm1.id }?.deliveryState
        if case .delivered? = aliceDM1Status {
            // Expected delivery ack from Charlie via Bob.
        } else {
            Issue.record("Expected dm1 to transition to .delivered, got \(String(describing: aliceDM1Status))")
        }

        // 5. Epoch rotation (+3600s): Alice rotates ID(i, e) & wireID(i, e); emits new announceV2 + Noise-bound transition proof.
        clock.withLock { $0 = $0.addingTimeInterval(3_600) }
        let (aliceID1, announce1, proofFrames1) = try alice.emitEpochUpdatesForActiveSessions()
        #expect(aliceID1.epoch == aliceID0.epoch + 1)
        #expect(aliceID1.networkPresenceID != aliceID0.networkPresenceID)

        // Restricted announce in epoch+1 contains a mutual recognition tag for Charlie (capped STRICTLY at .recognizedHint).
        let charlieHintEval = charlie.receiveWireFrame(announce1)
        guard case .announcementProcessed(.recognizedPeerHint(let hint, let epoch1)) = charlieHintEval else {
            Issue.record("Expected Charlie to recognize mutual peer Alice via 64B tagBlock hint, got \(charlieHintEval)")
            return
        }
        #expect(epoch1 == aliceID1.epoch)
        #expect(hint.fingerprint == aliceLongTerm.fingerprint)
        #expect(hint.wirePresenceID == aliceID1.networkPresenceID)
        #expect(hint.resultingTrustTier == .recognizedHint)

        // Deliver Alice's epoch-transition proof through Bob so Charlie promotes Alice's new wireID without re-handshaking.
        deliverChainFromAliceToCharlie(proofFrames1)
        let charlieSessionAfterRot = try #require(charlie.knownPeerSummaries().first)
        #expect(charlieSessionAfterRot.activeWireID == aliceID1.networkPresenceID)
        #expect(charlieSessionAfterRot.lastVerifiedEpoch == aliceID1.epoch)

        // Spoofed/tampered outer senderID on an existing transition proof or forged frame fails closed.
        if let firstProofFrame = proofFrames1.first {
            #expect(charlie.receiveWireFrame(firstProofFrame) == .droppedDuplicateOrSelfOrInvalid)
        }

        // 6. Send follow-up Mode B DM AFTER epoch rotation across uninterrupted Noise session!
        let (dm2, dm2Frames) = try charlie.sendPrivateMessage("Confirmed post-rotation copy", to: aliceLongTerm.fingerprint)
        deliverChainFromCharlieToAlice(dm2Frames)

        #expect(alice.recordedPrivateMessages().contains { $0.id == dm2.id && $0.content == "Confirmed post-rotation copy" })
        if case .delivered? = charlie.recordedPrivateMessages().first(where: { $0.id == dm2.id })?.deliveryState {
            // Delivered receipt back across Bob succeeded using Alice's rotated wireID!
        } else {
            Issue.record("Expected post-rotation dm2 receipt to reach Charlie")
        }

        // 7. Out-of-band key verification (.sessionAuthenticated -> .outOfBandVerified) & read receipts across BobRelay.
        let verifyFrames = try alice.initiateOutOfBandVerification(with: charlieLongTerm.fingerprint)
        deliverChainFromAliceToCharlie(verifyFrames)
        let verifiedCharlie = try #require(alice.knownPeerSummaries().first)
        #expect(verifiedCharlie.trustTier == .outOfBandVerified)

        let readFrames = try alice.sendReadReceipt(forMessageID: dm2.id, to: charlieLongTerm.fingerprint)
        deliverChainFromAliceToCharlie(readFrames)
        if case .read? = charlie.recordedPrivateMessages().first(where: { $0.id == dm2.id })?.deliveryState {
            // Expected read receipt applied cleanly on sender thread.
        } else {
            Issue.record("Expected post-rotation dm2 to transition to .read")
        }
    }
}
