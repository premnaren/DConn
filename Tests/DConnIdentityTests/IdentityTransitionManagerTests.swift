#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation
import Testing
@testable import DConnIdentity
import DConnTestSupport

@Suite("IdentityTransitionManager tests")
struct IdentityTransitionManagerTests {
    @Test("authenticated peer continuity survives epoch rotation without losing fingerprint")
    func crossEpochPeerContinuityAndGraceResolution() throws {
        let config = try EpochConfiguration(rotationIntervalSeconds: 1000, graceWindowSeconds: 40)
        let aliceStore = InMemoryIdentitySecretStore()
        let alice = try DynamicIdentityManager(
            secretStore: aliceStore,
            epochManager: EpochManager(configuration: config),
            now: { Date(timeIntervalSince1970: 1000) }
        )
        let bobVerifier = IdentityTransitionManager(configuration: config)

        let sessionHash = Data(repeating: 0x55, count: 32)
        let t1 = Date(timeIntervalSince1970: 1200) // epoch 1
        let id1 = try alice.currentIdentity(at: t1)
        let proof1 = try alice.signTransitionProof(bindingContext: sessionHash, at: t1)

        let res1 = try bobVerifier.verifyAndApplyTransitionProof(
            proof1,
            expectedSessionNoisePublicKey: alice.longTermPublicIdentity.noiseStaticPublicKey,
            expectedBindingContext: sessionHash,
            at: t1
        )
        #expect(res1.isFirstAuthenticatedBinding)
        #expect(!res1.isEpochRotation)
        #expect(res1.record.fingerprint == alice.longTermPublicIdentity.fingerprint)
        #expect(bobVerifier.resolveFingerprint(forPresenceID: id1.networkPresenceID, at: t1) == alice.longTermPublicIdentity.fingerprint)

        // Epoch transitions from 1 -> 2 at t2 = 2005 inside active session.
        let t2 = Date(timeIntervalSince1970: 2005)
        let id2 = try alice.currentIdentity(at: t2)
        let proof2 = try alice.signTransitionProof(bindingContext: sessionHash, at: t2)
        let res2 = try bobVerifier.verifyAndApplyTransitionProof(
            proof2,
            expectedSessionNoisePublicKey: alice.longTermPublicIdentity.noiseStaticPublicKey,
            expectedBindingContext: sessionHash,
            at: t2
        )
        #expect(!res2.isFirstAuthenticatedBinding)
        #expect(res2.isEpochRotation)
        #expect(res2.previousWirePresenceID == id1.networkPresenceID)
        #expect(res2.record.transitionCount == 1)
        #expect(res2.record.activeWirePresenceID == id2.networkPresenceID)

        // Both active (epoch 2) and retiring (epoch 1) IDs resolve during the 40s grace window.
        #expect(bobVerifier.resolveFingerprint(forPresenceID: id2.networkPresenceID, at: t2) == alice.longTermPublicIdentity.fingerprint)
        #expect(bobVerifier.resolveFingerprint(forPresenceID: id1.networkPresenceID, at: Date(timeIntervalSince1970: 2020)) == alice.longTermPublicIdentity.fingerprint)

        // Retiring ID expires after grace window.
        #expect(bobVerifier.resolveFingerprint(forPresenceID: id1.networkPresenceID, at: Date(timeIntervalSince1970: 2050)) == nil)
        #expect(bobVerifier.resolveFingerprint(forPresenceID: id2.networkPresenceID, at: Date(timeIntervalSince1970: 2050)) == alice.longTermPublicIdentity.fingerprint)
    }

    @Test("replayed and stale transition proofs are rejected")
    func replayAndStaleEpochRejected() throws {
        let config = try EpochConfiguration(rotationIntervalSeconds: 1000, graceWindowSeconds: 40)
        let alice = try DynamicIdentityManager(
            secretStore: InMemoryIdentitySecretStore(),
            epochManager: EpochManager(configuration: config),
            now: { Date(timeIntervalSince1970: 10_000) }
        )
        let verifier = IdentityTransitionManager(configuration: config)
        let context1 = Data(repeating: 0x33, count: 32)
        let t10 = Date(timeIntervalSince1970: 10_100) // epoch 10
        let proof10 = try alice.signTransitionProof(bindingContext: context1, at: t10)

        _ = try verifier.verifyAndApplyTransitionProof(
            proof10,
            expectedSessionNoisePublicKey: alice.longTermPublicIdentity.noiseStaticPublicKey,
            expectedBindingContext: context1,
            at: t10
        )

        // Exact replay must fail.
        #expect(throws: IdentityTransitionError.replayedProof) {
            _ = try verifier.verifyAndApplyTransitionProof(
                proof10,
                expectedSessionNoisePublicKey: alice.longTermPublicIdentity.noiseStaticPublicKey,
                expectedBindingContext: context1,
                at: t10
            )
        }

        // Capture an epoch 10 proof bound to context2 before advancing to epoch 11,
        // then advance to epoch 11 and ensure the delayed epoch 10 proof fails as stale.
        let context2 = Data(repeating: 0x44, count: 32)
        let staleEpoch10ProofForContext2 = try alice.signTransitionProof(bindingContext: context2, at: t10)

        let t11 = Date(timeIntervalSince1970: 11_100)
        let proof11 = try alice.signTransitionProof(bindingContext: context2, at: t11)
        _ = try verifier.verifyAndApplyTransitionProof(
            proof11,
            expectedSessionNoisePublicKey: alice.longTermPublicIdentity.noiseStaticPublicKey,
            expectedBindingContext: context2,
            at: t11
        )

        #expect(throws: IdentityTransitionError.replayedOrStaleEpoch(received: 10, lastAccepted: 11)) {
            _ = try verifier.verifyAndApplyTransitionProof(
                staleEpoch10ProofForContext2,
                expectedSessionNoisePublicKey: alice.longTermPublicIdentity.noiseStaticPublicKey,
                expectedBindingContext: context2,
                at: t11
            )
        }
    }

    @Test("forged proofs, transplanted static keys, wrong session contexts, and signing-key swaps are rejected")
    func forgedAndMisboundProofsRejected() throws {
        let config = try EpochConfiguration(rotationIntervalSeconds: 1000, graceWindowSeconds: 40)
        let alice = try DynamicIdentityManager(
            secretStore: InMemoryIdentitySecretStore(),
            epochManager: EpochManager(configuration: config),
            now: { Date(timeIntervalSince1970: 5000) }
        )
        let mallory = try DynamicIdentityManager(
            secretStore: InMemoryIdentitySecretStore(),
            epochManager: EpochManager(configuration: config),
            now: { Date(timeIntervalSince1970: 5000) }
        )

        let verifier = IdentityTransitionManager(configuration: config)
        let context = Data(repeating: 0x77, count: 32)
        let t5 = Date(timeIntervalSince1970: 5100)
        let aliceProof = try alice.signTransitionProof(bindingContext: context, at: t5)

        // 1. Transplanting Alice's proof onto Mallory's Noise session must fail staticKeyMismatch.
        #expect(throws: IdentityTransitionError.staticKeyMismatch) {
            _ = try verifier.verifyAndApplyTransitionProof(
                aliceProof,
                expectedSessionNoisePublicKey: mallory.longTermPublicIdentity.noiseStaticPublicKey,
                expectedBindingContext: context,
                at: t5
            )
        }

        // 2. Wrong binding context (e.g. proof captured from another session) must fail.
        #expect(throws: IdentityTransitionError.bindingContextMismatch) {
            _ = try verifier.verifyAndApplyTransitionProof(
                aliceProof,
                expectedSessionNoisePublicKey: alice.longTermPublicIdentity.noiseStaticPublicKey,
                expectedBindingContext: Data(repeating: 0x88, count: 32),
                at: t5
            )
        }

        // 3. Corrupted signature must fail.
        var badSig = aliceProof.signature
        badSig[0] ^= 0xFF
        let tamperedSigProof = IdentityTransitionProof(
            epoch: aliceProof.epoch,
            wirePresenceID: aliceProof.wirePresenceID,
            applicationPseudonym: aliceProof.applicationPseudonym,
            noiseStaticPublicKey: aliceProof.noiseStaticPublicKey,
            signingPublicKey: aliceProof.signingPublicKey,
            bindingContext: aliceProof.bindingContext,
            signature: badSig
        )
        #expect(throws: IdentityTransitionError.invalidSignature) {
            _ = try verifier.verifyAndApplyTransitionProof(
                tamperedSigProof,
                expectedSessionNoisePublicKey: alice.longTermPublicIdentity.noiseStaticPublicKey,
                expectedBindingContext: context,
                at: t5
            )
        }

        // 4. Epoch outside ±1 window must fail.
        #expect(throws: IdentityTransitionError.epochOutOfWindow(received: 5, minAccepted: 9, maxAccepted: 11)) {
            _ = try verifier.verifyAndApplyTransitionProof(
                aliceProof,
                expectedSessionNoisePublicKey: alice.longTermPublicIdentity.noiseStaticPublicKey,
                expectedBindingContext: context,
                at: Date(timeIntervalSince1970: 10_100)
            )
        }

        // 5. Attempting to replace pinned signing key for Alice's Noise key must fail.
        _ = try verifier.verifyAndApplyTransitionProof(
            aliceProof,
            expectedSessionNoisePublicKey: alice.longTermPublicIdentity.noiseStaticPublicKey,
            expectedBindingContext: context,
            at: t5
        )
        let altSigningKey = Curve25519.Signing.PrivateKey()
        let altPreimage = try IdentityDerivationService.canonicalTransitionBindingMessage(
            epoch: 6,
            wirePresenceID: aliceProof.wirePresenceID,
            applicationPseudonym: aliceProof.applicationPseudonym,
            noiseStaticPublicKey: aliceProof.noiseStaticPublicKey,
            bindingContext: context
        )
        let altSig = try altSigningKey.signature(for: altPreimage)
        let swappedSigningProof = IdentityTransitionProof(
            epoch: 6,
            wirePresenceID: aliceProof.wirePresenceID,
            applicationPseudonym: aliceProof.applicationPseudonym,
            noiseStaticPublicKey: aliceProof.noiseStaticPublicKey,
            signingPublicKey: altSigningKey.publicKey.rawRepresentation,
            bindingContext: context,
            signature: Data(altSig)
        )
        #expect(throws: IdentityTransitionError.signingKeyMismatch) {
            _ = try verifier.verifyAndApplyTransitionProof(
                swappedSigningProof,
                expectedSessionNoisePublicKey: alice.longTermPublicIdentity.noiseStaticPublicKey,
                expectedBindingContext: context,
                at: Date(timeIntervalSince1970: 6100)
            )
        }
    }

    @Test("binary wire codec round-trips 193-byte proofs and rejects truncated inputs")
    func wireEncodingRoundTrip() throws {
        let alice = try DynamicIdentityManager(
            secretStore: InMemoryIdentitySecretStore(),
            now: { Date(timeIntervalSince1970: 3600 * 7) }
        )
        let proof = try alice.signTransitionProof(
            bindingContext: Data(repeating: 0x19, count: 32),
            at: Date(timeIntervalSince1970: 3600 * 7)
        )
        let encoded = try #require(proof.encode())
        #expect(encoded.count == 193)
        #expect(IdentityTransitionProof.decode(from: encoded) == proof)
        #expect(IdentityTransitionProof.decode(from: Data(encoded.dropLast())) == nil)
        #expect(IdentityTransitionProof.decode(from: encoded + Data([0x00])) == nil)

        var badVersion = encoded
        badVersion[0] = 2
        #expect(IdentityTransitionProof.decode(from: badVersion) == nil)
    }

    @Test("rapid multi-epoch transitions evict older retiring aliases and multi-epoch jumps omit grace aliases")
    func rapidTransitionsEvictOlderRetiringAliasAndMultiEpochJumpOmitsGrace() throws {
        let config = try EpochConfiguration(rotationIntervalSeconds: 100, graceWindowSeconds: 50)
        let alice = try DynamicIdentityManager(
            secretStore: InMemoryIdentitySecretStore(),
            epochManager: EpochManager(configuration: config),
            now: { Date(timeIntervalSince1970: 110) }
        )
        let verifier = IdentityTransitionManager(configuration: config)
        let ctx = Data(repeating: 0x2A, count: 32)
        let pub = alice.longTermPublicIdentity.noiseStaticPublicKey

        let t1 = Date(timeIntervalSince1970: 110) // epoch 1
        let id1 = try alice.currentIdentity(at: t1)
        let proof1 = try alice.signTransitionProof(bindingContext: ctx, at: t1)
        _ = try verifier.verifyAndApplyTransitionProof(proof1, expectedSessionNoisePublicKey: pub, expectedBindingContext: ctx, at: t1)

        // Epoch 2 accepted at t = 195 via ±1 tolerance (grace until 245); retiring = id1.
        let t2 = Date(timeIntervalSince1970: 210)
        let id2 = try alice.currentIdentity(at: t2)
        let proof2 = try alice.signTransitionProof(bindingContext: ctx, at: t2)
        _ = try verifier.verifyAndApplyTransitionProof(proof2, expectedSessionNoisePublicKey: pub, expectedBindingContext: ctx, at: Date(timeIntervalSince1970: 195))

        // Rapid transition into Epoch 3 at t = 210 -> must immediately evict id1 from retiring map.
        let t3 = Date(timeIntervalSince1970: 310)
        let id3 = try alice.currentIdentity(at: t3)
        let proof3 = try alice.signTransitionProof(bindingContext: ctx, at: t3)
        _ = try verifier.verifyAndApplyTransitionProof(proof3, expectedSessionNoisePublicKey: pub, expectedBindingContext: ctx, at: t2)

        let checkTime = Date(timeIntervalSince1970: 215) // Still before e2's old 245 expiry
        #expect(verifier.resolveFingerprint(forPresenceID: id1.networkPresenceID, at: checkTime) == nil)
        #expect(verifier.resolveFingerprint(forPresenceID: id2.networkPresenceID, at: checkTime) == alice.longTermPublicIdentity.fingerprint)
        #expect(verifier.resolveFingerprint(forPresenceID: id3.networkPresenceID, at: checkTime) == alice.longTermPublicIdentity.fingerprint)

        // Separate peer performing a non-adjacent multi-epoch jump (e=10 -> e=14) must leave zero retiring grace alias.
        let bob = try DynamicIdentityManager(
            secretStore: InMemoryIdentitySecretStore(),
            epochManager: EpochManager(configuration: config),
            now: { Date(timeIntervalSince1970: 1010) }
        )
        let bobID10 = try bob.currentIdentity(at: Date(timeIntervalSince1970: 1010))
        let bobProof10 = try bob.signTransitionProof(bindingContext: ctx, at: Date(timeIntervalSince1970: 1010))
        _ = try verifier.verifyAndApplyTransitionProof(
            bobProof10,
            expectedSessionNoisePublicKey: bob.longTermPublicIdentity.noiseStaticPublicKey,
            expectedBindingContext: ctx,
            at: Date(timeIntervalSince1970: 1010)
        )
        let bobProof14 = try bob.signTransitionProof(bindingContext: ctx, at: Date(timeIntervalSince1970: 1410))
        let jumpRes = try verifier.verifyAndApplyTransitionProof(
            bobProof14,
            expectedSessionNoisePublicKey: bob.longTermPublicIdentity.noiseStaticPublicKey,
            expectedBindingContext: ctx,
            at: Date(timeIntervalSince1970: 1410)
        )
        #expect(jumpRes.record.previousWirePresenceID == nil)
        #expect(verifier.resolveFingerprint(forPresenceID: bobID10.networkPresenceID, at: Date(timeIntervalSince1970: 1415)) == nil)
    }

    @Test("same-epoch session reconnect succeeds while conflicting same-epoch pseudonyms fail")
    func sameEpochReconnectAndConflictingIdentity() throws {
        let config = try EpochConfiguration(rotationIntervalSeconds: 1000, graceWindowSeconds: 40)
        let aliceStore = InMemoryIdentitySecretStore()
        let alice = try DynamicIdentityManager(
            secretStore: aliceStore,
            epochManager: EpochManager(configuration: config),
            now: { Date(timeIntervalSince1970: 10_100) }
        )
        let verifier = IdentityTransitionManager(configuration: config)
        let t10 = Date(timeIntervalSince1970: 10_100)
        let ctx1 = Data(repeating: 0x01, count: 32)
        let ctx2 = Data(repeating: 0x02, count: 32)

        let p1 = try alice.signTransitionProof(bindingContext: ctx1, at: t10)
        _ = try verifier.verifyAndApplyTransitionProof(
            p1,
            expectedSessionNoisePublicKey: alice.longTermPublicIdentity.noiseStaticPublicKey,
            expectedBindingContext: ctx1,
            at: t10
        )

        // New Noise session in the same epoch presents the same pseudonym/wireID under ctx2.
        let p2 = try alice.signTransitionProof(bindingContext: ctx2, at: t10)
        let reconnectRes = try verifier.verifyAndApplyTransitionProof(
            p2,
            expectedSessionNoisePublicKey: alice.longTermPublicIdentity.noiseStaticPublicKey,
            expectedBindingContext: ctx2,
            at: t10
        )
        #expect(!reconnectRes.isEpochRotation)
        #expect(!reconnectRes.isFirstAuthenticatedBinding)
        #expect(reconnectRes.record.transitionCount == 0)

        // Rotating Ki within the same epoch attempts to claim a different pseudonym in epoch 10.
        try alice.rotateDeviceRootSecret(at: t10)
        let ctx3 = Data(repeating: 0x03, count: 32)
        let conflictingProof = try alice.signTransitionProof(bindingContext: ctx3, at: t10)
        #expect(throws: IdentityTransitionError.conflictingSameEpochIdentity) {
            _ = try verifier.verifyAndApplyTransitionProof(
                conflictingProof,
                expectedSessionNoisePublicKey: alice.longTermPublicIdentity.noiseStaticPublicKey,
                expectedBindingContext: ctx3,
                at: t10
            )
        }
    }

    @Test("pre-pinned signing keys reject silent overwrites and peer removal scrubs continuity state")
    func prePinnedSigningKeyProtectionAndPeerRemoval() throws {
        let config = try EpochConfiguration(rotationIntervalSeconds: 1000, graceWindowSeconds: 40)
        let alice = try DynamicIdentityManager(
            secretStore: InMemoryIdentitySecretStore(),
            epochManager: EpochManager(configuration: config),
            now: { Date(timeIntervalSince1970: 5100) }
        )
        let verifier = IdentityTransitionManager(configuration: config)
        let fp = alice.longTermPublicIdentity.fingerprint

        try verifier.pinSigningKey(alice.longTermPublicIdentity.signingPublicKey, forFingerprint: fp)
        let differentSigning = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
        #expect(throws: IdentityTransitionError.signingKeyMismatch) {
            try verifier.pinSigningKey(differentSigning, forFingerprint: fp)
        }

        let t5 = Date(timeIntervalSince1970: 5100)
        let ctx = Data(repeating: 0x99, count: 32)
        let id5 = try alice.currentIdentity(at: t5)
        let proof5 = try alice.signTransitionProof(bindingContext: ctx, at: t5)
        _ = try verifier.verifyAndApplyTransitionProof(
            proof5,
            expectedSessionNoisePublicKey: alice.longTermPublicIdentity.noiseStaticPublicKey,
            expectedBindingContext: ctx,
            at: t5
        )
        #expect(verifier.continuityRecord(forFingerprint: fp) != nil)

        verifier.removePeer(forFingerprint: fp)
        #expect(verifier.continuityRecord(forFingerprint: fp) == nil)
        #expect(verifier.resolveFingerprint(forPresenceID: id5.networkPresenceID, at: t5) == nil)

        // Fresh re-onboarding with a new session context succeeds cleanly after removal.
        let freshCtx = Data(repeating: 0x9A, count: 32)
        let freshProof = try alice.signTransitionProof(bindingContext: freshCtx, at: t5)
        let reonboarded = try verifier.verifyAndApplyTransitionProof(
            freshProof,
            expectedSessionNoisePublicKey: alice.longTermPublicIdentity.noiseStaticPublicKey,
            expectedBindingContext: freshCtx,
            at: t5
        )
        #expect(reonboarded.isFirstAuthenticatedBinding)
    }

    @Test("active wire presence ID collisions with another authenticated peer are rejected atomically")
    func presenceIDCollisionRejectedWithoutClobberingExistingPeer() throws {
        let config = try EpochConfiguration(rotationIntervalSeconds: 1000, graceWindowSeconds: 40)
        let alice = try DynamicIdentityManager(
            secretStore: InMemoryIdentitySecretStore(),
            epochManager: EpochManager(configuration: config),
            now: { Date(timeIntervalSince1970: 7100) }
        )
        let bobStore = InMemoryIdentitySecretStore()
        let bob = try DynamicIdentityManager(
            secretStore: bobStore,
            epochManager: EpochManager(configuration: config),
            now: { Date(timeIntervalSince1970: 7100) }
        )
        let bobSigningPrivData = try #require(
            bobStore.readSecret(forKey: "dconn.identity.signingPrivateKey.v1").successData
        )
        let bobSigningKey = try Curve25519.Signing.PrivateKey(rawRepresentation: bobSigningPrivData)

        let verifier = IdentityTransitionManager(configuration: config)
        let t7 = Date(timeIntervalSince1970: 7100)
        let ctxA = Data(repeating: 0xC1, count: 32)
        let ctxB = Data(repeating: 0xC2, count: 32)

        let aliceProof = try alice.signTransitionProof(bindingContext: ctxA, at: t7)
        _ = try verifier.verifyAndApplyTransitionProof(
            aliceProof,
            expectedSessionNoisePublicKey: alice.longTermPublicIdentity.noiseStaticPublicKey,
            expectedBindingContext: ctxA,
            at: t7
        )

        // Bob constructs a valid signature claiming Alice's (appID, wireID).
        let collidingPreimage = try IdentityDerivationService.canonicalTransitionBindingMessage(
            epoch: aliceProof.epoch,
            wirePresenceID: aliceProof.wirePresenceID,
            applicationPseudonym: aliceProof.applicationPseudonym,
            noiseStaticPublicKey: bob.longTermPublicIdentity.noiseStaticPublicKey,
            bindingContext: ctxB
        )
        let bobSig = try bobSigningKey.signature(for: collidingPreimage)
        let collidingProof = IdentityTransitionProof(
            epoch: aliceProof.epoch,
            wirePresenceID: aliceProof.wirePresenceID,
            applicationPseudonym: aliceProof.applicationPseudonym,
            noiseStaticPublicKey: bob.longTermPublicIdentity.noiseStaticPublicKey,
            signingPublicKey: bob.longTermPublicIdentity.signingPublicKey,
            bindingContext: ctxB,
            signature: Data(bobSig)
        )

        #expect(throws: IdentityTransitionError.presenceIDCollision) {
            _ = try verifier.verifyAndApplyTransitionProof(
                collidingProof,
                expectedSessionNoisePublicKey: bob.longTermPublicIdentity.noiseStaticPublicKey,
                expectedBindingContext: ctxB,
                at: t7
            )
        }
        // Alice's active ownership remains intact.
        #expect(verifier.resolveFingerprint(forPresenceID: aliceProof.wirePresenceID, at: t7) == alice.longTermPublicIdentity.fingerprint)
    }

    @Test("mismatched wireID derivation and low-order keys inside proofs fail closed")
    func mismatchedWireIDAndWeakKeysRejected() throws {
        let config = try EpochConfiguration(rotationIntervalSeconds: 1000, graceWindowSeconds: 40)
        let alice = try DynamicIdentityManager(
            secretStore: InMemoryIdentitySecretStore(),
            epochManager: EpochManager(configuration: config),
            now: { Date(timeIntervalSince1970: 8100) }
        )
        let verifier = IdentityTransitionManager(configuration: config)
        let t8 = Date(timeIntervalSince1970: 8100)
        let ctx = Data(repeating: 0xD4, count: 32)
        let validProof = try alice.signTransitionProof(bindingContext: ctx, at: t8)

        let wrongWire = try #require(NetworkPresenceID(rawData: Data(repeating: 0xEE, count: 8)))
        let badWireProof = IdentityTransitionProof(
            epoch: validProof.epoch,
            wirePresenceID: wrongWire,
            applicationPseudonym: validProof.applicationPseudonym,
            noiseStaticPublicKey: validProof.noiseStaticPublicKey,
            signingPublicKey: validProof.signingPublicKey,
            bindingContext: validProof.bindingContext,
            signature: validProof.signature
        )
        #expect(throws: IdentityTransitionError.presenceIDDerivationMismatch) {
            _ = try verifier.verifyAndApplyTransitionProof(
                badWireProof,
                expectedSessionNoisePublicKey: alice.longTermPublicIdentity.noiseStaticPublicKey,
                expectedBindingContext: ctx,
                at: t8
            )
        }

        let lowOrderKey = Data(repeating: 0x00, count: 32)
        let weakKeyProof = IdentityTransitionProof(
            epoch: validProof.epoch,
            wirePresenceID: validProof.wirePresenceID,
            applicationPseudonym: validProof.applicationPseudonym,
            noiseStaticPublicKey: lowOrderKey,
            signingPublicKey: validProof.signingPublicKey,
            bindingContext: ctx,
            signature: validProof.signature
        )
        #expect(throws: IdentityTransitionError.malformedProof) {
            _ = try verifier.verifyAndApplyTransitionProof(
                weakKeyProof,
                expectedSessionNoisePublicKey: lowOrderKey,
                expectedBindingContext: ctx,
                at: t8
            )
        }
    }

    @Test("concurrent transition verifications and alias lookups remain consistent across peers")
    func concurrentTransitionVerificationAndLookup() async throws {
        let config = try EpochConfiguration(rotationIntervalSeconds: 100, graceWindowSeconds: 30)
        let verifier = IdentityTransitionManager(configuration: config)

        let peers: [DynamicIdentityManager] = try (0..<8).map { _ in
            try DynamicIdentityManager(
                secretStore: InMemoryIdentitySecretStore(),
                epochManager: EpochManager(configuration: config),
                now: { Date(timeIntervalSince1970: 510) }
            )
        }

        try await withThrowingTaskGroup(of: Void.self) { group in
            for (idx, peer) in peers.enumerated() {
                group.addTask {
                    let ctx = Data(repeating: UInt8(idx + 1), count: 32)
                    for step in 5...8 {
                        let evalDate = Date(timeIntervalSince1970: Double(step * 100 + 10))
                        let active = try peer.currentIdentity(at: evalDate)
                        let proof = try peer.signTransitionProof(bindingContext: ctx, at: evalDate)
                        _ = try verifier.verifyAndApplyTransitionProof(
                            proof,
                            expectedSessionNoisePublicKey: peer.longTermPublicIdentity.noiseStaticPublicKey,
                            expectedBindingContext: ctx,
                            at: evalDate
                        )
                        #expect(verifier.resolveFingerprint(forPresenceID: active.networkPresenceID, at: evalDate) == peer.longTermPublicIdentity.fingerprint)
                    }
                }
            }
            try await group.waitForAll()
        }
        verifier.purgeExpiredAliases(at: Date(timeIntervalSince1970: 10_000))
        verifier.purgeAll()
        #expect(verifier.continuityRecord(forFingerprint: peers[0].longTermPublicIdentity.fingerprint) == nil)
    }
}

private extension SecretStoreReadResult {
    var successData: Data? {
        if case let .success(data) = self { return data }
        return nil
    }
}
