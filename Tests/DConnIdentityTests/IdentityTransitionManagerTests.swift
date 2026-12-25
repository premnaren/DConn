import CryptoKit
import Foundation
import Testing
@testable import DConnIdentity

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

        // Advance to epoch 11, then replay epoch 10 proof bound to a fresh session context.
        let t11 = Date(timeIntervalSince1970: 11_100)
        let context2 = Data(repeating: 0x44, count: 32)
        let proof11 = try alice.signTransitionProof(bindingContext: context2, at: t11)
        _ = try verifier.verifyAndApplyTransitionProof(
            proof11,
            expectedSessionNoisePublicKey: alice.longTermPublicIdentity.noiseStaticPublicKey,
            expectedBindingContext: context2,
            at: t11
        )

        let replayedOldEpoch = try alice.signTransitionProof(bindingContext: context2, at: t10)
        #expect(throws: IdentityTransitionError.replayedOrStaleEpoch(received: 10, lastAccepted: 11)) {
            _ = try verifier.verifyAndApplyTransitionProof(
                replayedOldEpoch,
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
    }
}
