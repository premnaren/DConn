import CryptoKit
import Foundation
import Testing
@testable import DConnIdentity

@Suite("PeerAuthenticationManager tests")
struct PeerAuthenticationManagerTests {
    @Test("mutual peers recognize each other across epoch rotations via restricted tag blocks")
    func crossEpochRecognitionViaRestrictedTagBlock() throws {
        let config = try EpochConfiguration(rotationIntervalSeconds: 3600, graceWindowSeconds: 60)
        let aliceStore = InMemoryIdentitySecretStore()
        let bobStore = InMemoryIdentitySecretStore()
        let alice2 = try DynamicIdentityManager(
            secretStore: aliceStore,
            epochManager: EpochManager(configuration: config),
            now: { Date(timeIntervalSince1970: 3600 * 10) }
        )
        let bob2 = try DynamicIdentityManager(
            secretStore: bobStore,
            epochManager: EpochManager(configuration: config),
            now: { Date(timeIntervalSince1970: 3600 * 10) }
        )

        let aliceAuth = PeerAuthenticationManager(epochConfiguration: config)
        let bobAuth = PeerAuthenticationManager(epochConfiguration: config)

        let aliceNoisePriv = try #require(readSuccess(aliceStore, DynamicIdentityManager.StorageKeys.noiseStaticPrivateKey))
        let bobNoisePriv = try #require(readSuccess(bobStore, DynamicIdentityManager.StorageKeys.noiseStaticPrivateKey))

        _ = try aliceAuth.registerTrustedPeer(
            peerNoiseStaticPublicKey: bob2.longTermPublicIdentity.noiseStaticPublicKey,
            peerSigningPublicKey: bob2.longTermPublicIdentity.signingPublicKey,
            localNoiseStaticPrivateKey: aliceNoisePriv,
            isMutualTrust: true,
            trustTier: .sessionAuthenticated
        )
        _ = try bobAuth.registerTrustedPeer(
            peerNoiseStaticPublicKey: alice2.longTermPublicIdentity.noiseStaticPublicKey,
            peerSigningPublicKey: alice2.longTermPublicIdentity.signingPublicKey,
            localNoiseStaticPrivateKey: bobNoisePriv,
            isMutualTrust: true,
            trustTier: .unauthenticated
        )

        // Epoch 10 -> Epoch 11 rotation.
        for epoch in [10, 11] {
            let now = Date(timeIntervalSince1970: 3600 * Double(epoch) + 25)
            let aliceEphemeral = try alice2.currentIdentity(at: now)
            let tagBlock = try aliceAuth.buildRestrictedTagBlock(
                epoch: aliceEphemeral.epoch,
                localNoiseStaticPublicKey: alice2.longTermPublicIdentity.noiseStaticPublicKey,
                localWirePresenceID: aliceEphemeral.networkPresenceID
            )
            #expect(tagBlock.count == 64)

            // Permanent public keys and Ki must never appear inside tagBlock.
            #expect(tagBlock.range(of: alice2.longTermPublicIdentity.noiseStaticPublicKey) == nil)
            #expect(tagBlock.range(of: alice2.longTermPublicIdentity.signingPublicKey) == nil)

            let match = try #require(bobAuth.matchRestrictedTagBlock(
                tagBlock,
                announcedWirePresenceID: aliceEphemeral.networkPresenceID,
                localNoiseStaticPublicKey: bob2.longTermPublicIdentity.noiseStaticPublicKey,
                at: now
            ))
            #expect(match.fingerprint == alice2.longTermPublicIdentity.fingerprint)
            #expect(match.wirePresenceID == aliceEphemeral.networkPresenceID)
            // Tag match alone must NEVER elevate beyond .recognizedHint.
            #expect(match.resultingTrustTier == .recognizedHint)
            let bobCred = try #require(bobAuth.credential(forFingerprint: alice2.longTermPublicIdentity.fingerprint))
            #expect(bobCred.trustTier == .recognizedHint)
        }
    }

    @Test("one-directional peers never emit recognition tags and >8 mutual peers rotate across cycles")
    func unilateralSuppressionAndSlotRotation() throws {
        let localPriv = Curve25519.KeyAgreement.PrivateKey()
        let auth = PeerAuthenticationManager()

        // 1 unilateral peer (must not appear) + 12 mutual peers (must rotate across 8-slot windows).
        let unilateral = Curve25519.KeyAgreement.PrivateKey()
        _ = try auth.registerTrustedPeer(
            peerNoiseStaticPublicKey: unilateral.publicKey.rawRepresentation,
            peerSigningPublicKey: nil,
            localNoiseStaticPrivateKey: localPriv.rawRepresentation,
            isMutualTrust: false
        )

        var mutualKeys: [Data] = []
        for _ in 0..<12 {
            let key = Curve25519.KeyAgreement.PrivateKey()
            mutualKeys.append(key.publicKey.rawRepresentation)
            _ = try auth.registerTrustedPeer(
                peerNoiseStaticPublicKey: key.publicKey.rawRepresentation,
                peerSigningPublicKey: nil,
                localNoiseStaticPrivateKey: localPriv.rawRepresentation,
                isMutualTrust: true
            )
        }

        let cycle0 = auth.mutualPeersForAnnouncement(cycleIndex: 0)
        let cycle1 = auth.mutualPeersForAnnouncement(cycleIndex: 1)
        #expect(cycle0.count == 8)
        #expect(cycle1.count == 8)

        let combinedFingerprints = Set(cycle0.map(\.fingerprint) + cycle1.map(\.fingerprint))
        #expect(combinedFingerprints.count == 12)

        let unilateralFingerprint = try IdentityDerivationService.deriveFingerprint(
            noiseStaticPublicKey: unilateral.publicKey.rawRepresentation
        )
        #expect(!combinedFingerprints.contains(unilateralFingerprint))
    }

    private func readSuccess(_ store: InMemoryIdentitySecretStore, _ key: String) -> Data? {
        if case let .success(data) = store.readSecret(forKey: key) {
            return data
        }
        return nil
    }
}
