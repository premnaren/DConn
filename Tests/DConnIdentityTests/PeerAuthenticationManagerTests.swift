#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation
import Testing
@testable import DConnIdentity
import DConnTestSupport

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
            #expect(bobCred.lastHintedWirePresenceID == aliceEphemeral.networkPresenceID)
            #expect(bobCred.lastAuthenticatedWirePresenceID == nil)
            #expect(bobCred.lastAuthenticatedEpoch == nil)
        }
    }

    @Test("recognition hints preserve authenticated continuity fields and promote safely")
    func hintDoesNotOverwriteAuthenticatedStateAndPromotesSafely() throws {
        let localPriv = Curve25519.KeyAgreement.PrivateKey()
        let peerPriv = Curve25519.KeyAgreement.PrivateKey()
        let auth = PeerAuthenticationManager()
        let peerAuth = PeerAuthenticationManager()

        let cred = try auth.registerTrustedPeer(
            peerNoiseStaticPublicKey: peerPriv.publicKey.rawRepresentation,
            peerSigningPublicKey: nil,
            localNoiseStaticPrivateKey: localPriv.rawRepresentation,
            isMutualTrust: true,
            trustTier: .unauthenticated
        )
        _ = try peerAuth.registerTrustedPeer(
            peerNoiseStaticPublicKey: localPriv.publicKey.rawRepresentation,
            peerSigningPublicKey: nil,
            localNoiseStaticPrivateKey: peerPriv.rawRepresentation,
            isMutualTrust: true,
            trustTier: .sessionAuthenticated
        )

        let wire10 = try #require(NetworkPresenceID(rawData: Data(repeating: 0x10, count: 8)))
        let epoch10Date = Date(timeIntervalSince1970: 3600 * 10 + 15)
        let block10 = try peerAuth.buildRestrictedTagBlock(
            epoch: 10,
            localNoiseStaticPublicKey: peerPriv.publicKey.rawRepresentation,
            localWirePresenceID: wire10
        )
        _ = auth.matchRestrictedTagBlock(
            block10,
            announcedWirePresenceID: wire10,
            localNoiseStaticPublicKey: localPriv.publicKey.rawRepresentation,
            at: epoch10Date
        )

        let hintedOnly = try #require(auth.credential(forFingerprint: cred.fingerprint))
        #expect(hintedOnly.trustTier == .recognizedHint)
        #expect(hintedOnly.lastHintedWirePresenceID == wire10)
        #expect(hintedOnly.lastAuthenticatedWirePresenceID == nil)

        auth.markSessionAuthenticated(fingerprint: cred.fingerprint, epoch: 10, wirePresenceID: wire10)
        let verified = try #require(auth.credential(forFingerprint: cred.fingerprint))
        #expect(verified.trustTier == .sessionAuthenticated)
        #expect(verified.lastAuthenticatedWirePresenceID == wire10)
        #expect(verified.lastAuthenticatedEpoch == 10)

        // New epoch hint arrives before transition proof: must NOT overwrite authenticated presence ID/epoch.
        let wire11 = try #require(NetworkPresenceID(rawData: Data(repeating: 0x11, count: 8)))
        let epoch11Date = Date(timeIntervalSince1970: 3600 * 11 + 15)
        let block11 = try peerAuth.buildRestrictedTagBlock(
            epoch: 11,
            localNoiseStaticPublicKey: peerPriv.publicKey.rawRepresentation,
            localWirePresenceID: wire11
        )
        _ = auth.matchRestrictedTagBlock(
            block11,
            announcedWirePresenceID: wire11,
            localNoiseStaticPublicKey: localPriv.publicKey.rawRepresentation,
            at: epoch11Date
        )
        let afterNewHint = try #require(auth.credential(forFingerprint: cred.fingerprint))
        #expect(afterNewHint.trustTier == .sessionAuthenticated)
        #expect(afterNewHint.lastHintedWirePresenceID == wire11)
        #expect(afterNewHint.lastAuthenticatedWirePresenceID == wire10)
        #expect(afterNewHint.lastAuthenticatedEpoch == 10)
    }

    @Test("self-registration and invalid key material are rejected")
    func selfRegistrationRejectedAndInvalidKeysDenied() throws {
        let localPriv = Curve25519.KeyAgreement.PrivateKey()
        let auth = PeerAuthenticationManager()

        #expect(throws: PeerAuthenticationError.cannotRegisterSelf) {
            _ = try auth.registerTrustedPeer(
                peerNoiseStaticPublicKey: localPriv.publicKey.rawRepresentation,
                peerSigningPublicKey: nil,
                localNoiseStaticPrivateKey: localPriv.rawRepresentation,
                isMutualTrust: true
            )
        }
        #expect(throws: IdentityDerivationError.invalidPrivateKey) {
            _ = try auth.registerTrustedPeer(
                peerNoiseStaticPublicKey: Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation,
                peerSigningPublicKey: nil,
                localNoiseStaticPrivateKey: Data(repeating: 0x01, count: 16),
                isMutualTrust: true
            )
        }
        #expect(throws: IdentityDerivationError.invalidPublicKey) {
            _ = try auth.registerTrustedPeer(
                peerNoiseStaticPublicKey: Data(repeating: 0x00, count: 32),
                peerSigningPublicKey: nil,
                localNoiseStaticPrivateKey: localPriv.rawRepresentation,
                isMutualTrust: true
            )
        }
        #expect(throws: IdentityDerivationError.invalidPublicKey) {
            _ = try auth.registerTrustedPeer(
                peerNoiseStaticPublicKey: Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation,
                peerSigningPublicKey: Data(repeating: 0x00, count: 32),
                localNoiseStaticPrivateKey: localPriv.rawRepresentation,
                isMutualTrust: true
            )
        }
    }

    @Test("epoch-seeded permutation prevents starvation and equalizes selection across N = 10, 12, 17, 20 mutual peers")
    func fairEpochSeededRotationAcrossLargePeerSets() throws {
        for peerCount in [10, 12, 17, 20] {
            let localPriv = Curve25519.KeyAgreement.PrivateKey()
            let auth = PeerAuthenticationManager()

            for _ in 0..<peerCount {
                let peer = Curve25519.KeyAgreement.PrivateKey()
                _ = try auth.registerTrustedPeer(
                    peerNoiseStaticPublicKey: peer.publicKey.rawRepresentation,
                    peerSigningPublicKey: nil,
                    localNoiseStaticPrivateKey: localPriv.rawRepresentation,
                    isMutualTrust: true
                )
            }

            let minCyclesForFullCoverage = (peerCount + 7) / 8
            var covered = Set<IdentityFingerprint>()
            for cycle in 0..<minCyclesForFullCoverage {
                let batch = auth.mutualPeersForAnnouncement(cycleIndex: UInt64(cycle), epoch: 42)
                #expect(batch.count == 8)
                covered.formUnion(batch.map(\.fingerprint))
            }
            #expect(covered.count == peerCount)

            // Over N cycles, modular stride selection visits every mutual peer identically (8 times each).
            var selectionCounts: [IdentityFingerprint: Int] = [:]
            for cycle in 0..<peerCount {
                let batch = auth.mutualPeersForAnnouncement(cycleIndex: UInt64(cycle), epoch: 42)
                for item in batch {
                    selectionCounts[item.fingerprint, default: 0] += 1
                }
            }
            #expect(selectionCounts.count == peerCount)
            #expect(selectionCounts.values.allSatisfy { $0 == 8 })
            #expect(auth.mutualPeersForAnnouncement(cycleIndex: 0, epoch: 42, maxSlots: 0).isEmpty)

            if peerCount == 20 {
                let epoch42Order = auth.mutualPeersForAnnouncement(cycleIndex: 0, epoch: 42).map(\.fingerprint)
                let epoch43Order = auth.mutualPeersForAnnouncement(cycleIndex: 0, epoch: 43).map(\.fingerprint)
                #expect(epoch42Order != epoch43Order)
            }
        }
    }

    @Test("malformed tag blocks, stale epochs, removed peers, and purges fail cleanly")
    func malformedInputsStaleEpochsAndPeerRemoval() throws {
        let localPriv = Curve25519.KeyAgreement.PrivateKey()
        let peerPriv = Curve25519.KeyAgreement.PrivateKey()
        let config = try EpochConfiguration(rotationIntervalSeconds: 1000, boundaryToleranceEpochs: 1, graceWindowSeconds: 30)
        let localAuth = PeerAuthenticationManager(epochConfiguration: config)
        let peerAuth = PeerAuthenticationManager(epochConfiguration: config)

        let cred = try localAuth.registerTrustedPeer(
            peerNoiseStaticPublicKey: peerPriv.publicKey.rawRepresentation,
            peerSigningPublicKey: nil,
            localNoiseStaticPrivateKey: localPriv.rawRepresentation,
            isMutualTrust: true
        )
        _ = try peerAuth.registerTrustedPeer(
            peerNoiseStaticPublicKey: localPriv.publicKey.rawRepresentation,
            peerSigningPublicKey: nil,
            localNoiseStaticPrivateKey: peerPriv.rawRepresentation,
            isMutualTrust: true
        )

        let wire = try #require(NetworkPresenceID(rawData: Data(repeating: 0x7E, count: 8)))
        let block = try peerAuth.buildRestrictedTagBlock(
            epoch: 5,
            localNoiseStaticPublicKey: peerPriv.publicKey.rawRepresentation,
            localWirePresenceID: wire
        )

        // Malformed lengths & invalid local public key.
        #expect(localAuth.matchRestrictedTagBlock(Data(block.dropLast()), announcedWirePresenceID: wire, localNoiseStaticPublicKey: localPriv.publicKey.rawRepresentation, at: Date(timeIntervalSince1970: 5100)) == nil)
        #expect(localAuth.matchRestrictedTagBlock(block + Data([0x00]), announcedWirePresenceID: wire, localNoiseStaticPublicKey: localPriv.publicKey.rawRepresentation, at: Date(timeIntervalSince1970: 5100)) == nil)
        #expect(localAuth.matchRestrictedTagBlock(block, announcedWirePresenceID: wire, localNoiseStaticPublicKey: Data(repeating: 0x00, count: 32), at: Date(timeIntervalSince1970: 5100)) == nil)

        // Epoch outside tolerated window (received epoch 5, local at epoch 8).
        #expect(localAuth.matchRestrictedTagBlock(block, announcedWirePresenceID: wire, localNoiseStaticPublicKey: localPriv.publicKey.rawRepresentation, at: Date(timeIntervalSince1970: 8100)) == nil)

        // Valid within window, then gone after removePeer & purgeAll.
        #expect(localAuth.matchRestrictedTagBlock(block, announcedWirePresenceID: wire, localNoiseStaticPublicKey: localPriv.publicKey.rawRepresentation, at: Date(timeIntervalSince1970: 5100)) != nil)
        localAuth.removePeer(fingerprint: cred.fingerprint)
        #expect(localAuth.credential(forFingerprint: cred.fingerprint) == nil)
        #expect(localAuth.matchRestrictedTagBlock(block, announcedWirePresenceID: wire, localNoiseStaticPublicKey: localPriv.publicKey.rawRepresentation, at: Date(timeIntervalSince1970: 5100)) == nil)

        localAuth.purgeAll()
    }

    @Test("concurrent peer registration, tag matching, and promotions remain race-free")
    func concurrentMatchingAndSessionPromotion() async throws {
        let localPriv = Curve25519.KeyAgreement.PrivateKey()
        let localPub = localPriv.publicKey.rawRepresentation
        let config = try EpochConfiguration(rotationIntervalSeconds: 1000, graceWindowSeconds: 30)
        let localAuth = PeerAuthenticationManager(epochConfiguration: config)

        let peers: [(pubKey: Data, auth: PeerAuthenticationManager, cred: TrustedPeerCredential)] = try (0..<10).map { _ in
            let priv = Curve25519.KeyAgreement.PrivateKey()
            let pAuth = PeerAuthenticationManager(epochConfiguration: config)
            _ = try pAuth.registerTrustedPeer(
                peerNoiseStaticPublicKey: localPub,
                peerSigningPublicKey: nil,
                localNoiseStaticPrivateKey: priv.rawRepresentation,
                isMutualTrust: true
            )
            let cred = try localAuth.registerTrustedPeer(
                peerNoiseStaticPublicKey: priv.publicKey.rawRepresentation,
                peerSigningPublicKey: nil,
                localNoiseStaticPrivateKey: localPriv.rawRepresentation,
                isMutualTrust: true,
                trustTier: .unauthenticated
            )
            return (priv.publicKey.rawRepresentation, pAuth, cred)
        }

        let evalDate = Date(timeIntervalSince1970: 4100) // epoch 4
        try await withThrowingTaskGroup(of: Void.self) { group in
            for (idx, item) in peers.enumerated() {
                group.addTask {
                    let wire = try #require(NetworkPresenceID(rawData: Data(repeating: UInt8(idx + 1), count: 8)))
                    let block = try item.auth.buildRestrictedTagBlock(
                        epoch: 4,
                        localNoiseStaticPublicKey: item.pubKey,
                        localWirePresenceID: wire
                    )
                    let match = try #require(localAuth.matchRestrictedTagBlock(
                        block,
                        announcedWirePresenceID: wire,
                        localNoiseStaticPublicKey: localPub,
                        at: evalDate
                    ))
                    #expect(match.fingerprint == item.cred.fingerprint)
                    localAuth.markSessionAuthenticated(fingerprint: match.fingerprint, epoch: 4, wirePresenceID: wire)
                }
            }
            try await group.waitForAll()
        }

        for item in peers {
            let updated = try #require(localAuth.credential(forFingerprint: item.cred.fingerprint))
            #expect(updated.trustTier == .sessionAuthenticated)
            #expect(updated.lastAuthenticatedEpoch == 4)
        }
        localAuth.purgeAll()
        #expect(localAuth.credential(forFingerprint: peers[0].cred.fingerprint) == nil)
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
