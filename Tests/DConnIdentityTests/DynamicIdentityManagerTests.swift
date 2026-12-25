#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation
import Synchronization
import Testing
@testable import DConnIdentity
import DConnTestSupport

@Suite("DynamicIdentityManager tests")
struct DynamicIdentityManagerTests {
    @Test("provisions separated Ki and long-term keys without persisting pseudonyms")
    func initialProvisioningAndRestartContinuity() throws {
        let store = InMemoryIdentitySecretStore()
        let tEpoch50 = Date(timeIntervalSince1970: 3600 * 50 + 120)

        let manager1 = try DynamicIdentityManager(secretStore: store, now: { tEpoch50 })
        let id1 = try manager1.currentIdentity(at: tEpoch50)
        let longTerm1 = manager1.longTermPublicIdentity

        // Ensure Ki and private keys never appear in ephemeral or public structures.
        let ki = try #require(store.readSecret(forKey: DynamicIdentityManager.StorageKeys.devicePseudonymSecret).successData)
        let noisePriv = try #require(store.readSecret(forKey: DynamicIdentityManager.StorageKeys.noiseStaticPrivateKey).successData)
        let signPriv = try #require(store.readSecret(forKey: DynamicIdentityManager.StorageKeys.signingPrivateKey).successData)
        #expect(ki.count == 32)
        #expect(ki != noisePriv)
        #expect(ki != signPriv)
        #expect(id1.applicationPseudonym.rawData != ki.prefix(16))
        #expect(id1.networkPresenceID.rawData != longTerm1.fingerprint.rawData.prefix(8))

        // Only 4 storage keys exist (no historical pseudonym table persisted).
        #expect(store.storedKeys().count == 4)

        // Simulate app restart within the same epoch.
        let manager2 = try DynamicIdentityManager(secretStore: store, now: { tEpoch50.addingTimeInterval(60) })
        let id2 = try manager2.currentIdentity(at: tEpoch50.addingTimeInterval(60))
        #expect(id2.epoch == id1.epoch)
        #expect(id2.applicationPseudonym == id1.applicationPseudonym)
        #expect(id2.networkPresenceID == id1.networkPresenceID)
        #expect(manager2.longTermPublicIdentity == longTerm1)

        // Simulate app relaunch after epoch boundary crossed.
        let tEpoch51 = Date(timeIntervalSince1970: 3600 * 51 + 10)
        let manager3 = try DynamicIdentityManager(secretStore: store, now: { tEpoch51 })
        let id3 = try manager3.currentIdentity(at: tEpoch51)
        #expect(id3.epoch == 51)
        #expect(id3.applicationPseudonym != id1.applicationPseudonym)
        #expect(id3.networkPresenceID != id1.networkPresenceID)
        #expect(manager3.longTermPublicIdentity == longTerm1)
    }

    @Test("epoch transitions notify observers and bound retiring wire ID to grace window")
    func epochTransitionAndGraceWindowExpiry() throws {
        let store = InMemoryIdentitySecretStore()
        let config = try EpochConfiguration(rotationIntervalSeconds: 100, graceWindowSeconds: 20)
        let manager = try DynamicIdentityManager(
            secretStore: store,
            epochManager: EpochManager(configuration: config),
            now: { Date(timeIntervalSince1970: 150) }
        )

        let recorder = TransitionEventRecorder()
        manager.addEpochTransitionObserver { event in
            recorder.record(event)
        }

        let first = try manager.currentIdentity(at: Date(timeIntervalSince1970: 150))
        #expect(first.epoch == 1)

        // Cross into epoch 2 at t = 205 (inside 20s grace window).
        let second = try manager.currentIdentity(at: Date(timeIntervalSince1970: 205))
        #expect(second.epoch == 2)
        #expect(second.networkPresenceID != first.networkPresenceID)

        let recorded = recorder.events
        #expect(recorded.count == 1)
        #expect(recorded.first?.previousIdentity == first)
        #expect(recorded.first?.currentIdentity == second)

        let acceptedDuringGrace = try manager.acceptedLocalPresenceIDs(at: Date(timeIntervalSince1970: 210))
        #expect(acceptedDuringGrace.contains(second.networkPresenceID))
        #expect(acceptedDuringGrace.contains(first.networkPresenceID))

        // After 20s grace window (t = 226), retiring wire ID must be purged.
        let acceptedAfterGrace = try manager.acceptedLocalPresenceIDs(at: Date(timeIntervalSince1970: 226))
        #expect(acceptedAfterGrace == [second.networkPresenceID])
    }

    @Test("fails closed when secret store is locked so existing keys are never overwritten")
    func failClosedOnLockedSecretStore() throws {
        let store = InMemoryIdentitySecretStore()
        let original = try DynamicIdentityManager(secretStore: store, now: { Date(timeIntervalSince1970: 5000) })
        let originalFingerprint = original.longTermPublicIdentity.fingerprint

        store.setSimulatedReadFailure(.temporarilyUnavailable)
        #expect(throws: DynamicIdentityError.secretStoreUnavailable) {
            _ = try DynamicIdentityManager(secretStore: store)
        }

        store.setSimulatedReadFailure(nil)
        let recovered = try DynamicIdentityManager(secretStore: store, now: { Date(timeIntervalSince1970: 5000) })
        #expect(recovered.longTermPublicIdentity.fingerprint == originalFingerprint)
    }

    @Test("persisted monotonic epoch prevents clock rollback from re-exposing an old pseudonym")
    func persistedRollbackFloorAcrossRestarts() throws {
        let store = InMemoryIdentitySecretStore()
        let tEpoch20 = Date(timeIntervalSince1970: 3600 * 20)
        let manager1 = try DynamicIdentityManager(secretStore: store, now: { tEpoch20 })
        let id20 = try manager1.currentIdentity(at: tEpoch20)
        #expect(id20.epoch == 20)

        // Restart with system clock set back to epoch 18.
        let tEpoch18 = Date(timeIntervalSince1970: 3600 * 18)
        let manager2 = try DynamicIdentityManager(secretStore: store, now: { tEpoch18 })
        let clamped = try manager2.currentIdentity(at: tEpoch18)
        #expect(clamped.epoch == 20)
        #expect(clamped.applicationPseudonym == id20.applicationPseudonym)
    }

    @Test("root secret rotation and panic wipe clear ephemeral/persisted identity material")
    func rootSecretRotationAndPanicWipe() throws {
        let store = InMemoryIdentitySecretStore()
        let t = Date(timeIntervalSince1970: 3600 * 5)
        let manager = try DynamicIdentityManager(secretStore: store, now: { t })
        let before = try manager.currentIdentity(at: t)
        let fpBefore = manager.longTermPublicIdentity.fingerprint

        try manager.rotateDeviceRootSecret(at: t)
        let afterRotate = try manager.currentIdentity(at: t)
        #expect(manager.secretGeneration == 2)
        #expect(manager.longTermPublicIdentity.fingerprint == fpBefore)
        #expect(afterRotate.applicationPseudonym != before.applicationPseudonym)
        #expect(afterRotate.networkPresenceID != before.networkPresenceID)

        #expect(manager.wipeAllIdentityMaterial())
        #expect(store.storedKeys().isEmpty)
        #expect(throws: DynamicIdentityError.identityWiped) {
            _ = try manager.currentIdentity(at: t)
        }
    }

    @Test("corrupted secrets, tampered metadata JSON, and denied Keychain access fail closed")
    func corruptedPersistedSecretsAndInvalidMetadataRejected() throws {
        // Wrong-length Ki must fail without overwriting store.
        let badKiStore = InMemoryIdentitySecretStore()
        _ = badKiStore.saveSecret(Data(repeating: 0x11, count: 16), forKey: DynamicIdentityManager.StorageKeys.devicePseudonymSecret)
        #expect(throws: DynamicIdentityError.corruptedPersistedSecret) {
            _ = try DynamicIdentityManager(secretStore: badKiStore)
        }

        // Wrong-length Noise static key.
        let badNoiseStore = InMemoryIdentitySecretStore()
        _ = badNoiseStore.saveSecret(Data(repeating: 0x22, count: 32), forKey: DynamicIdentityManager.StorageKeys.devicePseudonymSecret)
        _ = badNoiseStore.saveSecret(Data(repeating: 0x33, count: 15), forKey: DynamicIdentityManager.StorageKeys.noiseStaticPrivateKey)
        #expect(throws: DynamicIdentityError.corruptedPersistedSecret) {
            _ = try DynamicIdentityManager(secretStore: badNoiseStore)
        }

        // Corrupt metadata JSON & tampered EpochConfiguration invariant bypass.
        let corruptMetaStore = InMemoryIdentitySecretStore()
        _ = corruptMetaStore.saveSecret(Data("not-json".utf8), forKey: DynamicIdentityManager.StorageKeys.metadata)
        #expect(throws: DynamicIdentityError.corruptedPersistedSecret) {
            _ = try DynamicIdentityManager(secretStore: corruptMetaStore)
        }

        let tamperedConfigJSON = Data(#"{"lastIssuedEpoch":5,"secretGeneration":1,"configuration":{"rotationIntervalSeconds":0,"originTimestampSeconds":0,"boundaryToleranceEpochs":50,"graceWindowSeconds":10,"enforceMonotonicEpoch":true}}"#.utf8)
        let tamperedMetaStore = InMemoryIdentitySecretStore()
        _ = tamperedMetaStore.saveSecret(tamperedConfigJSON, forKey: DynamicIdentityManager.StorageKeys.metadata)
        #expect(throws: DynamicIdentityError.corruptedPersistedSecret) {
            _ = try DynamicIdentityManager(secretStore: tamperedMetaStore)
        }

        // Locked / denied Keychain variants and initial metadata write failure.
        let deniedStore = InMemoryIdentitySecretStore()
        deniedStore.setSimulatedReadFailure(.accessDenied)
        #expect(throws: DynamicIdentityError.secretStoreUnavailable) {
            _ = try DynamicIdentityManager(secretStore: deniedStore)
        }
        deniedStore.setSimulatedReadFailure(.platformError(-25308), forKeys: [DynamicIdentityManager.StorageKeys.devicePseudonymSecret])
        #expect(throws: DynamicIdentityError.secretStoreUnavailable) {
            _ = try DynamicIdentityManager(secretStore: deniedStore)
        }

        let metadataWriteFailStore = InMemoryIdentitySecretStore()
        metadataWriteFailStore.setSimulatedSaveFailure(.temporarilyUnavailable, forKeys: [DynamicIdentityManager.StorageKeys.metadata])
        #expect(throws: DynamicIdentityError.secretStoreWriteFailed) {
            _ = try DynamicIdentityManager(secretStore: metadataWriteFailStore)
        }
    }

    @Test("transient metadata write failures retry on subsequent reads and report rollback events accurately")
    func transientMetadataFailureRetriesAndDidDetectRollbackEvent() throws {
        let store = InMemoryIdentitySecretStore()
        let config = try EpochConfiguration(rotationIntervalSeconds: 1000, graceWindowSeconds: 40)
        let manager = try DynamicIdentityManager(
            secretStore: store,
            epochManager: EpochManager(configuration: config),
            now: { Date(timeIntervalSince1970: 500) }
        )

        // Block metadata saves while crossing to epoch 10.
        store.setSimulatedSaveFailure(.temporarilyUnavailable, forKeys: [DynamicIdentityManager.StorageKeys.metadata])
        let id10 = try manager.currentIdentity(at: Date(timeIntervalSince1970: 10_200))
        #expect(id10.epoch == 10)

        // Clear failure; cached read in epoch 10 must sync persistedLastIssuedEpoch to store.
        store.setSimulatedSaveFailure(nil)
        _ = try manager.currentIdentity(at: Date(timeIntervalSince1970: 10_300))

        // Restart with rolled-back clock (epoch 8) -> persisted floor clamps to epoch 10.
        let restarted = try DynamicIdentityManager(secretStore: store, now: { Date(timeIntervalSince1970: 8_200) })
        let restartedID = try restarted.currentIdentity(at: Date(timeIntervalSince1970: 8_200))
        #expect(restartedID.epoch == 10)
        #expect(restartedID.applicationPseudonym == id10.applicationPseudonym)

        // Verify IdentityEpochTransitionEvent propagates didDetectRollback == true when monotonic floor is off.
        let relaxedConfig = try EpochConfiguration(rotationIntervalSeconds: 100, graceWindowSeconds: 10, enforceMonotonicEpoch: false)
        let relaxedManager = try DynamicIdentityManager(
            secretStore: InMemoryIdentitySecretStore(),
            epochManager: EpochManager(configuration: relaxedConfig),
            now: { Date(timeIntervalSince1970: 1_050) }
        )
        let recorder = TransitionEventRecorder()
        let token = relaxedManager.addEpochTransitionObserver { event in
            recorder.record(event)
        }
        _ = try relaxedManager.currentIdentity(at: Date(timeIntervalSince1970: 1_050)) // epoch 10
        _ = try relaxedManager.currentIdentity(at: Date(timeIntervalSince1970: 850))   // rollback to epoch 8
        relaxedManager.removeEpochTransitionObserver(token)

        let events = recorder.events
        #expect(events.count == 1)
        #expect(events.first?.didDetectClockRollback == true)
        #expect(events.first?.currentIdentity.epoch == 8)
    }

    @Test("multi-epoch jump does not retain a stale retiring presence ID across skipped epochs")
    func multiEpochJumpClearsStaleRetiringPresence() throws {
        let store = InMemoryIdentitySecretStore()
        let config = try EpochConfiguration(rotationIntervalSeconds: 100, graceWindowSeconds: 40)
        let manager = try DynamicIdentityManager(
            secretStore: store,
            epochManager: EpochManager(configuration: config),
            now: { Date(timeIntervalSince1970: 110) }
        )

        let id1 = try manager.currentIdentity(at: Date(timeIntervalSince1970: 110)) // epoch 1
        let id2 = try manager.currentIdentity(at: Date(timeIntervalSince1970: 205)) // epoch 2 (adjacent)
        #expect(try manager.acceptedLocalPresenceIDs(at: Date(timeIntervalSince1970: 210)) == [id2.networkPresenceID, id1.networkPresenceID])

        // Jump straight from epoch 2 to epoch 5 within epoch 5's 40s grace window.
        let id5 = try manager.currentIdentity(at: Date(timeIntervalSince1970: 505))
        #expect(id5.epoch == 5)
        #expect(try manager.acceptedLocalPresenceIDs(at: Date(timeIntervalSince1970: 505)) == [id5.networkPresenceID])
    }

    @Test("failed re-key rolls back Ki cleanly and panic wipe reports partial delete failures without resurrecting keys")
    func failedRekeyPreservesSecretAndWipedManagerBlocksEverything() throws {
        let store = InMemoryIdentitySecretStore()
        let t = Date(timeIntervalSince1970: 3600 * 12 + 50)
        let manager = try DynamicIdentityManager(secretStore: store, now: { t })
        let before = try manager.currentIdentity(at: t)
        let originalKi = try #require(store.readSecret(forKey: DynamicIdentityManager.StorageKeys.devicePseudonymSecret).successData)

        // Fail metadata save during re-key -> store's Ki must roll back to originalKi.
        store.setSimulatedSaveFailure(.temporarilyUnavailable, forKeys: [DynamicIdentityManager.StorageKeys.metadata])
        #expect(throws: DynamicIdentityError.secretStoreWriteFailed) {
            try manager.rotateDeviceRootSecret(at: t)
        }
        store.setSimulatedSaveFailure(nil)

        #expect(manager.secretGeneration == 1)
        let persistedKiAfterFail = try #require(store.readSecret(forKey: DynamicIdentityManager.StorageKeys.devicePseudonymSecret).successData)
        #expect(persistedKiAfterFail == originalKi)
        #expect(try manager.currentIdentity(at: t) == before)

        // Update configuration failure must leave existing epoch interval intact.
        let altConfig = try EpochConfiguration(rotationIntervalSeconds: 120)
        store.setSimulatedSaveFailure(.accessDenied, forKeys: [DynamicIdentityManager.StorageKeys.metadata])
        #expect(throws: DynamicIdentityError.secretStoreWriteFailed) {
            try manager.updateRotationConfiguration(altConfig)
        }
        store.setSimulatedSaveFailure(nil)
        #expect(manager.epochManager.configuration == .balanced)

        // Partial wipe failure returns false while still scrubbing in-memory keys and blocking future operations.
        store.setSimulatedDeleteAllResult(false)
        #expect(!manager.wipeAllIdentityMaterial())
        #expect(manager.isWiped)

        let peerPub = Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation
        #expect(throws: DynamicIdentityError.identityWiped) {
            try manager.rotateDeviceRootSecret(at: t)
        }
        #expect(throws: DynamicIdentityError.identityWiped) {
            _ = try manager.signTransitionProof(bindingContext: Data(repeating: 0x11, count: 32), at: t)
        }
        #expect(throws: DynamicIdentityError.identityWiped) {
            _ = try manager.derivePairwiseRecognitionKey(forPeerNoiseStaticPublicKey: peerPub)
        }
        #expect(throws: DynamicIdentityError.identityWiped) {
            try manager.updateRotationConfiguration(altConfig)
        }
        #expect(store.storedKeys().isEmpty)
    }

    @Test("concurrent reads, proof signings, and re-keys keep RAM pseudonyms synchronized with persisted Ki")
    func concurrentReadsProofsAndRekeysPreserveStoreConsistency() async throws {
        let store = InMemoryIdentitySecretStore()
        let baseDate = Date(timeIntervalSince1970: 3600 * 20 + 10)
        let manager = try DynamicIdentityManager(secretStore: store, now: { baseDate })
        let ctx = Data(repeating: 0x5A, count: 32)

        try await withThrowingTaskGroup(of: Void.self) { group in
            for worker in 0..<6 {
                group.addTask {
                    for iter in 0..<20 {
                        let date = baseDate.addingTimeInterval(Double(iter * 600))
                        _ = try manager.currentIdentity(at: date)
                        _ = try manager.acceptedLocalPresenceIDs(at: date)
                        _ = try manager.signTransitionProof(bindingContext: ctx, at: date)
                        if worker == 0 && iter % 5 == 0 {
                            try manager.rotateDeviceRootSecret(at: date)
                        }
                    }
                }
            }
            try await group.waitForAll()
        }

        let finalEvalDate = baseDate.addingTimeInterval(25 * 600)
        let active = try manager.currentIdentity(at: finalEvalDate)
        let persistedKi = try #require(store.readSecret(forKey: DynamicIdentityManager.StorageKeys.devicePseudonymSecret).successData)
        let expected = try IdentityDerivationService.deriveApplicationPseudonym(
            deviceSecret: persistedKi,
            epoch: active.epoch
        )
        #expect(active.applicationPseudonym == expected)
    }
}

private extension SecretStoreReadResult {
    var successData: Data? {
        if case let .success(data) = self { return data }
        return nil
    }
}

private final class TransitionEventRecorder: Sendable {
    private let storage = Mutex<[IdentityEpochTransitionEvent]>([])

    var events: [IdentityEpochTransitionEvent] {
        storage.withLock { $0 }
    }

    func record(_ event: IdentityEpochTransitionEvent) {
        storage.withLock { $0.append(event) }
    }
}
