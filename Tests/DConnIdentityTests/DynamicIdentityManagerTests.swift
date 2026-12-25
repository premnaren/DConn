import Foundation
import Testing
@testable import DConnIdentity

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
}

private extension SecretStoreReadResult {
    var successData: Data? {
        if case let .success(data) = self { return data }
        return nil
    }
}

private final class TransitionEventRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [IdentityEpochTransitionEvent] = []

    var events: [IdentityEpochTransitionEvent] {
        lock.withLock { storage }
    }

    func record(_ event: IdentityEpochTransitionEvent) {
        lock.withLock { storage.append(event) }
    }
}
