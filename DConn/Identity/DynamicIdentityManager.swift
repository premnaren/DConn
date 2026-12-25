//
// DynamicIdentityManager.swift
// DConnIdentity
//
// Coordinates DConn's 5-layer local identity lifecycle:
// 1. Long-term cryptographic identity (Curve25519 X25519 + Ed25519 + fingerprint)
// 2. Local device pseudonym root secret Ki (32 bytes, never transmitted)
// 3. Temporary application pseudonym ID(i, e) (16 bytes)
// 4. Current network presence ID wireID(i, e) (8 bytes)
// 5. Controlled epoch transition & grace-window cleanup
//

import CryptoKit
import Foundation
import Synchronization

/// Errors surfaced by `DynamicIdentityManager`.
public enum DynamicIdentityError: Error, Equatable, Sendable {
    case secretStoreUnavailable
    case secretStoreWriteFailed
    case corruptedPersistedSecret
    case identityWiped
    case invalidBindingContextLength
    case derivationFailed(IdentityDerivationError)
}

/// Public portion of the long-term cryptographic identity.
/// Exchanged strictly inside authenticated Noise sessions or out-of-band verification (QR),
/// never emitted in ordinary BLE announcements or unencrypted headers.
public struct LongTermPublicIdentity: Equatable, Hashable, Codable, Sendable {
    public let noiseStaticPublicKey: Data
    public let signingPublicKey: Data
    public let fingerprint: IdentityFingerprint

    public init(
        noiseStaticPublicKey: Data,
        signingPublicKey: Data,
        fingerprint: IdentityFingerprint
    ) {
        self.noiseStaticPublicKey = noiseStaticPublicKey
        self.signingPublicKey = signingPublicKey
        self.fingerprint = fingerprint
    }
}

/// Active epoch-scoped ephemeral identity material derived locally for epoch `e`.
public struct DynamicEpochIdentity: Equatable, Hashable, Codable, Sendable {
    public let epoch: UInt64
    public let applicationPseudonym: ApplicationPseudonym
    public let networkPresenceID: NetworkPresenceID
    public let validFrom: Date
    public let validUntil: Date

    public init(
        epoch: UInt64,
        applicationPseudonym: ApplicationPseudonym,
        networkPresenceID: NetworkPresenceID,
        validFrom: Date,
        validUntil: Date
    ) {
        self.epoch = epoch
        self.applicationPseudonym = applicationPseudonym
        self.networkPresenceID = networkPresenceID
        self.validFrom = validFrom
        self.validUntil = validUntil
    }
}

/// Event emitted when `DynamicIdentityManager` transitions to a new epoch identity.
public struct IdentityEpochTransitionEvent: Equatable, Sendable {
    public let previousIdentity: DynamicEpochIdentity
    public let currentIdentity: DynamicEpochIdentity
    public let transitionedAt: Date
    public let didDetectClockRollback: Bool
}

/// Minimal persisted lifecycle metadata stored alongside protected keys.
/// Deliberately excludes past pseudonyms so historical identities are not retained on disk.
public struct PersistedIdentityMetadata: Codable, Equatable, Sendable {
    public var lastIssuedEpoch: UInt64?
    public var secretGeneration: UInt64
    public var configuration: EpochConfiguration

    public init(
        lastIssuedEpoch: UInt64? = nil,
        secretGeneration: UInt64 = 1,
        configuration: EpochConfiguration = .balanced
    ) {
        self.lastIssuedEpoch = lastIssuedEpoch
        self.secretGeneration = secretGeneration
        self.configuration = configuration
    }
}

/// Central manager owning DConn's long-term keys, protected root secret `Ki`,
/// epoch-based pseudonym rotation, restart persistence, and grace-window cleanup.
public final class DynamicIdentityManager: Sendable {
    public enum StorageKeys {
        public static let devicePseudonymSecret = "dconn.identity.pseudonymRootSecret.v1"
        public static let noiseStaticPrivateKey = "dconn.identity.noiseStaticPrivateKey.v1"
        public static let signingPrivateKey = "dconn.identity.signingPrivateKey.v1"
        public static let metadata = "dconn.identity.metadata.v1"
    }

    private struct RetiringPresence: Equatable, Sendable {
        let presenceID: NetworkPresenceID
        let validUntil: Date
    }

    private struct State: Sendable {
        var deviceSecret: Data
        var noiseStaticPrivateKey: Data
        var signingPrivateKey: Data
        var longTermPublic: LongTermPublicIdentity
        var metadata: PersistedIdentityMetadata
        var cachedEpochIdentity: DynamicEpochIdentity?
        var retiringPresence: RetiringPresence?
        var isWiped: Bool = false
        var transitionObservers: [UUID: @Sendable (IdentityEpochTransitionEvent) -> Void] = [:]
    }

    private let secretStore: any IdentitySecretStoring
    public let epochManager: EpochManager
    private let now: @Sendable () -> Date
    private let state: Mutex<State>

    /// Initializes `DynamicIdentityManager`, restoring persisted secrets from `secretStore`
    /// or provisioning fresh CSPRNG secrets on first launch.
    ///
    /// Fails closed (`secretStoreUnavailable`) if protected storage is temporarily locked
    /// or inaccessible so existing identities are never overwritten.
    public init(
        secretStore: any IdentitySecretStoring,
        epochManager: EpochManager? = nil,
        defaultConfiguration: EpochConfiguration = .balanced,
        now: @escaping @Sendable () -> Date = Date.init
    ) throws {
        self.secretStore = secretStore
        self.now = now

        let loadedMetadata: PersistedIdentityMetadata
        switch secretStore.readSecret(forKey: StorageKeys.metadata) {
        case .success(let data):
            guard let decoded = try? JSONDecoder().decode(PersistedIdentityMetadata.self, from: data) else {
                throw DynamicIdentityError.corruptedPersistedSecret
            }
            loadedMetadata = decoded
        case .notFound:
            let initialConfig = epochManager?.configuration ?? defaultConfiguration
            loadedMetadata = PersistedIdentityMetadata(
                lastIssuedEpoch: nil,
                secretGeneration: 1,
                configuration: initialConfig
            )
            guard let encoded = try? JSONEncoder().encode(loadedMetadata),
                  secretStore.saveSecret(encoded, forKey: StorageKeys.metadata) == .success else {
                throw DynamicIdentityError.secretStoreWriteFailed
            }
        case .temporarilyUnavailable, .accessDenied, .platformError:
            throw DynamicIdentityError.secretStoreUnavailable
        }

        let resolvedEpochManager = epochManager ?? EpochManager(
            configuration: loadedMetadata.configuration,
            initialHighestIssuedEpoch: loadedMetadata.lastIssuedEpoch
        )
        if let epochManager {
            epochManager.restoreHighestIssuedEpoch(loadedMetadata.lastIssuedEpoch)
        }
        self.epochManager = resolvedEpochManager

        let deviceSecret = try Self.loadOrProvisionSecret(
            key: StorageKeys.devicePseudonymSecret,
            expectedLength: DConnIdentityConstants.deviceSecretByteCount,
            from: secretStore,
            generate: { IdentityDerivationService.secureRandomBytes(DConnIdentityConstants.deviceSecretByteCount) }
        )

        let noisePrivData = try Self.loadOrProvisionSecret(
            key: StorageKeys.noiseStaticPrivateKey,
            expectedLength: DConnIdentityConstants.privateKeyByteCount,
            from: secretStore,
            generate: { Curve25519.KeyAgreement.PrivateKey().rawRepresentation }
        )

        let signingPrivData = try Self.loadOrProvisionSecret(
            key: StorageKeys.signingPrivateKey,
            expectedLength: DConnIdentityConstants.privateKeyByteCount,
            from: secretStore,
            generate: { Curve25519.Signing.PrivateKey().rawRepresentation }
        )

        let noisePriv: Curve25519.KeyAgreement.PrivateKey
        let signingPriv: Curve25519.Signing.PrivateKey
        do {
            noisePriv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: noisePrivData)
            signingPriv = try Curve25519.Signing.PrivateKey(rawRepresentation: signingPrivData)
        } catch {
            throw DynamicIdentityError.corruptedPersistedSecret
        }

        let fingerprint = try IdentityDerivationService.deriveFingerprint(
            noiseStaticPublicKey: noisePriv.publicKey.rawRepresentation
        )
        let longTermPublic = LongTermPublicIdentity(
            noiseStaticPublicKey: noisePriv.publicKey.rawRepresentation,
            signingPublicKey: signingPriv.publicKey.rawRepresentation,
            fingerprint: fingerprint
        )

        self.state = Mutex(State(
            deviceSecret: deviceSecret,
            noiseStaticPrivateKey: noisePrivData,
            signingPrivateKey: signingPrivData,
            longTermPublic: longTermPublic,
            metadata: loadedMetadata,
            cachedEpochIdentity: nil,
            retiringPresence: nil
        ))
    }

    // MARK: - Public Identity Inspection

    public var longTermPublicIdentity: LongTermPublicIdentity {
        state.withLock { $0.longTermPublic }
    }

    public var secretGeneration: UInt64 {
        state.withLock { $0.metadata.secretGeneration }
    }

    public var lastIssuedEpoch: UInt64? {
        state.withLock { $0.metadata.lastIssuedEpoch }
    }

    /// Registers an observer invoked on epoch rotation transitions. Returns a token for removal.
    @discardableResult
    public func addEpochTransitionObserver(
        _ handler: @escaping @Sendable (IdentityEpochTransitionEvent) -> Void
    ) -> UUID {
        let token = UUID()
        state.withLock { $0.transitionObservers[token] = handler }
        return token
    }

    public func removeEpochTransitionObserver(_ token: UUID) {
        state.withLock { _ = $0.transitionObservers.removeValue(forKey: token) }
    }

    // MARK: - Epoch Lifecycle & Pseudonym Rotation

    /// Returns the active `DynamicEpochIdentity` for `date` (default: current time).
    ///
    /// Automatically rotates when `epochManager` advances into a new epoch, persists the
    /// new `lastIssuedEpoch` in minimal metadata, places the retiring wire presence ID in a
    /// bounded grace window (`graceWindowSeconds`), and scrubs expired retiring IDs.
    public func currentIdentity(at date: Date? = nil) throws -> DynamicEpochIdentity {
        let evaluationDate = date ?? now()
        let snapshot = epochManager.snapshot(at: evaluationDate)
        let config = epochManager.configuration

        enum Outcome {
            case ready(DynamicEpochIdentity, transition: IdentityEpochTransitionEvent?, observers: [@Sendable (IdentityEpochTransitionEvent) -> Void])
            case failure(DynamicIdentityError)
        }

        let outcome: Outcome = state.withLock { state in
            guard !state.isWiped else {
                return .failure(.identityWiped)
            }

            // Purge retiring identity immediately once its grace window expires.
            if let retiring = state.retiringPresence, evaluationDate >= retiring.validUntil {
                state.retiringPresence = nil
            }

            if let cached = state.cachedEpochIdentity, cached.epoch == snapshot.epoch {
                return .ready(cached, transition: nil, observers: [])
            }

            let pseudonym: ApplicationPseudonym
            do {
                pseudonym = try IdentityDerivationService.deriveApplicationPseudonym(
                    deviceSecret: state.deviceSecret,
                    epoch: snapshot.epoch
                )
            } catch let err as IdentityDerivationError {
                return .failure(.derivationFailed(err))
            } catch {
                return .failure(.corruptedPersistedSecret)
            }

            let presenceID = IdentityDerivationService.deriveNetworkPresenceID(from: pseudonym)
            let fresh = DynamicEpochIdentity(
                epoch: snapshot.epoch,
                applicationPseudonym: pseudonym,
                networkPresenceID: presenceID,
                validFrom: snapshot.windowStart,
                validUntil: snapshot.windowEnd
            )

            var transitionEvent: IdentityEpochTransitionEvent?
            if let previous = state.cachedEpochIdentity, previous.epoch != fresh.epoch {
                if config.graceWindowSeconds > 0 {
                    state.retiringPresence = RetiringPresence(
                        presenceID: previous.networkPresenceID,
                        validUntil: evaluationDate.addingTimeInterval(config.graceWindowSeconds)
                    )
                } else {
                    state.retiringPresence = nil
                }
                transitionEvent = IdentityEpochTransitionEvent(
                    previousIdentity: previous,
                    currentIdentity: fresh,
                    transitionedAt: evaluationDate,
                    didDetectClockRollback: false
                )
            }

            state.cachedEpochIdentity = fresh
            if state.metadata.lastIssuedEpoch.map({ fresh.epoch > $0 }) ?? true {
                state.metadata.lastIssuedEpoch = fresh.epoch
                if let encoded = try? JSONEncoder().encode(state.metadata) {
                    _ = secretStore.saveSecret(encoded, forKey: StorageKeys.metadata)
                }
            }

            let observers = transitionEvent != nil ? Array(state.transitionObservers.values) : []
            return .ready(fresh, transition: transitionEvent, observers: observers)
        }

        switch outcome {
        case let .ready(identity, transition, observers):
            if let transition {
                for observer in observers {
                    observer(transition)
                }
            }
            return identity
        case let .failure(error):
            throw error
        }
    }

    /// Returns local wire presence IDs currently accepted (the active ID plus, if inside
    /// `graceWindowSeconds`, the immediately retiring ID). Never retains older epochs.
    public func acceptedLocalPresenceIDs(at date: Date? = nil) throws -> [NetworkPresenceID] {
        let evaluationDate = date ?? now()
        let active = try currentIdentity(at: evaluationDate)
        return state.withLock { state in
            if let retiring = state.retiringPresence {
                if evaluationDate < retiring.validUntil && retiring.presenceID != active.networkPresenceID {
                    return [active.networkPresenceID, retiring.presenceID]
                }
                state.retiringPresence = nil
            }
            return [active.networkPresenceID]
        }
    }

    /// Explicitly removes any retiring presence ID from RAM (e.g., once all active sessions rebind).
    public func purgeRetiringPresenceID() {
        state.withLock { $0.retiringPresence = nil }
    }

    /// Updates the epoch rotation configuration and persists it in minimal metadata.
    public func updateRotationConfiguration(_ newConfiguration: EpochConfiguration) throws {
        epochManager.updateConfiguration(newConfiguration)
        let saved: Bool = state.withLock { state in
            guard !state.isWiped else { return false }
            state.metadata.configuration = newConfiguration
            state.cachedEpochIdentity = nil
            state.retiringPresence = nil
            guard let encoded = try? JSONEncoder().encode(state.metadata) else { return false }
            return secretStore.saveSecret(encoded, forKey: StorageKeys.metadata) == .success
        }
        if !saved {
            throw DynamicIdentityError.secretStoreWriteFailed
        }
    }

    // MARK: - Authenticated Proof & Pairwise Key Helpers

    /// Signs a cross-epoch `IdentityTransitionProof` bound to `bindingContext` (32 bytes, e.g.
    /// Noise XX handshake hash or challenge digest) using the protected Ed25519 signing key.
    public func signTransitionProof(
        bindingContext: Data,
        at date: Date? = nil
    ) throws -> IdentityTransitionProof {
        guard bindingContext.count == DConnIdentityConstants.bindingContextByteCount else {
            throw DynamicIdentityError.invalidBindingContextLength
        }
        let evaluationDate = date ?? now()
        let active = try currentIdentity(at: evaluationDate)

        let (signingPrivData, longTermPub): (Data, LongTermPublicIdentity) = try state.withLock { state in
            guard !state.isWiped else { throw DynamicIdentityError.identityWiped }
            return (state.signingPrivateKey, state.longTermPublic)
        }

        let signingKey: Curve25519.Signing.PrivateKey
        do {
            signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: signingPrivData)
        } catch {
            throw DynamicIdentityError.corruptedPersistedSecret
        }

        let preimage = try IdentityDerivationService.canonicalTransitionBindingMessage(
            epoch: active.epoch,
            wirePresenceID: active.networkPresenceID,
            applicationPseudonym: active.applicationPseudonym,
            noiseStaticPublicKey: longTermPub.noiseStaticPublicKey,
            bindingContext: bindingContext
        )
        let signature = try signingKey.signature(for: preimage)

        return IdentityTransitionProof(
            epoch: active.epoch,
            wirePresenceID: active.networkPresenceID,
            applicationPseudonym: active.applicationPseudonym,
            noiseStaticPublicKey: longTermPub.noiseStaticPublicKey,
            signingPublicKey: longTermPub.signingPublicKey,
            bindingContext: Data(bindingContext),
            signature: Data(signature)
        )
    }

    /// Computes a symmetric 32-byte pairwise recognition key `K_AB` with a peer's X25519 public key.
    public func derivePairwiseRecognitionKey(forPeerNoiseStaticPublicKey peerPublicKey: Data) throws -> Data {
        let localPriv: Data = try state.withLock { state in
            guard !state.isWiped else { throw DynamicIdentityError.identityWiped }
            return state.noiseStaticPrivateKey
        }
        return try IdentityDerivationService.derivePairwiseRecognitionKey(
            localNoiseStaticPrivateKey: localPriv,
            remoteNoiseStaticPublicKey: peerPublicKey
        )
    }

    // MARK: - Root Secret Re-Keying & Panic Wipe

    /// Rotates the protected device pseudonym root secret `Ki` in-place (e.g., manual
    /// unlinkability reset), preserving long-term keys while immediately discarding old pseudonyms.
    public func rotateDeviceRootSecret(at date: Date? = nil) throws {
        let evaluationDate = date ?? now()
        let freshSecret = IdentityDerivationService.secureRandomBytes(DConnIdentityConstants.deviceSecretByteCount)
        guard secretStore.saveSecret(freshSecret, forKey: StorageKeys.devicePseudonymSecret) == .success else {
            throw DynamicIdentityError.secretStoreWriteFailed
        }

        try state.withLock { state in
            guard !state.isWiped else { throw DynamicIdentityError.identityWiped }
            zeroOut(&state.deviceSecret)
            state.deviceSecret = freshSecret
            state.cachedEpochIdentity = nil
            state.retiringPresence = nil
            state.metadata.secretGeneration &+= 1
            if let encoded = try? JSONEncoder().encode(state.metadata) {
                _ = secretStore.saveSecret(encoded, forKey: StorageKeys.metadata)
            }
        }
        _ = try currentIdentity(at: evaluationDate)
    }

    /// Irreversibly scrubs all identity secrets from memory and protected storage (panic wipe).
    @discardableResult
    public func wipeAllIdentityMaterial() -> Bool {
        let deleted = secretStore.deleteAllSecrets()
        state.withLock { state in
            zeroOut(&state.deviceSecret)
            zeroOut(&state.noiseStaticPrivateKey)
            zeroOut(&state.signingPrivateKey)
            state.cachedEpochIdentity = nil
            state.retiringPresence = nil
            state.metadata = PersistedIdentityMetadata()
            state.isWiped = true
        }
        epochManager.restoreHighestIssuedEpoch(nil)
        return deleted
    }

    // MARK: - Private Helpers

    private static func loadOrProvisionSecret(
        key: String,
        expectedLength: Int,
        from store: any IdentitySecretStoring,
        generate: () -> Data
    ) throws -> Data {
        switch store.readSecret(forKey: key) {
        case .success(let data):
            guard data.count == expectedLength else {
                throw DynamicIdentityError.corruptedPersistedSecret
            }
            return data
        case .notFound:
            let generated = generate()
            guard generated.count == expectedLength,
                  store.saveSecret(generated, forKey: key) == .success else {
                throw DynamicIdentityError.secretStoreWriteFailed
            }
            return generated
        case .temporarilyUnavailable, .accessDenied, .platformError:
            throw DynamicIdentityError.secretStoreUnavailable
        }
    }

    private func zeroOut(_ data: inout Data) {
        if !data.isEmpty {
            data.resetBytes(in: data.startIndex..<data.endIndex)
        }
        data = Data()
    }
}
