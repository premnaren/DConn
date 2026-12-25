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

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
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
    /// Internal storage keys; inaccessible to UI/Networking targets outside `DConnIdentity`.
    enum StorageKeys {
        static let devicePseudonymSecret = "dconn.identity.pseudonymRootSecret.v1"
        static let noiseStaticPrivateKey = "dconn.identity.noiseStaticPrivateKey.v1"
        static let signingPrivateKey = "dconn.identity.signingPrivateKey.v1"
        static let metadata = "dconn.identity.metadata.v1"

        static let allKeys: [String] = [
            devicePseudonymSecret,
            noiseStaticPrivateKey,
            signingPrivateKey,
            metadata
        ]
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
        var persistedLastIssuedEpoch: UInt64?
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

        // Read metadata first without mutating storage until all secret reads succeed.
        let loadedMetadata: PersistedIdentityMetadata
        let metadataNeedsInitialWrite: Bool
        switch secretStore.readSecret(forKey: StorageKeys.metadata) {
        case .success(let data):
            guard let decoded = try? JSONDecoder().decode(PersistedIdentityMetadata.self, from: data) else {
                throw DynamicIdentityError.corruptedPersistedSecret
            }
            loadedMetadata = decoded
            metadataNeedsInitialWrite = false
        case .notFound:
            let initialConfig = epochManager?.configuration ?? defaultConfiguration
            loadedMetadata = PersistedIdentityMetadata(
                lastIssuedEpoch: nil,
                secretGeneration: 1,
                configuration: initialConfig
            )
            metadataNeedsInitialWrite = true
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

        if metadataNeedsInitialWrite {
            guard let encoded = try? JSONEncoder().encode(loadedMetadata),
                  secretStore.saveSecret(encoded, forKey: StorageKeys.metadata) == .success else {
                throw DynamicIdentityError.secretStoreWriteFailed
            }
        }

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
            persistedLastIssuedEpoch: loadedMetadata.lastIssuedEpoch,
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

    public var isWiped: Bool {
        state.withLock { $0.isWiped }
    }

    /// Registers an observer invoked on epoch rotation transitions. Returns a token for removal.
    @discardableResult
    public func addEpochTransitionObserver(
        _ handler: @escaping @Sendable (IdentityEpochTransitionEvent) -> Void
    ) -> UUID {
        let token = UUID()
        state.withLock { state in
            guard !state.isWiped else { return }
            state.transitionObservers[token] = handler
        }
        return token
    }

    public func removeEpochTransitionObserver(_ token: UUID) {
        state.withLock { _ = $0.transitionObservers.removeValue(forKey: token) }
    }

    // MARK: - Epoch Lifecycle & Pseudonym Rotation

    /// Returns the active `DynamicEpochIdentity` for `date` (default: current time).
    ///
    /// Automatically rotates when `epochManager` advances into a new epoch, tracks metadata
    /// persistence accurately (retrying if a transient Keychain write failed), retains an
    /// immediately adjacent retiring wire presence ID within `graceWindowSeconds`, and
    /// scrubs expired retiring IDs.
    public func currentIdentity(at date: Date? = nil) throws -> DynamicEpochIdentity {
        let evaluationDate = date ?? now()
        let snapshot = epochManager.snapshot(at: evaluationDate)
        let config = epochManager.configuration

        enum Outcome {
            case ready(DynamicEpochIdentity, transition: IdentityEpochTransitionEvent?, observers: [@Sendable (IdentityEpochTransitionEvent) -> Void])
            case failure(DynamicIdentityError)
        }

        let store = self.secretStore
        let outcome: Outcome = state.withLock { state in
            guard !state.isWiped else {
                return .failure(.identityWiped)
            }

            // Purge retiring identity immediately once its grace window expires.
            if let retiring = state.retiringPresence, evaluationDate >= retiring.validUntil {
                state.retiringPresence = nil
            }

            // Retry persisting lastIssuedEpoch if an earlier Keychain write failed transiently.
            if let cached = state.cachedEpochIdentity, cached.epoch == snapshot.epoch {
                Self.syncPersistedEpochIfNeeded(for: cached.epoch, state: &state, store: store)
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
                // Only keep an immediately adjacent retiring ID for active-link draining.
                if fresh.epoch == previous.epoch &+ 1, config.graceWindowSeconds > 0 {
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
                    didDetectClockRollback: snapshot.didDetectRollback
                )
            }

            state.cachedEpochIdentity = fresh
            if state.metadata.lastIssuedEpoch.map({ fresh.epoch > $0 }) ?? true {
                state.metadata.lastIssuedEpoch = fresh.epoch
            }
            Self.syncPersistedEpochIfNeeded(for: fresh.epoch, state: &state, store: store)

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

    /// Updates the epoch rotation configuration and persists it atomically.
    public func updateRotationConfiguration(_ newConfiguration: EpochConfiguration) throws {
        let store = self.secretStore
        let epochMgr = self.epochManager
        try state.withLock { state in
            guard !state.isWiped else { throw DynamicIdentityError.identityWiped }
            var candidateMetadata = state.metadata
            candidateMetadata.configuration = newConfiguration
            guard let encoded = try? JSONEncoder().encode(candidateMetadata),
                  store.saveSecret(encoded, forKey: StorageKeys.metadata) == .success else {
                throw DynamicIdentityError.secretStoreWriteFailed
            }
            state.metadata = candidateMetadata
            state.cachedEpochIdentity = nil
            state.retiringPresence = nil
            epochMgr.updateConfiguration(newConfiguration)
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

        var (signingPrivData, longTermPub): (Data, LongTermPublicIdentity) = try state.withLock { state in
            guard !state.isWiped else { throw DynamicIdentityError.identityWiped }
            return (Data(state.signingPrivateKey), state.longTermPublic)
        }
        defer { IdentityDerivationService.zeroBytes(&signingPrivData) }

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

    /// Signs a domain-separated verification response message (`dconn-verify-resp-v1...`)
    /// for out-of-band key fingerprint confirmation inside an established Noise session.
    /// Rejects payloads lacking the explicit verification domain prefix so the signing key
    /// cannot be invoked as an arbitrary oracle.
    public func signVerificationChallengeMessage(_ message: Data) throws -> Data {
        let requiredPrefix = Data("dconn-verify-resp-v1".utf8)
        guard message.starts(with: requiredPrefix),
              message.count > requiredPrefix.count + 16 else {
            throw DynamicIdentityError.invalidBindingContextLength
        }
        var signingPrivData: Data = try state.withLock { state in
            guard !state.isWiped else { throw DynamicIdentityError.identityWiped }
            return Data(state.signingPrivateKey)
        }
        defer { IdentityDerivationService.zeroBytes(&signingPrivData) }

        let signingKey: Curve25519.Signing.PrivateKey
        do {
            signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: signingPrivData)
        } catch {
            throw DynamicIdentityError.corruptedPersistedSecret
        }
        return try Data(signingKey.signature(for: message))
    }

    /// Performs static Curve25519 Diffie-Hellman key agreement using the protected static
    /// private key without exposing private key bytes outside `DynamicIdentityManager`.
    public func performNoiseStaticKeyAgreement(withRemotePublicKey remotePublicKey: Data) throws -> Data {
        let remotePub = try IdentityDerivationService.validateX25519PublicKey(remotePublicKey)
        var localPrivData: Data = try state.withLock { state in
            guard !state.isWiped else { throw DynamicIdentityError.identityWiped }
            return Data(state.noiseStaticPrivateKey)
        }
        defer { IdentityDerivationService.zeroBytes(&localPrivData) }

        let localPriv: Curve25519.KeyAgreement.PrivateKey
        do {
            localPriv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: localPrivData)
        } catch {
            throw DynamicIdentityError.corruptedPersistedSecret
        }

        let sharedSecret = try localPriv.sharedSecretFromKeyAgreement(with: remotePub)
        let sharedData = sharedSecret.withUnsafeBytes { Data($0) }
        guard !IdentityDerivationService.constantTimeIsZero(sharedData) else {
            throw IdentityDerivationError.invalidPublicKey
        }
        return sharedData
    }

    /// Computes a symmetric 32-byte pairwise recognition key `K_AB` with a peer's X25519 public key.
    public func derivePairwiseRecognitionKey(forPeerNoiseStaticPublicKey peerPublicKey: Data) throws -> Data {
        var localPriv: Data = try state.withLock { state in
            guard !state.isWiped else { throw DynamicIdentityError.identityWiped }
            return Data(state.noiseStaticPrivateKey)
        }
        defer { IdentityDerivationService.zeroBytes(&localPriv) }
        return try IdentityDerivationService.derivePairwiseRecognitionKey(
            localNoiseStaticPrivateKey: localPriv,
            remoteNoiseStaticPublicKey: peerPublicKey
        )
    }

    // MARK: - Root Secret Re-Keying & Panic Wipe

    /// Atomically rotates the protected device pseudonym root secret `Ki`, preserving
    /// long-term keys while immediately invalidating cached and retiring pseudonyms.
    public func rotateDeviceRootSecret(at date: Date? = nil) throws {
        let evaluationDate = date ?? now()
        let store = self.secretStore

        try state.withLock { state in
            guard !state.isWiped else { throw DynamicIdentityError.identityWiped }

            var freshSecret = IdentityDerivationService.secureRandomBytes(DConnIdentityConstants.deviceSecretByteCount)
            defer { IdentityDerivationService.zeroBytes(&freshSecret) }

            var nextMetadata = state.metadata
            nextMetadata.secretGeneration &+= 1
            guard let encodedMetadata = try? JSONEncoder().encode(nextMetadata) else {
                throw DynamicIdentityError.secretStoreWriteFailed
            }
            guard store.saveSecret(freshSecret, forKey: StorageKeys.devicePseudonymSecret) == .success else {
                throw DynamicIdentityError.secretStoreWriteFailed
            }
            // Persist incremented generation; roll back secret if metadata write fails.
            guard store.saveSecret(encodedMetadata, forKey: StorageKeys.metadata) == .success else {
                _ = store.saveSecret(state.deviceSecret, forKey: StorageKeys.devicePseudonymSecret)
                throw DynamicIdentityError.secretStoreWriteFailed
            }

            IdentityDerivationService.zeroBytes(&state.deviceSecret)
            state.deviceSecret = Data(freshSecret)
            state.metadata = nextMetadata
            state.cachedEpochIdentity = nil
            state.retiringPresence = nil
        }
        _ = try currentIdentity(at: evaluationDate)
    }

    /// Irreversibly scrubs all identity secrets from memory and protected storage (panic wipe).
    /// Returns `true` only if every individual key deletion and bulk store deletion succeeded.
    @discardableResult
    public func wipeAllIdentityMaterial() -> Bool {
        var allDeleted = true
        for key in StorageKeys.allKeys {
            if !secretStore.deleteSecret(forKey: key) {
                allDeleted = false
            }
        }
        if !secretStore.deleteAllSecrets() {
            allDeleted = false
        }

        state.withLock { state in
            IdentityDerivationService.zeroBytes(&state.deviceSecret)
            IdentityDerivationService.zeroBytes(&state.noiseStaticPrivateKey)
            IdentityDerivationService.zeroBytes(&state.signingPrivateKey)
            state.cachedEpochIdentity = nil
            state.retiringPresence = nil
            state.persistedLastIssuedEpoch = nil
            state.metadata = PersistedIdentityMetadata()
            state.transitionObservers.removeAll()
            state.isWiped = true
        }
        epochManager.restoreHighestIssuedEpoch(nil)
        return allDeleted
    }

    // MARK: - Private Helpers

    private static func syncPersistedEpochIfNeeded(
        for activeEpoch: UInt64,
        state: inout State,
        store: any IdentitySecretStoring
    ) {
        let needsSync = state.persistedLastIssuedEpoch.map { activeEpoch > $0 } ?? true
        guard needsSync else { return }
        guard let encoded = try? JSONEncoder().encode(state.metadata),
              store.saveSecret(encoded, forKey: StorageKeys.metadata) == .success else {
            return
        }
        state.persistedLastIssuedEpoch = state.metadata.lastIssuedEpoch
    }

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
}
