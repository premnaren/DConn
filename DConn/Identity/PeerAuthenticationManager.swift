//
// PeerAuthenticationManager.swift
// DConnIdentity
//
// Manages pairwise authenticated peer credentials and directional recognition tags
// for cross-epoch discovery without exposing permanent public keys or social graphs
// in restricted BLE announcements.
//

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation
import Synchronization

/// Errors surfaced during peer credential registration.
public enum PeerAuthenticationError: Error, Equatable, Sendable {
    case cannotRegisterSelf
}

/// Trust progression for a discovered or known peer.
/// Pairwise recognition tags advance a peer only to `.recognizedHint` (never sufficient
/// for DM routing or trust badges without a Noise session + transition proof).
public enum PeerTrustTier: String, Codable, Equatable, Comparable, Sendable {
    case unauthenticated
    case recognizedHint
    case sessionAuthenticated
    case outOfBandVerified

    private var rank: Int {
        switch self {
        case .unauthenticated: return 0
        case .recognizedHint: return 1
        case .sessionAuthenticated: return 2
        case .outOfBandVerified: return 3
        }
    }

    public static func < (lhs: PeerTrustTier, rhs: PeerTrustTier) -> Bool {
        lhs.rank < rhs.rank
    }
}

/// Locally held credential for a peer relationship.
public struct TrustedPeerCredential: Equatable, Sendable {
    public let fingerprint: IdentityFingerprint
    public let noiseStaticPublicKey: Data
    public let signingPublicKey: Data?
    /// 32-byte HKDF-derived symmetric recognition key `K_AB`.
    public let pairwiseRecognitionKey: Data
    public let isMutualTrust: Bool
    public let trustTier: PeerTrustTier
    /// Last wire presence ID seen via unauthenticated recognition hint ONLY.
    public let lastHintedWirePresenceID: NetworkPresenceID?
    /// Last wire presence ID verified inside an authenticated Noise session.
    public let lastAuthenticatedWirePresenceID: NetworkPresenceID?
    public let lastAuthenticatedEpoch: UInt64?
}

/// Match result returned when scanning a restricted announcement's recognition tag block.
public struct RecognitionHintMatch: Equatable, Sendable {
    public let fingerprint: IdentityFingerprint
    public let wirePresenceID: NetworkPresenceID
    /// Always `.recognizedHint` — callers must still establish/verify a Noise session.
    public let resultingTrustTier: PeerTrustTier
}

/// Coordinates pairwise recognition secrets, constant-time recognition tag verification,
/// epoch-seeded fair slot rotation across >8 mutual peers, and local peer trust state.
public final class PeerAuthenticationManager: Sendable {
    private struct State: Sendable {
        var credentialsByFingerprint: [IdentityFingerprint: TrustedPeerCredential] = [:]
        var epochConfiguration: EpochConfiguration
    }

    private let state: Mutex<State>

    public init(epochConfiguration: EpochConfiguration = .balanced) {
        self.state = Mutex(State(epochConfiguration: epochConfiguration))
    }

    public func updateEpochConfiguration(_ configuration: EpochConfiguration) {
        state.withLock { $0.epochConfiguration = configuration }
    }

    /// Registers or updates a trusted peer credential using `DynamicIdentityManager`
    /// without extracting raw local private key bytes.
    @discardableResult
    public func registerTrustedPeer(
        peerNoiseStaticPublicKey: Data,
        peerSigningPublicKey: Data?,
        identityManager: DynamicIdentityManager,
        isMutualTrust: Bool,
        trustTier: PeerTrustTier = .sessionAuthenticated
    ) throws -> TrustedPeerCredential {
        let localPub = identityManager.longTermPublicIdentity.noiseStaticPublicKey
        let recognitionKey = try identityManager.derivePairwiseRecognitionKey(
            forPeerNoiseStaticPublicKey: peerNoiseStaticPublicKey
        )
        return try storeTrustedPeer(
            peerNoiseStaticPublicKey: peerNoiseStaticPublicKey,
            peerSigningPublicKey: peerSigningPublicKey,
            localNoiseStaticPublicKey: localPub,
            recognitionKey: recognitionKey,
            isMutualTrust: isMutualTrust,
            trustTier: trustTier
        )
    }

    /// Registers or updates a trusted peer credential using the local Noise static private key
    /// to derive `K_AB = HKDF-SHA256(X25519(localPriv, peerPub))`.
    @discardableResult
    public func registerTrustedPeer(
        peerNoiseStaticPublicKey: Data,
        peerSigningPublicKey: Data?,
        localNoiseStaticPrivateKey: Data,
        isMutualTrust: Bool,
        trustTier: PeerTrustTier = .sessionAuthenticated
    ) throws -> TrustedPeerCredential {
        let localPriv: Curve25519.KeyAgreement.PrivateKey
        do {
            localPriv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(localNoiseStaticPrivateKey))
        } catch {
            throw IdentityDerivationError.invalidPrivateKey
        }
        let recognitionKey = try IdentityDerivationService.derivePairwiseRecognitionKey(
            localNoiseStaticPrivateKey: localNoiseStaticPrivateKey,
            remoteNoiseStaticPublicKey: peerNoiseStaticPublicKey
        )
        return try storeTrustedPeer(
            peerNoiseStaticPublicKey: peerNoiseStaticPublicKey,
            peerSigningPublicKey: peerSigningPublicKey,
            localNoiseStaticPublicKey: localPriv.publicKey.rawRepresentation,
            recognitionKey: recognitionKey,
            isMutualTrust: isMutualTrust,
            trustTier: trustTier
        )
    }

    private func storeTrustedPeer(
        peerNoiseStaticPublicKey: Data,
        peerSigningPublicKey: Data?,
        localNoiseStaticPublicKey: Data,
        recognitionKey: Data,
        isMutualTrust: Bool,
        trustTier: PeerTrustTier
    ) throws -> TrustedPeerCredential {
        let fingerprint = try IdentityDerivationService.deriveFingerprint(
            noiseStaticPublicKey: peerNoiseStaticPublicKey
        )
        if IdentityDerivationService.constantTimeEquals(
            localNoiseStaticPublicKey,
            Data(peerNoiseStaticPublicKey)
        ) {
            throw PeerAuthenticationError.cannotRegisterSelf
        }
        if let peerSigningPublicKey {
            _ = try IdentityDerivationService.validateEd25519PublicKey(peerSigningPublicKey)
        }

        return state.withLock { state in
            let existing = state.credentialsByFingerprint[fingerprint]
            let resolvedTier = max(existing?.trustTier ?? .unauthenticated, trustTier)
            let credential = TrustedPeerCredential(
                fingerprint: fingerprint,
                noiseStaticPublicKey: Data(peerNoiseStaticPublicKey),
                signingPublicKey: peerSigningPublicKey.map { Data($0) } ?? existing?.signingPublicKey,
                pairwiseRecognitionKey: recognitionKey,
                isMutualTrust: isMutualTrust,
                trustTier: resolvedTier,
                lastHintedWirePresenceID: existing?.lastHintedWirePresenceID,
                lastAuthenticatedWirePresenceID: existing?.lastAuthenticatedWirePresenceID,
                lastAuthenticatedEpoch: existing?.lastAuthenticatedEpoch
            )
            state.credentialsByFingerprint[fingerprint] = credential
            return credential
        }
    }

    public func credential(forFingerprint fingerprint: IdentityFingerprint) -> TrustedPeerCredential? {
        state.withLock { $0.credentialsByFingerprint[fingerprint] }
    }

    public func allPeers() -> [TrustedPeerCredential] {
        state.withLock {
            $0.credentialsByFingerprint.values.sorted {
                $0.fingerprint.hexString < $1.fingerprint.hexString
            }
        }
    }

    public func removePeer(fingerprint: IdentityFingerprint) {
        state.withLock { state in
            if let existing = state.credentialsByFingerprint.removeValue(forKey: fingerprint) {
                var keyCopy = existing.pairwiseRecognitionKey
                IdentityDerivationService.zeroBytes(&keyCopy)
            }
        }
    }

    /// Selects up to `DConnIdentityConstants.tagSlotCount` (8) mutual-trust peers for an
    /// announce cycle using an epoch-seeded permutation and overflow-safe modular sliding window
    /// so no fingerprint prefix bias occurs across restarts and all `N` peers converge within
    /// `ceil(N / maxSlots)` announces with exact long-run uniformity.
    public func mutualPeersForAnnouncement(
        cycleIndex: UInt64,
        epoch: UInt64 = 0,
        maxSlots: Int = DConnIdentityConstants.tagSlotCount
    ) -> [TrustedPeerCredential] {
        guard maxSlots > 0 else { return [] }
        let mutual = state.withLock { state in
            state.credentialsByFingerprint.values.filter { $0.isMutualTrust }
        }
        guard !mutual.isEmpty else { return [] }

        let epochBytes = EpochManager.encodeEpochBigEndian(epoch)
        let ordered = mutual.sorted { lhs, rhs in
            let lHash = SHA256.hash(data: epochBytes + lhs.fingerprint.rawData)
            let rHash = SHA256.hash(data: epochBytes + rhs.fingerprint.rawData)
            return Data(lHash).lexicographicallyPrecedes(Data(rHash))
        }

        guard ordered.count > maxSlots else { return ordered }
        let countU64 = UInt64(ordered.count)
        let strideU64 = UInt64(maxSlots) % countU64
        let offset = Int(((cycleIndex % countU64) * strideU64) % countU64)
        var selected: [TrustedPeerCredential] = []
        selected.reserveCapacity(maxSlots)
        for i in 0..<maxSlots {
            selected.append(ordered[(offset + i) % ordered.count])
        }
        return selected
    }

    /// Builds a fixed 64-byte shuffled recognition tag block for a restricted DConn announcement.
    /// Never emits tags for one-directional peers (prevents unilateral interest disclosure).
    public func buildRestrictedTagBlock(
        epoch: UInt64,
        localNoiseStaticPublicKey: Data,
        localWirePresenceID: NetworkPresenceID,
        cycleIndex: UInt64 = 0,
        randomBytes: (Int) -> Data = IdentityDerivationService.secureRandomBytes
    ) throws -> Data {
        _ = try IdentityDerivationService.validateX25519PublicKey(localNoiseStaticPublicKey)
        let selectedPeers = mutualPeersForAnnouncement(cycleIndex: cycleIndex, epoch: epoch)
        var tags: [Data] = []
        tags.reserveCapacity(selectedPeers.count)
        for peer in selectedPeers {
            let tag = try IdentityDerivationService.deriveRecognitionTag(
                recognitionKey: peer.pairwiseRecognitionKey,
                epoch: epoch,
                senderNoiseStaticPublicKey: localNoiseStaticPublicKey,
                recipientNoiseStaticPublicKey: peer.noiseStaticPublicKey,
                wirePresenceID: localWirePresenceID
            )
            tags.append(tag)
        }
        return IdentityDerivationService.buildTagBlock(tags: tags, randomBytes: randomBytes)
    }

    /// Constant-time checks a received 64-byte tag block against all mutual peers across the
    /// `±tolerance` candidate epoch window. Returns a `.recognizedHint` match on hit.
    public func matchRestrictedTagBlock(
        _ tagBlock: Data,
        announcedWirePresenceID: NetworkPresenceID,
        localNoiseStaticPublicKey: Data,
        at date: Date = Date()
    ) -> RecognitionHintMatch? {
        guard tagBlock.count == DConnIdentityConstants.tagBlockByteCount,
              (try? IdentityDerivationService.validateX25519PublicKey(localNoiseStaticPublicKey)) != nil else {
            return nil
        }

        let (candidates, config): ([TrustedPeerCredential], EpochConfiguration) = state.withLock { state in
            let mutual = state.credentialsByFingerprint.values
                .filter { $0.isMutualTrust }
                .sorted { $0.fingerprint.hexString < $1.fingerprint.hexString }
            return (mutual, state.epochConfiguration)
        }
        guard !candidates.isEmpty else { return nil }
        let candidateEpochs = EpochManager.candidateEpochs(around: date, configuration: config)

        var matchedFingerprint: IdentityFingerprint?
        for peer in candidates {
            let hit = IdentityDerivationService.blockMatches(
                tagBlock,
                recognitionKey: peer.pairwiseRecognitionKey,
                senderNoiseStaticPublicKey: peer.noiseStaticPublicKey,
                recipientNoiseStaticPublicKey: localNoiseStaticPublicKey,
                wirePresenceID: announcedWirePresenceID,
                candidateEpochs: candidateEpochs
            )
            if hit && matchedFingerprint == nil {
                matchedFingerprint = peer.fingerprint
            }
        }

        guard let matchedFingerprint else { return nil }
        state.withLock { state in
            if let existing = state.credentialsByFingerprint[matchedFingerprint] {
                let updatedTier = max(existing.trustTier, .recognizedHint)
                state.credentialsByFingerprint[matchedFingerprint] = TrustedPeerCredential(
                    fingerprint: existing.fingerprint,
                    noiseStaticPublicKey: existing.noiseStaticPublicKey,
                    signingPublicKey: existing.signingPublicKey,
                    pairwiseRecognitionKey: existing.pairwiseRecognitionKey,
                    isMutualTrust: existing.isMutualTrust,
                    trustTier: updatedTier,
                    lastHintedWirePresenceID: announcedWirePresenceID,
                    lastAuthenticatedWirePresenceID: existing.lastAuthenticatedWirePresenceID,
                    lastAuthenticatedEpoch: existing.lastAuthenticatedEpoch
                )
            }
        }

        return RecognitionHintMatch(
            fingerprint: matchedFingerprint,
            wirePresenceID: announcedWirePresenceID,
            resultingTrustTier: .recognizedHint
        )
    }

    /// Promotes a peer credential after `IdentityTransitionManager` verifies a Noise-bound proof.
    public func markSessionAuthenticated(
        fingerprint: IdentityFingerprint,
        epoch: UInt64,
        wirePresenceID: NetworkPresenceID
    ) {
        state.withLock { state in
            guard let existing = state.credentialsByFingerprint[fingerprint] else { return }
            let updatedTier = max(existing.trustTier, .sessionAuthenticated)
            state.credentialsByFingerprint[fingerprint] = TrustedPeerCredential(
                fingerprint: existing.fingerprint,
                noiseStaticPublicKey: existing.noiseStaticPublicKey,
                signingPublicKey: existing.signingPublicKey,
                pairwiseRecognitionKey: existing.pairwiseRecognitionKey,
                isMutualTrust: existing.isMutualTrust,
                trustTier: updatedTier,
                lastHintedWirePresenceID: existing.lastHintedWirePresenceID,
                lastAuthenticatedWirePresenceID: wirePresenceID,
                lastAuthenticatedEpoch: max(existing.lastAuthenticatedEpoch ?? 0, epoch)
            )
        }
    }

    /// Upgrades an already session-authenticated peer to `.outOfBandVerified` after signed challenge check.
    public func markOutOfBandVerified(fingerprint: IdentityFingerprint) {
        state.withLock { state in
            guard let existing = state.credentialsByFingerprint[fingerprint],
                  existing.trustTier >= .sessionAuthenticated else { return }
            state.credentialsByFingerprint[fingerprint] = TrustedPeerCredential(
                fingerprint: existing.fingerprint,
                noiseStaticPublicKey: existing.noiseStaticPublicKey,
                signingPublicKey: existing.signingPublicKey,
                pairwiseRecognitionKey: existing.pairwiseRecognitionKey,
                isMutualTrust: existing.isMutualTrust,
                trustTier: .outOfBandVerified,
                lastHintedWirePresenceID: existing.lastHintedWirePresenceID,
                lastAuthenticatedWirePresenceID: existing.lastAuthenticatedWirePresenceID,
                lastAuthenticatedEpoch: existing.lastAuthenticatedEpoch
            )
        }
    }

    public func purgeAll() {
        state.withLock { state in
            for key in Array(state.credentialsByFingerprint.keys) {
                if let cred = state.credentialsByFingerprint.removeValue(forKey: key) {
                    var keyCopy = cred.pairwiseRecognitionKey
                    IdentityDerivationService.zeroBytes(&keyCopy)
                }
            }
        }
    }
}
