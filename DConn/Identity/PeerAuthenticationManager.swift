//
// PeerAuthenticationManager.swift
// DConnIdentity
//
// Manages pairwise authenticated peer credentials and directional recognition tags
// for cross-epoch discovery without exposing permanent public keys or social graphs
// in restricted BLE announcements.
//

import Foundation
import Synchronization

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
    public let lastObservedWirePresenceID: NetworkPresenceID?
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
/// slot rotation across >8 mutual peers, and local peer trust state.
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
        let fingerprint = try IdentityDerivationService.deriveFingerprint(
            noiseStaticPublicKey: peerNoiseStaticPublicKey
        )
        if let peerSigningPublicKey {
            _ = try IdentityDerivationService.validateEd25519PublicKey(peerSigningPublicKey)
        }
        let recognitionKey = try IdentityDerivationService.derivePairwiseRecognitionKey(
            localNoiseStaticPrivateKey: localNoiseStaticPrivateKey,
            remoteNoiseStaticPublicKey: peerNoiseStaticPublicKey
        )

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
                lastObservedWirePresenceID: existing?.lastObservedWirePresenceID,
                lastAuthenticatedEpoch: existing?.lastAuthenticatedEpoch
            )
            state.credentialsByFingerprint[fingerprint] = credential
            return credential
        }
    }

    public func credential(forFingerprint fingerprint: IdentityFingerprint) -> TrustedPeerCredential? {
        state.withLock { $0.credentialsByFingerprint[fingerprint] }
    }

    public func removePeer(fingerprint: IdentityFingerprint) {
        state.withLock { _ = $0.credentialsByFingerprint.removeValue(forKey: fingerprint) }
    }

    /// Selects up to `DConnIdentityConstants.tagSlotCount` (8) mutual-trust peers for an
    /// announce cycle, deterministically rotating through the sorted roster when > 8 exist so
    /// all mutual peers eventually observe a tag.
    public func mutualPeersForAnnouncement(
        cycleIndex: UInt64,
        maxSlots: Int = DConnIdentityConstants.tagSlotCount
    ) -> [TrustedPeerCredential] {
        guard maxSlots > 0 else { return [] }
        let mutual = state.withLock { state in
            state.credentialsByFingerprint.values
                .filter { $0.isMutualTrust }
                .sorted { $0.fingerprint.hexString < $1.fingerprint.hexString }
        }
        guard mutual.count > maxSlots else { return mutual }
        let offset = Int((cycleIndex * UInt64(maxSlots)) % UInt64(mutual.count))
        var selected: [TrustedPeerCredential] = []
        selected.reserveCapacity(maxSlots)
        for i in 0..<maxSlots {
            selected.append(mutual[(offset + i) % mutual.count])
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
        let selectedPeers = mutualPeersForAnnouncement(cycleIndex: cycleIndex)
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
                    lastObservedWirePresenceID: announcedWirePresenceID,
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
                lastObservedWirePresenceID: wirePresenceID,
                lastAuthenticatedEpoch: max(existing.lastAuthenticatedEpoch ?? 0, epoch)
            )
        }
    }

    public func purgeAll() {
        state.withLock { $0.credentialsByFingerprint.removeAll() }
    }
}
