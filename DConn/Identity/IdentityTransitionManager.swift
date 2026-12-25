//
// IdentityTransitionManager.swift
// DConnIdentity
//
// Manages authenticated cross-epoch peer continuity without disclosing permanent
// identities in plaintext announcements or relying on any centralized mapping server.
// Verifies Ed25519 identity-transition proofs bound to authenticated Noise session
// material, enforces per-peer monotonic epoch anti-replay, and maintains uninterrupted
// routing aliases across epoch transitions.
//

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation
import Synchronization

/// Signed cross-epoch proof transmitted strictly inside an encrypted Noise session.
public struct IdentityTransitionProof: Codable, Equatable, Sendable {
    public static let wireVersion: UInt8 = 1

    public let epoch: UInt64
    public let wirePresenceID: NetworkPresenceID
    public let applicationPseudonym: ApplicationPseudonym
    public let noiseStaticPublicKey: Data
    public let signingPublicKey: Data
    public let bindingContext: Data
    public let signature: Data

    public init(
        epoch: UInt64,
        wirePresenceID: NetworkPresenceID,
        applicationPseudonym: ApplicationPseudonym,
        noiseStaticPublicKey: Data,
        signingPublicKey: Data,
        bindingContext: Data,
        signature: Data
    ) {
        self.epoch = epoch
        self.wirePresenceID = wirePresenceID
        self.applicationPseudonym = applicationPseudonym
        self.noiseStaticPublicKey = Data(noiseStaticPublicKey)
        self.signingPublicKey = Data(signingPublicKey)
        self.bindingContext = Data(bindingContext)
        self.signature = Data(signature)
    }

    /// Encodes the proof into a compact deterministic binary representation.
    /// Layout: `[version=1 (1B)] [E8 (8B)] [wireID (8B)] [ID(i,e) (16B)] [noisePub (32B)] [signPub (32B)] [bindingCtx (32B)] [sig (64B)]` = 193 bytes.
    public func encode() -> Data? {
        guard noiseStaticPublicKey.count == DConnIdentityConstants.publicKeyByteCount,
              signingPublicKey.count == DConnIdentityConstants.publicKeyByteCount,
              bindingContext.count == DConnIdentityConstants.bindingContextByteCount,
              signature.count == DConnIdentityConstants.signatureByteCount else {
            return nil
        }
        var out = Data()
        out.reserveCapacity(193)
        out.append(Self.wireVersion)
        out.append(EpochManager.encodeEpochBigEndian(epoch))
        out.append(wirePresenceID.rawData)
        out.append(applicationPseudonym.rawData)
        out.append(noiseStaticPublicKey)
        out.append(signingPublicKey)
        out.append(bindingContext)
        out.append(signature)
        return out
    }

    public static func decode(from data: Data) -> IdentityTransitionProof? {
        guard data.count == 193 else { return nil }
        let start = data.startIndex
        guard data[start] == Self.wireVersion else { return nil }

        func slice(_ offset: Int, _ length: Int) -> Data {
            let lo = data.index(start, offsetBy: offset)
            let hi = data.index(lo, offsetBy: length)
            return Data(data[lo..<hi])
        }

        guard let epoch = EpochManager.decodeEpochBigEndian(slice(1, 8)),
              let wireID = NetworkPresenceID(rawData: slice(9, 8)),
              let appID = ApplicationPseudonym(rawData: slice(17, 16)) else {
            return nil
        }

        return IdentityTransitionProof(
            epoch: epoch,
            wirePresenceID: wireID,
            applicationPseudonym: appID,
            noiseStaticPublicKey: slice(33, 32),
            signingPublicKey: slice(65, 32),
            bindingContext: slice(97, 32),
            signature: slice(129, 64)
        )
    }
}

/// Rejection reasons enforced during `IdentityTransitionProof` verification.
public enum IdentityTransitionError: Error, Equatable, Sendable {
    case malformedProof
    case staticKeyMismatch
    case bindingContextMismatch
    case presenceIDDerivationMismatch
    case presenceIDCollision
    case epochOutOfWindow(received: UInt64, minAccepted: UInt64, maxAccepted: UInt64)
    case invalidSignature
    case signingKeyMismatch
    case replayedOrStaleEpoch(received: UInt64, lastAccepted: UInt64)
    case conflictingSameEpochIdentity
    case replayedProof
}

/// Continuity record retained locally for an authenticated peer across epoch transitions.
public struct PeerContinuityRecord: Equatable, Sendable {
    public let fingerprint: IdentityFingerprint
    public let noiseStaticPublicKey: Data
    public let pinnedSigningPublicKey: Data
    public let lastVerifiedEpoch: UInt64
    public let activeApplicationPseudonym: ApplicationPseudonym
    public let activeWirePresenceID: NetworkPresenceID
    public let previousWirePresenceID: NetworkPresenceID?
    public let previousGraceValidUntil: Date?
    public let transitionCount: UInt64
}

/// Result of applying a verified transition proof to local continuity state.
public struct IdentityTransitionResult: Equatable, Sendable {
    public let record: PeerContinuityRecord
    public let previousWirePresenceID: NetworkPresenceID?
    public let isEpochRotation: Bool
    public let isFirstAuthenticatedBinding: Bool
}

/// Verifies Noise-session-bound identity-transition proofs, blocks replay and key-substitution
/// attacks, and resolves active/retiring wire presence IDs back to stable peer fingerprints.
public final class IdentityTransitionManager: Sendable {
    private struct RetiringAlias: Sendable {
        let fingerprint: IdentityFingerprint
        let validUntil: Date
    }

    private struct State: Sendable {
        var configuration: EpochConfiguration
        var recordsByFingerprint: [IdentityFingerprint: PeerContinuityRecord] = [:]
        var pinnedSigningKeysByFingerprint: [IdentityFingerprint: Data] = [:]
        var activeFingerprintByPresenceID: [NetworkPresenceID: IdentityFingerprint] = [:]
        var retiringAliasesByPresenceID: [NetworkPresenceID: RetiringAlias] = [:]
        var seenProofDigestsByFingerprint: [IdentityFingerprint: Set<Data>] = [:]
        var seenProofOrderByFingerprint: [IdentityFingerprint: [Data]] = [:]
    }

    private static let maxSeenProofsPerPeer = 32
    private let state: Mutex<State>

    public init(configuration: EpochConfiguration = .balanced) {
        self.state = Mutex(State(configuration: configuration))
    }

    public func updateConfiguration(_ configuration: EpochConfiguration) {
        state.withLock { $0.configuration = configuration }
    }

    /// Pre-populates a pinned Ed25519 signing key for an already-verified peer fingerprint
    /// (loaded from encrypted local identity storage on launch).
    /// Refuses to silently overwrite a differing pre-existing pin.
    public func pinSigningKey(_ signingPublicKey: Data, forFingerprint fingerprint: IdentityFingerprint) throws {
        _ = try IdentityDerivationService.validateEd25519PublicKey(signingPublicKey)
        let normalized = Data(signingPublicKey)
        try state.withLock { state in
            if let existing = state.pinnedSigningKeysByFingerprint[fingerprint],
               !IdentityDerivationService.constantTimeEquals(existing, normalized) {
                throw IdentityTransitionError.signingKeyMismatch
            }
            state.pinnedSigningKeysByFingerprint[fingerprint] = normalized
        }
    }

    /// Removes a peer's continuity state, pinned key, active/retiring aliases, and replay window.
    public func removePeer(forFingerprint fingerprint: IdentityFingerprint) {
        state.withLock { state in
            if let record = state.recordsByFingerprint.removeValue(forKey: fingerprint) {
                if state.activeFingerprintByPresenceID[record.activeWirePresenceID] == fingerprint {
                    state.activeFingerprintByPresenceID.removeValue(forKey: record.activeWirePresenceID)
                }
                if let prev = record.previousWirePresenceID,
                   state.retiringAliasesByPresenceID[prev]?.fingerprint == fingerprint {
                    state.retiringAliasesByPresenceID.removeValue(forKey: prev)
                }
            }
            state.retiringAliasesByPresenceID = state.retiringAliasesByPresenceID.filter {
                $0.value.fingerprint != fingerprint
            }
            state.pinnedSigningKeysByFingerprint.removeValue(forKey: fingerprint)
            state.seenProofDigestsByFingerprint.removeValue(forKey: fingerprint)
            state.seenProofOrderByFingerprint.removeValue(forKey: fingerprint)
        }
    }

    /// Verifies `proof` against an established Noise session's authenticated remote static key
    /// and binding context (`handshakeHash` or challenge digest), rejecting forged or replayed
    /// proofs and updating the peer's continuity mapping atomically.
    public func verifyAndApplyTransitionProof(
        _ proof: IdentityTransitionProof,
        expectedSessionNoisePublicKey: Data,
        expectedBindingContext: Data,
        at date: Date = Date()
    ) throws -> IdentityTransitionResult {
        guard proof.noiseStaticPublicKey.count == DConnIdentityConstants.publicKeyByteCount,
              proof.signingPublicKey.count == DConnIdentityConstants.publicKeyByteCount,
              proof.bindingContext.count == DConnIdentityConstants.bindingContextByteCount,
              proof.signature.count == DConnIdentityConstants.signatureByteCount else {
            throw IdentityTransitionError.malformedProof
        }

        // 1. Validate remote static key matches the Noise session's authenticated key.
        guard IdentityDerivationService.constantTimeEquals(
            proof.noiseStaticPublicKey,
            expectedSessionNoisePublicKey
        ) else {
            throw IdentityTransitionError.staticKeyMismatch
        }

        // 2. Validate binding context matches this session (prevents cross-session replay).
        guard IdentityDerivationService.constantTimeEquals(
            proof.bindingContext,
            expectedBindingContext
        ) else {
            throw IdentityTransitionError.bindingContextMismatch
        }

        // 3. Validate wireID structurally derives from ID(i, e).
        let expectedWireID = IdentityDerivationService.deriveNetworkPresenceID(from: proof.applicationPseudonym)
        guard expectedWireID == proof.wirePresenceID else {
            throw IdentityTransitionError.presenceIDDerivationMismatch
        }

        // 4. Validate cryptographic keys and compute fingerprint.
        let fingerprint: IdentityFingerprint
        let signingKey: Curve25519.Signing.PublicKey
        do {
            fingerprint = try IdentityDerivationService.deriveFingerprint(
                noiseStaticPublicKey: proof.noiseStaticPublicKey
            )
            signingKey = try IdentityDerivationService.validateEd25519PublicKey(proof.signingPublicKey)
        } catch {
            throw IdentityTransitionError.malformedProof
        }

        // 5. Verify Ed25519 signature over canonical 124-byte fixed-width preimage.
        let preimage: Data
        do {
            preimage = try IdentityDerivationService.canonicalTransitionBindingMessage(
                epoch: proof.epoch,
                wirePresenceID: proof.wirePresenceID,
                applicationPseudonym: proof.applicationPseudonym,
                noiseStaticPublicKey: proof.noiseStaticPublicKey,
                bindingContext: proof.bindingContext
            )
        } catch {
            throw IdentityTransitionError.malformedProof
        }
        guard signingKey.isValidSignature(proof.signature, for: preimage) else {
            throw IdentityTransitionError.invalidSignature
        }

        let proofDigest = Data(SHA256.hash(data: preimage + proof.signature))

        return try state.withLock { state in
            // 6. Validate epoch lies within tolerated clock-skew window.
            let allowedRange = EpochManager.candidateEpochRange(around: date, configuration: state.configuration)
            guard allowedRange.contains(proof.epoch) else {
                throw IdentityTransitionError.epochOutOfWindow(
                    received: proof.epoch,
                    minAccepted: allowedRange.lowerBound,
                    maxAccepted: allowedRange.upperBound
                )
            }

            // 7. Enforce TOFU/authenticated signing key pin.
            if let pinned = state.pinnedSigningKeysByFingerprint[fingerprint],
               !IdentityDerivationService.constantTimeEquals(pinned, proof.signingPublicKey) {
                throw IdentityTransitionError.signingKeyMismatch
            }

            // 8. Reject exact proof replay.
            if let seen = state.seenProofDigestsByFingerprint[fingerprint], seen.contains(proofDigest) {
                throw IdentityTransitionError.replayedProof
            }

            // 9. Enforce per-peer monotonic epoch progression.
            let existing = state.recordsByFingerprint[fingerprint]
            if let existing {
                if proof.epoch < existing.lastVerifiedEpoch {
                    throw IdentityTransitionError.replayedOrStaleEpoch(
                        received: proof.epoch,
                        lastAccepted: existing.lastVerifiedEpoch
                    )
                }
                if proof.epoch == existing.lastVerifiedEpoch,
                   (proof.wirePresenceID != existing.activeWirePresenceID
                        || proof.applicationPseudonym != existing.activeApplicationPseudonym) {
                    throw IdentityTransitionError.conflictingSameEpochIdentity
                }
            }

            // 10. Reject active routing collision with a different authenticated peer.
            if let currentOwner = state.activeFingerprintByPresenceID[proof.wirePresenceID],
               currentOwner != fingerprint {
                throw IdentityTransitionError.presenceIDCollision
            }

            // 11. Commit pin, replay digest, and active/retiring presence routing aliases.
            state.pinnedSigningKeysByFingerprint[fingerprint] = proof.signingPublicKey
            Self.recordSeenProofDigest(proofDigest, for: fingerprint, state: &state)

            let previousWireID = existing?.activeWirePresenceID
            let isRotation = previousWireID != nil && previousWireID != proof.wirePresenceID
            let isAdjacentTransition = existing.map { proof.epoch == $0.lastVerifiedEpoch &+ 1 } ?? false
            let graceEnd: Date?
            if isRotation, isAdjacentTransition, state.configuration.graceWindowSeconds > 0 {
                graceEnd = date.addingTimeInterval(state.configuration.graceWindowSeconds)
            } else {
                graceEnd = nil
            }

            if isRotation, let prevID = previousWireID {
                // Evict any earlier retiring alias for this peer so at most one retiring ID exists.
                if let priorRetiring = existing?.previousWirePresenceID,
                   state.retiringAliasesByPresenceID[priorRetiring]?.fingerprint == fingerprint {
                    state.retiringAliasesByPresenceID.removeValue(forKey: priorRetiring)
                }
                state.activeFingerprintByPresenceID.removeValue(forKey: prevID)
                if let graceEnd {
                    state.retiringAliasesByPresenceID[prevID] = RetiringAlias(
                        fingerprint: fingerprint,
                        validUntil: graceEnd
                    )
                }
            }

            // Clear any retiring alias matching the newly active wireID and bind it as active.
            if state.retiringAliasesByPresenceID[proof.wirePresenceID]?.fingerprint == fingerprint {
                state.retiringAliasesByPresenceID.removeValue(forKey: proof.wirePresenceID)
            }
            state.activeFingerprintByPresenceID[proof.wirePresenceID] = fingerprint

            let updatedRecord = PeerContinuityRecord(
                fingerprint: fingerprint,
                noiseStaticPublicKey: proof.noiseStaticPublicKey,
                pinnedSigningPublicKey: proof.signingPublicKey,
                lastVerifiedEpoch: proof.epoch,
                activeApplicationPseudonym: proof.applicationPseudonym,
                activeWirePresenceID: proof.wirePresenceID,
                previousWirePresenceID: isRotation ? (graceEnd != nil ? previousWireID : nil) : existing?.previousWirePresenceID,
                previousGraceValidUntil: isRotation ? graceEnd : existing?.previousGraceValidUntil,
                transitionCount: (existing?.transitionCount ?? 0) + (isRotation ? 1 : 0)
            )
            state.recordsByFingerprint[fingerprint] = updatedRecord

            return IdentityTransitionResult(
                record: updatedRecord,
                previousWirePresenceID: previousWireID,
                isEpochRotation: isRotation,
                isFirstAuthenticatedBinding: existing == nil
            )
        }
    }

    /// Resolves an active or grace-window wire presence ID to the peer's permanent fingerprint.
    public func resolveFingerprint(
        forPresenceID presenceID: NetworkPresenceID,
        at date: Date = Date()
    ) -> IdentityFingerprint? {
        state.withLock { state in
            if let active = state.activeFingerprintByPresenceID[presenceID] {
                return active
            }
            if let retiring = state.retiringAliasesByPresenceID[presenceID] {
                if date < retiring.validUntil {
                    return retiring.fingerprint
                }
                state.retiringAliasesByPresenceID.removeValue(forKey: presenceID)
            }
            return nil
        }
    }

    public func continuityRecord(forFingerprint fingerprint: IdentityFingerprint) -> PeerContinuityRecord? {
        state.withLock { $0.recordsByFingerprint[fingerprint] }
    }

    public func purgeExpiredAliases(at date: Date = Date()) {
        state.withLock { state in
            state.retiringAliasesByPresenceID = state.retiringAliasesByPresenceID.filter { date < $0.value.validUntil }
        }
    }

    public func purgeAll() {
        state.withLock { state in
            state.recordsByFingerprint.removeAll()
            state.pinnedSigningKeysByFingerprint.removeAll()
            state.activeFingerprintByPresenceID.removeAll()
            state.retiringAliasesByPresenceID.removeAll()
            state.seenProofDigestsByFingerprint.removeAll()
            state.seenProofOrderByFingerprint.removeAll()
        }
    }

    private static func recordSeenProofDigest(
        _ digest: Data,
        for fingerprint: IdentityFingerprint,
        state: inout State
    ) {
        var set = state.seenProofDigestsByFingerprint[fingerprint] ?? []
        var order = state.seenProofOrderByFingerprint[fingerprint] ?? []
        if set.insert(digest).inserted {
            order.append(digest)
            if order.count > maxSeenProofsPerPeer {
                let evicted = order.removeFirst()
                set.remove(evicted)
            }
        }
        state.seenProofDigestsByFingerprint[fingerprint] = set
        state.seenProofOrderByFingerprint[fingerprint] = order
    }
}
