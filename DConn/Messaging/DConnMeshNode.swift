//
// DConnMeshNode.swift
// DConnMessaging
//
// Transport-agnostic core mesh engine wiring DConn's 5-layer identity lifecycle,
// Noise XX sessions (retaining 32-byte `handshakeHash` binding contexts), Ed25519
// identity-transition proofs, restricted announcements, metadata padding/TTL privacy,
// MTU fragmentation/reassembly, duplicate suppression, and multi-hop relay policy.
//
// Zero CoreBluetooth, SwiftUI, or Keychain dependencies; ready for unit tests,
// headless CLI simulation, and future Phase 1-4 `DConnApple` transport attachment.
//

import DConnIdentity
import DConnNetworking
import DConnPrivacy
import DConnSecurity
import Foundation
import Synchronization

public enum DConnMeshNodeError: Error, Equatable, Sendable {
    case encodingFailed
    case peerSessionNotEstablished
    case unknownPeerWirePresenceID
    case peerNotAuthenticated
    case invalidPublicMessagePayload
    case handshakeProtocolError(DConnNoiseError)
    case transitionError(IdentityTransitionError)
}

/// Public snapshot of a connected/known peer session without exposing private keys.
public struct DConnPeerSessionSummary: Equatable, Sendable {
    public let fingerprint: IdentityFingerprint
    public let activeWireID: NetworkPresenceID
    public let lastVerifiedEpoch: UInt64
    public let trustTier: PeerTrustTier
    public let isSessionEstablished: Bool
    public let handshakeHashHex: String?
}

/// Outcome of processing a single received wire frame on a mesh node.
public enum DConnMeshIngressResult: Equatable, Sendable {
    case droppedDuplicateOrSelfOrInvalid
    case announcementProcessed(RestrictedAnnouncementEvaluation)
    case fragmentBuffered(index: Int, total: Int, relayFrames: [Data])
    case publicMessageReceived(DConnPublicMessage, relayFrames: [Data])
    case noiseHandshakeProgressed(outboundFrames: [Data], establishedPeer: IdentityFingerprint?)
    case transitionProofAccepted(IdentityTransitionResult, outboundFrames: [Data])
    case peerOutOfBandVerified(fingerprint: IdentityFingerprint)
    case privateMessageReceived(DConnPrivateMessage, outboundReceiptFrames: [Data])
    case deliveryReceiptReceived(messageID: String, receiptType: DConnNoisePayloadType, peerFingerprint: IdentityFingerprint)
    case verificationChallengeProcessed(peerFingerprint: IdentityFingerprint, outboundResponseFrames: [Data])
    case relayedBlindly(packetType: DConnMessageType, fromSender: NetworkPresenceID, remainingTTL: UInt8, forwardedFrames: [Data])
}

/// Offline-first DConn mesh node coordinator capable of multi-hop Mode A & Mode B messaging.
public final class DConnMeshNode: Sendable {
    public static let singleFrameMaxBytes = 512

    private struct SessionStorage: @unchecked Sendable {
        var nextFragmentStreamID: UInt64 = 1
        var nextMessageSequence: UInt64 = 1
        var announceCycleIndex: UInt64 = 0
        var pendingHandshakesByWireID: [NetworkPresenceID: DConnNoiseSession] = [:]
        var establishedSessionsByFingerprint: [IdentityFingerprint: DConnNoiseSession] = [:]
        var unverifiedSessionFingerprintByWireID: [NetworkPresenceID: IdentityFingerprint] = [:]
        var pendingVerificationChallengesByFingerprint: [IdentityFingerprint: Data] = [:]
        var sentProofForSessionEpoch: [IdentityFingerprint: UInt64] = [:]
        var publicMessages: [DConnPublicMessage] = []
        var privateMessages: [DConnPrivateMessage] = []
        var blindlyRelayedCount: UInt64 = 0
    }

    public let label: String
    public let identityManager: DynamicIdentityManager
    public let transitionManager: IdentityTransitionManager
    public let peerAuthentication: PeerAuthenticationManager
    public let announcementPolicy: RestrictedAnnouncementPolicy
    public let metadataPrivacy: MetadataPrivacyManager
    public let deduplicator: DConnMessageDeduplicator
    public let fragmentAssembler: DConnFragmentAssembler

    private let now: @Sendable () -> Date
    private let sessions: Mutex<SessionStorage>

    public init(
        label: String,
        secretStore: any IdentitySecretStoring,
        epochConfiguration: EpochConfiguration = .balanced,
        privacyPolicy: PrivacyPolicySnapshot = .dconnDefault,
        deduplicatorMaxEntries: Int = 4_096,
        deduplicatorTTLSeconds: TimeInterval = 300,
        now: @escaping @Sendable () -> Date = Date.init
    ) throws {
        self.label = label
        self.now = now
        let epochManager = EpochManager(configuration: epochConfiguration)
        self.identityManager = try DynamicIdentityManager(
            secretStore: secretStore,
            epochManager: epochManager,
            defaultConfiguration: epochConfiguration,
            now: now
        )
        self.transitionManager = IdentityTransitionManager(configuration: epochConfiguration)
        self.peerAuthentication = PeerAuthenticationManager(epochConfiguration: epochConfiguration)
        self.announcementPolicy = RestrictedAnnouncementPolicy(mode: privacyPolicy.announcementMode)
        self.metadataPrivacy = MetadataPrivacyManager(policy: privacyPolicy)
        self.deduplicator = DConnMessageDeduplicator(
            maxEntries: deduplicatorMaxEntries,
            ttlSeconds: deduplicatorTTLSeconds,
            now: now
        )
        self.fragmentAssembler = DConnFragmentAssembler(now: now)
        self.sessions = Mutex(SessionStorage())
    }

    // MARK: - Local Identity Inspection

    public func longTermPublicIdentity() -> LongTermPublicIdentity {
        identityManager.longTermPublicIdentity
    }

    public func activeIdentity(at date: Date? = nil) throws -> DynamicEpochIdentity {
        try identityManager.currentIdentity(at: date ?? now())
    }

    public func knownPeerSummaries() -> [DConnPeerSessionSummary] {
        let established = sessions.withLock { s in
            s.establishedSessionsByFingerprint.mapValues { (isEst: $0.isEstablished, hash: $0.handshakeHash?.dconnHexString()) }
        }
        return peerAuthentication.allPeers().compactMap { cred in
            guard let record = transitionManager.continuityRecord(forFingerprint: cred.fingerprint) else {
                return nil
            }
            let sessionInfo = established[cred.fingerprint]
            return DConnPeerSessionSummary(
                fingerprint: cred.fingerprint,
                activeWireID: record.activeWirePresenceID,
                lastVerifiedEpoch: record.lastVerifiedEpoch,
                trustTier: cred.trustTier,
                isSessionEstablished: sessionInfo?.isEst ?? false,
                handshakeHashHex: sessionInfo?.hash
            )
        }
    }

    public func recordedPublicMessages() -> [DConnPublicMessage] {
        sessions.withLock { $0.publicMessages }
    }

    public func recordedPrivateMessages() -> [DConnPrivateMessage] {
        sessions.withLock { $0.privateMessages }
    }

    public var blindlyRelayedPacketCount: UInt64 {
        sessions.withLock { $0.blindlyRelayedCount }
    }

    // MARK: - Outbound Mode A / Restricted Discovery / Mode B Noise XX

    /// Emits an identity-free restricted announcement (`announceV2` v3) containing only
    /// `epoch`, a fixed 64-byte shuffled `tagBlock`, and capabilities under `wireID(i, e)`.
    public func buildRestrictedAnnouncementFrame(at date: Date? = nil) throws -> Data {
        let evaluationDate = date ?? now()
        let active = try identityManager.currentIdentity(at: evaluationDate)
        let cycle = sessions.withLock { s -> UInt64 in
            let current = s.announceCycleIndex
            s.announceCycleIndex &+= 1
            return current
        }

        let restricted = try announcementPolicy.buildRestrictedAnnouncement(
            for: active,
            localNoiseStaticPublicKey: identityManager.longTermPublicIdentity.noiseStaticPublicKey,
            peerAuthentication: peerAuthentication,
            cycleIndex: cycle
        )
        guard let payload = restricted.encode() else {
            throw DConnMeshNodeError.encodingFailed
        }
        let packet = DConnPacket(
            version: .dconnPrivacyV3,
            type: .announceV2,
            ttl: 0,
            timestampMs: Self.milliseconds(from: evaluationDate),
            senderID: active.networkPresenceID,
            payload: payload
        )
        return try encodeSingleFrame(packet)
    }

    /// Publishes a Mode A Public Mesh broadcast message using metadata-minimizing origin TTL.
    public func publishPublicMessage(
        _ content: String,
        at date: Date? = nil
    ) throws -> (message: DConnPublicMessage, wireFrames: [Data]) {
        let evaluationDate = date ?? now()
        let active = try identityManager.currentIdentity(at: evaluationDate)
        let timestampMs = Self.milliseconds(from: evaluationDate)
        let originTTL = metadataPrivacy.selectOriginTTL()

        let message = DConnPublicMessage(
            senderPresenceID: active.networkPresenceID,
            content: content,
            timestampMs: timestampMs,
            ttlAtReceipt: originTTL
        )
        sessions.withLock { $0.publicMessages.append(message) }

        let packet = DConnPacket(
            version: .dconnPrivacyV3,
            type: .message,
            ttl: originTTL,
            timestampMs: timestampMs,
            senderID: active.networkPresenceID,
            payload: Data(content.utf8)
        )
        _ = deduplicator.recordIfNew(Self.packetDeduplicationKey(for: packet))
        let frames = try encodeAndMaybeFragment(packet, timestampMs: timestampMs)
        return (message, frames)
    }

    /// Starts a `Noise_XX_25519_ChaChaPoly_SHA256` handshake targeting a discovered transient `wireID`.
    public func initiatePrivateSession(
        to targetWireID: NetworkPresenceID,
        at date: Date? = nil
    ) throws -> [Data] {
        let evaluationDate = date ?? now()
        let active = try identityManager.currentIdentity(at: evaluationDate)
        let timestampMs = Self.milliseconds(from: evaluationDate)

        let session = DConnNoiseSession(
            role: .initiator,
            staticKeyProvider: identityManager,
            now: now
        )
        let flight1: Data
        do {
            flight1 = try session.startHandshake()
        } catch let noiseErr as DConnNoiseError {
            throw DConnMeshNodeError.handshakeProtocolError(noiseErr)
        }

        sessions.withLock { $0.pendingHandshakesByWireID[targetWireID] = session }

        let packet = DConnPacket(
            version: .dconnPrivacyV3,
            type: .noiseHandshake,
            ttl: metadataPrivacy.selectOriginTTL(),
            timestampMs: timestampMs,
            senderID: active.networkPresenceID,
            recipientID: targetWireID,
            payload: flight1
        )
        _ = deduplicator.recordIfNew(Self.packetDeduplicationKey(for: packet))
        return try encodeAndMaybeFragment(packet, timestampMs: timestampMs)
    }

    /// Encrypts and frames a Mode B Private P2P message exclusively for `recipientFingerprint`,
    /// preserving continuity across local or remote epoch rotations.
    public func sendPrivateMessage(
        _ content: String,
        to recipientFingerprint: IdentityFingerprint,
        at date: Date? = nil
    ) throws -> (message: DConnPrivateMessage, wireFrames: [Data]) {
        let evaluationDate = date ?? now()
        let active = try identityManager.currentIdentity(at: evaluationDate)

        guard let session = sessions.withLock({ $0.establishedSessionsByFingerprint[recipientFingerprint] }),
              session.isEstablished else {
            throw DConnMeshNodeError.peerSessionNotEstablished
        }
        guard let record = transitionManager.continuityRecord(forFingerprint: recipientFingerprint) else {
            throw DConnMeshNodeError.peerNotAuthenticated
        }

        let seq = sessions.withLock { s -> UInt64 in
            let current = s.nextMessageSequence
            s.nextMessageSequence &+= 1
            return current
        }
        let msgID = "pm-\(active.epoch)-\(seq)-\(IdentityDerivationService.secureRandomBytes(4).dconnHexString())"
        let model = DConnPrivateMessage(
            id: msgID,
            senderFingerprint: identityManager.longTermPublicIdentity.fingerprint,
            recipientFingerprint: recipientFingerprint,
            content: content,
            sentAt: evaluationDate,
            deliveryState: .pending
        )
        guard let payload = model.toNoisePayload() else {
            throw DConnMeshNodeError.encodingFailed
        }

        let frames = try sendEncryptedPayloadWithProofIfNeeded(
            .privateMessage(payload),
            to: recipientFingerprint,
            active: active,
            session: session,
            record: record,
            evaluationDate: evaluationDate
        )
        sessions.withLock { $0.privateMessages.append(model) }
        return (model, frames)
    }

    /// Sends an encrypted read receipt for `messageID` to an authenticated peer.
    public func sendReadReceipt(
        forMessageID messageID: String,
        to recipientFingerprint: IdentityFingerprint,
        at date: Date? = nil
    ) throws -> [Data] {
        let evaluationDate = date ?? now()
        let active = try identityManager.currentIdentity(at: evaluationDate)
        guard let session = sessions.withLock({ $0.establishedSessionsByFingerprint[recipientFingerprint] }),
              session.isEstablished else {
            throw DConnMeshNodeError.peerSessionNotEstablished
        }
        guard let record = transitionManager.continuityRecord(forFingerprint: recipientFingerprint) else {
            throw DConnMeshNodeError.peerNotAuthenticated
        }
        let frames = try sendEncryptedPayloadWithProofIfNeeded(
            .readReceipt(messageID: messageID),
            to: recipientFingerprint,
            active: active,
            session: session,
            record: record,
            evaluationDate: evaluationDate
        )
        updatePrivateMessageState(id: messageID, to: .read(at: evaluationDate))
        return frames
    }

    /// Initiates out-of-band identity key verification (`.verifyChallenge` -> `.outOfBandVerified`)
    /// inside an already-established authenticated Noise session.
    public func initiateOutOfBandVerification(
        with recipientFingerprint: IdentityFingerprint,
        at date: Date? = nil
    ) throws -> [Data] {
        let evaluationDate = date ?? now()
        let active = try identityManager.currentIdentity(at: evaluationDate)
        guard let session = sessions.withLock({ $0.establishedSessionsByFingerprint[recipientFingerprint] }),
              session.isEstablished else {
            throw DConnMeshNodeError.peerSessionNotEstablished
        }
        guard let record = transitionManager.continuityRecord(forFingerprint: recipientFingerprint) else {
            throw DConnMeshNodeError.peerNotAuthenticated
        }

        let nonce = IdentityDerivationService.secureRandomBytes(32)
        guard let challenge = DConnVerifyChallengePayload(
            noiseStaticPublicKeyHex: identityManager.longTermPublicIdentity.noiseStaticPublicKey.dconnHexString(),
            nonce: nonce
        ) else {
            throw DConnMeshNodeError.encodingFailed
        }
        sessions.withLock { $0.pendingVerificationChallengesByFingerprint[recipientFingerprint] = nonce }
        return try sendEncryptedPayloadWithProofIfNeeded(
            .verifyChallenge(challenge),
            to: recipientFingerprint,
            active: active,
            session: session,
            record: record,
            evaluationDate: evaluationDate
        )
    }

    private func sendEncryptedPayloadWithProofIfNeeded(
        _ payload: DConnNoisePayload,
        to recipientFingerprint: IdentityFingerprint,
        active: DynamicEpochIdentity,
        session: DConnNoiseSession,
        record: PeerContinuityRecord,
        evaluationDate: Date
    ) throws -> [Data] {
        let timestampMs = Self.milliseconds(from: evaluationDate)
        var frames: [Data] = []
        let lastProofEpoch = sessions.withLock { $0.sentProofForSessionEpoch[recipientFingerprint] }
        if lastProofEpoch != active.epoch, let bindingContext = session.handshakeHash {
            let proof = try identityManager.signTransitionProof(
                bindingContext: bindingContext,
                at: evaluationDate
            )
            let proofFrames = try encryptNoisePayloadFrames(
                .identityTransitionProof(proof),
                over: session,
                senderWireID: active.networkPresenceID,
                recipientWireID: record.activeWirePresenceID,
                timestampMs: timestampMs
            )
            frames.append(contentsOf: proofFrames)
            sessions.withLock { $0.sentProofForSessionEpoch[recipientFingerprint] = active.epoch }
        }

        let payloadFrames = try encryptNoisePayloadFrames(
            payload,
            over: session,
            senderWireID: active.networkPresenceID,
            recipientWireID: record.activeWirePresenceID,
            timestampMs: timestampMs
        )
        frames.append(contentsOf: payloadFrames)
        return frames
    }

    /// Rotates local epoch identity if needed and prepares an identity-free restricted announce
    /// plus Noise-bound `IdentityTransitionProof` updates for all active established peers.
    public func emitEpochUpdatesForActiveSessions(at date: Date? = nil) throws -> (
        identity: DynamicEpochIdentity,
        announceFrame: Data,
        transitionProofFrames: [Data]
    ) {
        let evaluationDate = date ?? now()
        let active = try identityManager.currentIdentity(at: evaluationDate)
        let timestampMs = Self.milliseconds(from: evaluationDate)
        let announceFrame = try buildRestrictedAnnouncementFrame(at: evaluationDate)

        let peerSessions = sessions.withLock { Array($0.establishedSessionsByFingerprint) }
        var proofFrames: [Data] = []

        for (fingerprint, session) in peerSessions {
            guard session.isEstablished,
                  let bindingContext = session.handshakeHash,
                  let record = transitionManager.continuityRecord(forFingerprint: fingerprint) else {
                continue
            }
            let proof = try identityManager.signTransitionProof(
                bindingContext: bindingContext,
                at: evaluationDate
            )
            let encoded = try encryptNoisePayloadFrames(
                .identityTransitionProof(proof),
                over: session,
                senderWireID: active.networkPresenceID,
                recipientWireID: record.activeWirePresenceID,
                timestampMs: timestampMs
            )
            proofFrames.append(contentsOf: encoded)
            sessions.withLock { $0.sentProofForSessionEpoch[fingerprint] = active.epoch }
        }

        return (active, announceFrame, proofFrames)
    }

    // MARK: - Inbound Packet Dispatch & Blind Multi-Hop Relaying

    public func receiveWireFrame(
        _ frameBytes: Data,
        neighborDegree: Int = 2,
        at date: Date? = nil
    ) -> DConnMeshIngressResult {
        let evaluationDate = date ?? now()
        let nowMs = Self.milliseconds(from: evaluationDate)

        let packet: DConnPacket
        do {
            packet = try DConnPacketCodec.decodeAndValidate(
                frameBytes,
                privacyPolicy: metadataPrivacy.policy,
                nowMs: nowMs
            )
        } catch {
            return .droppedDuplicateOrSelfOrInvalid
        }

        guard let acceptedLocalIDs = try? identityManager.acceptedLocalPresenceIDs(at: evaluationDate),
              let activeLocal = try? identityManager.currentIdentity(at: evaluationDate) else {
            return .droppedDuplicateOrSelfOrInvalid
        }

        let senderIsSelf = acceptedLocalIDs.contains(packet.senderID)
        let recipientIsSelf = packet.recipientID.map { acceptedLocalIDs.contains($0) } ?? false
        guard !senderIsSelf else {
            return .droppedDuplicateOrSelfOrInvalid
        }

        guard deduplicator.recordIfNew(Self.packetDeduplicationKey(for: packet)) else {
            return .droppedDuplicateOrSelfOrInvalid
        }

        if packet.type == .announceV2 {
            let evaluation = announcementPolicy.evaluateIncoming(
                isLegacyCleartextAnnounce: false,
                payload: packet.payload,
                announcedWirePresenceID: packet.senderID,
                localNoiseStaticPublicKey: identityManager.longTermPublicIdentity.noiseStaticPublicKey,
                peerAuthentication: peerAuthentication,
                at: evaluationDate
            )
            return .announcementProcessed(evaluation)
        }

        let isNewRelayCandidate = true
        let relayDecision = DConnRelayPolicy.decide(
            packet: packet,
            senderIsSelf: false,
            recipientIsSelf: recipientIsSelf,
            isNewMessage: isNewRelayCandidate,
            neighborDegree: neighborDegree
        )
        let relayFrames = makeRelayedFramesIfNeeded(packet: packet, decision: relayDecision)

        // Directed packets addressed to another peer are forwarded blindly without inspecting
        // or assembling payloads.
        if packet.recipientID != nil && !recipientIsSelf {
            sessions.withLock { $0.blindlyRelayedCount &+= 1 }
            return .relayedBlindly(
                packetType: packet.type,
                fromSender: packet.senderID,
                remainingTTL: relayDecision.nextTTL,
                forwardedFrames: relayFrames
            )
        }

        if packet.type == .fragment {
            return handleFragmentPacket(
                packet,
                relayFrames: relayFrames,
                localIdentity: activeLocal,
                evaluationDate: evaluationDate
            )
        }

        return handleLocalPacket(
            packet,
            relayFrames: relayFrames,
            localIdentity: activeLocal,
            evaluationDate: evaluationDate
        )
    }

    // MARK: - Internal Dispatch Helpers

    private func handleFragmentPacket(
        _ packet: DConnPacket,
        relayFrames: [Data],
        localIdentity: DynamicEpochIdentity,
        evaluationDate: Date
    ) -> DConnMeshIngressResult {
        switch fragmentAssembler.ingest(fragmentPacket: packet) {
        case .stored(let index, let total, _):
            return .fragmentBuffered(index: index, total: total, relayFrames: relayFrames)
        case .reassembled(let innerPacket, _):
            return handleLocalPacket(
                innerPacket,
                relayFrames: relayFrames,
                localIdentity: localIdentity,
                evaluationDate: evaluationDate
            )
        case .rejectedMalformed, .rejectedMismatchedHeader, .rejectedOversized, .rejectedInnerValidation:
            return .droppedDuplicateOrSelfOrInvalid
        }
    }

    private func handleLocalPacket(
        _ packet: DConnPacket,
        relayFrames: [Data],
        localIdentity: DynamicEpochIdentity,
        evaluationDate: Date
    ) -> DConnMeshIngressResult {
        switch packet.type {
        case .message:
            guard let text = String(bytes: packet.payload, encoding: .utf8) else {
                return .droppedDuplicateOrSelfOrInvalid
            }
            let message = DConnPublicMessage(
                senderPresenceID: packet.senderID,
                content: text,
                timestampMs: packet.timestampMs,
                ttlAtReceipt: packet.ttl
            )
            sessions.withLock { $0.publicMessages.append(message) }
            return .publicMessageReceived(message, relayFrames: relayFrames)

        case .noiseHandshake:
            return handleNoiseHandshake(packet, localIdentity: localIdentity, evaluationDate: evaluationDate)

        case .noiseEncrypted:
            return handleNoiseEncrypted(packet, localIdentity: localIdentity, evaluationDate: evaluationDate)

        case .announce, .announceV2, .fragment, .leave, .requestSync:
            return .droppedDuplicateOrSelfOrInvalid
        }
    }

    private func handleNoiseHandshake(
        _ packet: DConnPacket,
        localIdentity: DynamicEpochIdentity,
        evaluationDate: Date
    ) -> DConnMeshIngressResult {
        let session = sessions.withLock { s -> DConnNoiseSession in
            if let existing = s.pendingHandshakesByWireID[packet.senderID] {
                return existing
            }
            let responder = DConnNoiseSession(
                role: .responder,
                staticKeyProvider: identityManager,
                now: now
            )
            s.pendingHandshakesByWireID[packet.senderID] = responder
            return responder
        }

        let responsePayload: Data?
        do {
            responsePayload = try session.processHandshakeMessage(packet.payload)
        } catch {
            sessions.withLock { _ = $0.pendingHandshakesByWireID.removeValue(forKey: packet.senderID) }
            return .droppedDuplicateOrSelfOrInvalid
        }

        var outboundFrames: [Data] = []
        let timestampMs = Self.milliseconds(from: evaluationDate)
        if let responsePayload, !responsePayload.isEmpty {
            let replyPacket = DConnPacket(
                version: .dconnPrivacyV3,
                type: .noiseHandshake,
                ttl: metadataPrivacy.selectOriginTTL(),
                timestampMs: timestampMs,
                senderID: localIdentity.networkPresenceID,
                recipientID: packet.senderID,
                payload: responsePayload
            )
            if let encodedReply = try? encodeAndMaybeFragment(replyPacket, timestampMs: timestampMs) {
                outboundFrames.append(contentsOf: encodedReply)
            }
        }

        guard session.isEstablished,
              let remoteStatic = session.remoteStaticPublicKeyData,
              let handshakeHash = session.handshakeHash,
              let peerFingerprint = try? IdentityDerivationService.deriveFingerprint(noiseStaticPublicKey: remoteStatic) else {
            return .noiseHandshakeProgressed(outboundFrames: outboundFrames, establishedPeer: nil)
        }

        sessions.withLock { s in
            _ = s.pendingHandshakesByWireID.removeValue(forKey: packet.senderID)
            s.establishedSessionsByFingerprint[peerFingerprint] = session
            s.unverifiedSessionFingerprintByWireID[packet.senderID] = peerFingerprint
        }

        if let proof = try? identityManager.signTransitionProof(bindingContext: handshakeHash, at: evaluationDate),
           let proofFrames = try? encryptNoisePayloadFrames(
               .identityTransitionProof(proof),
               over: session,
               senderWireID: localIdentity.networkPresenceID,
               recipientWireID: packet.senderID,
               timestampMs: timestampMs
           ) {
            sessions.withLock { $0.sentProofForSessionEpoch[peerFingerprint] = localIdentity.epoch }
            outboundFrames.append(contentsOf: proofFrames)
        }

        return .noiseHandshakeProgressed(outboundFrames: outboundFrames, establishedPeer: peerFingerprint)
    }

    private func handleNoiseEncrypted(
        _ packet: DConnPacket,
        localIdentity: DynamicEpochIdentity,
        evaluationDate: Date
    ) -> DConnMeshIngressResult {
        let verifiedFingerprint = transitionManager.resolveFingerprint(
            forPresenceID: packet.senderID,
            at: evaluationDate
        )
        let candidateFingerprint = verifiedFingerprint ?? sessions.withLock {
            $0.unverifiedSessionFingerprintByWireID[packet.senderID]
        }

        if let peerFingerprint = candidateFingerprint {
            guard let session = sessions.withLock({ $0.establishedSessionsByFingerprint[peerFingerprint] }),
                  session.isEstablished,
                  let expectedStaticKey = session.remoteStaticPublicKeyData,
                  let bindingContext = session.handshakeHash,
                  let payload = try? session.decryptPayload(packet.payload) else {
                return .droppedDuplicateOrSelfOrInvalid
            }
            return applyDecryptedNoisePayload(
                payload,
                packet: packet,
                peerFingerprint: peerFingerprint,
                verifiedFingerprint: verifiedFingerprint,
                session: session,
                expectedStaticKey: expectedStaticKey,
                bindingContext: bindingContext,
                localIdentity: localIdentity,
                evaluationDate: evaluationDate
            )
        }

        // Unrecognized sender wireID (e.g., peer rotated epoch silently before re-announcing):
        // attempt AEAD decrypt across established Noise sessions strictly for `.identityTransitionProof`
        // whose cryptographically signed `proof.wirePresenceID` matches `packet.senderID`.
        let candidates = sessions.withLock { Array($0.establishedSessionsByFingerprint) }
        for (peerFingerprint, session) in candidates {
            guard session.isEstablished,
                  let expectedStaticKey = session.remoteStaticPublicKeyData,
                  let bindingContext = session.handshakeHash,
                  let payload = try? session.decryptPayload(packet.payload),
                  case .identityTransitionProof(let proof) = payload,
                  proof.wirePresenceID == packet.senderID else {
                continue
            }
            return applyDecryptedNoisePayload(
                payload,
                packet: packet,
                peerFingerprint: peerFingerprint,
                verifiedFingerprint: nil,
                session: session,
                expectedStaticKey: expectedStaticKey,
                bindingContext: bindingContext,
                localIdentity: localIdentity,
                evaluationDate: evaluationDate
            )
        }

        return .droppedDuplicateOrSelfOrInvalid
    }

    private func applyDecryptedNoisePayload(
        _ payload: DConnNoisePayload,
        packet: DConnPacket,
        peerFingerprint: IdentityFingerprint,
        verifiedFingerprint: IdentityFingerprint?,
        session: DConnNoiseSession,
        expectedStaticKey: Data,
        bindingContext: Data,
        localIdentity: DynamicEpochIdentity,
        evaluationDate: Date
    ) -> DConnMeshIngressResult {
        let timestampMs = Self.milliseconds(from: evaluationDate)
        switch payload {
        case .identityTransitionProof(let proof):
            guard proof.wirePresenceID == packet.senderID else {
                return .droppedDuplicateOrSelfOrInvalid
            }
            do {
                let result = try transitionManager.verifyAndApplyTransitionProof(
                    proof,
                    expectedSessionNoisePublicKey: expectedStaticKey,
                    expectedBindingContext: bindingContext,
                    at: evaluationDate
                )
                _ = try? peerAuthentication.registerTrustedPeer(
                    peerNoiseStaticPublicKey: proof.noiseStaticPublicKey,
                    peerSigningPublicKey: proof.signingPublicKey,
                    identityManager: identityManager,
                    isMutualTrust: true,
                    trustTier: .sessionAuthenticated
                )
                peerAuthentication.markSessionAuthenticated(
                    fingerprint: result.record.fingerprint,
                    epoch: result.record.lastVerifiedEpoch,
                    wirePresenceID: result.record.activeWirePresenceID
                )
                sessions.withLock {
                    _ = $0.unverifiedSessionFingerprintByWireID.removeValue(forKey: packet.senderID)
                }
                return .transitionProofAccepted(result, outboundFrames: [])
            } catch {
                return .droppedDuplicateOrSelfOrInvalid
            }

        case .privateMessage(let privatePayload):
            // Never accept Mode B application DMs until `IdentityTransitionManager` has pinned
            // and verified the sender's session-bound proof (Rule 15).
            guard verifiedFingerprint != nil,
                  transitionManager.continuityRecord(forFingerprint: peerFingerprint) != nil else {
                return .droppedDuplicateOrSelfOrInvalid
            }

            let received = DConnPrivateMessage(
                id: privatePayload.messageID,
                senderFingerprint: peerFingerprint,
                recipientFingerprint: identityManager.longTermPublicIdentity.fingerprint,
                content: privatePayload.content,
                sentAt: evaluationDate,
                deliveryState: .delivered(at: evaluationDate)
            )
            sessions.withLock { $0.privateMessages.append(received) }

            let receiptFrames = (try? encryptNoisePayloadFrames(
                .delivered(messageID: privatePayload.messageID),
                over: session,
                senderWireID: localIdentity.networkPresenceID,
                recipientWireID: packet.senderID,
                timestampMs: timestampMs
            )) ?? []
            return .privateMessageReceived(received, outboundReceiptFrames: receiptFrames)

        case .delivered(let messageID):
            updatePrivateMessageState(id: messageID, to: .delivered(at: evaluationDate))
            return .deliveryReceiptReceived(messageID: messageID, receiptType: .delivered, peerFingerprint: peerFingerprint)

        case .readReceipt(let messageID):
            updatePrivateMessageState(id: messageID, to: .read(at: evaluationDate))
            return .deliveryReceiptReceived(messageID: messageID, receiptType: .readReceipt, peerFingerprint: peerFingerprint)

        case .verifyChallenge(let challenge):
            guard verifiedFingerprint != nil,
                  challenge.noiseStaticPublicKeyHex == expectedStaticKey.dconnHexString(),
                  let signedMsg = DConnVerifyResponsePayload.signedMessage(
                      noiseStaticPublicKeyHex: challenge.noiseStaticPublicKeyHex,
                      nonce: challenge.nonce
                  ),
                  let sig = try? identityManager.signVerificationChallengeMessage(signedMsg),
                  let response = DConnVerifyResponsePayload(
                      noiseStaticPublicKeyHex: challenge.noiseStaticPublicKeyHex,
                      nonce: challenge.nonce,
                      signature: sig
                  ),
                  let responseFrames = try? encryptNoisePayloadFrames(
                      .verifyResponse(response),
                      over: session,
                      senderWireID: localIdentity.networkPresenceID,
                      recipientWireID: packet.senderID,
                      timestampMs: timestampMs
                  ) else {
                return .droppedDuplicateOrSelfOrInvalid
            }
            return .verificationChallengeProcessed(
                peerFingerprint: peerFingerprint,
                outboundResponseFrames: responseFrames
            )

        case .verifyResponse(let response):
            guard verifiedFingerprint != nil,
                  let expectedNonce = sessions.withLock({ $0.pendingVerificationChallengesByFingerprint.removeValue(forKey: peerFingerprint) }),
                  IdentityDerivationService.constantTimeEquals(response.nonce, expectedNonce),
                  response.noiseStaticPublicKeyHex == identityManager.longTermPublicIdentity.noiseStaticPublicKey.dconnHexString(),
                  let record = transitionManager.continuityRecord(forFingerprint: peerFingerprint),
                  response.verifySignature(signingPublicKey: record.pinnedSigningPublicKey) else {
                return .droppedDuplicateOrSelfOrInvalid
            }
            peerAuthentication.markOutOfBandVerified(fingerprint: peerFingerprint)
            return .peerOutOfBandVerified(fingerprint: peerFingerprint)

        case .authenticatedPeerState:
            return .droppedDuplicateOrSelfOrInvalid
        }
    }

    private func updatePrivateMessageState(id: String, to newState: DConnDeliveryState) {
        sessions.withLock { s in
            for idx in s.privateMessages.indices where s.privateMessages[idx].id == id {
                s.privateMessages[idx].deliveryState = newState
            }
        }
    }

    private func encryptNoisePayloadFrames(
        _ payload: DConnNoisePayload,
        over session: DConnNoiseSession,
        senderWireID: NetworkPresenceID,
        recipientWireID: NetworkPresenceID,
        timestampMs: UInt64
    ) throws -> [Data] {
        let ciphertext = try session.encryptPayload(payload)
        let packet = DConnPacket(
            version: .dconnPrivacyV3,
            type: .noiseEncrypted,
            ttl: metadataPrivacy.selectOriginTTL(),
            timestampMs: timestampMs,
            senderID: senderWireID,
            recipientID: recipientWireID,
            payload: ciphertext
        )
        _ = deduplicator.recordIfNew(Self.packetDeduplicationKey(for: packet))
        return try encodeAndMaybeFragment(packet, timestampMs: timestampMs)
    }

    private func encodeSingleFrame(_ packet: DConnPacket) throws -> Data {
        guard let encoded = DConnPacketCodec.encode(packet, metadataPrivacy: metadataPrivacy) else {
            throw DConnMeshNodeError.encodingFailed
        }
        return encoded
    }

    private func encodeAndMaybeFragment(_ packet: DConnPacket, timestampMs: UInt64) throws -> [Data] {
        guard let unpadded = DConnPacketCodec.encode(packet, padOverride: false) else {
            throw DConnMeshNodeError.encodingFailed
        }
        if unpadded.count <= Self.singleFrameMaxBytes || !packet.type.isRelayEligible {
            return [try encodeSingleFrame(packet)]
        }

        let streamID = sessions.withLock { s -> UInt64 in
            let current = s.nextFragmentStreamID
            s.nextFragmentStreamID &+= 1
            return current
        }
        let fragments = try DConnFragmentCodec.fragment(
            serializedPacket: unpadded,
            senderID: packet.senderID,
            recipientID: packet.recipientID,
            originalType: packet.type,
            streamID: streamID,
            ttl: packet.ttl,
            timestampMs: timestampMs,
            version: packet.version
        )
        return try fragments.map { try encodeSingleFrame($0) }
    }

    private func makeRelayedFramesIfNeeded(packet: DConnPacket, decision: DConnRelayDecision) -> [Data] {
        guard decision.shouldRelay else { return [] }
        let forwarded = DConnPacket(
            version: packet.version,
            type: packet.type,
            ttl: decision.nextTTL,
            timestampMs: packet.timestampMs,
            senderID: packet.senderID,
            recipientID: packet.recipientID,
            payload: packet.payload,
            signature: packet.signature,
            route: packet.route,
            isRSR: packet.isRSR
        )
        guard let encoded = try? encodeSingleFrame(forwarded) else { return [] }
        return [encoded]
    }

    private static func milliseconds(from date: Date) -> UInt64 {
        let raw = date.timeIntervalSince1970 * 1000.0
        guard raw.isFinite && raw >= 0 else { return 0 }
        return UInt64(raw)
    }

    /// Computes a packet deduplication identifier invariant to mutable TTL and outer padding buckets.
    public static func packetDeduplicationKey(for packet: DConnPacket) -> String {
        var preimage = Data()
        preimage.append(packet.version.rawValue)
        preimage.append(packet.type.rawValue)
        preimage.dconnAppendBigEndian(packet.timestampMs)
        preimage.append(packet.senderID.rawData)
        if let recipient = packet.recipientID {
            preimage.append(0x01)
            preimage.append(recipient.rawData)
        } else {
            preimage.append(0x00)
        }
        preimage.dconnAppendBigEndian(UInt32(packet.payload.count))
        preimage.append(packet.payload)
        if let signature = packet.signature {
            preimage.append(signature)
        }
        return IdentityDerivationService.sha256Digest(preimage).dconnHexString()
    }
}
