//
// RestrictedAnnouncementPolicy.swift
// DConnPrivacy
//
// Enforces DConn's restricted neighbour announcement format (`DCONN_PROTOCOL.md` §3):
// - Emits strictly ephemeral `E8` (8B) + fixed 64B recognition tag block + optional capabilities bitmask.
// - Never embeds permanent Ed25519 keys, Curve25519 static keys, nicknames, or neighbour lists.
// - Caps recognition matches at `.recognizedHint` until Noise XX + `IdentityTransitionProof` succeeds.
//

import DConnIdentity
import Foundation

/// Capabilities advertised safely in a restricted DConn announcement (zero identity info).
public struct DConnAnnouncementCapabilities: OptionSet, Equatable, Hashable, Codable, Sendable {
    public let rawValue: UInt8

    public init(rawValue: UInt8) {
        self.rawValue = rawValue
    }

    public static let privacyV3 = DConnAnnouncementCapabilities(rawValue: 1 << 0)
    public static let meshRelay = DConnAnnouncementCapabilities(rawValue: 1 << 1)
    public static let noiseXX = DConnAnnouncementCapabilities(rawValue: 1 << 2)

    public static let dconnDefault: DConnAnnouncementCapabilities = [.privacyV3, .meshRelay, .noiseXX]
}

/// Identity-free restricted DConn announcement payload (`announceV2` / `0x2C`).
/// Carries only 8-byte `E8` epoch, 64-byte shuffled recognition tags, and capability flags.
public struct DConnRestrictedAnnouncement: Equatable, Sendable {
    private enum TLVType: UInt8 {
        case epoch8 = 0x01
        case tagBlock = 0x02
        case capabilities = 0x03
        // Explicit forbidden identity/topology TLVs rejected if encountered:
        // e.g. 0x10..0x2F legacy nickname, static pubkeys, neighbour lists.
    }

    public static let maximumEncodedPayloadBytes = 256

    public let epoch: UInt64
    public let tagBlock: Data
    public let capabilities: DConnAnnouncementCapabilities

    public init?(
        epoch: UInt64,
        tagBlock: Data,
        capabilities: DConnAnnouncementCapabilities = .dconnDefault
    ) {
        guard tagBlock.count == DConnIdentityConstants.tagBlockByteCount else {
            return nil
        }
        self.epoch = epoch
        self.tagBlock = Data(tagBlock)
        self.capabilities = capabilities
    }

    /// Encodes the restricted announcement as canonical length-prefixed TLVs:
    /// `[0x01, 8, E8] [0x02, 64, tagBlock] [0x03, 1, capabilities]`.
    public func encode() -> Data? {
        guard tagBlock.count == DConnIdentityConstants.tagBlockByteCount else { return nil }
        var out = Data()
        out.reserveCapacity(2 + 8 + 2 + DConnIdentityConstants.tagBlockByteCount + 3)
        // TLV 0x01: 8-byte big-endian E8
        out.append(TLVType.epoch8.rawValue)
        out.append(8)
        out.append(EpochManager.encodeEpochBigEndian(epoch))
        // TLV 0x02: 64-byte fixed-width shuffled tagBlock
        out.append(TLVType.tagBlock.rawValue)
        out.append(UInt8(DConnIdentityConstants.tagBlockByteCount))
        out.append(tagBlock)
        // TLV 0x03: 1-byte capabilities bitmask
        out.append(TLVType.capabilities.rawValue)
        out.append(1)
        out.append(capabilities.rawValue)
        return out
    }

    /// Decodes a restricted announcement strictly, rejecting truncated buffers, duplicate
    /// required TLVs, malformed sizes, or forbidden identity/neighbour-list TLVs.
    public static func decode(from data: Data) -> DConnRestrictedAnnouncement? {
        guard data.count >= 2 + 8 + 2 + DConnIdentityConstants.tagBlockByteCount,
              data.count <= maximumEncodedPayloadBytes else {
            return nil
        }

        var cursor = data.startIndex
        var epoch: UInt64?
        var tagBlock: Data?
        var capabilities: DConnAnnouncementCapabilities?

        while cursor < data.endIndex {
            guard data.distance(from: cursor, to: data.endIndex) >= 2 else { return nil }
            let rawType = data[cursor]
            cursor = data.index(after: cursor)
            let length = Int(data[cursor])
            cursor = data.index(after: cursor)

            guard data.distance(from: cursor, to: data.endIndex) >= length else { return nil }
            let valueEnd = data.index(cursor, offsetBy: length)
            let slice = Data(data[cursor..<valueEnd])
            cursor = valueEnd

            switch TLVType(rawValue: rawType) {
            case .epoch8:
                guard epoch == nil,
                      length == 8,
                      let decoded = EpochManager.decodeEpochBigEndian(slice) else {
                    return nil
                }
                epoch = decoded
            case .tagBlock:
                guard tagBlock == nil,
                      length == DConnIdentityConstants.tagBlockByteCount else {
                    return nil
                }
                tagBlock = slice
            case .capabilities:
                guard capabilities == nil, length == 1, let byte = slice.first else {
                    return nil
                }
                capabilities = DConnAnnouncementCapabilities(rawValue: byte)
            case nil:
                // Reject forbidden legacy identity/topology TLVs (0x10...0x3F) outright;
                // allow future benign optional metadata TLVs only above 0x40.
                if rawType < 0x40 {
                    return nil
                }
            }
        }

        guard let epoch, let tagBlock else { return nil }
        return DConnRestrictedAnnouncement(
            epoch: epoch,
            tagBlock: tagBlock,
            capabilities: capabilities ?? []
        )
    }
}

/// Evaluation outcome when processing an incoming announcement under DConn's privacy policy.
public enum RestrictedAnnouncementEvaluation: Equatable, Sendable {
    case rejectedLegacyCleartextDisabled
    case rejectedMalformed
    case unrecognizedPresence(wirePresenceID: NetworkPresenceID, epoch: UInt64)
    case recognizedPeerHint(RecognitionHintMatch, epoch: UInt64)
}

/// Policy gate enforcing restricted neighbour announcements across discovery and scan intake.
public struct RestrictedAnnouncementPolicy: Sendable {
    public let mode: AnnouncementPrivacyMode

    public init(mode: AnnouncementPrivacyMode = .restricted) {
        self.mode = mode
    }

    /// Builds a valid identity-free restricted announcement payload for `identity`.
    public func buildRestrictedAnnouncement(
        for identity: DynamicEpochIdentity,
        localNoiseStaticPublicKey: Data,
        peerAuthentication: PeerAuthenticationManager,
        cycleIndex: UInt64 = 0,
        capabilities: DConnAnnouncementCapabilities = .dconnDefault,
        randomBytes: (Int) -> Data = IdentityDerivationService.secureRandomBytes
    ) throws -> DConnRestrictedAnnouncement {
        let tagBlock = try peerAuthentication.buildRestrictedTagBlock(
            epoch: identity.epoch,
            localNoiseStaticPublicKey: localNoiseStaticPublicKey,
            localWirePresenceID: identity.networkPresenceID,
            cycleIndex: cycleIndex,
            randomBytes: randomBytes
        )
        return DConnRestrictedAnnouncement(
            epoch: identity.epoch,
            tagBlock: tagBlock,
            capabilities: capabilities
        )!
    }

    /// Evaluates an incoming `announce` or `announceV2` packet type and payload under active policy.
    public func evaluateIncoming(
        isLegacyCleartextAnnounce: Bool,
        payload: Data,
        announcedWirePresenceID: NetworkPresenceID,
        localNoiseStaticPublicKey: Data,
        peerAuthentication: PeerAuthenticationManager,
        at date: Date = Date()
    ) -> RestrictedAnnouncementEvaluation {
        if isLegacyCleartextAnnounce && mode == .restricted {
            return .rejectedLegacyCleartextDisabled
        }
        guard let decoded = DConnRestrictedAnnouncement.decode(from: payload) else {
            return .rejectedMalformed
        }
        if let hint = peerAuthentication.matchRestrictedTagBlock(
            decoded.tagBlock,
            announcedWirePresenceID: announcedWirePresenceID,
            localNoiseStaticPublicKey: localNoiseStaticPublicKey,
            at: date
        ) {
            return .recognizedPeerHint(hint, epoch: decoded.epoch)
        }
        return .unrecognizedPresence(wirePresenceID: announcedWirePresenceID, epoch: decoded.epoch)
    }
}
