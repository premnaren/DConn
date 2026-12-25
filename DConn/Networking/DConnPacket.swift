//
// DConnPacket.swift
// DConnNetworking
//
// Core versioned wire packet model and receive-side payload ceilings adapted from
// BitChat `MessageType.swift` & `PacketPayloadLimits.swift` (Public Domain / Unlicense)
// and aligned with `DCONN_PROTOCOL.md`.
//

import DConnIdentity
import DConnPrivacy
import Foundation

/// Wire packet types supported by DConn (`DCONN_PROTOCOL.md` §3).
public enum DConnMessageType: UInt8, Codable, Equatable, Hashable, Sendable, CaseIterable {
    case announce = 0x01
    case message = 0x02
    case leave = 0x03
    case noiseHandshake = 0x10
    case noiseEncrypted = 0x11
    case fragment = 0x20
    case requestSync = 0x21
    case announceV2 = 0x2C

    public var isNoiseFrame: Bool {
        self == .noiseHandshake || self == .noiseEncrypted
    }

    /// Link-local packets (`announce`, `announceV2`, `requestSync`, `leave`) are never multi-hop relayed.
    public var isRelayEligible: Bool {
        switch self {
        case .message, .noiseHandshake, .noiseEncrypted, .fragment:
            return true
        case .announce, .announceV2, .requestSync, .leave:
            return false
        }
    }
}

/// Bitmask flags inside the DConn packet header (`BinaryProtocol.Flags`).
public struct DConnPacketFlags: OptionSet, Equatable, Hashable, Sendable {
    public let rawValue: UInt8

    public init(rawValue: UInt8) {
        self.rawValue = rawValue
    }

    public static let hasRecipient = DConnPacketFlags(rawValue: 1 << 0)
    public static let hasSignature = DConnPacketFlags(rawValue: 1 << 1)
    public static let isCompressed = DConnPacketFlags(rawValue: 1 << 2)
    public static let hasRoute = DConnPacketFlags(rawValue: 1 << 3)
    public static let isRSR = DConnPacketFlags(rawValue: 1 << 4)
}

/// Receive-side payload limits enforced before accepting/allocating decoded packet payloads.
public enum DConnPacketPayloadLimits {
    public static let maxFramedPacketBytes = 1_048_576
    public static let defaultTimestampSkewMs: UInt64 = 120_000
    public static let maxMeshTTL: UInt8 = 7

    public static func ceiling(for type: DConnMessageType) -> Int {
        switch type {
        case .noiseEncrypted:
            return 1_048_576
        case .message:
            return 131_072
        case .requestSync, .noiseHandshake:
            return 8_192
        case .announce:
            return 4_096
        case .fragment:
            return 1_280
        case .announceV2:
            return DConnRestrictedAnnouncement.maximumEncodedPayloadBytes
        case .leave:
            return 256
        }
    }
}

/// Core DConn wire packet carrying ephemeral `NetworkPresenceID` routing identifiers
/// (never long-term `IdentityFingerprint` or permanent public keys).
public struct DConnPacket: Equatable, Sendable {
    public let version: DConnProtocolVersion
    public let type: DConnMessageType
    public let ttl: UInt8
    public let timestampMs: UInt64
    public let senderID: NetworkPresenceID
    public let recipientID: NetworkPresenceID?
    public let payload: Data
    public let signature: Data?
    public let route: [NetworkPresenceID]
    public let isRSR: Bool

    public init(
        version: DConnProtocolVersion = .dconnPrivacyV3,
        type: DConnMessageType,
        ttl: UInt8,
        timestampMs: UInt64,
        senderID: NetworkPresenceID,
        recipientID: NetworkPresenceID? = nil,
        payload: Data,
        signature: Data? = nil,
        route: [NetworkPresenceID] = [],
        isRSR: Bool = false
    ) {
        self.version = version
        self.type = type
        self.ttl = ttl
        self.timestampMs = timestampMs
        self.senderID = senderID
        self.recipientID = recipientID
        self.payload = Data(payload)
        self.signature = signature.map { Data($0) }
        self.route = route
        self.isRSR = isRSR
    }
}
