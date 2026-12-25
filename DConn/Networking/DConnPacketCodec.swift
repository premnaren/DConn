//
// DConnPacketCodec.swift
// DConnNetworking
//
// Platform-independent binary codec and policy validator for DConn v1/v2/v3 wire frames
// (`DCONN_PROTOCOL.md` §2 & `BinaryProtocol.swift` / `Unlicense` foundation).
//

import DConnIdentity
import DConnPrivacy
import Foundation

/// Explicit decode and policy validation failures for untrusted incoming wire frames.
public enum DConnPacketError: Error, Equatable, Sendable {
    case unsupportedVersion(UInt8)
    case unsupportedMessageType(UInt8)
    case unsupportedCompression
    case truncatedFrame
    case trailingUnexpectedBytes
    case payloadExceedsLimit(type: DConnMessageType, actual: Int, limit: Int)
    case invalidRouteHeader
    case invalidSignatureLength
    case legacyAnnounceRejectedByPolicy
    case sourceRouteDisallowedInRestrictedPrivacyV3
    case invalidRestrictedAnnouncementPayload
    case timestampOutOfSkewWindow(packetMs: UInt64, localMs: UInt64, toleranceMs: UInt64)
}

/// Binary encoder, bounds-checked decoder, and privacy-policy gate for `DConnPacket`.
public enum DConnPacketCodec {
    public static let v1HeaderSize = 14
    public static let v2AndV3HeaderSize = 16
    public static let idByteCount = DConnIdentityConstants.networkPresenceIDByteCount // 8 bytes
    public static let signatureByteCount = DConnIdentityConstants.signatureByteCount   // 64 bytes

    public static func headerSize(for version: DConnProtocolVersion) -> Int {
        switch version {
        case .legacyV1:
            return v1HeaderSize
        case .sourceRoutedV2, .dconnPrivacyV3:
            return v2AndV3HeaderSize
        }
    }

    /// Encodes `packet` into big-endian binary format, optionally applying 256-byte bucket
    /// padding in accordance with `metadataPrivacy`.
    public static func encode(
        _ packet: DConnPacket,
        metadataPrivacy: MetadataPrivacyManager = MetadataPrivacyManager(policy: .dconnDefault),
        padOverride: Bool? = nil
    ) -> Data? {
        if let signature = packet.signature, signature.count != signatureByteCount {
            return nil
        }
        guard packet.payload.count <= DConnPacketPayloadLimits.ceiling(for: packet.type) else {
            return nil
        }
        if packet.version == .legacyV1 && packet.payload.count > Int(UInt16.max) {
            return nil
        }
        if packet.route.count > Int(UInt8.max) {
            return nil
        }

        let hasRoute = (packet.version >= .sourceRoutedV2) && !packet.route.isEmpty
        var flags = DConnPacketFlags()
        if packet.recipientID != nil { flags.insert(.hasRecipient) }
        if packet.signature != nil { flags.insert(.hasSignature) }
        if hasRoute { flags.insert(.hasRoute) }
        if packet.isRSR { flags.insert(.isRSR) }

        let hdrSize = headerSize(for: packet.version)
        let routeBytesCount = hasRoute ? (1 + packet.route.count * idByteCount) : 0
        let totalUnpadded = hdrSize
            + idByteCount
            + (packet.recipientID == nil ? 0 : idByteCount)
            + routeBytesCount
            + packet.payload.count
            + (packet.signature == nil ? 0 : signatureByteCount)

        var encoded = Data()
        encoded.reserveCapacity(totalUnpadded + 256)
        encoded.append(packet.version.rawValue)
        encoded.append(packet.type.rawValue)
        encoded.append(packet.ttl)
        encoded.dconnAppendBigEndian(packet.timestampMs)
        encoded.append(flags.rawValue)

        switch packet.version {
        case .legacyV1:
            encoded.dconnAppendBigEndian(UInt16(packet.payload.count))
        case .sourceRoutedV2, .dconnPrivacyV3:
            encoded.dconnAppendBigEndian(UInt32(packet.payload.count))
        }

        encoded.append(packet.senderID.rawData)
        if let recipientID = packet.recipientID {
            encoded.append(recipientID.rawData)
        }
        if hasRoute {
            encoded.append(UInt8(packet.route.count))
            for hop in packet.route {
                encoded.append(hop.rawData)
            }
        }
        encoded.append(packet.payload)
        if let signature = packet.signature {
            encoded.append(signature)
        }

        let shouldPad = padOverride ?? metadataPrivacy.shouldPadFrame(isNoiseFrame: packet.type.isNoiseFrame)
        if shouldPad {
            let bucket = DConnMessagePadding.optimalBlockSize(for: encoded.count)
            DConnMessagePadding.padInPlace(&encoded, toSize: bucket)
        }
        return encoded
    }

    /// Decodes a wire frame (either unpadded or 256-byte bucket padded), enforcing strict structural
    /// bounds and payload size ceilings without validating session-level signatures.
    public static func decode(_ data: Data) throws -> DConnPacket {
        do {
            return try decodeCore(data, validCount: data.count)
        } catch let firstError as DConnPacketError {
            if let unpaddedLength = DConnMessagePadding.unpaddedCount(for: data),
               unpaddedLength < data.count {
                return try decodeCore(data, validCount: unpaddedLength)
            }
            throw firstError
        }
    }

    /// Decodes and validates a received frame against active DConn privacy policy and timestamp skew bounds.
    public static func decodeAndValidate(
        _ data: Data,
        privacyPolicy: PrivacyPolicySnapshot = .dconnDefault,
        nowMs: UInt64,
        timestampToleranceMs: UInt64 = DConnPacketPayloadLimits.defaultTimestampSkewMs,
        validateTimestamp: Bool = true
    ) throws -> DConnPacket {
        let packet = try decode(data)
        try validatePolicy(
            packet,
            privacyPolicy: privacyPolicy,
            nowMs: nowMs,
            timestampToleranceMs: timestampToleranceMs,
            validateTimestamp: validateTimestamp
        )
        return packet
    }

    public static func validatePolicy(
        _ packet: DConnPacket,
        privacyPolicy: PrivacyPolicySnapshot = .dconnDefault,
        nowMs: UInt64,
        timestampToleranceMs: UInt64 = DConnPacketPayloadLimits.defaultTimestampSkewMs,
        validateTimestamp: Bool = true
    ) throws {
        if packet.type == .announce && privacyPolicy.announcementMode == .restricted {
            throw DConnPacketError.legacyAnnounceRejectedByPolicy
        }
        if packet.version == .dconnPrivacyV3 && privacyPolicy.announcementMode == .restricted && !packet.route.isEmpty {
            throw DConnPacketError.sourceRouteDisallowedInRestrictedPrivacyV3
        }
        if packet.type == .announceV2 {
            guard DConnRestrictedAnnouncement.decode(from: packet.payload) != nil else {
                throw DConnPacketError.invalidRestrictedAnnouncementPayload
            }
        }
        if validateTimestamp {
            let diff = packet.timestampMs >= nowMs ? (packet.timestampMs - nowMs) : (nowMs - packet.timestampMs)
            guard diff <= timestampToleranceMs else {
                throw DConnPacketError.timestampOutOfSkewWindow(
                    packetMs: packet.timestampMs,
                    localMs: nowMs,
                    toleranceMs: timestampToleranceMs
                )
            }
        }
    }

    private static func decodeCore(_ data: Data, validCount: Int) throws -> DConnPacket {
        guard validCount <= data.count, validCount >= v1HeaderSize + idByteCount else {
            throw DConnPacketError.truncatedFrame
        }
        let start = data.startIndex
        let rawVersion = data[start]
        guard let version = DConnProtocolVersion(rawValue: rawVersion) else {
            throw DConnPacketError.unsupportedVersion(rawVersion)
        }
        let hdrSize = headerSize(for: version)
        guard validCount >= hdrSize + idByteCount else {
            throw DConnPacketError.truncatedFrame
        }

        let rawType = data[data.index(start, offsetBy: 1)]
        guard let type = DConnMessageType(rawValue: rawType) else {
            throw DConnPacketError.unsupportedMessageType(rawType)
        }
        let ttl = data[data.index(start, offsetBy: 2)]

        let tsLo = data.index(start, offsetBy: 3)
        let tsHi = data.index(tsLo, offsetBy: 8)
        guard let timestampMs = data[tsLo..<tsHi].dconnReadBigEndian(UInt64.self) else {
            throw DConnPacketError.truncatedFrame
        }

        let flags = DConnPacketFlags(rawValue: data[data.index(start, offsetBy: 11)])
        guard !flags.contains(.isCompressed) else {
            throw DConnPacketError.unsupportedCompression
        }

        let hasRecipient = flags.contains(.hasRecipient)
        let hasSignature = flags.contains(.hasSignature)
        let hasRoute = (version >= .sourceRoutedV2) && flags.contains(.hasRoute)
        let isRSR = flags.contains(.isRSR)

        let payloadLength: Int
        if version == .legacyV1 {
            let lenLo = data.index(start, offsetBy: 12)
            let lenHi = data.index(lenLo, offsetBy: 2)
            guard let u16 = data[lenLo..<lenHi].dconnReadBigEndian(UInt16.self) else {
                throw DConnPacketError.truncatedFrame
            }
            payloadLength = Int(u16)
        } else {
            let lenLo = data.index(start, offsetBy: 12)
            let lenHi = data.index(lenLo, offsetBy: 4)
            guard let u32 = data[lenLo..<lenHi].dconnReadBigEndian(UInt32.self),
                  let parsedLength = Int(exactly: u32) else {
                throw DConnPacketError.truncatedFrame
            }
            payloadLength = parsedLength
        }

        let limit = DConnPacketPayloadLimits.ceiling(for: type)
        guard payloadLength <= limit else {
            throw DConnPacketError.payloadExceedsLimit(type: type, actual: payloadLength, limit: limit)
        }

        var cursorOffset = hdrSize
        func readSlice(_ byteCount: Int) throws -> Data {
            guard cursorOffset <= validCount, validCount - cursorOffset >= byteCount else {
                throw DConnPacketError.truncatedFrame
            }
            let lo = data.index(start, offsetBy: cursorOffset)
            let hi = data.index(lo, offsetBy: byteCount)
            cursorOffset += byteCount
            return Data(data[lo..<hi])
        }

        guard let senderID = NetworkPresenceID(rawData: try readSlice(idByteCount)) else {
            throw DConnPacketError.truncatedFrame
        }

        let recipientID: NetworkPresenceID?
        if hasRecipient {
            guard let parsedRecipient = NetworkPresenceID(rawData: try readSlice(idByteCount)) else {
                throw DConnPacketError.truncatedFrame
            }
            recipientID = parsedRecipient
        } else {
            recipientID = nil
        }

        var route: [NetworkPresenceID] = []
        if hasRoute {
            let countBytes = try readSlice(1)
            guard let hopCount = countBytes.first else {
                throw DConnPacketError.invalidRouteHeader
            }
            route.reserveCapacity(Int(hopCount))
            for _ in 0..<Int(hopCount) {
                guard let hop = NetworkPresenceID(rawData: try readSlice(idByteCount)) else {
                    throw DConnPacketError.invalidRouteHeader
                }
                route.append(hop)
            }
        }

        let payload = try readSlice(payloadLength)

        let signature: Data?
        if hasSignature {
            let sigBytes = try readSlice(signatureByteCount)
            guard sigBytes.count == signatureByteCount else {
                throw DConnPacketError.invalidSignatureLength
            }
            signature = sigBytes
        } else {
            signature = nil
        }

        guard cursorOffset == validCount else {
            throw DConnPacketError.trailingUnexpectedBytes
        }

        return DConnPacket(
            version: version,
            type: type,
            ttl: ttl,
            timestampMs: timestampMs,
            senderID: senderID,
            recipientID: recipientID,
            payload: payload,
            signature: signature,
            route: route,
            isRSR: isRSR
        )
    }
}
