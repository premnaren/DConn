//
// DConnNoisePayload.swift
// DConnSecurity
//
// Defines the inner payloads carried inside `DConnMessageType.noiseEncrypted` (`0x11`) frames.
// Wire layout aligns with `DCONN_PROTOCOL.md` §4 and adapts BitChat payload concepts
// (Permissionless Tech, Unlicense / Public Domain) for DConn's privacy architecture.
//

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import DConnIdentity
import Foundation

/// Inner payload types encrypted inside Noise transport sessions (`DCONN_PROTOCOL.md` §4).
public enum DConnNoisePayloadType: UInt8, Codable, Equatable, Hashable, Sendable, CaseIterable {
    case privateMessage = 0x01
    case readReceipt = 0x02
    case delivered = 0x03
    case verifyChallenge = 0x10
    case verifyResponse = 0x11
    case authenticatedPeerState = 0x21
    case identityTransitionProof = 0x26
}

/// Capabilities advertised solely inside an authenticated Noise session.
public struct DConnPeerCapabilities: OptionSet, Codable, Equatable, Hashable, Sendable {
    public let rawValue: UInt8

    public init(rawValue: UInt8) {
        self.rawValue = rawValue
    }

    public static let dconnPrivacyV3 = DConnPeerCapabilities(rawValue: 1 << 0)
    public static let authenticatedTransitions = DConnPeerCapabilities(rawValue: 1 << 1)
    public static let fragmentation = DConnPeerCapabilities(rawValue: 1 << 2)
    public static let meshRelay = DConnPeerCapabilities(rawValue: 1 << 3)

    public static let dconnDefault: DConnPeerCapabilities = [
        .dconnPrivacyV3,
        .authenticatedTransitions,
        .fragmentation,
        .meshRelay
    ]
}

/// Encrypted 1:1 private message payload (`messageID` + UTF-8 content TLV).
public struct DConnPrivateMessagePayload: Equatable, Sendable {
    public static let maxMessageIDUTF8Bytes = 255
    public static let maxCompactContentUTF8Bytes = 255
    public static let maxExtendedContentUTF8Bytes = 16_000

    private enum TLVTag: UInt8 {
        case messageID = 0x00
        case content = 0x01
        case extendedContent = 0x02
    }

    public let messageID: String
    public let content: String

    public init?(messageID: String, content: String) {
        guard !messageID.isEmpty,
              messageID.utf8.count <= Self.maxMessageIDUTF8Bytes,
              content.utf8.count <= Self.maxExtendedContentUTF8Bytes else {
            return nil
        }
        self.messageID = messageID
        self.content = content
    }

    public var fitsCompactWireLimit: Bool {
        content.utf8.count <= Self.maxCompactContentUTF8Bytes
    }

    public func encode(allowExtendedContent: Bool = true) -> Data? {
        let idBytes = Data(messageID.utf8)
        let contentBytes = Data(content.utf8)
        guard !idBytes.isEmpty,
              idBytes.count <= Self.maxMessageIDUTF8Bytes,
              contentBytes.count <= Self.maxExtendedContentUTF8Bytes else {
            return nil
        }
        if contentBytes.count > Self.maxCompactContentUTF8Bytes && !allowExtendedContent {
            return nil
        }

        var out = Data()
        out.reserveCapacity(2 + idBytes.count + 3 + contentBytes.count)
        guard DConnSecurityTLV.appendOneByte(tag: TLVTag.messageID.rawValue, value: idBytes, to: &out) else {
            return nil
        }
        if contentBytes.count <= Self.maxCompactContentUTF8Bytes {
            guard DConnSecurityTLV.appendOneByte(tag: TLVTag.content.rawValue, value: contentBytes, to: &out) else {
                return nil
            }
        } else {
            guard DConnSecurityTLV.appendTwoByte(tag: TLVTag.extendedContent.rawValue, value: contentBytes, to: &out) else {
                return nil
            }
        }
        return out
    }

    public static func decode(from data: Data) -> DConnPrivateMessagePayload? {
        var offset = data.startIndex
        var messageID: String?
        var content: String?
        var seenTags = Set<UInt8>()

        while offset < data.endIndex {
            guard offset < data.endIndex else { return nil }
            let rawTag = data[offset]
            offset = data.index(after: offset)
            guard !seenTags.contains(rawTag), let tag = TLVTag(rawValue: rawTag) else {
                return nil
            }
            seenTags.insert(rawTag)

            let value: Data
            switch tag {
            case .messageID:
                guard let parsed = DConnSecurityTLV.readOneByteValue(in: data, offset: &offset) else {
                    return nil
                }
                guard let decodedID = String(bytes: parsed, encoding: .utf8),
                      !decodedID.isEmpty,
                      parsed.count <= maxMessageIDUTF8Bytes else {
                    return nil
                }
                messageID = decodedID
            case .content:
                guard content == nil,
                      let parsed = DConnSecurityTLV.readOneByteValue(in: data, offset: &offset),
                      let decodedContent = String(bytes: parsed, encoding: .utf8) else {
                    return nil
                }
                value = parsed
                _ = value
                content = decodedContent
            case .extendedContent:
                guard content == nil,
                      let parsed = DConnSecurityTLV.readTwoByteValue(in: data, offset: &offset),
                      parsed.count > maxCompactContentUTF8Bytes,
                      parsed.count <= maxExtendedContentUTF8Bytes,
                      let decodedContent = String(bytes: parsed, encoding: .utf8) else {
                    return nil
                }
                content = decodedContent
            }
        }

        guard offset == data.endIndex,
              let resolvedID = messageID,
              let resolvedContent = content else {
            return nil
        }
        return DConnPrivateMessagePayload(messageID: resolvedID, content: resolvedContent)
    }
}

/// Out-of-band identity verification challenge sent inside a Noise session (`0x10`).
public struct DConnVerifyChallengePayload: Equatable, Sendable {
    public static let minimumNonceByteCount = 16
    public static let maximumNonceByteCount = 64

    private enum TLVTag: UInt8 {
        case noiseStaticPublicKeyHex = 0x01
        case nonce = 0x02
    }

    public let noiseStaticPublicKeyHex: String
    public let nonce: Data

    public init?(noiseStaticPublicKeyHex: String, nonce: Data) {
        guard let rawKey = Data(dconnHex: noiseStaticPublicKeyHex),
              (try? IdentityDerivationService.validateX25519PublicKey(rawKey)) != nil,
              nonce.count >= Self.minimumNonceByteCount,
              nonce.count <= Self.maximumNonceByteCount else {
            return nil
        }
        self.noiseStaticPublicKeyHex = rawKey.dconnHexString()
        self.nonce = Data(nonce)
    }

    public func encode() -> Data? {
        let keyBytes = Data(noiseStaticPublicKeyHex.utf8)
        guard nonce.count >= Self.minimumNonceByteCount,
              nonce.count <= Self.maximumNonceByteCount else {
            return nil
        }
        var out = Data()
        guard DConnSecurityTLV.appendOneByte(tag: TLVTag.noiseStaticPublicKeyHex.rawValue, value: keyBytes, to: &out),
              DConnSecurityTLV.appendOneByte(tag: TLVTag.nonce.rawValue, value: nonce, to: &out) else {
            return nil
        }
        return out
    }

    public static func decode(from data: Data) -> DConnVerifyChallengePayload? {
        guard let fields = DConnSecurityTLV.readOneByteMap(data, allowedTags: [
            TLVTag.noiseStaticPublicKeyHex.rawValue,
            TLVTag.nonce.rawValue
        ]),
        fields.count == 2,
        let keyBytes = fields[TLVTag.noiseStaticPublicKeyHex.rawValue],
        let hex = String(bytes: keyBytes, encoding: .utf8),
        hex == hex.lowercased(),
        let nonce = fields[TLVTag.nonce.rawValue] else {
            return nil
        }
        return DConnVerifyChallengePayload(noiseStaticPublicKeyHex: hex, nonce: nonce)
    }
}

/// Signed out-of-band verification response (`0x11`).
public struct DConnVerifyResponsePayload: Equatable, Sendable {
    public static let signatureContext = Data("dconn-verify-resp-v1".utf8)

    private enum TLVTag: UInt8 {
        case noiseStaticPublicKeyHex = 0x01
        case nonce = 0x02
        case signature = 0x03
    }

    public let noiseStaticPublicKeyHex: String
    public let nonce: Data
    public let signature: Data

    public init?(noiseStaticPublicKeyHex: String, nonce: Data, signature: Data) {
        guard let rawKey = Data(dconnHex: noiseStaticPublicKeyHex),
              (try? IdentityDerivationService.validateX25519PublicKey(rawKey)) != nil,
              nonce.count >= DConnVerifyChallengePayload.minimumNonceByteCount,
              nonce.count <= DConnVerifyChallengePayload.maximumNonceByteCount,
              signature.count == DConnIdentityConstants.signatureByteCount else {
            return nil
        }
        self.noiseStaticPublicKeyHex = rawKey.dconnHexString()
        self.nonce = Data(nonce)
        self.signature = Data(signature)
    }

    public static func signedMessage(noiseStaticPublicKeyHex: String, nonce: Data) -> Data? {
        let keyUTF8 = Data(noiseStaticPublicKeyHex.lowercased().utf8)
        guard keyUTF8.count <= Int(UInt8.max),
              nonce.count >= DConnVerifyChallengePayload.minimumNonceByteCount,
              nonce.count <= DConnVerifyChallengePayload.maximumNonceByteCount else {
            return nil
        }
        var message = Data()
        message.reserveCapacity(signatureContext.count + 1 + keyUTF8.count + nonce.count)
        message.append(signatureContext)
        message.append(UInt8(keyUTF8.count))
        message.append(keyUTF8)
        message.append(nonce)
        return message
    }

    public static func createSigned(
        noiseStaticPublicKeyHex: String,
        nonce: Data,
        signingPrivateKey: Data
    ) throws -> DConnVerifyResponsePayload {
        guard signingPrivateKey.count == DConnIdentityConstants.privateKeyByteCount else {
            throw IdentityDerivationError.invalidPrivateKey
        }
        let signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(signingPrivateKey))
        guard let rawKey = Data(dconnHex: noiseStaticPublicKeyHex),
              (try? IdentityDerivationService.validateX25519PublicKey(rawKey)) != nil else {
            throw IdentityDerivationError.invalidPublicKey
        }
        let canonicalHex = rawKey.dconnHexString()
        guard let message = signedMessage(noiseStaticPublicKeyHex: canonicalHex, nonce: nonce) else {
            throw IdentityDerivationError.invalidChallengeNonceLength(
                minimum: DConnVerifyChallengePayload.minimumNonceByteCount,
                actual: nonce.count
            )
        }
        let signature = try Data(signingKey.signature(for: message))
        guard let payload = DConnVerifyResponsePayload(
            noiseStaticPublicKeyHex: canonicalHex,
            nonce: nonce,
            signature: signature
        ) else {
            throw IdentityDerivationError.invalidPublicKey
        }
        return payload
    }

    public func verifySignature(signingPublicKey: Data) -> Bool {
        guard let validatedKey = try? IdentityDerivationService.validateEd25519PublicKey(signingPublicKey),
              let message = Self.signedMessage(noiseStaticPublicKeyHex: noiseStaticPublicKeyHex, nonce: nonce) else {
            return false
        }
        return validatedKey.isValidSignature(signature, for: message)
    }

    public func encode() -> Data? {
        let keyBytes = Data(noiseStaticPublicKeyHex.utf8)
        var out = Data()
        guard DConnSecurityTLV.appendOneByte(tag: TLVTag.noiseStaticPublicKeyHex.rawValue, value: keyBytes, to: &out),
              DConnSecurityTLV.appendOneByte(tag: TLVTag.nonce.rawValue, value: nonce, to: &out),
              DConnSecurityTLV.appendOneByte(tag: TLVTag.signature.rawValue, value: signature, to: &out) else {
            return nil
        }
        return out
    }

    public static func decode(from data: Data) -> DConnVerifyResponsePayload? {
        guard let fields = DConnSecurityTLV.readOneByteMap(data, allowedTags: [
            TLVTag.noiseStaticPublicKeyHex.rawValue,
            TLVTag.nonce.rawValue,
            TLVTag.signature.rawValue
        ]),
        fields.count == 3,
        let keyBytes = fields[TLVTag.noiseStaticPublicKeyHex.rawValue],
        let hex = String(bytes: keyBytes, encoding: .utf8),
        hex == hex.lowercased(),
        let nonce = fields[TLVTag.nonce.rawValue],
        let signature = fields[TLVTag.signature.rawValue] else {
            return nil
        }
        return DConnVerifyResponsePayload(noiseStaticPublicKeyHex: hex, nonce: nonce, signature: signature)
    }
}

/// Authenticated peer state exchanged strictly inside Noise (`0x21`),
/// binding protocol capabilities and long-term Ed25519 signing key to the session.
public struct DConnAuthenticatedPeerStatePayload: Equatable, Sendable {
    public static let currentVersion: UInt8 = 1

    private enum TLVTag: UInt8 {
        case capabilities = 0x01
        case signingPublicKey = 0x02
    }

    public let capabilities: DConnPeerCapabilities
    public let signingPublicKey: Data

    public init?(capabilities: DConnPeerCapabilities, signingPublicKey: Data) {
        guard !capabilities.isEmpty,
              (try? IdentityDerivationService.validateEd25519PublicKey(signingPublicKey)) != nil else {
            return nil
        }
        self.capabilities = capabilities
        self.signingPublicKey = Data(signingPublicKey)
    }

    public func encode() -> Data? {
        guard !capabilities.isEmpty else { return nil }
        var out = Data([Self.currentVersion])
        guard DConnSecurityTLV.appendOneByte(tag: TLVTag.capabilities.rawValue, value: Data([capabilities.rawValue]), to: &out),
              DConnSecurityTLV.appendOneByte(tag: TLVTag.signingPublicKey.rawValue, value: signingPublicKey, to: &out) else {
            return nil
        }
        return out
    }

    public static func decode(from data: Data) -> DConnAuthenticatedPeerStatePayload? {
        guard data.first == Self.currentVersion else { return nil }
        let body = Data(data.dropFirst())
        guard let fields = DConnSecurityTLV.readOneByteMap(body, allowedTags: [
            TLVTag.capabilities.rawValue,
            TLVTag.signingPublicKey.rawValue
        ]),
        fields.count == 2,
        let capBytes = fields[TLVTag.capabilities.rawValue],
        !capBytes.isEmpty,
        capBytes.count <= 8,
        let signingKey = fields[TLVTag.signingPublicKey.rawValue] else {
            return nil
        }

        // Preserve lowest byte for UInt8 capability bitmask while verifying big-endian range.
        var capMask: UInt64 = 0
        for byte in capBytes {
            capMask = (capMask << 8) | UInt64(byte)
        }
        guard capMask <= UInt64(UInt8.max) else { return nil }
        let capabilities = DConnPeerCapabilities(rawValue: UInt8(capMask))
        return DConnAuthenticatedPeerStatePayload(capabilities: capabilities, signingPublicKey: signingKey)
    }
}

/// Union of inner payloads transmitted over established Noise transport sessions.
public enum DConnNoisePayload: Equatable, Sendable {
    case privateMessage(DConnPrivateMessagePayload)
    case readReceipt(messageID: String)
    case delivered(messageID: String)
    case verifyChallenge(DConnVerifyChallengePayload)
    case verifyResponse(DConnVerifyResponsePayload)
    case authenticatedPeerState(DConnAuthenticatedPeerStatePayload)
    case identityTransitionProof(IdentityTransitionProof)

    public var type: DConnNoisePayloadType {
        switch self {
        case .privateMessage: return .privateMessage
        case .readReceipt: return .readReceipt
        case .delivered: return .delivered
        case .verifyChallenge: return .verifyChallenge
        case .verifyResponse: return .verifyResponse
        case .authenticatedPeerState: return .authenticatedPeerState
        case .identityTransitionProof: return .identityTransitionProof
        }
    }
}

public enum DConnNoisePayloadError: Error, Equatable, Sendable {
    case emptyPayload
    case unsupportedType(UInt8)
    case malformedPayload(DConnNoisePayloadType)
    case encodingFailed(DConnNoisePayloadType)
}

/// Binary codec for `[1-byte DConnNoisePayloadType][typed body]`.
public enum DConnNoisePayloadCodec {
    public static func encode(
        _ payload: DConnNoisePayload,
        allowExtendedPrivateMessage: Bool = true
    ) throws -> Data {
        let body: Data?
        switch payload {
        case .privateMessage(let message):
            body = message.encode(allowExtendedContent: allowExtendedPrivateMessage)
        case .readReceipt(let messageID), .delivered(let messageID):
            let bytes = Data(messageID.utf8)
            if bytes.isEmpty || bytes.count > DConnPrivateMessagePayload.maxMessageIDUTF8Bytes {
                body = nil
            } else {
                body = bytes
            }
        case .verifyChallenge(let challenge):
            body = challenge.encode()
        case .verifyResponse(let response):
            body = response.encode()
        case .authenticatedPeerState(let peerState):
            body = peerState.encode()
        case .identityTransitionProof(let proof):
            body = proof.encode()
        }

        guard let encodedBody = body else {
            throw DConnNoisePayloadError.encodingFailed(payload.type)
        }
        var out = Data(capacity: 1 + encodedBody.count)
        out.append(payload.type.rawValue)
        out.append(encodedBody)
        return out
    }

    public static func decode(_ data: Data) throws -> DConnNoisePayload {
        guard let typeByte = data.first else {
            throw DConnNoisePayloadError.emptyPayload
        }
        guard let payloadType = DConnNoisePayloadType(rawValue: typeByte) else {
            throw DConnNoisePayloadError.unsupportedType(typeByte)
        }

        let body = Data(data.dropFirst())
        switch payloadType {
        case .privateMessage:
            guard let msg = DConnPrivateMessagePayload.decode(from: body) else {
                throw DConnNoisePayloadError.malformedPayload(.privateMessage)
            }
            return .privateMessage(msg)
        case .readReceipt:
            guard let messageID = decodeAckMessageID(body) else {
                throw DConnNoisePayloadError.malformedPayload(.readReceipt)
            }
            return .readReceipt(messageID: messageID)
        case .delivered:
            guard let messageID = decodeAckMessageID(body) else {
                throw DConnNoisePayloadError.malformedPayload(.delivered)
            }
            return .delivered(messageID: messageID)
        case .verifyChallenge:
            guard let challenge = DConnVerifyChallengePayload.decode(from: body) else {
                throw DConnNoisePayloadError.malformedPayload(.verifyChallenge)
            }
            return .verifyChallenge(challenge)
        case .verifyResponse:
            guard let response = DConnVerifyResponsePayload.decode(from: body) else {
                throw DConnNoisePayloadError.malformedPayload(.verifyResponse)
            }
            return .verifyResponse(response)
        case .authenticatedPeerState:
            guard let peerState = DConnAuthenticatedPeerStatePayload.decode(from: body) else {
                throw DConnNoisePayloadError.malformedPayload(.authenticatedPeerState)
            }
            return .authenticatedPeerState(peerState)
        case .identityTransitionProof:
            guard let proof = IdentityTransitionProof.decode(from: body) else {
                throw DConnNoisePayloadError.malformedPayload(.identityTransitionProof)
            }
            return .identityTransitionProof(proof)
        }
    }

    private static func decodeAckMessageID(_ body: Data) -> String? {
        guard !body.isEmpty,
              body.count <= DConnPrivateMessagePayload.maxMessageIDUTF8Bytes,
              let messageID = String(bytes: body, encoding: .utf8),
              !messageID.isEmpty else {
            return nil
        }
        return messageID
    }
}

private enum DConnSecurityTLV {
    static func appendOneByte(tag: UInt8, value: Data, to out: inout Data) -> Bool {
        guard value.count <= Int(UInt8.max) else { return false }
        out.append(tag)
        out.append(UInt8(value.count))
        out.append(value)
        return true
    }

    static func appendTwoByte(tag: UInt8, value: Data, to out: inout Data) -> Bool {
        guard value.count <= Int(UInt16.max) else { return false }
        out.append(tag)
        out.append(UInt8((value.count >> 8) & 0xFF))
        out.append(UInt8(value.count & 0xFF))
        out.append(value)
        return true
    }

    static func readOneByteValue(in data: Data, offset: inout Data.Index) -> Data? {
        guard offset < data.endIndex else { return nil }
        let length = Int(data[offset])
        offset = data.index(after: offset)
        return slice(in: data, count: length, offset: &offset)
    }

    static func readTwoByteValue(in data: Data, offset: inout Data.Index) -> Data? {
        guard let lenBytes = slice(in: data, count: 2, offset: &offset) else { return nil }
        let length = (Int(lenBytes[lenBytes.startIndex]) << 8) | Int(lenBytes[lenBytes.index(after: lenBytes.startIndex)])
        return slice(in: data, count: length, offset: &offset)
    }

    static func readOneByteMap(_ data: Data, allowedTags: Set<UInt8>) -> [UInt8: Data]? {
        var offset = data.startIndex
        var result: [UInt8: Data] = [:]
        while offset < data.endIndex {
            let tag = data[offset]
            offset = data.index(after: offset)
            guard allowedTags.contains(tag), result[tag] == nil else {
                return nil
            }
            guard let value = readOneByteValue(in: data, offset: &offset) else {
                return nil
            }
            result[tag] = value
        }
        guard offset == data.endIndex else { return nil }
        return result
    }

    private static func slice(in data: Data, count: Int, offset: inout Data.Index) -> Data? {
        guard count >= 0,
              let end = data.index(offset, offsetBy: count, limitedBy: data.endIndex) else {
            return nil
        }
        let chunk = Data(data[offset..<end])
        offset = end
        return chunk
    }
}
