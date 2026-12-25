//
// IdentityDerivationService.swift
// DConnIdentity
//
// Pure, stateless cryptographic primitives for DConn's 5-layer identity model:
// - Application Pseudonym: ID(i, e) = Trunc16(HMAC-SHA256(Ki, C_app || E8))
// - Wire Presence ID:      wireID(i, e) = Trunc8(SHA-256(C_net || ID(i, e)))
// - Long-term Fingerprint: SHA-256(noiseStaticPublicKey)
// - Pairwise Recognition:  K_AB = HKDF-SHA256(X25519(privA, pubB), info: C_rec)
//                          tag_A->B(e) = Trunc8(HMAC-SHA256(K_AB, E8 || pubA || pubB || wireID_A))
// - Transition Binding:    Canonical fixed-width preimage signed by Ed25519
//

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation

/// Cryptographic sizes and explicit domain separation constants for DConn identity.
public enum DConnIdentityConstants {
    public static let deviceSecretByteCount = 32
    public static let applicationPseudonymByteCount = 16
    public static let networkPresenceIDByteCount = 8
    public static let publicKeyByteCount = 32
    public static let privateKeyByteCount = 32
    public static let signatureByteCount = 64
    public static let bindingContextByteCount = 32
    public static let tagSlotCount = 8
    public static let tagBlockByteCount = tagSlotCount * networkPresenceIDByteCount

    /// Domain separation constant `C_app` for `ID(i, e)`.
    public static let applicationIdentityContext = Data("dconn-app-identity-v1".utf8)
    /// Domain separation constant `C_net` for 8-byte wire presence derivation.
    public static let wirePresenceContext = Data("dconn-wire-presence-v1".utf8)
    /// HKDF info label for symmetric pairwise recognition keys.
    public static let recognitionKeyInfo = Data("dconn-pairwise-recognition-v1".utf8)
    /// Context prefix `C_bind` for Ed25519 cross-epoch identity-transition proofs.
    public static let identityTransitionContext = Data("dconn-identity-transition-v1".utf8)
    /// Domain separation for challenge-bound context hashes.
    public static let challengeContext = Data("dconn-challenge-v1".utf8)
}

/// Errors thrown by `IdentityDerivationService` when inputs fail validation.
public enum IdentityDerivationError: Error, Equatable, Sendable {
    case invalidDeviceSecretLength(expected: Int, actual: Int)
    case invalidPublicKey
    case invalidPrivateKey
    case invalidRecognitionKeyLength(expected: Int, actual: Int)
    case invalidBindingContextLength(expected: Int, actual: Int)
    case invalidChallengeNonceLength(minimum: Int, actual: Int)
    case invalidDomainSeparationConstant
}

/// 16-byte (128-bit) epoch-specific application pseudonym `ID(i, e)`.
/// Never transmitted in plaintext BLE announcements.
public struct ApplicationPseudonym: Equatable, Hashable, Codable, Sendable, CustomStringConvertible {
    public let rawData: Data

    public init?(rawData: Data) {
        guard rawData.count == DConnIdentityConstants.applicationPseudonymByteCount else {
            return nil
        }
        self.rawData = Data(rawData)
    }

    public init?(hexString: String) {
        guard let decoded = Data(dconnHex: hexString) else { return nil }
        self.init(rawData: decoded)
    }

    public var hexString: String {
        rawData.dconnHexString()
    }

    public var description: String {
        hexString
    }
}

/// 8-byte (64-bit) epoch-specific BLE wire routing and presence identifier `wireID(i, e)`.
public struct NetworkPresenceID: Equatable, Hashable, Codable, Sendable, Comparable, CustomStringConvertible {
    public let rawData: Data

    public init?(rawData: Data) {
        guard rawData.count == DConnIdentityConstants.networkPresenceIDByteCount else {
            return nil
        }
        self.rawData = Data(rawData)
    }

    public init?(hexString: String) {
        guard let decoded = Data(dconnHex: hexString) else { return nil }
        self.init(rawData: decoded)
    }

    public var hexString: String {
        rawData.dconnHexString()
    }

    public var description: String {
        hexString
    }

    public static func < (lhs: NetworkPresenceID, rhs: NetworkPresenceID) -> Bool {
        lhs.hexString < rhs.hexString
    }
}

/// 32-byte (SHA-256) stable cryptographic fingerprint of a peer's Curve25519 static public key.
/// Strictly kept local or verified inside authenticated sessions; never placed in plaintext headers.
public struct IdentityFingerprint: Equatable, Hashable, Codable, Sendable, CustomStringConvertible {
    public let rawData: Data

    public init?(rawData: Data) {
        guard rawData.count == 32 else { return nil }
        self.rawData = Data(rawData)
    }

    public init?(hexString: String) {
        guard let decoded = Data(dconnHex: hexString) else { return nil }
        self.init(rawData: decoded)
    }

    public var hexString: String {
        rawData.dconnHexString()
    }

    public var shortPrefixHex: String {
        String(hexString.prefix(16))
    }

    public var description: String {
        hexString
    }
}

/// Pure, stateless derivation service implementing DConn's identity cryptography.
public enum IdentityDerivationService {
    /// Complete RFC 7748 Curve25519 low-order points (including non-canonical u >= p
    /// and MSB-set variants) rejected in constant time alongside CryptoKit's checks.
    private static let lowOrderCurve25519Points: [Data] = [
        Data(repeating: 0x00, count: 32),
        Data([0x01] + [UInt8](repeating: 0x00, count: 31)),
        Data([0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3,
              0xfa, 0xf1, 0x9f, 0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32,
              0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00]),
        Data([0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1,
              0x55, 0x9c, 0x83, 0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c,
              0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57]),
        Data([0xec] + [UInt8](repeating: 0xff, count: 30) + [0x7f]),
        Data([0xed] + [UInt8](repeating: 0xff, count: 30) + [0x7f]),
        Data([0xee] + [UInt8](repeating: 0xff, count: 30) + [0x7f]),
        Data([0x00] + [UInt8](repeating: 0x00, count: 30) + [0x80]),
        Data([0x01] + [UInt8](repeating: 0x00, count: 30) + [0x80]),
        Data([0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3,
              0xfa, 0xf1, 0x9f, 0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32,
              0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x80]),
        Data([0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1,
              0x55, 0x9c, 0x83, 0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c,
              0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0xd7]),
        Data([0xec] + [UInt8](repeating: 0xff, count: 31)),
        Data([0xed] + [UInt8](repeating: 0xff, count: 31)),
        Data([0xee] + [UInt8](repeating: 0xff, count: 31)),
        Data(repeating: 0xff, count: 32)
    ]

    // MARK: - Ephemeral Pseudonym Derivation

    /// Derives `ID(i, e) = Trunc16(HMAC-SHA256(Ki, C_app || E8))`.
    public static func deriveApplicationPseudonym(
        deviceSecret: Data,
        epoch: UInt64,
        applicationDomain: Data = DConnIdentityConstants.applicationIdentityContext
    ) throws -> ApplicationPseudonym {
        guard deviceSecret.count == DConnIdentityConstants.deviceSecretByteCount else {
            throw IdentityDerivationError.invalidDeviceSecretLength(
                expected: DConnIdentityConstants.deviceSecretByteCount,
                actual: deviceSecret.count
            )
        }
        guard !applicationDomain.isEmpty else {
            throw IdentityDerivationError.invalidDomainSeparationConstant
        }

        var message = Data()
        message.reserveCapacity(applicationDomain.count + 8)
        message.append(applicationDomain)
        message.append(EpochManager.encodeEpochBigEndian(epoch))

        let mac = HMAC<SHA256>.authenticationCode(
            for: message,
            using: SymmetricKey(data: deviceSecret)
        )
        let truncated = Data(Data(mac).prefix(DConnIdentityConstants.applicationPseudonymByteCount))
        guard let pseudonym = ApplicationPseudonym(rawData: truncated) else {
            throw IdentityDerivationError.invalidDeviceSecretLength(
                expected: DConnIdentityConstants.applicationPseudonymByteCount,
                actual: truncated.count
            )
        }
        return pseudonym
    }

    /// Projects the 16-byte application pseudonym to an 8-byte wire presence ID:
    /// `wireID(i, e) = Trunc8(SHA-256(C_net || ID(i, e)))`.
    ///
    /// One-way so `wireID` never reveals `ID(i, e)` on the wire, while allowing an
    /// authenticated session peer who receives `ID(i, e)` inside an encrypted
    /// transition proof to verify structural consistency without knowing `Ki`.
    public static func deriveNetworkPresenceID(from pseudonym: ApplicationPseudonym) -> NetworkPresenceID {
        var input = Data()
        input.reserveCapacity(DConnIdentityConstants.wirePresenceContext.count + DConnIdentityConstants.applicationPseudonymByteCount)
        input.append(DConnIdentityConstants.wirePresenceContext)
        input.append(pseudonym.rawData)

        let digest = SHA256.hash(data: input)
        let truncated = Data(Data(digest).prefix(DConnIdentityConstants.networkPresenceIDByteCount))
        // Safe unwrap: SHA256 always outputs 32 bytes >= 8.
        return NetworkPresenceID(rawData: truncated)!
    }

    // MARK: - Long-Term Key Validation & Fingerprinting

    /// Validates an X25519 public key in constant time, rejecting all-zero and RFC 7748 low-order points.
    public static func validateX25519PublicKey(_ rawPublicKey: Data) throws -> Curve25519.KeyAgreement.PublicKey {
        guard rawPublicKey.count == DConnIdentityConstants.publicKeyByteCount else {
            throw IdentityDerivationError.invalidPublicKey
        }
        let normalized = Data(rawPublicKey)
        if constantTimeIsZero(normalized) {
            throw IdentityDerivationError.invalidPublicKey
        }
        var matchedBadPoint = false
        for point in lowOrderCurve25519Points {
            if constantTimeEquals(normalized, point) {
                matchedBadPoint = true
            }
        }
        if matchedBadPoint {
            throw IdentityDerivationError.invalidPublicKey
        }
        do {
            return try Curve25519.KeyAgreement.PublicKey(rawRepresentation: normalized)
        } catch {
            throw IdentityDerivationError.invalidPublicKey
        }
    }

    /// Validates an Ed25519 public key (32 bytes, non-zero, accepted by CryptoKit).
    public static func validateEd25519PublicKey(_ rawPublicKey: Data) throws -> Curve25519.Signing.PublicKey {
        guard rawPublicKey.count == DConnIdentityConstants.publicKeyByteCount else {
            throw IdentityDerivationError.invalidPublicKey
        }
        let normalized = Data(rawPublicKey)
        if constantTimeIsZero(normalized) {
            throw IdentityDerivationError.invalidPublicKey
        }
        do {
            return try Curve25519.Signing.PublicKey(rawRepresentation: normalized)
        } catch {
            throw IdentityDerivationError.invalidPublicKey
        }
    }

    /// Computes raw 32-byte SHA-256 digest over arbitrary data using the active platform crypto backend.
    public static func sha256Digest(_ data: Data) -> Data {
        Data(SHA256.hash(data: data))
    }

    /// Computes `SHA-256(noiseStaticPublicKey)` after validating the key.
    public static func deriveFingerprint(noiseStaticPublicKey: Data) throws -> IdentityFingerprint {
        let validated = try validateX25519PublicKey(noiseStaticPublicKey)
        let digest = sha256Digest(validated.rawRepresentation)
        return IdentityFingerprint(rawData: digest)!
    }

    // MARK: - Pairwise Recognition Key & Tags

    /// Derives symmetric 32-byte pairwise recognition key `K_AB = HKDF-SHA256(X25519(priv, pub), info: C_rec)`.
    public static func derivePairwiseRecognitionKey(
        localNoiseStaticPrivateKey: Data,
        remoteNoiseStaticPublicKey: Data
    ) throws -> Data {
        guard localNoiseStaticPrivateKey.count == DConnIdentityConstants.privateKeyByteCount else {
            throw IdentityDerivationError.invalidPrivateKey
        }
        let localPriv: Curve25519.KeyAgreement.PrivateKey
        do {
            localPriv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(localNoiseStaticPrivateKey))
        } catch {
            throw IdentityDerivationError.invalidPrivateKey
        }
        let remotePub = try validateX25519PublicKey(remoteNoiseStaticPublicKey)

        let sharedSecret: SharedSecret
        do {
            sharedSecret = try localPriv.sharedSecretFromKeyAgreement(with: remotePub)
        } catch {
            throw IdentityDerivationError.invalidPublicKey
        }

        var sharedBytes = sharedSecret.withUnsafeBytes { Data($0) }
        defer { zeroBytes(&sharedBytes) }
        guard !constantTimeIsZero(sharedBytes) else {
            throw IdentityDerivationError.invalidPublicKey
        }

        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: sharedBytes),
            info: DConnIdentityConstants.recognitionKeyInfo,
            outputByteCount: 32
        )
        return derived.withUnsafeBytes { Data($0) }
    }

    /// Computes directional recognition tag:
    /// `tag_A->B(e) = Trunc8(HMAC-SHA256(K_AB, E8 || pubA || pubB || wireID_A))`.
    public static func deriveRecognitionTag(
        recognitionKey: Data,
        epoch: UInt64,
        senderNoiseStaticPublicKey: Data,
        recipientNoiseStaticPublicKey: Data,
        wirePresenceID: NetworkPresenceID
    ) throws -> Data {
        guard recognitionKey.count == 32 else {
            throw IdentityDerivationError.invalidRecognitionKeyLength(expected: 32, actual: recognitionKey.count)
        }
        guard senderNoiseStaticPublicKey.count == DConnIdentityConstants.publicKeyByteCount,
              recipientNoiseStaticPublicKey.count == DConnIdentityConstants.publicKeyByteCount else {
            throw IdentityDerivationError.invalidPublicKey
        }

        var message = Data()
        message.reserveCapacity(8 + 32 + 32 + DConnIdentityConstants.networkPresenceIDByteCount)
        message.append(EpochManager.encodeEpochBigEndian(epoch))
        message.append(senderNoiseStaticPublicKey)
        message.append(recipientNoiseStaticPublicKey)
        message.append(wirePresenceID.rawData)

        let mac = HMAC<SHA256>.authenticationCode(
            for: message,
            using: SymmetricKey(data: recognitionKey)
        )
        return Data(Data(mac).prefix(DConnIdentityConstants.networkPresenceIDByteCount))
    }

    /// Packs up to `tagSlotCount` (8) directional tags into a fixed 64-byte shuffled block,
    /// padding unused slots with CSPRNG randomness so peer counts are never disclosed.
    public static func buildTagBlock(
        tags: [Data],
        randomBytes: (Int) -> Data = Self.secureRandomBytes
    ) -> Data {
        let slotWidth = DConnIdentityConstants.networkPresenceIDByteCount
        let totalSlots = DConnIdentityConstants.tagSlotCount

        var slots = tags.prefix(totalSlots).map { raw -> Data in
            let prefix = Data(raw.prefix(slotWidth))
            if prefix.count == slotWidth { return prefix }
            return prefix + Data(repeating: 0, count: slotWidth - prefix.count)
        }
        slots.shuffle()

        var block = Data()
        block.reserveCapacity(totalSlots * slotWidth)
        for slot in slots {
            block.append(slot)
        }
        let paddingBytes = (totalSlots - slots.count) * slotWidth
        if paddingBytes > 0 {
            block.append(randomBytes(paddingBytes))
        }
        return block
    }

    /// Splits a received tag block into 8-byte candidate slots, returning `nil` if malformed.
    public static func extractTags(fromBlock block: Data) -> [Data]? {
        guard block.count == DConnIdentityConstants.tagBlockByteCount else { return nil }
        let width = DConnIdentityConstants.networkPresenceIDByteCount
        var result: [Data] = []
        result.reserveCapacity(DConnIdentityConstants.tagSlotCount)
        for offset in stride(from: 0, to: block.count, by: width) {
            let start = block.index(block.startIndex, offsetBy: offset)
            let end = block.index(start, offsetBy: width)
            result.append(Data(block[start..<end]))
        }
        return result
    }

    /// Constant-time check scanning all slots and all candidate epochs without short-circuiting.
    public static func blockMatches(
        _ block: Data,
        recognitionKey: Data,
        senderNoiseStaticPublicKey: Data,
        recipientNoiseStaticPublicKey: Data,
        wirePresenceID: NetworkPresenceID,
        candidateEpochs: [UInt64]
    ) -> Bool {
        guard let slots = extractTags(fromBlock: block), !candidateEpochs.isEmpty else {
            return false
        }
        var expectedTags: [Data] = []
        expectedTags.reserveCapacity(candidateEpochs.count)
        for epoch in candidateEpochs {
            guard let tag = try? deriveRecognitionTag(
                recognitionKey: recognitionKey,
                epoch: epoch,
                senderNoiseStaticPublicKey: senderNoiseStaticPublicKey,
                recipientNoiseStaticPublicKey: recipientNoiseStaticPublicKey,
                wirePresenceID: wirePresenceID
            ) else {
                return false
            }
            expectedTags.append(tag)
        }

        var matched = false
        for slot in slots {
            for candidate in expectedTags {
                if constantTimeEquals(slot, candidate) {
                    matched = true
                }
            }
        }
        return matched
    }

    // MARK: - Authenticated Identity-Transition Binding Preimage

    /// Builds the fixed-width 124-byte canonical message signed by Ed25519 inside an
    /// authenticated session:
    /// `C_bind(28) || E8(8) || wireID(8) || ID(i,e)(16) || noiseStaticPubKey(32) || bindingContext(32)`.
    public static func canonicalTransitionBindingMessage(
        epoch: UInt64,
        wirePresenceID: NetworkPresenceID,
        applicationPseudonym: ApplicationPseudonym,
        noiseStaticPublicKey: Data,
        bindingContext: Data
    ) throws -> Data {
        guard noiseStaticPublicKey.count == DConnIdentityConstants.publicKeyByteCount else {
            throw IdentityDerivationError.invalidPublicKey
        }
        guard bindingContext.count == DConnIdentityConstants.bindingContextByteCount else {
            throw IdentityDerivationError.invalidBindingContextLength(
                expected: DConnIdentityConstants.bindingContextByteCount,
                actual: bindingContext.count
            )
        }

        var out = Data()
        out.reserveCapacity(
            DConnIdentityConstants.identityTransitionContext.count
                + 8
                + DConnIdentityConstants.networkPresenceIDByteCount
                + DConnIdentityConstants.applicationPseudonymByteCount
                + DConnIdentityConstants.publicKeyByteCount
                + DConnIdentityConstants.bindingContextByteCount
        )
        out.append(DConnIdentityConstants.identityTransitionContext)
        out.append(EpochManager.encodeEpochBigEndian(epoch))
        out.append(wirePresenceID.rawData)
        out.append(applicationPseudonym.rawData)
        out.append(noiseStaticPublicKey)
        out.append(bindingContext)
        return out
    }

    /// Derives a 32-byte challenge-bound `bindingContext` for interactive peer verification
    /// when a Noise handshake hash is not directly supplied.
    public static func challengeBindingContext(
        verifierNoiseStaticPublicKey: Data,
        challengeNonce: Data
    ) throws -> Data {
        _ = try validateX25519PublicKey(verifierNoiseStaticPublicKey)
        guard challengeNonce.count >= 16 else {
            throw IdentityDerivationError.invalidChallengeNonceLength(
                minimum: 16,
                actual: challengeNonce.count
            )
        }
        var input = Data()
        input.reserveCapacity(DConnIdentityConstants.challengeContext.count + 32 + challengeNonce.count)
        input.append(DConnIdentityConstants.challengeContext)
        input.append(verifierNoiseStaticPublicKey)
        input.append(challengeNonce)
        return Data(SHA256.hash(data: input))
    }

    // MARK: - CSPRNG & Constant-Time Helpers

    public static func secureRandomBytes(_ count: Int) -> Data {
        guard count > 0 else { return Data() }
        let key = SymmetricKey(size: SymmetricKeySize(bitCount: count * 8))
        return key.withUnsafeBytes { Data($0) }
    }

    public static func constantTimeEquals(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var diff: UInt8 = 0
        for (a, b) in zip(lhs, rhs) {
            diff |= a ^ b
        }
        return diff == 0
    }

    public static func constantTimeIsZero(_ data: Data) -> Bool {
        var acc: UInt8 = 0
        for byte in data {
            acc |= byte
        }
        return acc == 0
    }

    /// Overwrites mutable secret byte storage before releasing it.
    internal static func zeroBytes(_ data: inout Data) {
        if !data.isEmpty {
            data.resetBytes(in: data.startIndex..<data.endIndex)
        }
        data = Data()
    }
}

// MARK: - Hex Coding Helpers (Foundation-Only)

public extension Data {
    /// Encodes bytes as lowercase hexadecimal characters without spaces.
    func dconnHexString() -> String {
        let alphabet: [UInt8] = [
            0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
            0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
        ]
        var bytes: [UInt8] = []
        bytes.reserveCapacity(count * 2)
        for byte in self {
            bytes.append(alphabet[Int(byte >> 4)])
            bytes.append(alphabet[Int(byte & 0x0F)])
        }
        return String(decoding: bytes, as: UTF8.self)
    }

    /// Parses an even-length hexadecimal string (optional `0x` prefix).
    init?(dconnHex hexString: String) {
        let trimmed = hexString.trimmingCharacters(in: .whitespacesAndNewlines)
        let stripped: Substring
        if trimmed.hasPrefix("0x") || trimmed.hasPrefix("0X") {
            stripped = trimmed.dropFirst(2)
        } else {
            stripped = Substring(trimmed)
        }
        let utf8 = Array(stripped.utf8)
        guard utf8.count % 2 == 0 else { return nil }
        if utf8.isEmpty {
            self = Data()
            return
        }

        func nibble(_ ascii: UInt8) -> UInt8? {
            switch ascii {
            case 48...57: return ascii - 48
            case 97...102: return ascii - 87
            case 65...70: return ascii - 55
            default: return nil
            }
        }

        var decoded = Data()
        decoded.reserveCapacity(utf8.count / 2)
        for i in stride(from: 0, to: utf8.count, by: 2) {
            guard let hi = nibble(utf8[i]), let lo = nibble(utf8[i + 1]) else {
                return nil
            }
            decoded.append((hi << 4) | lo)
        }
        self = decoded
    }
}
