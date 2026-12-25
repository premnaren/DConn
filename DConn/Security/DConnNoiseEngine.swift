//
// DConnNoiseEngine.swift
// DConnSecurity
//
// Adapted from BitChat `NoiseProtocol.swift`, `NoiseSession.swift`, and
// `NoiseSecurityConstants.swift` (Permissionless Tech, Unlicense / Public Domain).
//
// DConn modifications:
// - Cross-platform CryptoKit / swift-crypto (`Crypto`) compilation without Security.framework
// - Delegates RFC 7748 Curve25519 validation to `IdentityDerivationService`
// - Encapsulates local static X25519 key agreement via `DConnNoiseStaticKeyProvider`
//   (so `DynamicIdentityManager` retains private key ownership without leaking raw bytes)
// - Retains and exposes the 32-byte final `handshakeHash` (`h`) from completed XX
//   handshakes to bind `IdentityTransitionProof` updates (`IDENTITY_TRANSITION_AUDIT.md` D-03)
//

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import DConnIdentity
import Foundation
import Synchronization

/// Security bounds for Noise handshake & transport sessions.
public enum DConnNoiseSecurityConstants {
    public static let maxMessageSize = 65_535
    public static let transportCiphertextOverhead = 20
    public static let maxHandshakeMessageSize = 2_048
    public static let sessionTimeout: TimeInterval = 86_400
    public static let maxMessagesPerSession: UInt64 = 1_000_000_000
}

public enum DConnNoiseRole: Sendable {
    case initiator
    case responder
}

public enum DConnNoisePattern: Sendable {
    case XX
    case X

    fileprivate var patternName: String {
        switch self {
        case .XX: return "XX"
        case .X: return "X"
        }
    }

    fileprivate var messagePatterns: [[DConnNoiseMessageToken]] {
        switch self {
        case .XX:
            return [
                [.e],
                [.e, .ee, .s, .es],
                [.s, .se]
            ]
        case .X:
            return [
                [.e, .es, .s, .ss]
            ]
        }
    }
}

private enum DConnNoiseMessageToken {
    case e
    case s
    case ee
    case es
    case se
    case ss
}

public enum DConnNoiseSessionState: Equatable, Sendable {
    case uninitialized
    case handshaking
    case established
}

public enum DConnNoiseError: Error, Equatable, Sendable {
    case uninitializedCipher
    case invalidCiphertext
    case handshakeComplete
    case handshakeNotComplete
    case missingLocalStaticKey
    case missingKeys
    case invalidMessage
    case authenticationFailure
    case invalidPublicKey
    case replayDetected
    case nonceExceeded
    case invalidState
    case notEstablished
    case sessionExpired
    case sessionExhausted
    case messageTooLarge
    case peerIdentityMismatch
}

/// Abstracts static Curve25519 key agreement so private keys stay encapsulated in `DConnIdentity`.
public protocol DConnNoiseStaticKeyProvider: Sendable {
    var localStaticPublicKeyData: Data { get }
    func computeStaticSharedSecret(withRemotePublicKey remotePublicKey: Data) throws -> Data
}

extension DynamicIdentityManager: DConnNoiseStaticKeyProvider {
    public var localStaticPublicKeyData: Data {
        longTermPublicIdentity.noiseStaticPublicKey
    }

    public func computeStaticSharedSecret(withRemotePublicKey remotePublicKey: Data) throws -> Data {
        try performNoiseStaticKeyAgreement(withRemotePublicKey: remotePublicKey)
    }
}

/// Standalone Curve25519 key provider for deterministic protocol vector and standalone unit tests.
public struct RawCurve25519StaticKeyProvider: DConnNoiseStaticKeyProvider, Sendable {
    private let privateKeyData: Data
    public let localStaticPublicKeyData: Data

    public init(privateKeyData: Data) throws {
        guard privateKeyData.count == DConnIdentityConstants.privateKeyByteCount else {
            throw DConnNoiseError.missingLocalStaticKey
        }
        let key: Curve25519.KeyAgreement.PrivateKey
        do {
            key = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(privateKeyData))
        } catch {
            throw DConnNoiseError.missingLocalStaticKey
        }
        self.privateKeyData = Data(privateKeyData)
        self.localStaticPublicKeyData = key.publicKey.rawRepresentation
    }

    public func computeStaticSharedSecret(withRemotePublicKey remotePublicKey: Data) throws -> Data {
        let remotePub: Curve25519.KeyAgreement.PublicKey
        do {
            remotePub = try IdentityDerivationService.validateX25519PublicKey(remotePublicKey)
        } catch {
            throw DConnNoiseError.invalidPublicKey
        }
        let localPriv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKeyData)
        let shared = try localPriv.sharedSecretFromKeyAgreement(with: remotePub)
        let bytes = shared.withUnsafeBytes { Data($0) }
        guard !IdentityDerivationService.constantTimeIsZero(bytes) else {
            throw DConnNoiseError.invalidPublicKey
        }
        return bytes
    }
}

// MARK: - Symmetric & Cipher State

/// AEAD cipher state with ChaCha20-Poly1305 and 1024-nonce sliding-window replay bitmap.
public final class DConnNoiseCipherState {
    private static let nonceSizeBytes = 4
    private static let replayWindowSize: UInt64 = 1024
    private static let replayRingWords = 32
    private static let replayRingMask: UInt64 = 31

    private var key: SymmetricKey?
    private var nonce: UInt64 = 0
    private let useExtractedNonce: Bool
    private var highestReceivedNonce: UInt64 = 0
    private var replayRing: [UInt64] = Array(repeating: 0, count: 32)

    public init(useExtractedNonce: Bool = false) {
        self.useExtractedNonce = useExtractedNonce
    }

    public init(key: SymmetricKey, useExtractedNonce: Bool = false) {
        self.key = key
        self.useExtractedNonce = useExtractedNonce
    }

    deinit {
        clearSensitiveData()
    }

    public func initializeKey(_ key: SymmetricKey) {
        self.key = key
        self.nonce = 0
    }

    public func hasKey() -> Bool {
        key != nil
    }

    public func encrypt(plaintext: Data, associatedData: Data = Data()) throws -> Data {
        guard let key else { throw DConnNoiseError.uninitializedCipher }
        let currentNonce = nonce
        guard currentNonce <= UInt64(UInt32.max) - 1 else {
            throw DConnNoiseError.nonceExceeded
        }

        let chachaNonce = try makeChaChaNonce(for: currentNonce)
        let sealedBox = try ChaChaPoly.seal(
            plaintext,
            using: key,
            nonce: chachaNonce,
            authenticating: associatedData
        )
        nonce &+= 1

        let prefixLen = useExtractedNonce ? Self.nonceSizeBytes : 0
        var combined = Data(capacity: prefixLen + sealedBox.ciphertext.count + sealedBox.tag.count)
        if useExtractedNonce {
            var nonceBE = UInt32(currentNonce).bigEndian
            Swift.withUnsafeBytes(of: &nonceBE) { combined.append(contentsOf: $0) }
        }
        combined.append(sealedBox.ciphertext)
        combined.append(sealedBox.tag)
        return combined
    }

    public func decrypt(ciphertext: Data, associatedData: Data = Data()) throws -> Data {
        guard let key else { throw DConnNoiseError.uninitializedCipher }
        guard ciphertext.count >= 16 else { throw DConnNoiseError.invalidCiphertext }

        let encryptedData: Data
        let tag: Data
        let decryptionNonce: UInt64

        if useExtractedNonce {
            guard let (extractedNonce, body) = extractNonce(from: ciphertext),
                  body.count >= 16 else {
                throw DConnNoiseError.invalidCiphertext
            }
            guard isValidNonce(extractedNonce) else {
                throw DConnNoiseError.replayDetected
            }
            encryptedData = Data(body.prefix(body.count - 16))
            tag = Data(body.suffix(16))
            decryptionNonce = extractedNonce
        } else {
            encryptedData = Data(ciphertext.prefix(ciphertext.count - 16))
            tag = Data(ciphertext.suffix(16))
            decryptionNonce = nonce
        }

        let chachaNonce = try makeChaChaNonce(for: decryptionNonce)
        let sealedBox: ChaChaPoly.SealedBox
        do {
            sealedBox = try ChaChaPoly.SealedBox(nonce: chachaNonce, ciphertext: encryptedData, tag: tag)
        } catch {
            throw DConnNoiseError.invalidCiphertext
        }

        let plaintext: Data
        do {
            plaintext = try ChaChaPoly.open(sealedBox, using: key, authenticating: associatedData)
        } catch {
            throw DConnNoiseError.authenticationFailure
        }

        if useExtractedNonce {
            markNonceAsSeen(decryptionNonce)
        }
        nonce &+= 1
        return plaintext
    }

    public func clearSensitiveData() {
        key = nil
        nonce = 0
        highestReceivedNonce = 0
        for i in 0..<replayRing.count {
            replayRing[i] = 0
        }
    }

    private func isValidNonce(_ receivedNonce: UInt64) -> Bool {
        if highestReceivedNonce >= Self.replayWindowSize &&
            receivedNonce <= highestReceivedNonce &- Self.replayWindowSize {
            return false
        }
        if receivedNonce > highestReceivedNonce {
            return true
        }
        let wordIndex = Int((receivedNonce &>> 6) & Self.replayRingMask)
        let bitMask = UInt64(1) &<< (receivedNonce & 63)
        return (replayRing[wordIndex] & bitMask) == 0
    }

    private func markNonceAsSeen(_ receivedNonce: UInt64) {
        if receivedNonce > highestReceivedNonce {
            let oldWord = highestReceivedNonce &>> 6
            let newWord = receivedNonce &>> 6
            let wordDelta = newWord &- oldWord
            if wordDelta >= UInt64(Self.replayRingWords) {
                for i in 0..<Self.replayRingWords {
                    replayRing[i] = 0
                }
            } else if wordDelta > 0 {
                var w = oldWord &+ 1
                while w <= newWord {
                    replayRing[Int(w & Self.replayRingMask)] = 0
                    w &+= 1
                }
            }
            highestReceivedNonce = receivedNonce
            replayRing[Int(newWord & Self.replayRingMask)] |= (UInt64(1) &<< (receivedNonce & 63))
        } else {
            guard highestReceivedNonce < Self.replayWindowSize ||
                    receivedNonce > highestReceivedNonce &- Self.replayWindowSize else {
                return
            }
            let wordIndex = Int((receivedNonce &>> 6) & Self.replayRingMask)
            replayRing[wordIndex] |= (UInt64(1) &<< (receivedNonce & 63))
        }
    }

    private func extractNonce(from combined: Data) -> (nonce: UInt64, body: Data.SubSequence)? {
        guard combined.count >= Self.nonceSizeBytes else { return nil }
        let start = combined.startIndex
        let b0 = UInt64(combined[start]) << 24
        let b1 = UInt64(combined[combined.index(start, offsetBy: 1)]) << 16
        let b2 = UInt64(combined[combined.index(start, offsetBy: 2)]) << 8
        let b3 = UInt64(combined[combined.index(start, offsetBy: 3)])
        return (b0 | b1 | b2 | b3, combined.dropFirst(Self.nonceSizeBytes))
    }

    private func makeChaChaNonce(for value: UInt64) throws -> ChaChaPoly.Nonce {
        var nonceWords: (UInt32, UInt32, UInt32) = (
            0,
            UInt32(truncatingIfNeeded: value).littleEndian,
            UInt32(truncatingIfNeeded: value >> 32).littleEndian
        )
        return try Swift.withUnsafeBytes(of: &nonceWords) { raw in
            try ChaChaPoly.Nonce(data: raw)
        }
    }
}

private final class DConnNoiseSymmetricState {
    private var cipherState = DConnNoiseCipherState(useExtractedNonce: false)
    private var chainingKey: Data
    private var hash: Data

    init(protocolName: String) {
        let nameData = Data(protocolName.utf8)
        if nameData.count <= 32 {
            self.hash = nameData + Data(repeating: 0, count: 32 - nameData.count)
        } else {
            self.hash = IdentityDerivationService.sha256Digest(nameData)
        }
        self.chainingKey = self.hash
    }

    deinit {
        clearSensitiveData()
    }

    func mixKey(_ inputKeyMaterial: Data) {
        var outputs = hkdf2(chainingKey: chainingKey, inputKeyMaterial: inputKeyMaterial)
        Self.zeroize(&chainingKey)
        chainingKey = outputs[0]
        cipherState.initializeKey(SymmetricKey(data: outputs[1]))
        Self.zeroize(&outputs[1])
    }

    func mixHash(_ data: Data) {
        var hasher = SHA256()
        hasher.update(data: hash)
        hasher.update(data: data)
        hash = Data(hasher.finalize())
    }

    func hasCipherKey() -> Bool {
        cipherState.hasKey()
    }

    func getHandshakeHash() -> Data {
        Data(hash)
    }

    func encryptAndHash(_ plaintext: Data) throws -> Data {
        if cipherState.hasKey() {
            let ciphertext = try cipherState.encrypt(plaintext: plaintext, associatedData: hash)
            mixHash(ciphertext)
            return ciphertext
        } else {
            mixHash(plaintext)
            return plaintext
        }
    }

    func decryptAndHash(_ ciphertext: Data) throws -> Data {
        if cipherState.hasKey() {
            let plaintext = try cipherState.decrypt(ciphertext: ciphertext, associatedData: hash)
            mixHash(ciphertext)
            return plaintext
        } else {
            mixHash(ciphertext)
            return ciphertext
        }
    }

    func split(useExtractedNonce: Bool) -> (DConnNoiseCipherState, DConnNoiseCipherState) {
        var outputs = hkdf2(chainingKey: chainingKey, inputKeyMaterial: Data())
        defer {
            for idx in outputs.indices {
                Self.zeroize(&outputs[idx])
            }
        }
        let c1 = DConnNoiseCipherState(key: SymmetricKey(data: outputs[0]), useExtractedNonce: useExtractedNonce)
        let c2 = DConnNoiseCipherState(key: SymmetricKey(data: outputs[1]), useExtractedNonce: useExtractedNonce)
        clearSensitiveData()
        return (c1, c2)
    }

    func clearSensitiveData() {
        Self.zeroize(&chainingKey)
        Self.zeroize(&hash)
        cipherState.clearSensitiveData()
    }

    private func hkdf2(chainingKey: Data, inputKeyMaterial: Data) -> [Data] {
        var prk = Data(HMAC<SHA256>.authenticationCode(for: inputKeyMaterial, using: SymmetricKey(data: chainingKey)))
        defer { Self.zeroize(&prk) }
        let prkKey = SymmetricKey(data: prk)

        let t1 = Data(HMAC<SHA256>.authenticationCode(for: Data([0x01]), using: prkKey))
        var t2Input = Data(capacity: t1.count + 1)
        t2Input.append(t1)
        t2Input.append(0x02)
        let t2 = Data(HMAC<SHA256>.authenticationCode(for: t2Input, using: prkKey))
        Self.zeroize(&t2Input)
        return [t1, t2]
    }

    private static func zeroize(_ data: inout Data) {
        if !data.isEmpty {
            data.resetBytes(in: data.startIndex..<data.endIndex)
        }
        data = Data()
    }
}

// MARK: - Handshake Engine

public final class DConnNoiseHandshakeState {
    private let role: DConnNoiseRole
    private let pattern: DConnNoisePattern
    private let staticKeyProvider: any DConnNoiseStaticKeyProvider
    private var symmetricState: DConnNoiseSymmetricState

    private var localEphemeralPrivate: Curve25519.KeyAgreement.PrivateKey?
    private var remoteStaticPublicKeyData: Data?
    private var remoteEphemeralPublicKeyData: Data?

    private let messagePatterns: [[DConnNoiseMessageToken]]
    private var currentPatternIndex = 0
    private var predeterminedEphemeralKey: Curve25519.KeyAgreement.PrivateKey?

    public init(
        role: DConnNoiseRole,
        pattern: DConnNoisePattern = .XX,
        staticKeyProvider: any DConnNoiseStaticKeyProvider,
        remoteStaticPublicKey: Data? = nil,
        prologue: Data = Data(),
        predeterminedEphemeralKey: Curve25519.KeyAgreement.PrivateKey? = nil
    ) throws {
        self.role = role
        self.pattern = pattern
        self.staticKeyProvider = staticKeyProvider
        self.messagePatterns = pattern.messagePatterns
        self.predeterminedEphemeralKey = predeterminedEphemeralKey
        self.symmetricState = DConnNoiseSymmetricState(
            protocolName: "Noise_\(pattern.patternName)_25519_ChaChaPoly_SHA256"
        )

        if let remoteStaticPublicKey {
            _ = try Self.validatePublicKey(remoteStaticPublicKey)
            self.remoteStaticPublicKeyData = Data(remoteStaticPublicKey)
        }

        symmetricState.mixHash(prologue)
        if case .X = pattern {
            switch role {
            case .initiator:
                guard let remote = self.remoteStaticPublicKeyData else {
                    throw DConnNoiseError.missingKeys
                }
                symmetricState.mixHash(remote)
            case .responder:
                symmetricState.mixHash(staticKeyProvider.localStaticPublicKeyData)
            }
        }
    }

    public var isComplete: Bool {
        currentPatternIndex >= messagePatterns.count
    }

    public var remoteStaticKeyData: Data? {
        remoteStaticPublicKeyData
    }

    public func writeMessage(payload: Data = Data()) throws -> Data {
        guard currentPatternIndex < messagePatterns.count else {
            throw DConnNoiseError.handshakeComplete
        }
        var out = Data()
        for token in messagePatterns[currentPatternIndex] {
            switch token {
            case .e:
                let eph = predeterminedEphemeralKey ?? Curve25519.KeyAgreement.PrivateKey()
                predeterminedEphemeralKey = nil
                localEphemeralPrivate = eph
                let pubBytes = eph.publicKey.rawRepresentation
                out.append(pubBytes)
                symmetricState.mixHash(pubBytes)
            case .s:
                let encryptedStatic = try symmetricState.encryptAndHash(staticKeyProvider.localStaticPublicKeyData)
                out.append(encryptedStatic)
            case .ee, .es, .se, .ss:
                try performDH(token)
            }
        }
        out.append(try symmetricState.encryptAndHash(payload))
        currentPatternIndex += 1
        return out
    }

    public func readMessage(_ message: Data) throws -> Data {
        guard currentPatternIndex < messagePatterns.count else {
            throw DConnNoiseError.handshakeComplete
        }
        guard message.count <= DConnNoiseSecurityConstants.maxHandshakeMessageSize else {
            throw DConnNoiseError.messageTooLarge
        }

        var cursor = message.startIndex
        func take(_ count: Int) throws -> Data {
            guard let end = message.index(cursor, offsetBy: count, limitedBy: message.endIndex) else {
                throw DConnNoiseError.invalidMessage
            }
            let chunk = Data(message[cursor..<end])
            cursor = end
            return chunk
        }

        for token in messagePatterns[currentPatternIndex] {
            switch token {
            case .e:
                let ephBytes = try take(32)
                _ = try Self.validatePublicKey(ephBytes)
                remoteEphemeralPublicKeyData = ephBytes
                symmetricState.mixHash(ephBytes)
            case .s:
                let expectedBytes = symmetricState.hasCipherKey() ? 48 : 32
                let staticField = try take(expectedBytes)
                let decrypted = try symmetricState.decryptAndHash(staticField)
                _ = try Self.validatePublicKey(decrypted)
                remoteStaticPublicKeyData = decrypted
            case .ee, .es, .se, .ss:
                try performDH(token)
            }
        }

        let payloadBytes = Data(message[cursor..<message.endIndex])
        let decryptedPayload = try symmetricState.decryptAndHash(payloadBytes)
        currentPatternIndex += 1
        return decryptedPayload
    }

    public func finalizeTransportCiphers(useExtractedNonce: Bool = true) throws -> (
        send: DConnNoiseCipherState,
        receive: DConnNoiseCipherState,
        handshakeHash: Data
    ) {
        guard isComplete else {
            throw DConnNoiseError.handshakeNotComplete
        }
        // Retain final handshake hash BEFORE `split()` zeroes symmetric chaining state.
        let finalHash = symmetricState.getHandshakeHash()
        let (c1, c2) = symmetricState.split(useExtractedNonce: useExtractedNonce)
        switch role {
        case .initiator:
            return (send: c1, receive: c2, handshakeHash: finalHash)
        case .responder:
            return (send: c2, receive: c1, handshakeHash: finalHash)
        }
    }

    private func performDH(_ token: DConnNoiseMessageToken) throws {
        var shared: Data
        switch (token, role) {
        case (.ee, _):
            shared = try ephemeralDH(local: localEphemeralPrivate, remotePublicKey: remoteEphemeralPublicKeyData)
        case (.es, .initiator), (.se, .responder):
            shared = try ephemeralDH(local: localEphemeralPrivate, remotePublicKey: remoteStaticPublicKeyData)
        case (.es, .responder), (.se, .initiator):
            guard let remoteEph = remoteEphemeralPublicKeyData else {
                throw DConnNoiseError.missingKeys
            }
            shared = try staticKeyProvider.computeStaticSharedSecret(withRemotePublicKey: remoteEph)
        case (.ss, _):
            guard let remoteStatic = remoteStaticPublicKeyData else {
                throw DConnNoiseError.missingKeys
            }
            shared = try staticKeyProvider.computeStaticSharedSecret(withRemotePublicKey: remoteStatic)
        case (.e, _), (.s, _):
            return
        }
        defer {
            if !shared.isEmpty {
                shared.resetBytes(in: shared.startIndex..<shared.endIndex)
            }
        }
        symmetricState.mixKey(shared)
    }

    private func ephemeralDH(
        local: Curve25519.KeyAgreement.PrivateKey?,
        remotePublicKey: Data?
    ) throws -> Data {
        guard let local, let remotePublicKey else {
            throw DConnNoiseError.missingKeys
        }
        let remotePub = try Self.validatePublicKey(remotePublicKey)
        let secret = try local.sharedSecretFromKeyAgreement(with: remotePub)
        let raw = secret.withUnsafeBytes { Data($0) }
        guard !IdentityDerivationService.constantTimeIsZero(raw) else {
            throw DConnNoiseError.invalidPublicKey
        }
        return raw
    }

    private static func validatePublicKey(_ keyData: Data) throws -> Curve25519.KeyAgreement.PublicKey {
        do {
            return try IdentityDerivationService.validateX25519PublicKey(keyData)
        } catch {
            throw DConnNoiseError.invalidPublicKey
        }
    }
}

// MARK: - Thread-Safe Noise Session

/// Thread-safe `Noise_XX_25519_ChaChaPoly_SHA256` session manager with handshake hash retention
/// for `IdentityTransitionProof` binding (`bindingContext`).
public final class DConnNoiseSession: @unchecked Sendable {
    private struct State {
        var sessionState: DConnNoiseSessionState = .uninitialized
        var handshakeState: DConnNoiseHandshakeState?
        var sendCipher: DConnNoiseCipherState?
        var receiveCipher: DConnNoiseCipherState?
        var remoteStaticPublicKeyData: Data?
        var handshakeHash: Data?
        var messageCount: UInt64 = 0
        var sessionStartTime: Date
        var lastActivityTime: Date
    }

    public let role: DConnNoiseRole
    private let staticKeyProvider: any DConnNoiseStaticKeyProvider
    private let prologue: Data
    private let now: @Sendable () -> Date
    private let lock: Mutex<State>

    public init(
        role: DConnNoiseRole,
        staticKeyProvider: any DConnNoiseStaticKeyProvider,
        prologue: Data = Data(),
        now: @escaping @Sendable () -> Date = Date.init
    ) {
        self.role = role
        self.staticKeyProvider = staticKeyProvider
        self.prologue = prologue
        self.now = now
        let createdAt = now()
        self.lock = Mutex(State(sessionStartTime: createdAt, lastActivityTime: createdAt))
    }

    public var currentState: DConnNoiseSessionState {
        lock.withLock { $0.sessionState }
    }

    public var isEstablished: Bool {
        lock.withLock { $0.sessionState == .established }
    }

    public var handshakeHash: Data? {
        lock.withLock { $0.handshakeHash }
    }

    public var remoteStaticPublicKeyData: Data? {
        lock.withLock { $0.remoteStaticPublicKeyData }
    }

    public func startHandshake() throws -> Data {
        try lock.withLock { state in
            guard state.sessionState == .uninitialized else {
                throw DConnNoiseError.invalidState
            }
            let handshake = try DConnNoiseHandshakeState(
                role: role,
                pattern: .XX,
                staticKeyProvider: staticKeyProvider,
                prologue: prologue
            )
            state.handshakeState = handshake
            state.sessionState = .handshaking
            guard role == .initiator else {
                return Data()
            }
            return try handshake.writeMessage()
        }
    }

    public func processHandshakeMessage(_ message: Data) throws -> Data? {
        try lock.withLock { state in
            if state.sessionState == .uninitialized && role == .responder {
                state.handshakeState = try DConnNoiseHandshakeState(
                    role: role,
                    pattern: .XX,
                    staticKeyProvider: staticKeyProvider,
                    prologue: prologue
                )
                state.sessionState = .handshaking
            }
            guard state.sessionState == .handshaking,
                  let handshake = state.handshakeState else {
                throw DConnNoiseError.invalidState
            }

            _ = try handshake.readMessage(message)
            if handshake.isComplete {
                try completeHandshake(handshake, state: &state)
                return nil
            }
            let response = try handshake.writeMessage()
            if handshake.isComplete {
                try completeHandshake(handshake, state: &state)
            }
            return response
        }
    }

    public func encrypt(_ plaintext: Data) throws -> Data {
        try lock.withLock { state in
            let currentTime = now()
            if currentTime.timeIntervalSince(state.sessionStartTime) > DConnNoiseSecurityConstants.sessionTimeout {
                throw DConnNoiseError.sessionExpired
            }
            guard state.messageCount < DConnNoiseSecurityConstants.maxMessagesPerSession else {
                throw DConnNoiseError.sessionExhausted
            }
            guard plaintext.count <= DConnNoiseSecurityConstants.maxMessageSize else {
                throw DConnNoiseError.messageTooLarge
            }
            guard state.sessionState == .established, let cipher = state.sendCipher else {
                throw DConnNoiseError.notEstablished
            }
            let encrypted = try cipher.encrypt(plaintext: plaintext)
            state.messageCount &+= 1
            state.lastActivityTime = currentTime
            return encrypted
        }
    }

    public func decrypt(_ ciphertext: Data) throws -> Data {
        try lock.withLock { state in
            let currentTime = now()
            if currentTime.timeIntervalSince(state.sessionStartTime) > DConnNoiseSecurityConstants.sessionTimeout {
                throw DConnNoiseError.sessionExpired
            }
            guard ciphertext.count <= DConnNoiseSecurityConstants.maxMessageSize + DConnNoiseSecurityConstants.transportCiphertextOverhead else {
                throw DConnNoiseError.messageTooLarge
            }
            guard state.sessionState == .established, let cipher = state.receiveCipher else {
                throw DConnNoiseError.notEstablished
            }
            let plaintext = try cipher.decrypt(ciphertext: ciphertext)
            state.lastActivityTime = currentTime
            return plaintext
        }
    }

    public func encryptPayload(
        _ payload: DConnNoisePayload,
        allowExtendedPrivateMessage: Bool = true
    ) throws -> Data {
        let encoded = try DConnNoisePayloadCodec.encode(
            payload,
            allowExtendedPrivateMessage: allowExtendedPrivateMessage
        )
        return try encrypt(encoded)
    }

    public func decryptPayload(_ ciphertext: Data) throws -> DConnNoisePayload {
        let plaintext = try decrypt(ciphertext)
        return try DConnNoisePayloadCodec.decode(plaintext)
    }

    public func needsRenegotiation() -> Bool {
        lock.withLock { state in
            let msgThreshold = UInt64(Double(DConnNoiseSecurityConstants.maxMessagesPerSession) * 0.9)
            if state.messageCount >= msgThreshold { return true }
            let currentTime = now()
            if currentTime.timeIntervalSince(state.sessionStartTime) > DConnNoiseSecurityConstants.sessionTimeout * 0.9 {
                return true
            }
            return false
        }
    }

    public func reset() {
        lock.withLock { state in
            state.sessionState = .uninitialized
            state.handshakeState = nil
            state.sendCipher?.clearSensitiveData()
            state.receiveCipher?.clearSensitiveData()
            state.sendCipher = nil
            state.receiveCipher = nil
            state.handshakeHash = nil
            state.messageCount = 0
            let currentTime = now()
            state.sessionStartTime = currentTime
            state.lastActivityTime = currentTime
        }
    }

    private func completeHandshake(_ handshake: DConnNoiseHandshakeState, state: inout State) throws {
        let (send, receive, finalHash) = try handshake.finalizeTransportCiphers(useExtractedNonce: true)
        state.sendCipher = send
        state.receiveCipher = receive
        state.remoteStaticPublicKeyData = handshake.remoteStaticKeyData
        state.handshakeHash = finalHash
        state.sessionState = .established
        state.handshakeState = nil
        state.lastActivityTime = now()
    }
}
