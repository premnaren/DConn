//
// DConnNoiseEngineTests.swift
// DConnSecurityTests
//

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import DConnIdentity
import DConnSecurity
import DConnTestSupport
import Foundation
import Synchronization
import Testing

@Suite("DConnNoiseEngine XX/X handshake, replay window, and session binding tests")
struct DConnNoiseEngineTests {
    @Test("Noise XX completes 3-flight handshake with identical 32-byte handshakeHash and binds IdentityTransitionProof")
    func noiseXXHandshakeAndSessionBoundProof() throws {
        let now = Date(timeIntervalSince1970: 1_750_000_000)
        let clock = Mutex(now)

        let aliceManager = try DynamicIdentityManager(secretStore: InMemoryIdentitySecretStore(), now: { clock.withLock { $0 } })
        let bobManager = try DynamicIdentityManager(secretStore: InMemoryIdentitySecretStore(), now: { clock.withLock { $0 } })

        let aliceSession = DConnNoiseSession(role: .initiator, staticKeyProvider: aliceManager, now: { clock.withLock { $0 } })
        let bobSession = DConnNoiseSession(role: .responder, staticKeyProvider: bobManager, now: { clock.withLock { $0 } })

        let msg1 = try aliceSession.startHandshake()
        #expect(msg1.count == 32)
        #expect(!aliceSession.isEstablished)

        let msg2 = try #require(try bobSession.processHandshakeMessage(msg1))
        #expect(msg2.count == 96) // 32 (e) + 48 (enc s) + 16 (enc empty payload tag)
        #expect(!bobSession.isEstablished)

        let msg3 = try #require(try aliceSession.processHandshakeMessage(msg2))
        #expect(msg3.count == 64) // 48 (enc s) + 16 (enc empty payload tag)
        #expect(aliceSession.isEstablished)
        #expect(aliceSession.remoteStaticPublicKeyData == bobManager.longTermPublicIdentity.noiseStaticPublicKey)

        let responderFinal = try bobSession.processHandshakeMessage(msg3)
        #expect(responderFinal == nil)
        #expect(bobSession.isEstablished)
        #expect(bobSession.remoteStaticPublicKeyData == aliceManager.longTermPublicIdentity.noiseStaticPublicKey)

        // Exact 32-byte handshake hash must match on both endpoints (`IDENTITY_TRANSITION_AUDIT.md` D-03).
        let aliceHash = try #require(aliceSession.handshakeHash)
        let bobHash = try #require(bobSession.handshakeHash)
        #expect(aliceHash.count == 32)
        #expect(aliceHash == bobHash)

        // Alice creates an IdentityTransitionProof bound to `aliceHash` and sends it inside Noise ciphertext.
        let proof = try aliceManager.signTransitionProof(bindingContext: aliceHash, at: now)
        let cipherProof = try aliceSession.encryptPayload(.identityTransitionProof(proof))
        let decryptedPayload = try bobSession.decryptPayload(cipherProof)
        guard case .identityTransitionProof(let decodedProof) = decryptedPayload else {
            Issue.record("Expected .identityTransitionProof payload")
            return
        }

        let verifier = IdentityTransitionManager(configuration: .balanced)
        let applied = try verifier.verifyAndApplyTransitionProof(
            decodedProof,
            expectedSessionNoisePublicKey: try #require(bobSession.remoteStaticPublicKeyData),
            expectedBindingContext: bobHash,
            at: now
        )
        #expect(applied.isFirstAuthenticatedBinding)

        // Reusing that proof under another session's handshakeHash must fail closed.
        let secondAliceSession = DConnNoiseSession(role: .initiator, staticKeyProvider: aliceManager)
        let secondBobSession = DConnNoiseSession(role: .responder, staticKeyProvider: bobManager)
        let f1 = try secondAliceSession.startHandshake()
        let f2 = try #require(try secondBobSession.processHandshakeMessage(f1))
        let f3 = try #require(try secondAliceSession.processHandshakeMessage(f2))
        _ = try secondBobSession.processHandshakeMessage(f3)
        let secondHash = try #require(secondBobSession.handshakeHash)
        #expect(secondHash != bobHash)

        #expect(throws: IdentityTransitionError.bindingContextMismatch) {
            try verifier.verifyAndApplyTransitionProof(
                decodedProof,
                expectedSessionNoisePublicKey: aliceManager.longTermPublicIdentity.noiseStaticPublicKey,
                expectedBindingContext: secondHash,
                at: now
            )
        }
    }

    @Test("Noise X one-way pattern encrypts for known static key and rejects mismatched responder")
    func noiseXPatternAndMismatch() throws {
        let senderPriv = Curve25519.KeyAgreement.PrivateKey()
        let recipientPriv = Curve25519.KeyAgreement.PrivateKey()
        let wrongPriv = Curve25519.KeyAgreement.PrivateKey()

        let senderProvider = try RawCurve25519StaticKeyProvider(privateKeyData: senderPriv.rawRepresentation)
        let recipientProvider = try RawCurve25519StaticKeyProvider(privateKeyData: recipientPriv.rawRepresentation)
        let wrongProvider = try RawCurve25519StaticKeyProvider(privateKeyData: wrongPriv.rawRepresentation)

        let initiator = try DConnNoiseHandshakeState(
            role: .initiator,
            pattern: .X,
            staticKeyProvider: senderProvider,
            remoteStaticPublicKey: recipientPriv.publicKey.rawRepresentation
        )
        let oneShot = try initiator.writeMessage(payload: Data("sealed-courier".utf8))
        #expect(initiator.isComplete)

        let wrongResponder = try DConnNoiseHandshakeState(
            role: .responder,
            pattern: .X,
            staticKeyProvider: wrongProvider
        )
        #expect(throws: DConnNoiseError.authenticationFailure) {
            try wrongResponder.readMessage(oneShot)
        }

        let validResponder = try DConnNoiseHandshakeState(
            role: .responder,
            pattern: .X,
            staticKeyProvider: recipientProvider
        )
        let plaintext = try validResponder.readMessage(oneShot)
        #expect(plaintext == Data("sealed-courier".utf8))
        #expect(validResponder.remoteStaticKeyData == senderPriv.publicKey.rawRepresentation)
    }

    @Test("Sliding-window replay bitmap rejects duplicate nonces, stale nonces > 1024, and invalid AEAD tags atomically")
    func replayBitmapAndAEADTampers() throws {
        let key = SymmetricKey(size: .bits256)
        let sender = DConnNoiseCipherState(key: key, useExtractedNonce: true)
        let receiver = DConnNoiseCipherState(key: key, useExtractedNonce: true)

        var frames: [Data] = []
        frames.reserveCapacity(1_030)
        for i in 0..<1_030 {
            frames.append(try sender.encrypt(plaintext: Data("msg-\(i)".utf8)))
        }

        // Receive nonce 0 and tamper with nonce 1 before authenticating; nonce 1 must still work untampered.
        #expect(try receiver.decrypt(ciphertext: frames[0]) == Data("msg-0".utf8))
        var tamperedOne = frames[1]
        tamperedOne[tamperedOne.count - 1] ^= 0xFF
        #expect(throws: DConnNoiseError.authenticationFailure) {
            try receiver.decrypt(ciphertext: tamperedOne)
        }
        #expect(try receiver.decrypt(ciphertext: frames[1]) == Data("msg-1".utf8))

        // Replay nonce 1 -> rejected.
        #expect(throws: DConnNoiseError.replayDetected) {
            try receiver.decrypt(ciphertext: frames[1])
        }

        // Receive nonces out-of-order: 5 first, then 3 -> both accepted once, duplicate 3 rejected.
        #expect(try receiver.decrypt(ciphertext: frames[5]) == Data("msg-5".utf8))
        #expect(try receiver.decrypt(ciphertext: frames[3]) == Data("msg-3".utf8))
        #expect(throws: DConnNoiseError.replayDetected) {
            try receiver.decrypt(ciphertext: frames[3])
        }

        // Advance past 1024 window (`frames[1029]`): nonce `2` becomes too old (>1024 behind 1029).
        #expect(try receiver.decrypt(ciphertext: frames[1_029]) == Data("msg-1029".utf8))
        #expect(throws: DConnNoiseError.replayDetected) {
            try receiver.decrypt(ciphertext: frames[2])
        }
    }

    @Test("Low-order ephemeral keys and expired sessions fail closed")
    func rejectsWeakEphemeralAndExpiredSession() throws {
        let now = Mutex(Date(timeIntervalSince1970: 10_000))
        let alice = try RawCurve25519StaticKeyProvider(privateKeyData: Curve25519.KeyAgreement.PrivateKey().rawRepresentation)
        let bob = try RawCurve25519StaticKeyProvider(privateKeyData: Curve25519.KeyAgreement.PrivateKey().rawRepresentation)

        let responder = DConnNoiseSession(role: .responder, staticKeyProvider: bob, now: { now.withLock { $0 } })
        #expect(throws: DConnNoiseError.invalidPublicKey) {
            try responder.processHandshakeMessage(Data(repeating: 0x00, count: 32))
        }

        let sA = DConnNoiseSession(role: .initiator, staticKeyProvider: alice, now: { now.withLock { $0 } })
        let sB = DConnNoiseSession(role: .responder, staticKeyProvider: bob, now: { now.withLock { $0 } })
        let f1 = try sA.startHandshake()
        let f2 = try #require(try sB.processHandshakeMessage(f1))
        let f3 = try #require(try sA.processHandshakeMessage(f2))
        _ = try sB.processHandshakeMessage(f3)

        // Advance 24h + 1s -> sessionExpired.
        now.withLock { $0 = $0.addingTimeInterval(DConnNoiseSecurityConstants.sessionTimeout + 1) }
        #expect(throws: DConnNoiseError.sessionExpired) {
            try sA.encrypt(Data("after-expiry".utf8))
        }
    }

    @Test("Concurrent encryption and decryption across session remain thread-safe")
    func concurrentEncryptDecryptSafety() async throws {
        let sA = DConnNoiseSession(
            role: .initiator,
            staticKeyProvider: try RawCurve25519StaticKeyProvider(privateKeyData: Curve25519.KeyAgreement.PrivateKey().rawRepresentation)
        )
        let sB = DConnNoiseSession(
            role: .responder,
            staticKeyProvider: try RawCurve25519StaticKeyProvider(privateKeyData: Curve25519.KeyAgreement.PrivateKey().rawRepresentation)
        )
        let f1 = try sA.startHandshake()
        let f2 = try #require(try sB.processHandshakeMessage(f1))
        let f3 = try #require(try sA.processHandshakeMessage(f2))
        _ = try sB.processHandshakeMessage(f3)

        let ciphertexts = try await withThrowingTaskGroup(of: (Int, Data).self, returning: [(Int, Data)].self) { group in
            for idx in 0..<24 {
                group.addTask {
                    let ct = try sA.encrypt(Data("item-\(idx)".utf8))
                    return (idx, ct)
                }
            }
            var collected: [(Int, Data)] = []
            for try await pair in group {
                collected.append(pair)
            }
            return collected
        }
        #expect(ciphertexts.count == 24)
        for (idx, ct) in ciphertexts {
            #expect(try sB.decrypt(ct) == Data("item-\(idx)".utf8))
        }
    }
}
