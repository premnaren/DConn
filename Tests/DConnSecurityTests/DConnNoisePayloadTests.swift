//
// DConnNoisePayloadTests.swift
// DConnSecurityTests
//

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import DConnIdentity
import DConnSecurity
import Foundation
import Testing

@Suite("DConnNoisePayload codec and verification tests")
struct DConnNoisePayloadTests {
    @Test("Private message payload supports compact and extended UTF-8 encodings and rejects malformed inputs")
    func privateMessagePayloadRoundTripAndLimits() throws {
        let compact = try #require(DConnPrivateMessagePayload(messageID: "msg-1", content: "hello mesh"))
        #expect(compact.fitsCompactWireLimit)
        let compactEncoded = try DConnNoisePayloadCodec.encode(.privateMessage(compact))
        #expect(compactEncoded.first == DConnNoisePayloadType.privateMessage.rawValue)
        #expect(try DConnNoisePayloadCodec.decode(compactEncoded) == .privateMessage(compact))

        let extendedText = String(repeating: "x", count: 400)
        let extended = try #require(DConnPrivateMessagePayload(messageID: "msg-2", content: extendedText))
        #expect(!extended.fitsCompactWireLimit)
        #expect(throws: DConnNoisePayloadError.encodingFailed(.privateMessage)) {
            try DConnNoisePayloadCodec.encode(.privateMessage(extended), allowExtendedPrivateMessage: false)
        }
        let extendedEncoded = try DConnNoisePayloadCodec.encode(.privateMessage(extended), allowExtendedPrivateMessage: true)
        #expect(try DConnNoisePayloadCodec.decode(extendedEncoded) == .privateMessage(extended))

        // Invalid UTF-8 bytes in content tag 0x01 must fail closed.
        let invalidUTF8 = Data([DConnNoisePayloadType.privateMessage.rawValue, 0x00, 0x02, 0x69, 0x64, 0x01, 0x02, 0xFF, 0xFE])
        #expect(throws: DConnNoisePayloadError.malformedPayload(.privateMessage)) {
            try DConnNoisePayloadCodec.decode(invalidUTF8)
        }

        // Duplicate tag 0x01 & 0x02 or missing content must fail closed.
        let missingContent = Data([DConnNoisePayloadType.privateMessage.rawValue, 0x00, 0x02, 0x69, 0x64])
        #expect(throws: DConnNoisePayloadError.malformedPayload(.privateMessage)) {
            try DConnNoisePayloadCodec.decode(missingContent)
        }
    }

    @Test("Delivery receipts and read receipts validate UTF-8 and bounded message IDs")
    func receiptPayloads() throws {
        let delivered = DConnNoisePayload.delivered(messageID: "dm-42")
        let read = DConnNoisePayload.readReceipt(messageID: "dm-42")
        let dBytes = try DConnNoisePayloadCodec.encode(delivered)
        let rBytes = try DConnNoisePayloadCodec.encode(read)
        #expect(try DConnNoisePayloadCodec.decode(dBytes) == delivered)
        #expect(try DConnNoisePayloadCodec.decode(rBytes) == read)

        #expect(throws: DConnNoisePayloadError.encodingFailed(.delivered)) {
            try DConnNoisePayloadCodec.encode(.delivered(messageID: ""))
        }
        #expect(throws: DConnNoisePayloadError.malformedPayload(.readReceipt)) {
            try DConnNoisePayloadCodec.decode(Data([DConnNoisePayloadType.readReceipt.rawValue]))
        }
    }

    @Test("Verify challenge and signed verify response reject low-order keys and verify Ed25519 signatures")
    func verifyChallengeAndResponse() throws {
        let noisePriv = Curve25519.KeyAgreement.PrivateKey()
        let signPriv = Curve25519.Signing.PrivateKey()
        let otherSignPriv = Curve25519.Signing.PrivateKey()
        let nonce = Data(repeating: 0xAB, count: 24)
        let keyHex = noisePriv.publicKey.rawRepresentation.dconnHexString()

        let challenge = try #require(DConnVerifyChallengePayload(noiseStaticPublicKeyHex: keyHex, nonce: nonce))
        let encodedChallenge = try DConnNoisePayloadCodec.encode(.verifyChallenge(challenge))
        #expect(try DConnNoisePayloadCodec.decode(encodedChallenge) == .verifyChallenge(challenge))

        // Low-order/all-zero key and short nonce rejected.
        let zeroHex = Data(repeating: 0x00, count: 32).dconnHexString()
        #expect(DConnVerifyChallengePayload(noiseStaticPublicKeyHex: zeroHex, nonce: nonce) == nil)
        #expect(DConnVerifyChallengePayload(noiseStaticPublicKeyHex: keyHex, nonce: Data(repeating: 1, count: 8)) == nil)

        let response = try DConnVerifyResponsePayload.createSigned(
            noiseStaticPublicKeyHex: keyHex,
            nonce: nonce,
            signingPrivateKey: signPriv.rawRepresentation
        )
        #expect(response.verifySignature(signingPublicKey: signPriv.publicKey.rawRepresentation))
        #expect(!response.verifySignature(signingPublicKey: otherSignPriv.publicKey.rawRepresentation))

        let encodedResponse = try DConnNoisePayloadCodec.encode(.verifyResponse(response))
        guard case .verifyResponse(let decodedResponse) = try DConnNoisePayloadCodec.decode(encodedResponse) else {
            Issue.record("Expected .verifyResponse")
            return
        }
        #expect(decodedResponse == response)
        #expect(decodedResponse.verifySignature(signingPublicKey: signPriv.publicKey.rawRepresentation))
    }

    @Test("Authenticated peer state validates Ed25519 key and capabilities")
    func authenticatedPeerStatePayload() throws {
        let signPriv = Curve25519.Signing.PrivateKey()
        let state = try #require(
            DConnAuthenticatedPeerStatePayload(
                capabilities: .dconnDefault,
                signingPublicKey: signPriv.publicKey.rawRepresentation
            )
        )
        let encoded = try DConnNoisePayloadCodec.encode(.authenticatedPeerState(state))
        #expect(try DConnNoisePayloadCodec.decode(encoded) == .authenticatedPeerState(state))

        // All-zero Ed25519 public key or empty capabilities rejected.
        #expect(
            DConnAuthenticatedPeerStatePayload(
                capabilities: .dconnDefault,
                signingPublicKey: Data(repeating: 0, count: 32)
            ) == nil
        )
        #expect(
            DConnAuthenticatedPeerStatePayload(
                capabilities: [],
                signingPublicKey: signPriv.publicKey.rawRepresentation
            ) == nil
        )
    }

    @Test("IdentityTransitionProof embeds as 194-byte typed payload (0x26) inside Noise")
    func identityTransitionProofPayload() throws {
        let ki = Data(repeating: 0x33, count: 32)
        let epoch: UInt64 = 77
        let pseudonym = try IdentityDerivationService.deriveApplicationPseudonym(deviceSecret: ki, epoch: epoch)
        let wireID = IdentityDerivationService.deriveNetworkPresenceID(from: pseudonym)
        let noisePub = Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation
        let signPriv = Curve25519.Signing.PrivateKey()
        let bindingCtx = Data(repeating: 0x5C, count: 32)

        let preimage = try IdentityDerivationService.canonicalTransitionBindingMessage(
            epoch: epoch,
            wirePresenceID: wireID,
            applicationPseudonym: pseudonym,
            noiseStaticPublicKey: noisePub,
            bindingContext: bindingCtx
        )
        let sig = try Data(signPriv.signature(for: preimage))

        let proof = IdentityTransitionProof(
            epoch: epoch,
            wirePresenceID: wireID,
            applicationPseudonym: pseudonym,
            noiseStaticPublicKey: noisePub,
            signingPublicKey: signPriv.publicKey.rawRepresentation,
            bindingContext: bindingCtx,
            signature: sig
        )
        let encoded = try DConnNoisePayloadCodec.encode(.identityTransitionProof(proof))
        #expect(encoded.count == 1 + 193)
        #expect(encoded.first == DConnNoisePayloadType.identityTransitionProof.rawValue)
        #expect(try DConnNoisePayloadCodec.decode(encoded) == .identityTransitionProof(proof))

        #expect(throws: DConnNoisePayloadError.emptyPayload) {
            try DConnNoisePayloadCodec.decode(Data())
        }
        #expect(throws: DConnNoisePayloadError.unsupportedType(0xFF)) {
            try DConnNoisePayloadCodec.decode(Data([0xFF, 0x01]))
        }
    }
}
