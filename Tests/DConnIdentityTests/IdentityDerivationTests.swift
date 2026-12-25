#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation
import Testing
@testable import DConnIdentity

@Suite("IdentityDerivationService tests")
struct IdentityDerivationTests {
    private let secretA = Data((0..<32).map { UInt8($0 + 1) })         // 0x01...0x20
    private let secretB = Data((0..<32).map { UInt8(0xA0 &+ $0) })     // 0xA0...0xBF

    @Test("application pseudonym and wire presence match cross-verified reference vectors")
    func referenceVectorsMatchPythonImplementation() throws {
        // Epoch 0
        let idA0 = try IdentityDerivationService.deriveApplicationPseudonym(deviceSecret: secretA, epoch: 0)
        let wireA0 = IdentityDerivationService.deriveNetworkPresenceID(from: idA0)
        #expect(idA0.rawData.count == 16)
        #expect(wireA0.rawData.count == 8)
        #expect(idA0.hexString == "97f2744899ac647352bd44f14bfdef26")
        #expect(wireA0.hexString == "a61dc2dcf366b869")

        // Epoch 1
        let idA1 = try IdentityDerivationService.deriveApplicationPseudonym(deviceSecret: secretA, epoch: 1)
        let wireA1 = IdentityDerivationService.deriveNetworkPresenceID(from: idA1)
        #expect(idA1.hexString == "ea122fe2d25d32b34e832364ee8a5b85")
        #expect(wireA1.hexString == "257d823cf862380b")

        // Epoch 100
        let idA100 = try IdentityDerivationService.deriveApplicationPseudonym(deviceSecret: secretA, epoch: 100)
        let wireA100 = IdentityDerivationService.deriveNetworkPresenceID(from: idA100)
        #expect(idA100.hexString == "d4f754516c1f52483e76fc54620dfdc1")
        #expect(wireA100.hexString == "936b4ca8fea137db")

        // Epoch 101
        let idA101 = try IdentityDerivationService.deriveApplicationPseudonym(deviceSecret: secretA, epoch: 101)
        let wireA101 = IdentityDerivationService.deriveNetworkPresenceID(from: idA101)
        #expect(idA101.hexString == "18afb324d296af000756ee245edefec0")
        #expect(wireA101.hexString == "f44191f70ab031e2")

        // Epoch 495555 and >32-bit epoch 4294967303 (2^32 + 7)
        let idA495555 = try IdentityDerivationService.deriveApplicationPseudonym(deviceSecret: secretA, epoch: 495_555)
        let wireA495555 = IdentityDerivationService.deriveNetworkPresenceID(from: idA495555)
        #expect(idA495555.hexString == "5c4bf15299d395150e471bd9e34ce429")
        #expect(wireA495555.hexString == "672efd0a85c7f5b0")

        let idAHigh = try IdentityDerivationService.deriveApplicationPseudonym(deviceSecret: secretA, epoch: (1 << 32) + 7)
        let wireAHigh = IdentityDerivationService.deriveNetworkPresenceID(from: idAHigh)
        #expect(idAHigh.hexString == "66d978d460cc1812c9591ded97978871")
        #expect(wireAHigh.hexString == "c1b201e9b1eb1c6f")

        // Different device B at epoch 100
        let idB100 = try IdentityDerivationService.deriveApplicationPseudonym(deviceSecret: secretB, epoch: 100)
        let wireB100 = IdentityDerivationService.deriveNetworkPresenceID(from: idB100)
        #expect(idB100.hexString == "c33bcd8c455ae5d969ee07c8adc131ae")
        #expect(wireB100.hexString == "2dfdb8da3423add8")

        // Challenge binding context & 124-byte transition preimage SHA-256 vector
        let challengeContext = try IdentityDerivationService.challengeBindingContext(
            verifierNoiseStaticPublicKey: Data(repeating: 0x12, count: 32),
            challengeNonce: Data(repeating: 0x34, count: 16)
        )
        #expect(
            challengeContext.dconnHexString()
                == "f94774386f5ca4a68e77b9c59654599064f2c2bd3cd0ba0a11c8748d15bbafba"
        )
        let preimage = try IdentityDerivationService.canonicalTransitionBindingMessage(
            epoch: 100,
            wirePresenceID: wireA100,
            applicationPseudonym: idA100,
            noiseStaticPublicKey: Data(repeating: 0x0A, count: 32),
            bindingContext: challengeContext
        )
        #expect(preimage.count == 124)
        #expect(
            Data(SHA256.hash(data: preimage)).dconnHexString()
                == "ddfde5fafdbdeddc1d09c99ae6b0d8861b1ca9569d9da346651b09b11a3f7dea"
        )
    }

    @Test("same device same epoch is deterministic; different epochs and devices diverge")
    func determinismAndIsolation() throws {
        let first = try IdentityDerivationService.deriveApplicationPseudonym(deviceSecret: secretA, epoch: 42)
        let second = try IdentityDerivationService.deriveApplicationPseudonym(deviceSecret: secretA, epoch: 42)
        #expect(first == second)

        let nextEpoch = try IdentityDerivationService.deriveApplicationPseudonym(deviceSecret: secretA, epoch: 43)
        #expect(first != nextEpoch)
        #expect(
            IdentityDerivationService.deriveNetworkPresenceID(from: first)
                != IdentityDerivationService.deriveNetworkPresenceID(from: nextEpoch)
        )

        let otherDevice = try IdentityDerivationService.deriveApplicationPseudonym(deviceSecret: secretB, epoch: 42)
        #expect(first != otherDevice)

        let customDomain = try IdentityDerivationService.deriveApplicationPseudonym(
            deviceSecret: secretA,
            epoch: 42,
            applicationDomain: Data("dconn-other-domain".utf8)
        )
        #expect(first != customDomain)
    }

    @Test("secret length validation rejects malformed Ki")
    func invalidSecretLengthRejected() {
        #expect(throws: IdentityDerivationError.invalidDeviceSecretLength(expected: 32, actual: 16)) {
            _ = try IdentityDerivationService.deriveApplicationPseudonym(
                deviceSecret: Data(repeating: 0x01, count: 16),
                epoch: 1
            )
        }
    }

    @Test("X25519 low-order, all-zero, and malformed Ed25519/X25519 public keys are rejected")
    func weakPublicKeysRejected() {
        let lowOrderPoints: [Data] = [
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

        let validLocal = Curve25519.KeyAgreement.PrivateKey().rawRepresentation
        for point in lowOrderPoints {
            #expect(throws: IdentityDerivationError.invalidPublicKey) {
                _ = try IdentityDerivationService.validateX25519PublicKey(point)
            }
            #expect(throws: IdentityDerivationError.invalidPublicKey) {
                _ = try IdentityDerivationService.deriveFingerprint(noiseStaticPublicKey: point)
            }
            #expect(throws: IdentityDerivationError.invalidPublicKey) {
                _ = try IdentityDerivationService.derivePairwiseRecognitionKey(
                    localNoiseStaticPrivateKey: validLocal,
                    remoteNoiseStaticPublicKey: point
                )
            }
        }
        #expect(throws: IdentityDerivationError.invalidPublicKey) {
            _ = try IdentityDerivationService.validateX25519PublicKey(Data([0x01, 0x02]))
        }
        #expect(throws: IdentityDerivationError.invalidPublicKey) {
            _ = try IdentityDerivationService.validateEd25519PublicKey(Data(repeating: 0x00, count: 32))
        }
        #expect(throws: IdentityDerivationError.invalidPublicKey) {
            _ = try IdentityDerivationService.validateEd25519PublicKey(Data(repeating: 0x01, count: 16))
        }
    }

    @Test("pairwise recognition tags are directional, epoch-bound, wireID-bound, and constant-width")
    func pairwiseRecognitionTagProperties() throws {
        let pubA = Data(repeating: 0x0A, count: 32)
        let pubB = Data(repeating: 0x0B, count: 32)
        let wireA = try #require(NetworkPresenceID(rawData: Data(repeating: 0xA1, count: 8)))

        let shared = Data(repeating: 0x42, count: 32)
        let recognitionKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: shared),
            info: DConnIdentityConstants.recognitionKeyInfo,
            outputByteCount: 32
        ).withUnsafeBytes { Data($0) }
        #expect(recognitionKey.dconnHexString() == "5835f9af5f3124f56735f85b50a05607f8a9f2f7aafbea569d7699ea6db4eaf1")

        let tagAB = try IdentityDerivationService.deriveRecognitionTag(
            recognitionKey: recognitionKey,
            epoch: 100,
            senderNoiseStaticPublicKey: pubA,
            recipientNoiseStaticPublicKey: pubB,
            wirePresenceID: wireA
        )
        let tagBA = try IdentityDerivationService.deriveRecognitionTag(
            recognitionKey: recognitionKey,
            epoch: 100,
            senderNoiseStaticPublicKey: pubB,
            recipientNoiseStaticPublicKey: pubA,
            wirePresenceID: wireA
        )
        #expect(tagAB.dconnHexString() == "2acb0a12c53facc4")
        #expect(tagBA.dconnHexString() == "3f02d74cf5ad586e")
        #expect(tagAB != tagBA)

        // Fixed-width 64-byte block regardless of peer count.
        let zeroBlock = IdentityDerivationService.buildTagBlock(tags: [])
        let oneBlock = IdentityDerivationService.buildTagBlock(tags: [tagAB])
        #expect(zeroBlock.count == 64)
        #expect(oneBlock.count == 64)

        // Matches under expected sender/recipient/wireID, rejects tampered wireID or swapped direction.
        #expect(IdentityDerivationService.blockMatches(
            oneBlock,
            recognitionKey: recognitionKey,
            senderNoiseStaticPublicKey: pubA,
            recipientNoiseStaticPublicKey: pubB,
            wirePresenceID: wireA,
            candidateEpochs: [99, 100, 101]
        ))
        let wrongWire = try #require(NetworkPresenceID(rawData: Data(repeating: 0xFF, count: 8)))
        #expect(!IdentityDerivationService.blockMatches(
            oneBlock,
            recognitionKey: recognitionKey,
            senderNoiseStaticPublicKey: pubA,
            recipientNoiseStaticPublicKey: pubB,
            wirePresenceID: wrongWire,
            candidateEpochs: [99, 100, 101]
        ))
        #expect(!IdentityDerivationService.blockMatches(
            oneBlock,
            recognitionKey: recognitionKey,
            senderNoiseStaticPublicKey: pubB,
            recipientNoiseStaticPublicKey: pubA,
            wirePresenceID: wireA,
            candidateEpochs: [99, 100, 101]
        ))
    }

    @Test("real X25519 keypairs derive identical pairwise recognition keys")
    func x25519RecognitionKeySymmetry() throws {
        let alice = Curve25519.KeyAgreement.PrivateKey()
        let bob = Curve25519.KeyAgreement.PrivateKey()

        let keyAlice = try IdentityDerivationService.derivePairwiseRecognitionKey(
            localNoiseStaticPrivateKey: alice.rawRepresentation,
            remoteNoiseStaticPublicKey: bob.publicKey.rawRepresentation
        )
        let keyBob = try IdentityDerivationService.derivePairwiseRecognitionKey(
            localNoiseStaticPrivateKey: bob.rawRepresentation,
            remoteNoiseStaticPublicKey: alice.publicKey.rawRepresentation
        )
        #expect(keyAlice == keyBob)
        #expect(keyAlice.count == 32)
    }

    @Test("negative input validation, hex decoding, and domain separation enforcement")
    func negativeValidationAcrossDerivationPrimitives() throws {
        #expect(throws: IdentityDerivationError.invalidDomainSeparationConstant) {
            _ = try IdentityDerivationService.deriveApplicationPseudonym(
                deviceSecret: secretA,
                epoch: 0,
                applicationDomain: Data()
            )
        }
        #expect(throws: IdentityDerivationError.invalidPrivateKey) {
            _ = try IdentityDerivationService.derivePairwiseRecognitionKey(
                localNoiseStaticPrivateKey: Data(repeating: 0x01, count: 16),
                remoteNoiseStaticPublicKey: Data(repeating: 0x0A, count: 32)
            )
        }
        let wire = try IdentityDerivationService.deriveNetworkPresenceID(
            from: try IdentityDerivationService.deriveApplicationPseudonym(deviceSecret: secretA, epoch: 1)
        )
        let id = try IdentityDerivationService.deriveApplicationPseudonym(deviceSecret: secretA, epoch: 1)

        #expect(throws: IdentityDerivationError.invalidRecognitionKeyLength(expected: 32, actual: 31)) {
            _ = try IdentityDerivationService.deriveRecognitionTag(
                recognitionKey: Data(repeating: 0x42, count: 31),
                epoch: 1,
                senderNoiseStaticPublicKey: Data(repeating: 0x0A, count: 32),
                recipientNoiseStaticPublicKey: Data(repeating: 0x0B, count: 32),
                wirePresenceID: wire
            )
        }
        #expect(throws: IdentityDerivationError.invalidPublicKey) {
            _ = try IdentityDerivationService.deriveRecognitionTag(
                recognitionKey: Data(repeating: 0x42, count: 32),
                epoch: 1,
                senderNoiseStaticPublicKey: Data(repeating: 0x0A, count: 31),
                recipientNoiseStaticPublicKey: Data(repeating: 0x0B, count: 32),
                wirePresenceID: wire
            )
        }
        #expect(throws: IdentityDerivationError.invalidChallengeNonceLength(minimum: 16, actual: 15)) {
            _ = try IdentityDerivationService.challengeBindingContext(
                verifierNoiseStaticPublicKey: Data(repeating: 0x12, count: 32),
                challengeNonce: Data(repeating: 0x34, count: 15)
            )
        }
        #expect(throws: IdentityDerivationError.invalidPublicKey) {
            _ = try IdentityDerivationService.challengeBindingContext(
                verifierNoiseStaticPublicKey: Data(repeating: 0x00, count: 32),
                challengeNonce: Data(repeating: 0x34, count: 16)
            )
        }
        #expect(throws: IdentityDerivationError.invalidPublicKey) {
            _ = try IdentityDerivationService.canonicalTransitionBindingMessage(
                epoch: 1,
                wirePresenceID: wire,
                applicationPseudonym: id,
                noiseStaticPublicKey: Data(repeating: 0x0A, count: 31),
                bindingContext: Data(repeating: 0x55, count: 32)
            )
        }
        #expect(throws: IdentityDerivationError.invalidBindingContextLength(expected: 32, actual: 16)) {
            _ = try IdentityDerivationService.canonicalTransitionBindingMessage(
                epoch: 1,
                wirePresenceID: wire,
                applicationPseudonym: id,
                noiseStaticPublicKey: Data(repeating: 0x0A, count: 32),
                bindingContext: Data(repeating: 0x55, count: 16)
            )
        }

        #expect(ApplicationPseudonym(rawData: Data(repeating: 0, count: 15)) == nil)
        #expect(NetworkPresenceID(rawData: Data(repeating: 0, count: 9)) == nil)
        #expect(IdentityFingerprint(rawData: Data(repeating: 0, count: 31)) == nil)
        #expect(Data(dconnHex: "  0xAbCdEf \n")?.dconnHexString() == "abcdef")
        #expect(Data(dconnHex: "0X00ff")?.dconnHexString() == "00ff")
        #expect(Data(dconnHex: "")?.isEmpty == true)
        #expect(Data(dconnHex: "abc") == nil)
        #expect(Data(dconnHex: "zzzz") == nil)
    }

    @Test("randomized multi-pair X25519 recognition keys and shuffled 8-slot blocks maintain symmetry and uniqueness")
    func randomizedPairwiseSymmetryAndBlockUniqueness() throws {
        var distinctKeys = Set<Data>()
        let epoch: UInt64 = 777
        for _ in 0..<25 {
            let a = Curve25519.KeyAgreement.PrivateKey()
            let b = Curve25519.KeyAgreement.PrivateKey()
            let kAB = try IdentityDerivationService.derivePairwiseRecognitionKey(
                localNoiseStaticPrivateKey: a.rawRepresentation,
                remoteNoiseStaticPublicKey: b.publicKey.rawRepresentation
            )
            let kBA = try IdentityDerivationService.derivePairwiseRecognitionKey(
                localNoiseStaticPrivateKey: b.rawRepresentation,
                remoteNoiseStaticPublicKey: a.publicKey.rawRepresentation
            )
            #expect(kAB == kBA)
            #expect(!IdentityDerivationService.constantTimeIsZero(kAB))
            distinctKeys.insert(kAB)
        }
        #expect(distinctKeys.count == 25)

        let sender = Curve25519.KeyAgreement.PrivateKey()
        let senderWire = try #require(NetworkPresenceID(rawData: IdentityDerivationService.secureRandomBytes(8)))
        var peers: [(priv: Curve25519.KeyAgreement.PrivateKey, key: Data)] = []
        var tags: [Data] = []
        for _ in 0..<DConnIdentityConstants.tagSlotCount {
            let recipient = Curve25519.KeyAgreement.PrivateKey()
            let recognitionKey = try IdentityDerivationService.derivePairwiseRecognitionKey(
                localNoiseStaticPrivateKey: sender.rawRepresentation,
                remoteNoiseStaticPublicKey: recipient.publicKey.rawRepresentation
            )
            let tag = try IdentityDerivationService.deriveRecognitionTag(
                recognitionKey: recognitionKey,
                epoch: epoch,
                senderNoiseStaticPublicKey: sender.publicKey.rawRepresentation,
                recipientNoiseStaticPublicKey: recipient.publicKey.rawRepresentation,
                wirePresenceID: senderWire
            )
            peers.append((recipient, recognitionKey))
            tags.append(tag)
        }

        let block = IdentityDerivationService.buildTagBlock(tags: tags)
        #expect(block.count == 64)
        for (recipient, recognitionKey) in peers {
            #expect(IdentityDerivationService.blockMatches(
                block,
                recognitionKey: recognitionKey,
                senderNoiseStaticPublicKey: sender.publicKey.rawRepresentation,
                recipientNoiseStaticPublicKey: recipient.publicKey.rawRepresentation,
                wirePresenceID: senderWire,
                candidateEpochs: [epoch - 1, epoch, epoch + 1]
            ))
            #expect(!IdentityDerivationService.blockMatches(
                block,
                recognitionKey: recognitionKey,
                senderNoiseStaticPublicKey: sender.publicKey.rawRepresentation,
                recipientNoiseStaticPublicKey: recipient.publicKey.rawRepresentation,
                wirePresenceID: senderWire,
                candidateEpochs: [epoch + 2]
            ))
        }
    }

    @Test("constant-time equality and zero-check distinguish single-bit differences and length mismatches")
    func constantTimeComparisonPrimitives() {
        let base = Data([0x10, 0x20, 0x30, 0x40])
        #expect(IdentityDerivationService.constantTimeEquals(base, base))
        #expect(IdentityDerivationService.constantTimeEquals(Data(), Data()))
        #expect(!IdentityDerivationService.constantTimeEquals(base, Data([0x11, 0x20, 0x30, 0x40])))
        #expect(!IdentityDerivationService.constantTimeEquals(base, Data([0x10, 0x20, 0x31, 0x40])))
        #expect(!IdentityDerivationService.constantTimeEquals(base, Data([0x10, 0x20, 0x30, 0x41])))
        #expect(!IdentityDerivationService.constantTimeEquals(base, Data([0x10, 0x20, 0x30])))

        #expect(IdentityDerivationService.constantTimeIsZero(Data(repeating: 0, count: 32)))
        #expect(!IdentityDerivationService.constantTimeIsZero(Data([UInt8](repeating: 0, count: 31) + [0x01])))
    }
}
