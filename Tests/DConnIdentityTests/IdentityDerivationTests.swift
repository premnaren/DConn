import CryptoKit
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

        // Different device B at epoch 100
        let idB100 = try IdentityDerivationService.deriveApplicationPseudonym(deviceSecret: secretB, epoch: 100)
        let wireB100 = IdentityDerivationService.deriveNetworkPresenceID(from: idB100)
        #expect(idB100.hexString == "c33bcd8c455ae5d969ee07c8adc131ae")
        #expect(wireB100.hexString == "2dfdb8da3423add8")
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

    @Test("X25519 low-order and all-zero public keys are rejected")
    func weakPublicKeysRejected() {
        #expect(throws: IdentityDerivationError.invalidPublicKey) {
            _ = try IdentityDerivationService.validateX25519PublicKey(Data(repeating: 0x00, count: 32))
        }
        #expect(throws: IdentityDerivationError.invalidPublicKey) {
            _ = try IdentityDerivationService.validateX25519PublicKey(Data([0x01] + [UInt8](repeating: 0x00, count: 31)))
        }
        #expect(throws: IdentityDerivationError.invalidPublicKey) {
            _ = try IdentityDerivationService.validateX25519PublicKey(Data(repeating: 0xff, count: 32))
        }
        #expect(throws: IdentityDerivationError.invalidPublicKey) {
            _ = try IdentityDerivationService.validateX25519PublicKey(Data([0x01, 0x02]))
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
}
