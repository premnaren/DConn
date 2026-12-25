//
// DConnPrivacyTests.swift
// DConnPrivacyTests
//

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import DConnIdentity
import DConnPrivacy
import Foundation
import Testing

@Suite("DConnPrivacy padding, restricted announcements, and metadata tests")
struct DConnPrivacyTests {
    @Test("Message padding selects 256-byte buckets up to 2048 and rejects corrupt PKCS#7 trailers")
    func messagePaddingBucketsAndValidation() {
        #expect(DConnMessagePadding.optimalBlockSize(for: 0) == 256)
        #expect(DConnMessagePadding.optimalBlockSize(for: 1) == 256)
        #expect(DConnMessagePadding.optimalBlockSize(for: 255) == 256)
        #expect(DConnMessagePadding.optimalBlockSize(for: 256) == 256)
        #expect(DConnMessagePadding.optimalBlockSize(for: 257) == 512)
        #expect(DConnMessagePadding.optimalBlockSize(for: 2048) == 2048)
        #expect(DConnMessagePadding.optimalBlockSize(for: 2049) == 2049)

        // Strictly-under-bucket lengths (and exact-bucket non-PKCS7-ending inputs) roundtrip losslessly.
        for rawLength in [1, 17, 255, 500, 1024, 1900] {
            // Byte pattern ends in `0x00` so an unpadded exact-bucket block (1024 B) is not mistaken for PKCS#7 padding.
            var original = Data(repeating: 0xAA, count: rawLength)
            original[rawLength - 1] = 0x00
            let target = DConnMessagePadding.optimalBlockSize(for: original.count)
            let padded = DConnMessagePadding.pad(original, toSize: target)
            #expect(padded.count == target)
            if rawLength < target {
                #expect(DConnMessagePadding.unpaddedCount(for: padded) == rawLength)
            }
            #expect(DConnMessagePadding.unpad(padded) == original)
        }

        // Corrupt padding trailers return nil from unpaddedCount(for:).
        #expect(DConnMessagePadding.unpaddedCount(for: Data()) == nil)
        #expect(DConnMessagePadding.unpaddedCount(for: Data(repeating: 0x00, count: 16)) == nil)
        var badTrailer = Data(repeating: 0xAA, count: 12) + Data([0x04, 0x04, 0x03, 0x04])
        #expect(DConnMessagePadding.unpaddedCount(for: badTrailer) == nil)
        badTrailer = Data(repeating: 0x00, count: 10) + Data(repeating: 0x15, count: 2)
        #expect(DConnMessagePadding.unpaddedCount(for: badTrailer) == nil)
    }

    @Test("Restricted announcement TLV validates structure and rejects forbidden identity tags < 0x40")
    func restrictedAnnouncementTLVValidation() throws {
        let tagBlock = Data(repeating: 0x4D, count: DConnIdentityConstants.tagBlockByteCount)
        let announcement = try #require(
            DConnRestrictedAnnouncement(epoch: 123_456_789, tagBlock: tagBlock, capabilities: .dconnDefault)
        )
        let encoded = try #require(announcement.encode())
        #expect(encoded.count <= DConnRestrictedAnnouncement.maximumEncodedPayloadBytes)
        #expect(DConnRestrictedAnnouncement.decode(from: encoded) == announcement)

        // Wrong tagBlock size returns nil.
        #expect(DConnRestrictedAnnouncement(epoch: 1, tagBlock: Data(repeating: 1, count: 63)) == nil)

        // Injecting forbidden legacy identity tag (e.g., 0x10 nickname or permanent pubkey) must be rejected.
        var withForbiddenTag = encoded
        withForbiddenTag.append(contentsOf: [0x10, 0x04, 0x41, 0x6C, 0x69, 0x63])
        #expect(DConnRestrictedAnnouncement.decode(from: withForbiddenTag) == nil)

        // Benign future extension tag >= 0x40 is safely ignored.
        var withBenignExtension = encoded
        withBenignExtension.append(contentsOf: [0x45, 0x02, 0x01, 0x02])
        #expect(DConnRestrictedAnnouncement.decode(from: withBenignExtension) == announcement)
    }

    @Test("Restricted announcement policy enforces mode gate, leaks zero permanent keys, and caps matches at recognizedHint")
    func restrictedAnnouncementEndToEndPolicy() throws {
        let epochManager = EpochManager(configuration: .balanced)
        let timestamp = Date(timeIntervalSince1970: 1_750_000_000)
        let snapshot = epochManager.snapshot(at: timestamp)

        let aliceKi = IdentityDerivationService.secureRandomBytes(32)
        let aliceNoise = Curve25519.KeyAgreement.PrivateKey()
        let aliceSign = Curve25519.Signing.PrivateKey()
        let aliceFingerprint = try IdentityDerivationService.deriveFingerprint(
            noiseStaticPublicKey: aliceNoise.publicKey.rawRepresentation
        )
        let alicePseudo = try IdentityDerivationService.deriveApplicationPseudonym(deviceSecret: aliceKi, epoch: snapshot.epoch)
        let aliceWireID = IdentityDerivationService.deriveNetworkPresenceID(from: alicePseudo)
        let aliceIdentity = DynamicEpochIdentity(
            epoch: snapshot.epoch,
            applicationPseudonym: alicePseudo,
            networkPresenceID: aliceWireID,
            validFrom: snapshot.windowStart,
            validUntil: snapshot.windowEnd
        )

        let bobNoise = Curve25519.KeyAgreement.PrivateKey()
        let bobSign = Curve25519.Signing.PrivateKey()

        let alicePeers = PeerAuthenticationManager(epochConfiguration: .balanced)
        _ = try alicePeers.registerTrustedPeer(
            peerNoiseStaticPublicKey: bobNoise.publicKey.rawRepresentation,
            peerSigningPublicKey: bobSign.publicKey.rawRepresentation,
            localNoiseStaticPrivateKey: aliceNoise.rawRepresentation,
            isMutualTrust: true,
            trustTier: .sessionAuthenticated
        )

        let bobPeers = PeerAuthenticationManager(epochConfiguration: .balanced)
        _ = try bobPeers.registerTrustedPeer(
            peerNoiseStaticPublicKey: aliceNoise.publicKey.rawRepresentation,
            peerSigningPublicKey: aliceSign.publicKey.rawRepresentation,
            localNoiseStaticPrivateKey: bobNoise.rawRepresentation,
            isMutualTrust: true,
            trustTier: .sessionAuthenticated
        )

        let policy = RestrictedAnnouncementPolicy(mode: .restricted)
        let announcement = try policy.buildRestrictedAnnouncement(
            for: aliceIdentity,
            localNoiseStaticPublicKey: aliceNoise.publicKey.rawRepresentation,
            peerAuthentication: alicePeers
        )
        let encoded = try #require(announcement.encode())

        // Verify restricted announcement contains NO permanent secrets, keys, pseudonyms, or fingerprints.
        let metadataPrivacy = MetadataPrivacyManager(policy: .dconnDefault)
        let forbidden: [Data] = [
            aliceKi,
            aliceNoise.rawRepresentation,
            aliceNoise.publicKey.rawRepresentation,
            aliceSign.publicKey.rawRepresentation,
            aliceFingerprint.rawData,
            alicePseudo.rawData
        ]
        #expect(!metadataPrivacy.containsSensitiveIdentityMaterial(in: encoded, forbiddenBuffers: forbidden))

        // Legacy cleartext announce is blocked in restricted mode.
        let legacyEval = policy.evaluateIncoming(
            isLegacyCleartextAnnounce: true,
            payload: encoded,
            announcedWirePresenceID: aliceWireID,
            localNoiseStaticPublicKey: bobNoise.publicKey.rawRepresentation,
            peerAuthentication: bobPeers,
            at: timestamp
        )
        #expect(legacyEval == .rejectedLegacyCleartextDisabled)

        // Bob recognizes Alice purely as .recognizedHint (never .sessionAuthenticated).
        let bobEval = policy.evaluateIncoming(
            isLegacyCleartextAnnounce: false,
            payload: encoded,
            announcedWirePresenceID: aliceWireID,
            localNoiseStaticPublicKey: bobNoise.publicKey.rawRepresentation,
            peerAuthentication: bobPeers,
            at: timestamp
        )
        guard case .recognizedPeerHint(let match, let decodedEpoch) = bobEval else {
            Issue.record("Expected Bob to recognize Alice as a hint, got \(bobEval)")
            return
        }
        #expect(decodedEpoch == snapshot.epoch)
        #expect(match.fingerprint == aliceFingerprint)
        #expect(match.wirePresenceID == aliceWireID)
        #expect(match.resultingTrustTier == .recognizedHint)

        // Unrelated node Eve does not know Alice and sees only an unrecognized rotating presence.
        let eveNoise = Curve25519.KeyAgreement.PrivateKey()
        let evePeers = PeerAuthenticationManager(epochConfiguration: .balanced)
        let eveEval = policy.evaluateIncoming(
            isLegacyCleartextAnnounce: false,
            payload: encoded,
            announcedWirePresenceID: aliceWireID,
            localNoiseStaticPublicKey: eveNoise.publicKey.rawRepresentation,
            peerAuthentication: evePeers,
            at: timestamp
        )
        #expect(eveEval == .unrecognizedPresence(wirePresenceID: aliceWireID, epoch: snapshot.epoch))
    }

    @Test("MetadataPrivacyManager enforces origin TTL bounds, padding policy, and secret-leak detection")
    func metadataPrivacyPolicyControls() {
        let defaultManager = MetadataPrivacyManager(policy: .dconnDefault)
        #expect(defaultManager.shouldPadFrame(isNoiseFrame: true))
        #expect(defaultManager.shouldPadFrame(isNoiseFrame: false))

        var observedTTLs = Set<UInt8>()
        for sample in UInt8(0)...UInt8(15) {
            let ttl = defaultManager.selectOriginTTL(randomByteGenerator: { sample })
            #expect(ttl >= 4 && ttl <= 7)
            observedTTLs.insert(ttl)
        }
        #expect(observedTTLs == Set([4, 5, 6, 7]))

        let baselinePolicy = PrivacyPolicySnapshot(
            announcementMode: .restricted,
            padNonNoiseFrames: false,
            randomizeOriginTTL: false,
            metadataMinimizationEnabled: true
        )
        let baselineManager = MetadataPrivacyManager(policy: baselinePolicy)
        #expect(baselineManager.shouldPadFrame(isNoiseFrame: true))
        #expect(!baselineManager.shouldPadFrame(isNoiseFrame: false))
        #expect(baselineManager.selectOriginTTL(randomByteGenerator: { 0 }) == 7)

        let secret = Data(repeating: 0xDE, count: 32)
        var leakingFrame = Data("prefix".utf8)
        leakingFrame.append(secret)
        leakingFrame.append(Data("suffix".utf8))
        #expect(defaultManager.containsSensitiveIdentityMaterial(in: leakingFrame, forbiddenBuffers: [secret]))
        #expect(!defaultManager.containsSensitiveIdentityMaterial(in: Data("clean-frame".utf8), forbiddenBuffers: [secret]))
    }
}
