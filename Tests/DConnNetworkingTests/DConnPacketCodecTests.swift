//
// DConnPacketCodecTests.swift
// DConnNetworkingTests
//

import DConnIdentity
import DConnNetworking
import DConnPrivacy
import Foundation
import Testing

@Suite("DConnPacketCodec and TLV tests")
struct DConnPacketCodecTests {
    private func samplePresence(_ fill: UInt8) -> NetworkPresenceID {
        NetworkPresenceID(rawData: Data(repeating: fill, count: 8))!
    }

    @Test("DConnTLVWriter and Reader roundtrip 1-byte and 2-byte entries and reject overflow or truncation")
    func tlvRoundTripAndValidation() {
        var oneByte = DConnTLVWriter(lengthWidth: .oneByte)
        let ok1 = oneByte.append(0x01, Data([0xAA, 0xBB]))
        let ok2 = oneByte.append(0x02, bigEndian: UInt64(0x0102030405060708))
        let overflowRejected = !oneByte.append(0x03, Data(repeating: 0xCC, count: 256))
        #expect(ok1)
        #expect(ok2)
        #expect(overflowRejected)

        var reader = DConnTLVReader(oneByte.data, lengthWidth: .oneByte)
        guard case .entry(let t1, let v1) = reader.next() else {
            Issue.record("Expected first TLV entry")
            return
        }
        #expect(t1 == 0x01)
        #expect(v1 == Data([0xAA, 0xBB]))

        guard case .entry(let t2, let v2) = reader.next() else {
            Issue.record("Expected second TLV entry")
            return
        }
        #expect(t2 == 0x02)
        #expect(v2.dconnReadBigEndian(UInt64.self) == 0x0102030405060708)

        guard case .end = reader.next() else {
            Issue.record("Expected TLV end")
            return
        }

        // Truncated 2-byte TLV value should fail deterministically with .malformed.
        let truncatedTwoByte = Data([0x10, 0x00, 0x05, 0x01, 0x02])
        var twoReader = DConnTLVReader(truncatedTwoByte, lengthWidth: .twoBytes)
        guard case .malformed = twoReader.next() else {
            Issue.record("Expected .malformed for truncated 2-byte TLV")
            return
        }
    }

    @Test("Packet codec roundtrips v3 unpadded and padded packets with optional recipient and signature")
    func packetRoundTripWithAndWithoutPadding() throws {
        let sender = samplePresence(0x11)
        let recipient = samplePresence(0x22)
        let sig = Data(repeating: 0x5A, count: 64)
        let payload = Data("hello-dconn-mesh".utf8)

        let packet = DConnPacket(
            version: .dconnPrivacyV3,
            type: .noiseEncrypted,
            ttl: 5,
            timestampMs: 1_750_000_000_123,
            senderID: sender,
            recipientID: recipient,
            payload: payload,
            signature: sig,
            isRSR: true
        )

        let unpadded = try #require(DConnPacketCodec.encode(packet, padOverride: false))
        let decodedUnpadded = try DConnPacketCodec.decode(unpadded)
        #expect(decodedUnpadded == packet)

        let padded = try #require(
            DConnPacketCodec.encode(packet, metadataPrivacy: MetadataPrivacyManager(policy: .dconnDefault))
        )
        #expect(padded.count == 256)
        #expect(padded.count >= unpadded.count)
        let decodedPadded = try DConnPacketCodec.decode(padded)
        #expect(decodedPadded == packet)

        // Exact 256-byte frame ending in 0x01 (unpadded overhead 24B + 232B payload = 256B) must still roundtrip.
        var payloadEndingIn01 = Data(repeating: 0xAA, count: 232)
        payloadEndingIn01[231] = 0x01
        let exactBucketPacket = DConnPacket(
            version: .dconnPrivacyV3,
            type: .message,
            ttl: 6,
            timestampMs: 1_750_000_000_999,
            senderID: sender,
            payload: payloadEndingIn01
        )
        let exactBucketBytes = try #require(
            DConnPacketCodec.encode(exactBucketPacket, metadataPrivacy: MetadataPrivacyManager(policy: .dconnDefault))
        )
        #expect(exactBucketBytes.count == 256)
        #expect(try DConnPacketCodec.decode(exactBucketBytes) == exactBucketPacket)
    }

    @Test("Packet codec roundtrips v1 headers and v2 source-routed packets")
    func packetVersionsRoundTrip() throws {
        let sender = samplePresence(0x01)
        let hopA = samplePresence(0x0A)
        let hopB = samplePresence(0x0B)

        let v1Packet = DConnPacket(
            version: .legacyV1,
            type: .message,
            ttl: 4,
            timestampMs: 123_456,
            senderID: sender,
            payload: Data("legacy-v1-test".utf8)
        )
        let encodedV1 = try #require(DConnPacketCodec.encode(v1Packet, padOverride: false))
        #expect(try DConnPacketCodec.decode(encodedV1) == v1Packet)

        let v2Packet = DConnPacket(
            version: .sourceRoutedV2,
            type: .message,
            ttl: 3,
            timestampMs: 999_000,
            senderID: sender,
            payload: Data("routed-v2".utf8),
            route: [hopA, hopB]
        )
        let encodedV2 = try #require(DConnPacketCodec.encode(v2Packet, padOverride: false))
        #expect(try DConnPacketCodec.decode(encodedV2) == v2Packet)
    }

    @Test("Malformed headers, unsupported versions/types, compression flag, and trailing garbage fail closed")
    func rejectsMalformedFrames() throws {
        #expect(throws: DConnPacketError.truncatedFrame) {
            try DConnPacketCodec.decode(Data([3, 2, 1]))
        }

        let valid = try #require(
            DConnPacketCodec.encode(
                DConnPacket(
                    version: .dconnPrivacyV3,
                    type: .message,
                    ttl: 4,
                    timestampMs: 1_000_000,
                    senderID: samplePresence(0xAA),
                    payload: Data("abc".utf8)
                ),
                padOverride: false
            )
        )

        var badVersion = valid
        badVersion[0] = 99
        #expect(throws: DConnPacketError.unsupportedVersion(99)) {
            try DConnPacketCodec.decode(badVersion)
        }

        var badType = valid
        badType[1] = 0xFE
        #expect(throws: DConnPacketError.unsupportedMessageType(0xFE)) {
            try DConnPacketCodec.decode(badType)
        }

        var compressed = valid
        compressed[11] |= DConnPacketFlags.isCompressed.rawValue
        #expect(throws: DConnPacketError.unsupportedCompression) {
            try DConnPacketCodec.decode(compressed)
        }

        var withTrailing = valid
        withTrailing.append(0x00)
        #expect(throws: DConnPacketError.trailingUnexpectedBytes) {
            try DConnPacketCodec.decode(withTrailing)
        }
    }

    @Test("Restricted announcement policy rejects legacy announce, rejects v3 source routes, and checks timestamp skew")
    func policyAndTimestampValidation() throws {
        let sender = samplePresence(0x44)
        let tagBlock = Data(repeating: 0x7E, count: DConnIdentityConstants.tagBlockByteCount)
        let restrictedAnnounce = try #require(
            DConnRestrictedAnnouncement(epoch: 42, tagBlock: tagBlock)
        )
        let announceBytes = try #require(restrictedAnnounce.encode())

        let announceV2Packet = DConnPacket(
            version: .dconnPrivacyV3,
            type: .announceV2,
            ttl: 0,
            timestampMs: 1_000_000,
            senderID: sender,
            payload: announceBytes
        )
        let encodedAnnounceV2 = try #require(DConnPacketCodec.encode(announceV2Packet, padOverride: false))

        let validated = try DConnPacketCodec.decodeAndValidate(
            encodedAnnounceV2,
            privacyPolicy: .dconnDefault,
            nowMs: 1_120_000,
            timestampToleranceMs: 120_000
        )
        #expect(validated == announceV2Packet)

        #expect(throws: DConnPacketError.timestampOutOfSkewWindow(
            packetMs: 1_000_000,
            localMs: 1_120_001,
            toleranceMs: 120_000
        )) {
            try DConnPacketCodec.decodeAndValidate(
                encodedAnnounceV2,
                privacyPolicy: .dconnDefault,
                nowMs: 1_120_001,
                timestampToleranceMs: 120_000
            )
        }

        // Legacy cleartext announce must be blocked when announcementMode == .restricted.
        let legacyAnnounce = try #require(
            DConnPacketCodec.encode(
                DConnPacket(
                    version: .dconnPrivacyV3,
                    type: .announce,
                    ttl: 0,
                    timestampMs: 1_000_000,
                    senderID: sender,
                    payload: Data("nick=alice".utf8)
                ),
                padOverride: false
            )
        )
        #expect(throws: DConnPacketError.legacyAnnounceRejectedByPolicy) {
            try DConnPacketCodec.decodeAndValidate(
                legacyAnnounce,
                privacyPolicy: .dconnDefault,
                nowMs: 1_000_000
            )
        }

        // Source routes must be rejected on dconnPrivacyV3 packets under restricted policy.
        let routedV3 = try #require(
            DConnPacketCodec.encode(
                DConnPacket(
                    version: .dconnPrivacyV3,
                    type: .message,
                    ttl: 4,
                    timestampMs: 1_000_000,
                    senderID: sender,
                    payload: Data("hi".utf8),
                    route: [samplePresence(0x99)]
                ),
                padOverride: false
            )
        )
        #expect(throws: DConnPacketError.sourceRouteDisallowedInRestrictedPrivacyV3) {
            try DConnPacketCodec.decodeAndValidate(
                routedV3,
                privacyPolicy: .dconnDefault,
                nowMs: 1_000_000
            )
        }

        // Invalid announceV2 TLV payload must fail policy validation.
        let badAnnounceV2 = try #require(
            DConnPacketCodec.encode(
                DConnPacket(
                    version: .dconnPrivacyV3,
                    type: .announceV2,
                    ttl: 0,
                    timestampMs: 1_000_000,
                    senderID: sender,
                    payload: Data([0x01, 0x04, 0xAA, 0xBB])
                ),
                padOverride: false
            )
        )
        #expect(throws: DConnPacketError.invalidRestrictedAnnouncementPayload) {
            try DConnPacketCodec.decodeAndValidate(
                badAnnounceV2,
                privacyPolicy: .dconnDefault,
                nowMs: 1_000_000
            )
        }
    }
}
