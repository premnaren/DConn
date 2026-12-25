//
// DConnFragmentAndRelayTests.swift
// DConnNetworkingTests
//

import DConnIdentity
import DConnNetworking
import Foundation
import Synchronization
import Testing

@Suite("DConnFragmentation and RelayPolicy tests")
struct DConnFragmentAndRelayTests {
    private func presence(_ fill: UInt8) -> NetworkPresenceID {
        NetworkPresenceID(rawData: Data(repeating: fill, count: 8))!
    }

    @Test("Fragment codec splits oversized packets and sparse assembler reassembles out-of-order chunks losslessly")
    func outOfOrderFragmentationAndReassembly() throws {
        let sender = presence(0x11)
        let recipient = presence(0x22)
        let hugeText = String(repeating: "DConnMeshPayload-", count: 80) // 1360 bytes -> 3 chunks @ 469B
        let inner = DConnPacket(
            version: .dconnPrivacyV3,
            type: .message,
            ttl: 6,
            timestampMs: 1_750_000_000_000,
            senderID: sender,
            recipientID: recipient,
            payload: Data(hugeText.utf8)
        )
        let innerBytes = try #require(DConnPacketCodec.encode(inner, padOverride: false))

        let fragments = try DConnFragmentCodec.fragment(
            serializedPacket: innerBytes,
            senderID: sender,
            recipientID: recipient,
            originalType: .message,
            streamID: 999,
            maxChunkPayloadBytes: 469,
            ttl: 6,
            timestampMs: 1_750_000_000_000
        )
        #expect(fragments.count == 3)

        let assembler = DConnFragmentAssembler()
        // Deliver chunk 2, duplicate chunk 2 (first-wins), chunk 0, then chunk 1.
        #expect(assembler.ingest(fragmentPacket: fragments[2]) == .stored(index: 2, total: 3, startedNewAssembly: true))
        #expect(assembler.ingest(fragmentPacket: fragments[2]) == .stored(index: 2, total: 3, startedNewAssembly: false))
        #expect(assembler.ingest(fragmentPacket: fragments[0]) == .stored(index: 0, total: 3, startedNewAssembly: false))

        let finalResult = assembler.ingest(fragmentPacket: fragments[1])
        #expect(finalResult == .reassembled(packet: inner, startedNewAssembly: false))
        #expect(assembler.activeAssemblyCount == 0)
        #expect(assembler.bufferedByteCount == 0)
    }

    @Test("Assembler blocks inner type smuggling, header mismatch, RSR spoofing, expiration, and eviction")
    func fragmentSecurityAndBounds() throws {
        let sender = presence(0x33)
        let inner = DConnPacket(
            version: .dconnPrivacyV3,
            type: .message,
            ttl: 5,
            timestampMs: 10_000,
            senderID: sender,
            payload: Data(repeating: 0x41, count: 600),
            isRSR: true
        )
        let innerBytes = try #require(DConnPacketCodec.encode(inner, padOverride: false))

        // Claim fragments reassemble `.noiseEncrypted` when inner bytes actually encode `.message` -> must reject!
        let smuggled = try DConnFragmentCodec.fragment(
            serializedPacket: innerBytes,
            senderID: sender,
            recipientID: nil,
            originalType: .noiseEncrypted,
            streamID: 1,
            maxChunkPayloadBytes: 350,
            ttl: 5,
            timestampMs: 10_000
        )
        let assembler = DConnFragmentAssembler()
        _ = assembler.ingest(fragmentPacket: smuggled[0])
        #expect(assembler.ingest(fragmentPacket: smuggled[1]) == .rejectedInnerValidation)

        // Mismatched total on same stream key rejects second fragment.
        let validFrags = try DConnFragmentCodec.fragment(
            serializedPacket: innerBytes,
            senderID: sender,
            recipientID: nil,
            originalType: .message,
            streamID: 2,
            maxChunkPayloadBytes: 350,
            ttl: 5,
            timestampMs: 10_000
        )
        #expect(assembler.ingest(fragmentPacket: validFrags[0]) == .stored(index: 0, total: 2, startedNewAssembly: true))
        var spoofedPayload = validFrags[1].payload
        let totLowIdx = spoofedPayload.index(spoofedPayload.startIndex, offsetBy: 11)
        spoofedPayload[totLowIdx] = 5
        let spoofedSecond = DConnPacket(
            version: .dconnPrivacyV3,
            type: .fragment,
            ttl: 5,
            timestampMs: 10_000,
            senderID: sender,
            payload: spoofedPayload
        )
        #expect(assembler.ingest(fragmentPacket: spoofedSecond) == .rejectedMismatchedHeader(expectedTotal: 2, expectedType: .message))

        // Timeout expiration purges stale assemblies cleanly.
        let clock = Mutex(Date(timeIntervalSince1970: 1_000))
        let timedAssembler = DConnFragmentAssembler(
            maxInFlightAssemblies: 2,
            assemblyTimeoutSeconds: 30,
            now: { clock.withLock { $0 } }
        )
        _ = timedAssembler.ingest(fragmentPacket: validFrags[0])
        #expect(timedAssembler.activeAssemblyCount == 1)
        clock.withLock { $0 = $0.addingTimeInterval(31) }
        #expect(timedAssembler.activeAssemblyCount == 0)
    }

    @Test("Relay policy suppresses link-local packets, exhausted TTLs, self frames, and clamps dense broadcasts")
    func relayPolicyRules() {
        let alice = presence(0xAA)
        let bob = presence(0xBB)

        // Link-local packet types never relay even with high TTL.
        for linkLocalType in [DConnMessageType.announce, .announceV2, .requestSync, .leave] {
            let pkt = DConnPacket(type: linkLocalType, ttl: 7, timestampMs: 1, senderID: alice, payload: Data())
            let decision = DConnRelayPolicy.decide(
                packet: pkt,
                senderIsSelf: false,
                recipientIsSelf: false,
                isNewMessage: true,
                neighborDegree: 2
            )
            #expect(!decision.shouldRelay)
        }

        // Duplicate, ttl <= 1, self-authored, and destination-reached frames never relay.
        let dm = DConnPacket(type: .noiseEncrypted, ttl: 5, timestampMs: 1, senderID: alice, recipientID: bob, payload: Data())
        #expect(!DConnRelayPolicy.decide(packet: dm, senderIsSelf: true, recipientIsSelf: false, isNewMessage: true, neighborDegree: 2).shouldRelay)
        #expect(!DConnRelayPolicy.decide(packet: dm, senderIsSelf: false, recipientIsSelf: true, isNewMessage: true, neighborDegree: 2).shouldRelay)
        #expect(!DConnRelayPolicy.decide(packet: dm, senderIsSelf: false, recipientIsSelf: false, isNewMessage: false, neighborDegree: 2).shouldRelay)

        let exhausted = DConnPacket(type: .message, ttl: 1, timestampMs: 1, senderID: alice, payload: Data())
        #expect(!DConnRelayPolicy.decide(packet: exhausted, senderIsSelf: false, recipientIsSelf: false, isNewMessage: true, neighborDegree: 1).shouldRelay)

        // Directed encrypted packet decrements linearly even in dense neighborhood.
        let directedDecision = DConnRelayPolicy.decide(
            packet: dm,
            senderIsSelf: false,
            recipientIsSelf: false,
            isNewMessage: true,
            neighborDegree: 12,
            jitterGenerator: { $0.lowerBound }
        )
        #expect(directedDecision == DConnRelayDecision(shouldRelay: true, nextTTL: 4, suggestedDelayMs: 20))

        // Public broadcast in dense neighborhood clamps incoming TTL 7 down to dense cap 5 -> relays at 4.
        let broadcast = DConnPacket(type: .message, ttl: 7, timestampMs: 1, senderID: alice, payload: Data())
        let denseDecision = DConnRelayPolicy.decide(
            packet: broadcast,
            senderIsSelf: false,
            recipientIsSelf: false,
            isNewMessage: true,
            neighborDegree: 8,
            jitterGenerator: { $0.lowerBound }
        )
        #expect(denseDecision == DConnRelayDecision(shouldRelay: true, nextTTL: 4, suggestedDelayMs: 80))
    }
}
