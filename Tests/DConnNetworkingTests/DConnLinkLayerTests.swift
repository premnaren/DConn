//
// DConnLinkLayerTests.swift
// DConnNetworkingTests
//
// Unit tests for Phase 1 BLE link-layer primitives (`BLEConnectionScheduler`,
// `BLEInboundWriteBuffer`, `BLEOutboundWriteBuffer`, `BLEOutboundNotificationBuffer`,
// and `DConnPhase1PacketBuilder`).
//

import DConnIdentity
import DConnNetworking
import Foundation
import Testing

@Suite("DConn Phase 1 BLE Link-Layer Tests")
struct DConnLinkLayerTests {
    @Test("BLEConnectionScheduler enforces 5+1 link budget, RSSI floor, and eviction")
    func testSchedulerBudgetAndEviction() {
        let scheduler = BLEConnectionScheduler(
            maxLinks: 6,
            reservedFringeLinks: 1,
            rssiFloor: -95,
            fringeCeiling: -85
        )
        let base = Date(timeIntervalSince1970: 1_700_000_000)

        // Below RSSI floor is rejected.
        #expect(scheduler.evaluateDiscovery(peerUUID: UUID(), rssi: -98, now: base) == .rejectBelowRSSI)

        // Fill 5 normal slots.
        var normalPeers: [UUID] = []
        for i in 0..<5 {
            let pid = UUID()
            normalPeers.append(pid)
            let t = base.addingTimeInterval(Double(i))
            let decision = scheduler.evaluateDiscovery(peerUUID: pid, rssi: -75 + i, now: t)
            #expect(decision == .connect(tier: .normal, evictPeer: nil))
            scheduler.markConnected(peerUUID: pid, rssi: -75 + i, now: t)
        }
        #expect(scheduler.activeLinkCount == 5)

        // 6th normal peer is rejected so the 1 reserved fringe slot stays available.
        let extraNormal = UUID()
        #expect(
            scheduler.evaluateDiscovery(peerUUID: extraNormal, rssi: -60, now: base.addingTimeInterval(10))
                == .rejectBudgetFull
        )

        // A fringe peer (-90 dBm) claims the 6th reserved fringe slot.
        let fringePeer = UUID()
        #expect(
            scheduler.evaluateDiscovery(peerUUID: fringePeer, rssi: -90, now: base.addingTimeInterval(11))
                == .connect(tier: .fringe, evictPeer: nil)
        )
        scheduler.markConnected(peerUUID: fringePeer, rssi: -90, now: base.addingTimeInterval(11))
        #expect(scheduler.activeLinkCount == 6)

        // When full (6/6), a much stronger normal peer (-55 vs weakest -75) evicts weakest normal link.
        let strongPeer = UUID()
        #expect(
            scheduler.evaluateDiscovery(peerUUID: strongPeer, rssi: -55, now: base.addingTimeInterval(12))
                == .connect(tier: .normal, evictPeer: normalPeers[0])
        )
    }

    @Test("BLEConnectionScheduler enforces exponential backoff on failed connects")
    func testSchedulerBackoff() {
        let scheduler = BLEConnectionScheduler()
        let peer = UUID()
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)

        #expect(scheduler.evaluateDiscovery(peerUUID: peer, rssi: -65, now: t0) == .connect(tier: .normal, evictPeer: nil))
        scheduler.markConnectFailed(peerUUID: peer, now: t0)

        // Immediate retry within 1s cooldown is deferred.
        if case .deferCooldown(let until) = scheduler.evaluateDiscovery(peerUUID: peer, rssi: -65, now: t0.addingTimeInterval(0.6)) {
            #expect(until > t0.addingTimeInterval(0.6))
        } else {
            Issue.record("Expected deferCooldown after failed connect")
        }

        // After 1.1s, retry is allowed; second failure doubles backoff to 2s.
        let t1 = t0.addingTimeInterval(1.1)
        #expect(scheduler.evaluateDiscovery(peerUUID: peer, rssi: -65, now: t1) == .connect(tier: .normal, evictPeer: nil))
        scheduler.markConnectFailed(peerUUID: peer, now: t1)

        if case .deferCooldown(let until2) = scheduler.evaluateDiscovery(peerUUID: peer, rssi: -65, now: t1.addingTimeInterval(1.5)) {
            #expect(until2 > t1.addingTimeInterval(1.5))
        } else {
            Issue.record("Expected 2s deferCooldown after second failed connect")
        }
    }

    @Test("BLEInboundWriteBuffer reassembles MTU-split frames and rejects overflow")
    func testInboundWriteBuffer() {
        let buffer = BLEInboundWriteBuffer(hardCapBytes: 2048, stallResetMs: 500)
        let peer = UUID()
        let now = Date()

        let payload = Data((0..<120).map { UInt8($0 & 0xFF) })
        let framed = BLEInboundWriteBuffer.frameForGATTWrite(payload)

        // Split into 20-byte BLE chunks.
        var reassembled: [Data] = []
        var offset = 0
        while offset < framed.count {
            let end = min(offset + 20, framed.count)
            let chunk = framed.subdata(in: offset..<end)
            if let completed = buffer.appendChunk(chunk, from: peer, now: now) {
                reassembled.append(contentsOf: completed)
            } else {
                Issue.record("Unexpected overflow on valid framed chunks")
            }
            offset = end
        }
        #expect(reassembled == [payload])

        // Oversized chunk triggers hardCapBytes overflow reset -> nil.
        let huge = Data(repeating: 0xAA, count: 3000)
        #expect(buffer.appendChunk(huge, from: peer, now: now) == nil)
    }

    @Test("BLEOutboundWriteBuffer orders by priority and enforces byte cap")
    func testOutboundWriteBuffer() {
        let buffer = BLEOutboundWriteBuffer(capBytes: 1024)
        let peer = UUID()

        #expect(buffer.enqueue(Data("low1".utf8), for: peer, priority: .low))
        #expect(buffer.enqueue(Data("norm1".utf8), for: peer, priority: .normal))
        #expect(buffer.enqueue(Data("high1".utf8), for: peer, priority: .high))
        #expect(buffer.enqueue(Data("high2".utf8), for: peer, priority: .high))

        #expect(buffer.dequeueNext(for: peer) == Data("high1".utf8))
        #expect(buffer.dequeueNext(for: peer) == Data("high2".utf8))
        #expect(buffer.dequeueNext(for: peer) == Data("norm1".utf8))
        #expect(buffer.dequeueNext(for: peer) == Data("low1".utf8))
        #expect(buffer.dequeueNext(for: peer) == nil)

        // Exceeding capBytes fails closed.
        #expect(buffer.enqueue(Data(repeating: 0x01, count: 1025), for: peer, priority: .normal) == false)
    }

    @Test("BLEOutboundNotificationBuffer caps queue and drops after maxAttempts")
    func testOutboundNotificationBuffer() {
        let buffer = BLEOutboundNotificationBuffer(capCount: 2, maxAttempts: 3)
        let c1 = UUID()

        #expect(buffer.enqueue(Data([0x01]), for: c1))
        #expect(buffer.enqueue(Data([0x02]), for: c1))
        #expect(buffer.enqueue(Data([0x03]), for: c1) == false) // capped at 2

        #expect(buffer.recordRetryOrDropFront() == true) // attempt 1
        #expect(buffer.recordRetryOrDropFront() == true) // attempt 2
        #expect(buffer.recordRetryOrDropFront() == false) // attempt 3 -> dropped
        #expect(buffer.count == 1)
        #expect(buffer.peek()?.data == Data([0x02]))
    }

    @Test("DConnPhase1PacketBuilder round-trips GATT frame without static keys")
    func testPhase1PacketBuilder() throws {
        let wireID = NetworkPresenceID(rawData: Data([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]))!
        let packet = DConnPhase1PacketBuilder.makePingPacket(
            sessionWireID: wireID,
            text: "phase1-ping",
            timestampMs: 1_700_000_000_000
        )
        #expect(DConnPhase1PacketBuilder.validatePhase1Packet(packet))

        let gattFramed = DConnPhase1PacketBuilder.encodeForGATT(packet)!
        let inbound = BLEInboundWriteBuffer()
        let frames = inbound.appendChunk(gattFramed, from: UUID())!
        #expect(frames.count == 1)

        let decoded = try DConnPacketCodec.decode(frames[0])
        #expect(decoded.version == .dconnPrivacyV3)
        #expect(decoded.senderID == wireID)
        #expect(decoded.payload == Data("phase1-ping".utf8))
    }
}
