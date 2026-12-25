//
// DConnMessagingTests.swift
// DConnMessagingTests
//

import DConnIdentity
import DConnMessaging
import DConnSecurity
import Foundation
import Synchronization
import Testing

@Suite("DConnMessaging and Deduplicator tests")
struct DConnMessagingTests {
    @Test("Public mesh deterministic ID is stable and sensitive to sender, timestamp, and content")
    func deterministicPublicMessageID() {
        let alice = NetworkPresenceID(rawData: Data(repeating: 0x11, count: 8))!
        let bob = NetworkPresenceID(rawData: Data(repeating: 0x22, count: 8))!

        let msgA1 = DConnPublicMessage(senderPresenceID: alice, content: "Emergency shelter open", timestampMs: 1_750_000_000_000)
        let msgA2 = DConnPublicMessage(senderPresenceID: alice, content: "Emergency shelter open", timestampMs: 1_750_000_000_000)
        let msgDiffSender = DConnPublicMessage(senderPresenceID: bob, content: "Emergency shelter open", timestampMs: 1_750_000_000_000)
        let msgDiffTime = DConnPublicMessage(senderPresenceID: alice, content: "Emergency shelter open", timestampMs: 1_750_000_000_001)
        let msgDiffText = DConnPublicMessage(senderPresenceID: alice, content: "Emergency shelter closed", timestampMs: 1_750_000_000_000)

        #expect(msgA1.id.count == 32)
        #expect(msgA1.id == msgA2.id)
        #expect(msgA1.id != msgDiffSender.id)
        #expect(msgA1.id != msgDiffTime.id)
        #expect(msgA1.id != msgDiffText.id)
    }

    @Test("Private P2P message binds canonical IdentityFingerprints and converts to Noise payload")
    func privateMessageModelAndNoisePayload() throws {
        let senderFP = try #require(IdentityFingerprint(rawData: Data(repeating: 0xAA, count: 32)))
        let recipientFP = try #require(IdentityFingerprint(rawData: Data(repeating: 0xBB, count: 32)))

        let msg = DConnPrivateMessage(
            id: "pm-101",
            senderFingerprint: senderFP,
            recipientFingerprint: recipientFP,
            content: "Meet at checkpoint B"
        )
        #expect(msg.deliveryState == .pending)
        let noise = try #require(msg.toNoisePayload())
        #expect(noise.messageID == "pm-101")
        #expect(noise.content == "Meet at checkpoint B")
    }

    @Test("Deduplicator suppresses duplicates, evicts oldest at capacity, and expires by TTL")
    func deduplicatorSuppressionEvictionAndTTL() {
        let clock = Mutex(Date(timeIntervalSince1970: 1_000))
        let dedup = DConnMessageDeduplicator(
            maxEntries: 3,
            ttlSeconds: 60,
            now: { clock.withLock { $0 } }
        )

        #expect(!dedup.recordIfNew(""))
        #expect(dedup.recordIfNew("m1"))
        #expect(!dedup.recordIfNew("m1"))
        #expect(dedup.contains("m1"))

        #expect(dedup.recordIfNew("m2"))
        #expect(dedup.recordIfNew("m3"))
        #expect(dedup.activeCount == 3)

        // Adding 4th entry evicts oldest (m1).
        #expect(dedup.recordIfNew("m4"))
        #expect(dedup.activeCount == 3)
        #expect(!dedup.contains("m1"))
        #expect(dedup.contains("m2"))
        #expect(dedup.contains("m3"))
        #expect(dedup.contains("m4"))

        // Advance clock by 59s -> still active; by +1s (total 60s) -> expired.
        clock.withLock { $0 = $0.addingTimeInterval(59) }
        #expect(dedup.contains("m4"))
        clock.withLock { $0 = $0.addingTimeInterval(1) }
        #expect(!dedup.contains("m4"))
        #expect(dedup.recordIfNew("m4"))
        #expect(dedup.activeCount == 1)

        dedup.reset()
        #expect(dedup.activeCount == 0)
        #expect(!dedup.contains("m4"))
    }

    @Test("Concurrent deduplicator race allows only one winner per message ID")
    func concurrentDeduplicatorRaceFreedom() async {
        let dedup = DConnMessageDeduplicator(maxEntries: 128, ttlSeconds: 300)

        for round in 0..<20 {
            let targetID = "race-msg-\(round)"
            let wins = await withTaskGroup(of: Int.self, returning: Int.self) { group in
                for _ in 0..<12 {
                    group.addTask {
                        dedup.recordIfNew(targetID) ? 1 : 0
                    }
                }
                var total = 0
                for await win in group {
                    total += win
                }
                return total
            }
            #expect(wins == 1)
        }
    }
}
