//
// DConnMessages.swift
// DConnMessaging
//
// Defines DConn's Mode A (Public Mesh) and Mode B (Private P2P) message models
// alongside cross-platform lock-safe duplicate suppression (`DConnMessageDeduplicator`).
// Built purely on Foundation + Swift `Synchronization.Mutex` with zero CoreFoundation dependency.
//

import DConnIdentity
import DConnNetworking
import DConnPrivacy
import DConnSecurity
import Foundation
import Synchronization

/// Delivery lifecycle state for Private P2P (`DConnCommunicationMode.privateP2P`) messages.
public enum DConnDeliveryState: Codable, Equatable, Hashable, Sendable {
    case pending
    case relayed(hopCount: UInt8)
    case delivered(at: Date)
    case read(at: Date)
    case failed(reason: String)
}

/// Mode A (Public Mesh) message stamped solely with the sender's transient epoch presence ID.
public struct DConnPublicMessage: Identifiable, Equatable, Sendable {
    private static let deterministicIDDomain = Data("dconn-public-msg-id-v1".utf8)

    public let id: String
    public let senderPresenceID: NetworkPresenceID
    public let content: String
    public let timestampMs: UInt64
    public let ttlAtReceipt: UInt8

    public init(
        id: String? = nil,
        senderPresenceID: NetworkPresenceID,
        content: String,
        timestampMs: UInt64,
        ttlAtReceipt: UInt8 = DConnPacketPayloadLimits.maxMeshTTL
    ) {
        self.id = id ?? Self.deterministicID(
            senderPresenceID: senderPresenceID,
            timestampMs: timestampMs,
            content: content
        )
        self.senderPresenceID = senderPresenceID
        self.content = content
        self.timestampMs = timestampMs
        self.ttlAtReceipt = ttlAtReceipt
    }

    /// Computes a collision-resistant 16-byte (32-hex-char) deterministic identifier
    /// bound to the ephemeral `wireID(i, e)`, millisecond timestamp, and UTF-8 message content.
    public static func deterministicID(
        senderPresenceID: NetworkPresenceID,
        timestampMs: UInt64,
        content: String
    ) -> String {
        var preimage = Data()
        preimage.reserveCapacity(deterministicIDDomain.count + 8 + 8 + content.utf8.count)
        preimage.append(deterministicIDDomain)
        preimage.append(senderPresenceID.rawData)
        preimage.dconnAppendBigEndian(timestampMs)
        preimage.append(Data(content.utf8))
        let digest = IdentityDerivationService.sha256Digest(preimage)
        return Data(digest.prefix(16)).dconnHexString()
    }
}

/// Mode B (Private P2P) message keyed by canonical authenticated `IdentityFingerprint`s
/// so active threads remain uninterrupted when `wireID(i, e)` rotates across epochs.
public struct DConnPrivateMessage: Identifiable, Equatable, Sendable {
    public let id: String
    public let senderFingerprint: IdentityFingerprint
    public let recipientFingerprint: IdentityFingerprint
    public let content: String
    public let sentAt: Date
    public var deliveryState: DConnDeliveryState

    public init(
        id: String,
        senderFingerprint: IdentityFingerprint,
        recipientFingerprint: IdentityFingerprint,
        content: String,
        sentAt: Date = Date(),
        deliveryState: DConnDeliveryState = .pending
    ) {
        self.id = id
        self.senderFingerprint = senderFingerprint
        self.recipientFingerprint = recipientFingerprint
        self.content = content
        self.sentAt = sentAt
        self.deliveryState = deliveryState
    }

    public func toNoisePayload() -> DConnPrivateMessagePayload? {
        DConnPrivateMessagePayload(messageID: id, content: content)
    }
}

/// Bounded-capacity, TTL-expiring, thread-safe duplicate suppression filter for mesh packets/messages.
public final class DConnMessageDeduplicator: Sendable {
    private struct Entry: Sendable {
        let id: String
        let seenAtSeconds: TimeInterval
    }

    private struct State: Sendable {
        var entriesByID: [String: TimeInterval] = [:]
        var queue: [Entry] = []
        var headIndex: Int = 0
    }

    public let maxEntries: Int
    public let ttlSeconds: TimeInterval
    private let now: @Sendable () -> Date
    private let state: Mutex<State>

    public init(
        maxEntries: Int = 4_096,
        ttlSeconds: TimeInterval = 300,
        now: @escaping @Sendable () -> Date = Date.init
    ) {
        self.maxEntries = max(1, maxEntries)
        self.ttlSeconds = ttlSeconds > 0 ? ttlSeconds : 0.001
        self.now = now
        self.state = Mutex(State())
    }

    /// Atomically checks if `messageID` is unseen (or expired) and records it.
    /// Returns `true` when the message should be processed/relayed; `false` for empty or duplicate IDs.
    public func recordIfNew(_ messageID: String) -> Bool {
        guard !messageID.isEmpty else { return false }
        let nowSeconds = now().timeIntervalSinceReferenceDate
        return state.withLock { s in
            purgeExpiredLocked(&s, nowSeconds: nowSeconds)
            if let existingTimestamp = s.entriesByID[messageID],
               nowSeconds - existingTimestamp < ttlSeconds {
                return false
            }
            evictExcessLocked(&s, reservingForNewEntry: true)
            s.entriesByID[messageID] = nowSeconds
            s.queue.append(Entry(id: messageID, seenAtSeconds: nowSeconds))
            return true
        }
    }

    /// Returns `true` if `messageID` is currently cached and within its TTL window.
    public func contains(_ messageID: String) -> Bool {
        guard !messageID.isEmpty else { return false }
        let nowSeconds = now().timeIntervalSinceReferenceDate
        return state.withLock { s in
            purgeExpiredLocked(&s, nowSeconds: nowSeconds)
            guard let timestamp = s.entriesByID[messageID] else { return false }
            return nowSeconds - timestamp < ttlSeconds
        }
    }

    /// Removes all expired entries relative to the current clock.
    public func purgeExpired() {
        let nowSeconds = now().timeIntervalSinceReferenceDate
        state.withLock { s in
            purgeExpiredLocked(&s, nowSeconds: nowSeconds)
        }
    }

    /// Clears all tracked message identifiers.
    public func reset() {
        state.withLock { s in
            s.entriesByID.removeAll(keepingCapacity: false)
            s.queue.removeAll(keepingCapacity: false)
            s.headIndex = 0
        }
    }

    public var activeCount: Int {
        let nowSeconds = now().timeIntervalSinceReferenceDate
        return state.withLock { s in
            purgeExpiredLocked(&s, nowSeconds: nowSeconds)
            return s.entriesByID.count
        }
    }

    private func purgeExpiredLocked(_ s: inout State, nowSeconds: TimeInterval) {
        while s.headIndex < s.queue.count {
            let head = s.queue[s.headIndex]
            let isExpired = nowSeconds - head.seenAtSeconds >= ttlSeconds
            let isSuperseded = s.entriesByID[head.id] != head.seenAtSeconds
            if isExpired || isSuperseded {
                if isExpired && s.entriesByID[head.id] == head.seenAtSeconds {
                    s.entriesByID.removeValue(forKey: head.id)
                }
                s.headIndex += 1
            } else {
                break
            }
        }
        compactQueueIfNeeded(&s)
    }

    private func evictExcessLocked(_ s: inout State, reservingForNewEntry: Bool) {
        let limit = reservingForNewEntry ? maxEntries - 1 : maxEntries
        while s.entriesByID.count > limit, s.headIndex < s.queue.count {
            let head = s.queue[s.headIndex]
            s.headIndex += 1
            if s.entriesByID[head.id] == head.seenAtSeconds {
                s.entriesByID.removeValue(forKey: head.id)
            }
        }
        compactQueueIfNeeded(&s)
    }

    private func compactQueueIfNeeded(_ s: inout State) {
        if s.headIndex > 1_024 && s.headIndex * 2 >= s.queue.count {
            s.queue.removeFirst(s.headIndex)
            s.headIndex = 0
        } else if s.headIndex == s.queue.count && !s.queue.isEmpty {
            s.queue.removeAll(keepingCapacity: true)
            s.headIndex = 0
        }
    }
}
