//
// BLEWriteBuffers.swift
// DConnNetworking
//
// Thread-safe BLE GATT write & notification backpressure buffers.
// Adapted from BitChat `BLEInboundWriteBuffer.swift`, `BLEOutboundWriteBuffer.swift`,
// and `BLEOutboundNotificationBuffer.swift` (Public Domain / The Unlicense).
//

import Foundation
import Synchronization

/// Priority levels for outbound GATT characteristic writes.
public enum BLEOutboundWritePriority: Int, Sendable, Comparable {
    case low = 0      // Fragments / sync
    case normal = 1   // Standard messages
    case high = 2     // Handshakes / ACKs / Phase 1 pings

    public static func < (lhs: BLEOutboundWritePriority, rhs: BLEOutboundWritePriority) -> Bool {
        lhs.rawValue < rhs.rawValue
    }
}

/// Length-prefixed or chunked inbound write assembler per connected central.
/// Uses a 4-byte big-endian length prefix (`[UInt32BE length][payload]`) over GATT writes
/// so arbitrary MTU-split chunks reassemble deterministically without framing ambiguity.
public final class BLEInboundWriteBuffer: Sendable {
    private struct PeerBuffer: Sendable {
        var data = Data()
        var lastUpdatedAt: Date
    }

    private let buffers = Mutex<[UUID: PeerBuffer]>([:])
    private let hardCapBytes: Int
    private let stallResetInterval: TimeInterval

    public init(
        hardCapBytes: Int = DConnTransportConfig.bleInboundWriteBufferCapBytes,
        stallResetMs: Int = DConnTransportConfig.bleAssemblerStallResetMs
    ) {
        self.hardCapBytes = max(1024, hardCapBytes)
        self.stallResetInterval = TimeInterval(max(50, stallResetMs)) / 1000.0
    }

    /// Appends a GATT write chunk from `peerUUID` and returns zero or more complete frames.
    /// Returns `nil` if the buffer exceeded `hardCapBytes` (overflow reset).
    public func appendChunk(_ chunk: Data, from peerUUID: UUID, now: Date = Date()) -> [Data]? {
        guard !chunk.isEmpty else { return [] }
        return buffers.withLock { map in
            var entry = map[peerUUID] ?? PeerBuffer(data: Data(), lastUpdatedAt: now)
            if !entry.data.isEmpty && now.timeIntervalSince(entry.lastUpdatedAt) > stallResetInterval {
                entry.data.removeAll(keepingCapacity: true)
            }
            if entry.data.count + chunk.count > hardCapBytes {
                map.removeValue(forKey: peerUUID)
                return nil
            }
            entry.data.append(chunk)
            entry.lastUpdatedAt = now

            var completed: [Data] = []
            while entry.data.count >= 4 {
                let len = (Int(entry.data[0]) << 24)
                    | (Int(entry.data[1]) << 16)
                    | (Int(entry.data[2]) << 8)
                    | Int(entry.data[3])
                guard len > 0 && len <= hardCapBytes else {
                    map.removeValue(forKey: peerUUID)
                    return nil
                }
                guard entry.data.count >= 4 + len else {
                    break
                }
                let frame = Data(entry.data[4..<(4 + len)])
                entry.data.removeFirst(4 + len)
                completed.append(frame)
            }

            if entry.data.isEmpty {
                map.removeValue(forKey: peerUUID)
            } else {
                map[peerUUID] = entry
            }
            return completed
        }
    }

    /// Wraps a serialized packet with the 4-byte length prefix expected by `appendChunk`.
    public static func frameForGATTWrite(_ payload: Data) -> Data {
        var framed = Data(capacity: 4 + payload.count)
        let len = UInt32(payload.count)
        framed.append(UInt8((len >> 24) & 0xFF))
        framed.append(UInt8((len >> 16) & 0xFF))
        framed.append(UInt8((len >> 8) & 0xFF))
        framed.append(UInt8(len & 0xFF))
        framed.append(payload)
        return framed
    }

    public func clear(peerUUID: UUID) {
        _ = buffers.withLock { $0.removeValue(forKey: peerUUID) }
    }
}

/// Prioritized, byte-capped outbound GATT write queue per peripheral.
public final class BLEOutboundWriteBuffer: Sendable {
    public struct QueuedWrite: Sendable, Equatable {
        public let data: Data
        public let priority: BLEOutboundWritePriority
        public let enqueuedAt: Date

        public init(data: Data, priority: BLEOutboundWritePriority, enqueuedAt: Date) {
            self.data = data
            self.priority = priority
            self.enqueuedAt = enqueuedAt
        }
    }

    private struct State: Sendable {
        var queues: [UUID: [QueuedWrite]] = [:]
        var totalBytes: Int = 0
    }

    private let state = Mutex(State())
    private let capBytes: Int

    public init(capBytes: Int = DConnTransportConfig.blePendingWriteBufferCapBytes) {
        self.capBytes = max(1024, capBytes)
    }

    public var currentTotalBytes: Int {
        state.withLock { $0.totalBytes }
    }

    @discardableResult
    public func enqueue(_ data: Data, for peerUUID: UUID, priority: BLEOutboundWritePriority = .normal, now: Date = Date()) -> Bool {
        guard !data.isEmpty else { return false }
        return state.withLock { s in
            guard s.totalBytes + data.count <= capBytes else {
                return false
            }
            var list = s.queues[peerUUID] ?? []
            let item = QueuedWrite(data: data, priority: priority, enqueuedAt: now)
            // Insert before first item with strictly lower priority (FIFO within same priority).
            if let idx = list.firstIndex(where: { $0.priority < priority }) {
                list.insert(item, at: idx)
            } else {
                list.append(item)
            }
            s.queues[peerUUID] = list
            s.totalBytes += data.count
            return true
        }
    }

    public func dequeueNext(for peerUUID: UUID) -> Data? {
        state.withLock { s in
            guard var list = s.queues[peerUUID], !list.isEmpty else {
                return nil
            }
            let item = list.removeFirst()
            s.totalBytes = max(0, s.totalBytes - item.data.count)
            if list.isEmpty {
                s.queues.removeValue(forKey: peerUUID)
            } else {
                s.queues[peerUUID] = list
            }
            return item.data
        }
    }

    public func clear(peerUUID: UUID) {
        state.withLock { s in
            if let removed = s.queues.removeValue(forKey: peerUUID) {
                let bytes = removed.reduce(0) { $0 + $1.data.count }
                s.totalBytes = max(0, s.totalBytes - bytes)
            }
        }
    }
}

/// Bounded outbound peripheral notification queue with retry tracking for `CBPeripheralManager`.
public final class BLEOutboundNotificationBuffer: Sendable {
    public struct PendingNotification: Sendable, Equatable {
        public let centralUUID: UUID
        public let data: Data
        public var attempts: Int

        public init(centralUUID: UUID, data: Data, attempts: Int = 0) {
            self.centralUUID = centralUUID
            self.data = data
            self.attempts = attempts
        }
    }

    private let queue = Mutex<[PendingNotification]>([])
    private let capCount: Int
    private let maxAttempts: Int

    public init(
        capCount: Int = DConnTransportConfig.blePendingNotificationsCapCount,
        maxAttempts: Int = DConnTransportConfig.bleNotificationRetryMaxAttempts
    ) {
        self.capCount = max(1, capCount)
        self.maxAttempts = max(1, maxAttempts)
    }

    public var count: Int {
        queue.withLock { $0.count }
    }

    @discardableResult
    public func enqueue(_ data: Data, for centralUUID: UUID) -> Bool {
        guard !data.isEmpty else { return false }
        return queue.withLock { q in
            guard q.count < capCount else { return false }
            q.append(PendingNotification(centralUUID: centralUUID, data: data, attempts: 0))
            return true
        }
    }

    public func peek() -> PendingNotification? {
        queue.withLock { $0.first }
    }

    public func popFront() {
        queue.withLock { q in
            if !q.isEmpty {
                q.removeFirst()
            }
        }
    }

    /// Increments the attempt counter for the head item; drops and returns `false` if retries are exhausted.
    @discardableResult
    public func recordRetryOrDropFront() -> Bool {
        queue.withLock { q in
            guard !q.isEmpty else { return false }
            q[0].attempts += 1
            if q[0].attempts >= maxAttempts {
                q.removeFirst()
                return false
            }
            return true
        }
    }

    public func clear(centralUUID: UUID) {
        queue.withLock { q in
            q.removeAll { $0.centralUUID == centralUUID }
        }
    }
}
