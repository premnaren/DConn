//
// DConnFragmentation.swift
// DConnNetworking
//
// Platform-independent MTU fragmentation codec and bounded sparse reassembly engine
// adapted from BitChat `BLEFragmentHandler.swift` & `BLEFragmentAssemblyBuffer.swift`
// (Permissionless Tech, Unlicense / Public Domain) for DConn's rotating `NetworkPresenceID`
// frames without any CoreBluetooth or BitFoundation dependency.
//

import DConnIdentity
import DConnPrivacy
import Foundation
import Synchronization

public enum DConnFragmentError: Error, Equatable, Sendable {
    case invalidChunkLimit
    case emptyInput
    case packetTooLargeForFragmentation
    case malformedFragmentPayload
}

/// Composite key identifying an active fragment stream from a transient wire sender.
public struct DConnFragmentKey: Hashable, Equatable, Sendable {
    public let senderID: NetworkPresenceID
    public let streamID: UInt64

    public init(senderID: NetworkPresenceID, streamID: UInt64) {
        self.senderID = senderID
        self.streamID = streamID
    }
}

/// Parsed 13-byte fragment payload header (`streamID(8B BE) || index(2B BE) || total(2B BE) || originalType(1B)`).
public struct DConnFragmentHeader: Equatable, Sendable {
    public static let headerByteCount = 13
    public static let maxTotalFragments = 10_000

    public let key: DConnFragmentKey
    public let index: Int
    public let total: Int
    public let originalType: DConnMessageType
    public let fragmentData: Data
    public let isBroadcast: Bool
    public let isRSR: Bool

    public init?(packet: DConnPacket) {
        guard packet.type == .fragment,
              packet.payload.count > Self.headerByteCount else {
            return nil
        }

        let p = packet.payload
        let start = p.startIndex
        let idEnd = p.index(start, offsetBy: 8)
        let idxEnd = p.index(idEnd, offsetBy: 2)
        let totEnd = p.index(idxEnd, offsetBy: 2)

        guard let streamID = p[start..<idEnd].dconnReadBigEndian(UInt64.self),
              let rawIdx = p[idEnd..<idxEnd].dconnReadBigEndian(UInt16.self),
              let rawTotal = p[idxEnd..<totEnd].dconnReadBigEndian(UInt16.self),
              let originalType = DConnMessageType(rawValue: p[totEnd]) else {
            return nil
        }

        let index = Int(rawIdx)
        let total = Int(rawTotal)
        guard total > 0, total <= Self.maxTotalFragments, index >= 0, index < total else {
            return nil
        }

        // Disallow nested fragment-in-fragment and link-local announce/leave smuggling.
        guard originalType != .fragment, originalType.isRelayEligible else {
            return nil
        }

        let chunk = Data(p[p.index(after: totEnd)...])
        guard !chunk.isEmpty else {
            return nil
        }

        self.key = DConnFragmentKey(senderID: packet.senderID, streamID: streamID)
        self.index = index
        self.total = total
        self.originalType = originalType
        self.fragmentData = chunk
        self.isBroadcast = packet.recipientID == nil
        self.isRSR = packet.isRSR
    }
}

/// Splits oversized serialized `DConnPacket` wire buffers into MTU-safe `.fragment` (`0x20`) packets.
public enum DConnFragmentCodec {
    public static let defaultChunkPayloadLimit = 469

    public static func fragment(
        serializedPacket: Data,
        senderID: NetworkPresenceID,
        recipientID: NetworkPresenceID?,
        originalType: DConnMessageType,
        streamID: UInt64,
        maxChunkPayloadBytes: Int = defaultChunkPayloadLimit,
        ttl: UInt8 = DConnPacketPayloadLimits.maxMeshTTL,
        timestampMs: UInt64,
        version: DConnProtocolVersion = .dconnPrivacyV3
    ) throws -> [DConnPacket] {
        guard !serializedPacket.isEmpty else {
            throw DConnFragmentError.emptyInput
        }
        let maxFragmentPayloadCeiling = DConnPacketPayloadLimits.ceiling(for: .fragment)
        guard maxChunkPayloadBytes >= 64,
              DConnFragmentHeader.headerByteCount + maxChunkPayloadBytes <= maxFragmentPayloadCeiling else {
            throw DConnFragmentError.invalidChunkLimit
        }
        guard originalType != .fragment, originalType.isRelayEligible else {
            throw DConnFragmentError.malformedFragmentPayload
        }

        let totalFragments = (serializedPacket.count + maxChunkPayloadBytes - 1) / maxChunkPayloadBytes
        guard totalFragments <= DConnFragmentHeader.maxTotalFragments else {
            throw DConnFragmentError.packetTooLargeForFragmentation
        }

        var result: [DConnPacket] = []
        result.reserveCapacity(totalFragments)
        var offset = serializedPacket.startIndex

        for index in 0..<totalFragments {
            let chunkEnd = serializedPacket.index(
                offset,
                offsetBy: maxChunkPayloadBytes,
                limitedBy: serializedPacket.endIndex
            ) ?? serializedPacket.endIndex
            let chunk = serializedPacket[offset..<chunkEnd]
            offset = chunkEnd

            var payload = Data()
            payload.reserveCapacity(DConnFragmentHeader.headerByteCount + chunk.count)
            payload.dconnAppendBigEndian(streamID)
            payload.dconnAppendBigEndian(UInt16(index))
            payload.dconnAppendBigEndian(UInt16(totalFragments))
            payload.append(originalType.rawValue)
            payload.append(contentsOf: chunk)

            result.append(DConnPacket(
                version: version,
                type: .fragment,
                ttl: ttl,
                timestampMs: timestampMs,
                senderID: senderID,
                recipientID: recipientID,
                payload: payload
            ))
        }
        return result
    }
}

/// Result returned when ingesting one incoming `.fragment` packet.
public enum DConnFragmentIngestionResult: Equatable, Sendable {
    case rejectedMalformed
    case rejectedMismatchedHeader(expectedTotal: Int, expectedType: DConnMessageType)
    case rejectedOversized(projectedSize: Int, limit: Int)
    case rejectedInnerValidation
    case stored(index: Int, total: Int, startedNewAssembly: Bool)
    case reassembled(packet: DConnPacket, startedNewAssembly: Bool)
}

/// Thread-safe bounded sparse fragment assembly engine with expiration and anti-smuggling checks.
public final class DConnFragmentAssembler: Sendable {
    public static let defaultMaxInFlightAssemblies = 128
    public static let defaultMaxTotalBufferedBytes = 16 * 1024 * 1024
    public static let defaultAssemblyTimeoutSeconds: TimeInterval = 30

    private struct Chunk: Sendable {
        let data: Data
        let isRSR: Bool
    }

    private struct Assembly: Sendable {
        let total: Int
        let originalType: DConnMessageType
        let isBroadcast: Bool
        let createdAt: Date
        var lastFragmentAt: Date
        var totalBytes: Int = 0
        var chunks: [Int: Chunk] = [:]
    }

    private struct State: Sendable {
        var assembliesByKey: [DConnFragmentKey: Assembly] = [:]
        var totalBufferedBytes: Int = 0
    }

    public let maxInFlightAssemblies: Int
    public let maxTotalBufferedBytes: Int
    public let assemblyTimeoutSeconds: TimeInterval
    private let now: @Sendable () -> Date
    private let state: Mutex<State>

    public init(
        maxInFlightAssemblies: Int = defaultMaxInFlightAssemblies,
        maxTotalBufferedBytes: Int = defaultMaxTotalBufferedBytes,
        assemblyTimeoutSeconds: TimeInterval = defaultAssemblyTimeoutSeconds,
        now: @escaping @Sendable () -> Date = Date.init
    ) {
        self.maxInFlightAssemblies = max(1, maxInFlightAssemblies)
        self.maxTotalBufferedBytes = max(1024, maxTotalBufferedBytes)
        self.assemblyTimeoutSeconds = max(1, assemblyTimeoutSeconds)
        self.now = now
        self.state = Mutex(State())
    }

    public var activeAssemblyCount: Int {
        let currentDate = now()
        return state.withLock { s in
            pruneExpiredLocked(&s, currentDate: currentDate)
            return s.assembliesByKey.count
        }
    }

    public var bufferedByteCount: Int {
        let currentDate = now()
        return state.withLock { s in
            pruneExpiredLocked(&s, currentDate: currentDate)
            return s.totalBufferedBytes
        }
    }

    public func removeAll() {
        state.withLock { s in
            s.assembliesByKey.removeAll()
            s.totalBufferedBytes = 0
        }
    }

    /// Processes a `.fragment` packet. On final chunk completion, decodes the assembled wire frame
    /// and verifies its decoded packet type & RSR consistency before releasing it.
    public func ingest(fragmentPacket: DConnPacket) -> DConnFragmentIngestionResult {
        guard let header = DConnFragmentHeader(packet: fragmentPacket) else {
            return .rejectedMalformed
        }

        let currentDate = now()
        enum StepOutcome {
            case result(DConnFragmentIngestionResult)
            case assembledBytes(Data, expectedType: DConnMessageType, allChunksRSR: Bool, started: Bool)
        }

        let step: StepOutcome = state.withLock { s in
            pruneExpiredLocked(&s, currentDate: currentDate)

            let existed = s.assembliesByKey[header.key]
            let started = existed == nil
            var assembly: Assembly
            if let existing = s.assembliesByKey.removeValue(forKey: header.key) {
                s.totalBufferedBytes = max(0, s.totalBufferedBytes - existing.totalBytes)
                guard header.total == existing.total,
                      header.originalType == existing.originalType,
                      header.isBroadcast == existing.isBroadcast else {
                    s.assembliesByKey[header.key] = existing
                    s.totalBufferedBytes += existing.totalBytes
                    return .result(.rejectedMismatchedHeader(
                        expectedTotal: existing.total,
                        expectedType: existing.originalType
                    ))
                }
                assembly = existing
            } else {
                assembly = Assembly(
                    total: header.total,
                    originalType: header.originalType,
                    isBroadcast: header.isBroadcast,
                    createdAt: currentDate,
                    lastFragmentAt: currentDate
                )
            }

            let perTypeCap = DConnPacketPayloadLimits.ceiling(for: assembly.originalType)
            let effectiveLimit = min(maxTotalBufferedBytes, perTypeCap + 256)

            // First-wins duplicate chunk handling preserves byte integrity.
            if assembly.chunks[header.index] != nil {
                s.assembliesByKey[header.key] = assembly
                s.totalBufferedBytes += assembly.totalBytes
                return .result(.stored(index: header.index, total: assembly.total, startedNewAssembly: false))
            }

            let projected = assembly.totalBytes + header.fragmentData.count
            guard projected <= effectiveLimit else {
                if !started {
                    s.assembliesByKey[header.key] = assembly
                    s.totalBufferedBytes += assembly.totalBytes
                }
                return .result(.rejectedOversized(projectedSize: projected, limit: effectiveLimit))
            }

            assembly.chunks[header.index] = Chunk(data: header.fragmentData, isRSR: header.isRSR)
            assembly.totalBytes = projected
            assembly.lastFragmentAt = currentDate

            guard assembly.chunks.count == assembly.total else {
                storeIncompleteLocked(&s, assembly: assembly, key: header.key, started: started)
                return .result(.stored(index: header.index, total: assembly.total, startedNewAssembly: started))
            }

            var reassembled = Data()
            reassembled.reserveCapacity(assembly.totalBytes)
            var allRSR = true
            for idx in 0..<assembly.total {
                guard let chunk = assembly.chunks[idx] else {
                    storeIncompleteLocked(&s, assembly: assembly, key: header.key, started: started)
                    return .result(.stored(index: header.index, total: assembly.total, startedNewAssembly: started))
                }
                if !chunk.isRSR { allRSR = false }
                reassembled.append(chunk.data)
            }
            return .assembledBytes(reassembled, expectedType: assembly.originalType, allChunksRSR: allRSR, started: started)
        }

        switch step {
        case .result(let res):
            return res
        case let .assembledBytes(rawFrame, expectedType, allChunksRSR, started):
            guard let innerPacket = try? DConnPacketCodec.decode(rawFrame),
                  innerPacket.type == expectedType,
                  !innerPacket.isRSR || allChunksRSR else {
                return .rejectedInnerValidation
            }
            return .reassembled(packet: innerPacket, startedNewAssembly: started)
        }
    }

    private func pruneExpiredLocked(_ s: inout State, currentDate: Date) {
        let cutoff = currentDate.addingTimeInterval(-assemblyTimeoutSeconds)
        var removedBytes = 0
        s.assembliesByKey = s.assembliesByKey.filter { _, assembly in
            if assembly.lastFragmentAt >= cutoff {
                return true
            }
            removedBytes += assembly.totalBytes
            return false
        }
        s.totalBufferedBytes = max(0, s.totalBufferedBytes - removedBytes)
    }

    private func storeIncompleteLocked(
        _ s: inout State,
        assembly: Assembly,
        key: DConnFragmentKey,
        started: Bool
    ) {
        if started && s.assembliesByKey.count >= maxInFlightAssemblies,
           let oldestKey = s.assembliesByKey.min(by: { $0.value.createdAt < $1.value.createdAt })?.key,
           let evicted = s.assembliesByKey.removeValue(forKey: oldestKey) {
            s.totalBufferedBytes = max(0, s.totalBufferedBytes - evicted.totalBytes)
        }
        while s.totalBufferedBytes + assembly.totalBytes > maxTotalBufferedBytes,
              let oldestKey = s.assembliesByKey.min(by: { $0.value.createdAt < $1.value.createdAt })?.key,
              let evicted = s.assembliesByKey.removeValue(forKey: oldestKey) {
            s.totalBufferedBytes = max(0, s.totalBufferedBytes - evicted.totalBytes)
        }
        s.assembliesByKey[key] = assembly
        s.totalBufferedBytes += assembly.totalBytes
    }
}
