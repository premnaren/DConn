//
// PassiveObserverEvaluator.swift
// DConnPrivacy
//
// Evaluates captured over-the-air protocol frames against passive-observer attacks
// (`PRIVACY_THREAT_MODEL.md` & Assignment §4.4 / Phase 6 metrics):
// - Cross-epoch direct sender-ID matching
// - Permanent public-key / secret exposure in plaintext frames
// - Explicit neighbor-list topology disclosure
// - Origin TTL determinism vs randomized `[4, 7]` bounds
// - Wire packet-length cardinality / 256-byte bucket normalization
//

import DConnIdentity
import Foundation

/// Sanitized single-packet capture visible to an RF passive observer without breaking Noise E2EE.
public struct DConnObserverCapture: Equatable, Sendable {
    public let logicalNodeID: String
    public let epoch: UInt64
    public let packetTypeByte: UInt8
    public let ttl: UInt8
    public let senderWireID: NetworkPresenceID
    public let recipientWireID: NetworkPresenceID?
    public let wireFrameBytes: Data
    public let declaredNeighborListCount: Int

    public init(
        logicalNodeID: String,
        epoch: UInt64,
        packetTypeByte: UInt8,
        ttl: UInt8,
        senderWireID: NetworkPresenceID,
        recipientWireID: NetworkPresenceID?,
        wireFrameBytes: Data,
        declaredNeighborListCount: Int = 0
    ) {
        self.logicalNodeID = logicalNodeID
        self.epoch = epoch
        self.packetTypeByte = packetTypeByte
        self.ttl = ttl
        self.senderWireID = senderWireID
        self.recipientWireID = recipientWireID
        self.wireFrameBytes = wireFrameBytes
        self.declaredNeighborListCount = max(0, declaredNeighborListCount)
    }
}

/// Quantitative privacy report across captured frames for baseline vs DConn comparison.
public struct PassiveObserverReport: Equatable, Sendable {
    public let totalFrames: Int
    public let distinctSenderWireIDs: Int
    public let distinctFrameByteLengths: Set<Int>
    public let observedOriginTTLs: Set<UInt8>
    public let exposedNeighborEdges: Int
    public let permanentSecretLeakCount: Int
    /// Fraction `[0, 1]` of consecutive multi-epoch pairs where the same logical node reused the identical sender wireID.
    public let crossEpochDirectIDMatchRate: Double
}

public enum PassiveObserverEvaluator {
    public static func evaluate(
        captures: [DConnObserverCapture],
        forbiddenSecrets: [Data]
    ) -> PassiveObserverReport {
        var uniqueWireIDs = Set<NetworkPresenceID>()
        var lengths = Set<Int>()
        var originTTLs = Set<UInt8>()
        var disclosedEdges = 0
        var leakCount = 0
        var epochsByNode: [String: [UInt64: Set<NetworkPresenceID>]] = [:]

        for capture in captures {
            uniqueWireIDs.insert(capture.senderWireID)
            lengths.insert(capture.wireFrameBytes.count)
            if capture.ttl > 0 {
                originTTLs.insert(capture.ttl)
            }
            disclosedEdges += capture.declaredNeighborListCount
            if containsAnyForbiddenBuffer(capture.wireFrameBytes, secrets: forbiddenSecrets) {
                leakCount += 1
            }
            var nodeEpochs = epochsByNode[capture.logicalNodeID] ?? [:]
            var ids = nodeEpochs[capture.epoch] ?? []
            ids.insert(capture.senderWireID)
            nodeEpochs[capture.epoch] = ids
            epochsByNode[capture.logicalNodeID] = nodeEpochs
        }

        var crossEpochPairs = 0
        var directReuses = 0
        for (_, epochMap) in epochsByNode {
            let sortedEpochs = epochMap.keys.sorted()
            guard sortedEpochs.count >= 2 else { continue }
            for idx in 1..<sortedEpochs.count {
                let prevIDs = epochMap[sortedEpochs[idx - 1]] ?? []
                let currIDs = epochMap[sortedEpochs[idx]] ?? []
                crossEpochPairs += 1
                if !prevIDs.isDisjoint(with: currIDs) {
                    directReuses += 1
                }
            }
        }

        let matchRate = crossEpochPairs > 0 ? Double(directReuses) / Double(crossEpochPairs) : 0.0
        return PassiveObserverReport(
            totalFrames: captures.count,
            distinctSenderWireIDs: uniqueWireIDs.count,
            distinctFrameByteLengths: lengths,
            observedOriginTTLs: originTTLs,
            exposedNeighborEdges: disclosedEdges,
            permanentSecretLeakCount: leakCount,
            crossEpochDirectIDMatchRate: matchRate
        )
    }

    private static func containsAnyForbiddenBuffer(_ frame: Data, secrets: [Data]) -> Bool {
        for secret in secrets where secret.count >= 16 {
            if frame.range(of: secret) != nil {
                return true
            }
        }
        return false
    }
}
