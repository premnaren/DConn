//
// BLEConnectionScheduler.swift
// DConnNetworking
//
// Deterministic central link slot budget (5 normal + 1 reserved fringe) and
// exponential-backoff connection scheduler.
// Adapted from BitChat `BLEConnectionScheduler.swift` & `BLELinkStateStore.swift`
// (Public Domain / The Unlicense).
//

import Foundation
import Synchronization

/// Classification of a BLE central link slot based on signal strength.
public enum BLELinkSlotTier: String, Sendable, Equatable {
    case normal
    case fringe
}

/// Active central link metadata tracked by `BLEConnectionScheduler`.
public struct BLEActiveLinkInfo: Sendable, Equatable {
    public let peerUUID: UUID
    public var rssi: Int
    public let tier: BLELinkSlotTier
    public let connectedAt: Date

    public init(peerUUID: UUID, rssi: Int, tier: BLELinkSlotTier, connectedAt: Date) {
        self.peerUUID = peerUUID
        self.rssi = rssi
        self.tier = tier
        self.connectedAt = connectedAt
    }
}

/// Scheduling decision returned when evaluating a discovered peripheral for connection.
public enum BLEConnectDecision: Sendable, Equatable {
    case connect(tier: BLELinkSlotTier, evictPeer: UUID?)
    case deferCooldown(until: Date)
    case rejectBelowRSSI
    case rejectBudgetFull
    case alreadyConnectedOrPending
}

/// Thread-safe BLE central connection scheduler enforcing 5+1 link budgets and backoff.
public final class BLEConnectionScheduler: Sendable {
    private struct PeerAttemptState: Sendable {
        var lastAttemptAt: Date
        var failureCount: Int
        var cooldownUntil: Date
    }

    private struct State: Sendable {
        var activeLinks: [UUID: BLEActiveLinkInfo] = [:]
        var pendingConnects: Set<UUID> = []
        var attemptStates: [UUID: PeerAttemptState] = [:]
        var lastGlobalConnectAt: Date?
    }

    private let state = Mutex(State())
    private let maxLinks: Int
    private let reservedFringeLinks: Int
    private let rssiFloor: Int
    private let fringeCeiling: Int

    public init(
        maxLinks: Int = DConnTransportConfig.bleMaxCentralLinks,
        reservedFringeLinks: Int = DConnTransportConfig.bleReservedFringeLinks,
        rssiFloor: Int = DConnTransportConfig.bleFringeLinkRSSIFloor,
        fringeCeiling: Int = DConnTransportConfig.bleFringeLinkRSSICeiling
    ) {
        self.maxLinks = max(1, maxLinks)
        self.reservedFringeLinks = max(0, min(reservedFringeLinks, maxLinks - 1))
        self.rssiFloor = rssiFloor
        self.fringeCeiling = fringeCeiling
    }

    public var activeLinkCount: Int {
        state.withLock { $0.activeLinks.count }
    }

    public var pendingConnectCount: Int {
        state.withLock { $0.pendingConnects.count }
    }

    public func tierForRSSI(_ rssi: Int) -> BLELinkSlotTier? {
        guard rssi >= rssiFloor && rssi <= 0 else { return nil }
        return rssi <= fringeCeiling ? .fringe : .normal
    }

    /// Evaluates whether a discovered peripheral should be connected now.
    public func evaluateDiscovery(peerUUID: UUID, rssi: Int, now: Date = Date()) -> BLEConnectDecision {
        guard let tier = tierForRSSI(rssi) else {
            return .rejectBelowRSSI
        }

        return state.withLock { s in
            if s.activeLinks[peerUUID] != nil || s.pendingConnects.contains(peerUUID) {
                return .alreadyConnectedOrPending
            }

            if let attempt = s.attemptStates[peerUUID], now < attempt.cooldownUntil {
                return .deferCooldown(until: attempt.cooldownUntil)
            }

            if let lastGlobal = s.lastGlobalConnectAt,
               now.timeIntervalSince(lastGlobal) < DConnTransportConfig.bleConnectRateLimitInterval {
                let nextAllowed = lastGlobal.addingTimeInterval(DConnTransportConfig.bleConnectRateLimitInterval)
                return .deferCooldown(until: nextAllowed)
            }

            let normalCap = maxLinks - reservedFringeLinks
            let currentNormal = s.activeLinks.values.filter { $0.tier == .normal }.count
            let currentFringe = s.activeLinks.values.filter { $0.tier == .fringe }.count
            let totalUsed = s.activeLinks.count + s.pendingConnects.count

            var evictPeer: UUID? = nil

            if totalUsed >= maxLinks {
                if tier == .normal {
                    // Evict weakest normal link only if candidate is meaningfully stronger (+6 dBm).
                    if let weakest = s.activeLinks.values
                        .filter({ $0.tier == .normal })
                        .min(by: { $0.rssi < $1.rssi }),
                       rssi >= weakest.rssi + 6 {
                        evictPeer = weakest.peerUUID
                    } else {
                        return .rejectBudgetFull
                    }
                } else {
                    // Fringe candidate: can only take a fringe slot if one isn't already held by a stronger fringe link.
                    if currentFringe < reservedFringeLinks {
                        if let weakestNormal = s.activeLinks.values
                            .filter({ $0.tier == .normal })
                            .min(by: { $0.rssi < $1.rssi }) {
                            evictPeer = weakestNormal.peerUUID
                        } else {
                            return .rejectBudgetFull
                        }
                    } else if let weakestFringe = s.activeLinks.values
                        .filter({ $0.tier == .fringe })
                        .min(by: { $0.rssi < $1.rssi }),
                              rssi >= weakestFringe.rssi + 6 {
                        evictPeer = weakestFringe.peerUUID
                    } else {
                        return .rejectBudgetFull
                    }
                }
            } else if tier == .normal && currentNormal >= normalCap && reservedFringeLinks > 0 {
                // Keep the reserved fringe slot free unless all normal slots are full and no fringe peer is present.
                if currentFringe == 0 && totalUsed >= normalCap {
                    return .rejectBudgetFull
                }
            }

            if let evicted = evictPeer {
                s.activeLinks.removeValue(forKey: evicted)
            }
            s.pendingConnects.insert(peerUUID)
            s.lastGlobalConnectAt = now
            return .connect(tier: tier, evictPeer: evictPeer)
        }
    }

    public func markConnected(peerUUID: UUID, rssi: Int, now: Date = Date()) {
        let tier = tierForRSSI(rssi) ?? .fringe
        state.withLock { s in
            s.pendingConnects.remove(peerUUID)
            s.attemptStates.removeValue(forKey: peerUUID)
            s.activeLinks[peerUUID] = BLEActiveLinkInfo(
                peerUUID: peerUUID,
                rssi: rssi,
                tier: tier,
                connectedAt: now
            )
        }
    }

    public func markConnectFailed(peerUUID: UUID, now: Date = Date()) {
        state.withLock { s in
            s.pendingConnects.remove(peerUUID)
            let prevFailures = s.attemptStates[peerUUID]?.failureCount ?? 0
            let nextFailures = min(prevFailures + 1, 10)
            let backoff = min(
                DConnTransportConfig.bleInitialReconnectBackoffSeconds * pow(2.0, Double(nextFailures - 1)),
                DConnTransportConfig.bleMaxReconnectBackoffSeconds
            )
            s.attemptStates[peerUUID] = PeerAttemptState(
                lastAttemptAt: now,
                failureCount: nextFailures,
                cooldownUntil: now.addingTimeInterval(backoff)
            )
        }
    }

    public func markDisconnected(peerUUID: UUID, now: Date = Date()) {
        state.withLock { s in
            s.pendingConnects.remove(peerUUID)
            s.activeLinks.removeValue(forKey: peerUUID)
            s.attemptStates[peerUUID] = PeerAttemptState(
                lastAttemptAt: now,
                failureCount: 0,
                cooldownUntil: now.addingTimeInterval(DConnTransportConfig.bleInitialReconnectBackoffSeconds)
            )
        }
    }

    public func updateRSSI(peerUUID: UUID, rssi: Int) {
        state.withLock { s in
            if var existing = s.activeLinks[peerUUID] {
                existing.rssi = rssi
                s.activeLinks[peerUUID] = existing
            }
        }
    }

    public func activePeers() -> [BLEActiveLinkInfo] {
        state.withLock { Array($0.activeLinks.values) }
    }
}
