//
// DConnRelayPolicy.swift
// DConnNetworking
//
// Multi-hop forwarding, TTL clamping, and loop-prevention policy adapted from BitChat
// `RelayController.swift` (Permissionless Tech, Unlicense / Public Domain) for DConn's
// rotating `NetworkPresenceID` packets and link-local privacy rules.
//

import Foundation

public struct DConnRelayDecision: Equatable, Sendable {
    public let shouldRelay: Bool
    public let nextTTL: UInt8
    public let suggestedDelayMs: Int

    public init(shouldRelay: Bool, nextTTL: UInt8, suggestedDelayMs: Int) {
        self.shouldRelay = shouldRelay
        self.nextTTL = nextTTL
        self.suggestedDelayMs = suggestedDelayMs
    }
}

/// Central flood-control and relay eligibility gate for incoming mesh packets.
public enum DConnRelayPolicy {
    public static let defaultHighDegreeThreshold = 6
    public static let denseBroadcastTTLCap: UInt8 = 5
    public static let defaultBroadcastTTLCap: UInt8 = 6

    public static func decide(
        packet: DConnPacket,
        senderIsSelf: Bool,
        recipientIsSelf: Bool,
        isNewMessage: Bool,
        neighborDegree: Int,
        highDegreeThreshold: Int = defaultHighDegreeThreshold,
        jitterGenerator: (ClosedRange<Int>) -> Int = { Int.random(in: $0) }
    ) -> DConnRelayDecision {
        let clampedTTL = min(packet.ttl, DConnPacketPayloadLimits.maxMeshTTL)

        // Never relay link-local announcements, leaves, or requestSync frames;
        // never relay expired TTL <= 1, already-seen messages, self-originated frames,
        // or private frames whose final destination is this node.
        guard packet.type.isRelayEligible,
              isNewMessage,
              !senderIsSelf,
              !recipientIsSelf,
              clampedTTL > 1 else {
            return DConnRelayDecision(shouldRelay: false, nextTTL: clampedTTL, suggestedDelayMs: 0)
        }

        let isDirected = packet.recipientID != nil
        if packet.type == .noiseHandshake || (isDirected && (packet.type == .noiseEncrypted || packet.type == .fragment)) {
            let delayRange = packet.type == .noiseHandshake ? (10...35) : (20...60)
            return DConnRelayDecision(
                shouldRelay: true,
                nextTTL: clampedTTL &- 1,
                suggestedDelayMs: jitterGenerator(delayRange)
            )
        }

        // Public Mesh broadcast & broadcast fragments apply degree-aware TTL clamping to limit storms.
        let effectiveCap: UInt8
        if neighborDegree >= highDegreeThreshold {
            effectiveCap = max(UInt8(2), min(clampedTTL, denseBroadcastTTLCap))
        } else if neighborDegree <= 2 {
            effectiveCap = clampedTTL
        } else {
            effectiveCap = max(UInt8(2), min(clampedTTL, defaultBroadcastTTLCap))
        }

        let delayRange: ClosedRange<Int>
        switch neighborDegree {
        case ...2:
            delayRange = 10...40
        case 3...5:
            delayRange = 60...150
        case 6...9:
            delayRange = 80...180
        default:
            delayRange = 100...220
        }

        return DConnRelayDecision(
            shouldRelay: true,
            nextTTL: effectiveCap &- 1,
            suggestedDelayMs: jitterGenerator(delayRange)
        )
    }
}
