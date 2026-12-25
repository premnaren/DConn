//
// DConnBLETransport.swift
// DConnNetworking
//
// Cross-platform BLE link transport abstraction and Phase 1 packet bridge.
// Allows `DConnNetworking` and `DConnMessaging` to remain testable on Windows/Linux
// while `DConnApple` provides the CoreBluetooth implementation on iOS/macOS.
//

import DConnIdentity
import DConnPrivacy
import Foundation

/// Radio lifecycle states exposed by a `DConnBLELinkTransport` implementation.
public enum DConnBLERadioState: String, Sendable, Equatable {
    case unknown
    case resetting
    case unsupported
    case unauthorized
    case poweredOff
    case poweredOn
}

/// Link-layer events emitted by `DConnApple`'s CoreBluetooth driver (or a test transport).
public enum DConnLinkEvent: Sendable, Equatable {
    case radioStateChanged(DConnBLERadioState)
    case peerDiscovered(peerUUID: UUID, rssi: Int)
    case peerConnected(peerUUID: UUID)
    case peerDisconnected(peerUUID: UUID)
    case packetReceived(fromPeer: UUID, packet: DConnPacket)
    case invalidFrameDropped(fromPeer: UUID, reason: String)
}

/// Platform-independent BLE link transport protocol implemented by `DConnCoreBluetoothLinkLayer` in `DConnApple`.
public protocol DConnBLELinkTransport: Sendable {
    func start()
    func stop()
    func sendPacket(_ packet: DConnPacket, to peerUUID: UUID?, priority: BLEOutboundWritePriority) -> Bool
    func setEventHandler(_ handler: @escaping @Sendable (DConnLinkEvent) -> Void)
}

/// Minimal Phase 1 packet builder/validator ensuring Phase 1 test exchanges never leak
/// permanent Ed25519/X25519 keys, nicknames, or static fingerprints.
public enum DConnPhase1PacketBuilder {
    public static func makePingPacket(
        sessionWireID: NetworkPresenceID,
        text: String,
        timestampMs: UInt64 = UInt64(Date().timeIntervalSince1970 * 1000)
    ) -> DConnPacket {
        DConnPacket(
            version: .dconnPrivacyV3,
            type: .message,
            ttl: 1,
            timestampMs: timestampMs,
            senderID: sessionWireID,
            payload: Data(text.utf8)
        )
    }

    /// Encodes a packet into a length-prefixed GATT frame ready for `BLEInboundWriteBuffer`.
    public static func encodeForGATT(_ packet: DConnPacket) -> Data? {
        guard let wire = DConnPacketCodec.encode(packet) else {
            return nil
        }
        return BLEInboundWriteBuffer.frameForGATTWrite(wire)
    }

    /// Validates a decoded Phase 1 packet: enforces v2/v3 protocol version and non-empty payload.
    public static func validatePhase1Packet(_ packet: DConnPacket) -> Bool {
        guard packet.version == .dconnPrivacyV3 || packet.version == .sourceRoutedV2 else {
            return false
        }
        guard !packet.payload.isEmpty, packet.payload.count <= DConnPacketPayloadLimits.ceiling(for: packet.type) else {
            return false
        }
        return true
    }
}
