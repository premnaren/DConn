//
// DConnAppleTransportHost.swift
// DConnApple
//
// High-level Apple transport host connecting `DConnCoreBluetoothLinkLayer`
// with `DConnMeshNode` (`DConnMessaging`) for iOS 18+ / macOS 15+.
//

#if canImport(CoreBluetooth) && (os(iOS) || os(macOS))
import DConnIdentity
import DConnMessaging
import DConnNetworking
import DConnPrivacy
import Foundation
import Synchronization

/// Coordinates real CoreBluetooth link events with a `DConnMeshNode` session.
public final class DConnAppleTransportHost: @unchecked Sendable {
    public let linkLayer: DConnCoreBluetoothLinkLayer
    public let meshNode: DConnMeshNode
    private let connectedPeers = Mutex<Set<UUID>>([])

    public init(
        meshNode: DConnMeshNode,
        linkLayer: DConnCoreBluetoothLinkLayer = DConnCoreBluetoothLinkLayer()
    ) {
        self.meshNode = meshNode
        self.linkLayer = linkLayer

        self.linkLayer.setEventHandler { [weak self] event in
            self?.handleLinkEvent(event)
        }
    }

    public func start() {
        linkLayer.start()
    }

    public func stop() {
        linkLayer.stop()
        connectedPeers.withLock { $0.removeAll() }
    }

    public func connectedPeerCount() -> Int {
        connectedPeers.withLock { $0.count }
    }

    @discardableResult
    public func broadcastPublicMessage(_ text: String) throws -> [DConnPacket] {
        let frames = try meshNode.sendPublicMessage(text)
        for frame in frames {
            _ = linkLayer.sendPacket(frame, to: nil, priority: .normal)
        }
        return frames
    }

    private func handleLinkEvent(_ event: DConnLinkEvent) {
        switch event {
        case .peerConnected(let peerUUID):
            _ = connectedPeers.withLock { $0.insert(peerUUID) }
        case .peerDisconnected(let peerUUID):
            _ = connectedPeers.withLock { $0.remove(peerUUID) }
        case .packetReceived(let fromPeer, let packet):
            let result = meshNode.receive(packet)
            if case .forwarded(let relays) = result {
                for relayPacket in relays {
                    // Forward to all other connected peers except the ingress peer.
                    let peers = connectedPeers.withLock { Array($0) }
                    for target in peers where target != fromPeer {
                        _ = linkLayer.sendPacket(relayPacket, to: target, priority: .low)
                    }
                }
            }
        case .radioStateChanged, .peerDiscovered, .invalidFrameDropped:
            break
        }
    }
}
#endif
