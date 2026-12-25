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
    public func broadcastPublicMessage(_ text: String) throws -> [Data] {
        let (_, wireFrames) = try meshNode.publishPublicMessage(text)
        for frame in wireFrames {
            _ = linkLayer.sendWireFrame(frame, to: nil, priority: .normal)
        }
        return wireFrames
    }

    private func handleLinkEvent(_ event: DConnLinkEvent) {
        switch event {
        case .peerConnected(let peerUUID):
            _ = connectedPeers.withLock { $0.insert(peerUUID) }
        case .peerDisconnected(let peerUUID):
            _ = connectedPeers.withLock { $0.remove(peerUUID) }
        case .packetReceived(let fromPeer, let packet):
            guard let wireBytes = DConnPacketCodec.encode(packet) else { return }
            let peerCount = connectedPeers.withLock { $0.count }
            let result = meshNode.receiveWireFrame(wireBytes, neighborDegree: max(1, peerCount))
            switch result {
            case .fragmentBuffered(_, _, let frames),
                 .publicMessageReceived(_, let frames),
                 .relayedBlindly(_, _, _, let frames):
                forwardWireFrames(frames, excluding: fromPeer, priority: .low)
            case .noiseHandshakeProgressed(let frames, _),
                 .transitionProofAccepted(_, let frames),
                 .privateMessageReceived(_, let frames),
                 .verificationChallengeProcessed(_, let frames):
                forwardWireFrames(frames, excluding: fromPeer, priority: .high)
            case .droppedDuplicateOrSelfOrInvalid,
                 .announcementProcessed,
                 .peerOutOfBandVerified,
                 .deliveryReceiptReceived:
                break
            }
        case .radioStateChanged, .peerDiscovered, .invalidFrameDropped:
            break
        }
    }

    private func forwardWireFrames(_ frames: [Data], excluding fromPeer: UUID, priority: BLEOutboundWritePriority) {
        guard !frames.isEmpty else { return }
        let peers = connectedPeers.withLock { Array($0) }
        for frame in frames {
            for target in peers where target != fromPeer {
                _ = linkLayer.sendWireFrame(frame, to: target, priority: priority)
            }
        }
    }
}
#endif
