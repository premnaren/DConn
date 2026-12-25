//
// DConnEngineRunner.swift
// DConnApp
//
// Unbuffered JSON-line RPC engine backing the Windows 11 Desktop GUI (`dconn_gui.py`).
// Compiled only on headless non-SwiftUI hosts (`#if !canImport(SwiftUI)`), preserving
// SwiftUI/iOS builds untouched while running the real Swift 6 `DConnCore` stack.
//

#if !canImport(SwiftUI)
import DConnIdentity
import DConnMessaging
import DConnNetworking
import DConnPrivacy
import DConnSecurity
import Foundation
import Synchronization

enum DConnEngineRunner {
    private final class SimClock: Sendable {
        private let lock: Mutex<Date>
        init(_ initial: Date) { self.lock = Mutex(initial) }
        var currentDate: Date { lock.withLock { $0 } }
        func advance(by seconds: TimeInterval) { lock.withLock { $0 = $0.addingTimeInterval(seconds) } }
    }

    private struct NodeEntry {
        let name: String
        let node: DConnMeshNode
    }

    private final class SandboxState {
        let clock = SimClock(Date())
        var nodes: [String: NodeEntry] = [:]
        var nodeOrder: [String] = []
        var edges: Set<String> = [] // canonical "A|B" where A < B
        var captures: [DConnObserverCapture] = []
        var captureDetails: [[String: Any]] = []
        var events: [String] = []

        init() {
            resetStarterTopology()
        }

        func resetStarterTopology() {
            nodes.removeAll()
            nodeOrder.removeAll()
            edges.removeAll()
            captures.removeAll()
            captureDetails.removeAll()
            events.removeAll()
            try? addNode(named: "Alice")
            try? addNode(named: "BobRelay")
            try? addNode(named: "Charlie")
            setLink("Alice", "BobRelay", connected: true)
            setLink("BobRelay", "Charlie", connected: true)
            events.append("Initialized 3 starter nodes: Alice <-> BobRelay <-> Charlie (add/remove/link any node freely).")
        }

        func makeNode(named label: String) throws -> DConnMeshNode {
            let store = DConnHeadlessEntry.EphemeralSimulationVault()
            return try DConnMeshNode(
                label: label,
                secretStore: store,
                now: { [clock] in clock.currentDate }
            )
        }

        func addNode(named name: String) throws {
            let clean = name.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !clean.isEmpty, nodes[clean] == nil else { return }
            let meshNode = try makeNode(named: clean)
            nodes[clean] = NodeEntry(name: clean, node: meshNode)
            nodeOrder.append(clean)
            events.append("Added node '\(clean)' (wireID=\((try? meshNode.activeIdentity().networkPresenceID.hexString) ?? "-"))")
        }

        func removeNode(named name: String) {
            guard let entry = nodes.removeValue(forKey: name) else { return }
            _ = entry.node.identityManager.wipeAllIdentityMaterial()
            nodeOrder.removeAll { $0 == name }
            edges = edges.filter { key in
                let parts = key.split(separator: "|", maxSplits: 1).map(String.init)
                return parts.first != name && parts.last != name
            }
            events.append("Wiped & removed node '\(name)'")
        }

        static func edgeKey(_ a: String, _ b: String) -> String {
            a < b ? "\(a)|\(b)" : "\(b)|\(a)"
        }

        func setLink(_ a: String, _ b: String, connected: Bool) {
            guard a != b, nodes[a] != nil, nodes[b] != nil else { return }
            let key = Self.edgeKey(a, b)
            if connected {
                edges.insert(key)
                events.append("Linked \(a) <-> \(b)")
            } else {
                edges.remove(key)
                events.append("Disconnected \(a) <-> \(b)")
            }
        }

        func neighbors(of name: String) -> [String] {
            var out: [String] = []
            for key in edges.sorted() {
                let parts = key.split(separator: "|", maxSplits: 1).map(String.init)
                if parts.count == 2 {
                    if parts[0] == name { out.append(parts[1]) }
                    else if parts[1] == name { out.append(parts[0]) }
                }
            }
            return out
        }

        /// Finds shortest hop sequence `[from, ..., to]` over currently connected edges.
        func shortestPath(from start: String, to goal: String) -> [String]? {
            guard nodes[start] != nil, nodes[goal] != nil else { return nil }
            if start == goal { return [start] }
            var visited: Set<String> = [start]
            var queue: [[String]] = [[start]]
            var head = 0
            while head < queue.count {
                let path = queue[head]
                head += 1
                let tail = path[path.count - 1]
                for nb in neighbors(of: tail) {
                    if visited.contains(nb) { continue }
                    let nextPath = path + [nb]
                    if nb == goal { return nextPath }
                    visited.insert(nb)
                    queue.append(nextPath)
                }
            }
            return nil
        }

        func recordCapture(hop: String, senderLabel: String, frame: Data) {
            guard let decoded = try? DConnPacketCodec.decode(frame) else { return }
            let obs = DConnObserverCapture(
                logicalNodeID: senderLabel,
                epoch: (try? nodes.values.first?.node.activeIdentity().epoch) ?? 0,
                packetTypeByte: decoded.type.rawValue,
                ttl: decoded.ttl,
                senderWireID: decoded.senderID,
                recipientWireID: decoded.recipientID,
                wireFrameBytes: frame,
                declaredNeighborListCount: 0
            )
            captures.append(obs)
            var leaked = false
            for entry in nodes.values {
                let lt = entry.node.longTermPublicIdentity()
                for secret in [lt.noiseStaticPublicKey, lt.signingPublicKey, lt.fingerprint.rawData] {
                    if !secret.isEmpty, frame.range(of: secret) != nil { leaked = true }
                }
            }
            captureDetails.append([
                "index": captures.count,
                "hop": hop,
                "type": Int(decoded.type.rawValue),
                "typeName": "\(decoded.type)",
                "bytes": frame.count,
                "ttl": Int(decoded.ttl),
                "senderWire": decoded.senderID.hexString,
                "recipientWire": decoded.recipientID?.hexString ?? "broadcast",
                "leak": leaked
            ])
        }

        func floodFrames(from sender: String, frames: [Data], hopLabel: String) {
            guard !frames.isEmpty else { return }
            // BFS packet propagation along active links.
            var queue: [(from: String, via: String, frame: Data)] = []
            for nb in neighbors(of: sender) {
                for f in frames {
                    recordCapture(hop: "\(hopLabel): \(sender) -> \(nb)", senderLabel: sender, frame: f)
                    queue.append((sender, nb, f))
                }
            }
            var idx = 0
            var safety = 0
            while idx < queue.count && safety < 512 {
                safety += 1
                let item = queue[idx]
                idx += 1
                guard let receiverEntry = nodes[item.via] else { continue }
                let deg = max(1, neighbors(of: item.via).count)
                let res = receiverEntry.node.receiveWireFrame(item.frame, neighborDegree: deg)
                var outbound: [Data] = []
                var excludePreviousHop = true
                switch res {
                case .publicMessageReceived(let msg, let relays):
                    events.append("\(item.via) received Mode A [\(msg.id.prefix(10))…]: \"\(msg.content)\"")
                    outbound = relays
                case .fragmentBuffered(let i, let t, let relays):
                    events.append("\(item.via) buffered fragment \(i + 1)/\(t)")
                    outbound = relays
                case .noiseHandshakeProgressed(let framesOut, let establishedPeer):
                    if let fp = establishedPeer {
                        events.append("\(item.via) Noise XX established with fp=\(fp.shortPrefixHex)…")
                    } else {
                        events.append("\(item.via) processed Noise XX flight")
                    }
                    outbound = framesOut
                    excludePreviousHop = false
                case .transitionProofAccepted(let tr, let framesOut):
                    events.append("\(item.via) verified TransitionProof epoch=\(tr.record.lastVerifiedEpoch) wire=\(tr.record.activeWirePresenceID.hexString)")
                    outbound = framesOut
                    excludePreviousHop = false
                case .privateMessageReceived(let pm, let receipts):
                    events.append("\(item.via) decrypted Mode B DM from \(pm.senderFingerprint.shortPrefixHex)…: \"\(pm.content)\"")
                    outbound = receipts
                    excludePreviousHop = false
                case .deliveryReceiptReceived(let mid, let rtype, _):
                    events.append("\(item.via) got receipt (\(rtype)) for \(mid.prefix(14))…")
                case .verificationChallengeProcessed(let fp, let framesOut):
                    events.append("\(item.via) OOB verified peer fp=\(fp.shortPrefixHex)…")
                    outbound = framesOut
                    excludePreviousHop = false
                case .peerOutOfBandVerified(let fp):
                    events.append("\(item.via) peer fp=\(fp.shortPrefixHex)… upgraded to .outOfBandVerified")
                case .relayedBlindly(let ptype, let src, let ttl, let fwd):
                    events.append("\(item.via) BLIND RELAY \(ptype) src=\(src.hexString) nextTTL=\(ttl) (cannot decrypt)")
                    outbound = fwd
                case .announcementProcessed, .droppedDuplicateOrSelfOrInvalid:
                    break
                }

                for outFrame in outbound {
                    for nextNb in neighbors(of: item.via) {
                        if excludePreviousHop && nextNb == item.from { continue }
                        recordCapture(hop: "\(item.via) -> \(nextNb)", senderLabel: item.via, frame: outFrame)
                        queue.append((item.via, nextNb, outFrame))
                    }
                }
            }
        }

        func snapshotJSON() -> [String: Any] {
            var nodeList: [[String: Any]] = []
            for name in nodeOrder {
                guard let entry = nodes[name] else { continue }
                let n = entry.node
                let fp = n.longTermPublicIdentity().fingerprint.hexString
                let wiped = n.identityManager.isWiped
                let id = wiped ? nil : (try? n.activeIdentity())
                let peers = n.knownPeerSummaries().map { p -> [String: Any] in
                    [
                        "fp": p.fingerprint.hexString,
                        "shortFp": p.fingerprint.shortPrefixHex,
                        "wireID": p.activeWireID.hexString,
                        "trust": p.trustTier.rawValue
                    ]
                }
                let pubMsgs = n.recordedPublicMessages().map { m -> [String: Any] in
                    ["id": m.id, "senderWire": m.senderPresenceID.hexString, "content": m.content, "ttl": Int(m.ttlAtReceipt)]
                }
                let privMsgs = n.recordedPrivateMessages().map { m -> [String: Any] in
                    [
                        "id": m.id,
                        "senderFp": m.senderFingerprint.shortPrefixHex,
                        "recipientFp": m.recipientFingerprint.shortPrefixHex,
                        "content": m.content,
                        "state": "\(m.deliveryState)",
                        "outgoing": m.senderFingerprint == n.longTermPublicIdentity().fingerprint
                    ]
                }
                nodeList.append([
                    "name": name,
                    "fp": fp,
                    "shortFp": String(fp.prefix(16)),
                    "wiped": wiped,
                    "epoch": id.map { Int($0.epoch) } ?? 0,
                    "wireID": id?.networkPresenceID.hexString ?? "-",
                    "appID": id.map { String($0.applicationPseudonym.hexString.prefix(16)) } ?? "-",
                    "peers": peers,
                    "publicMessages": pubMsgs,
                    "privateMessages": privMsgs
                ])
            }

            let edgeList: [[String]] = edges.sorted().map { $0.split(separator: "|", maxSplits: 1).map(String.init) }
            let forbidden = nodes.values.flatMap { entry -> [Data] in
                let lt = entry.node.longTermPublicIdentity()
                return [lt.noiseStaticPublicKey, lt.signingPublicKey, lt.fingerprint.rawData]
            }
            let report = PassiveObserverEvaluator.evaluate(captures: captures, forbiddenSecrets: forbidden)
            return [
                "clock": ISO8601DateFormatter().string(from: clock.currentDate),
                "nodes": nodeList,
                "edges": edgeList,
                "events": Array(events.suffix(30)),
                "captures": Array(captureDetails.suffix(25)),
                "metrics": [
                    "totalFrames": captures.count,
                    "distinctWireIDs": report.distinctSenderWireIDs,
                    "crossEpochMatchRate": report.crossEpochDirectIDMatchRate,
                    "exposedNeighborEdges": report.exposedNeighborEdges,
                    "secretLeaks": report.permanentSecretLeakCount
                ]
            ]
        }
    }

    // MARK: - Live Single-Node State (Real LAN / Multi-Window P2P)

    private final class LiveNodeState {
        let clock = SimClock(Date())
        var label: String
        var node: DConnMeshNode?
        var captures: [DConnObserverCapture] = []

        init(label: String = "Windows-Node") {
            self.label = label
            reinit(label: label)
        }

        func reinit(label: String) {
            self.label = label.isEmpty ? "Windows-Node" : label
            self.captures.removeAll()
            let store = DConnHeadlessEntry.EphemeralSimulationVault()
            self.node = try? DConnMeshNode(
                label: self.label,
                secretStore: store,
                now: { [clock] in clock.currentDate }
            )
        }

        func encodeFrames(_ frames: [Data]) -> [String] {
            frames.map { $0.base64EncodedString() }
        }

        func stateJSON() -> [String: Any] {
            guard let n = node else { return [:] }
            let lt = n.longTermPublicIdentity()
            let wiped = n.identityManager.isWiped
            let id = wiped ? nil : (try? n.activeIdentity())
            let peers = n.knownPeerSummaries().map { p -> [String: Any] in
                [
                    "fp": p.fingerprint.hexString,
                    "shortFp": p.fingerprint.shortPrefixHex,
                    "wireID": p.activeWireID.hexString,
                    "trust": p.trustTier.rawValue
                ]
            }
            let pubMsgs = n.recordedPublicMessages().map { m -> [String: Any] in
                ["id": m.id, "senderWire": m.senderPresenceID.hexString, "content": m.content, "ttl": Int(m.ttlAtReceipt)]
            }
            let privMsgs = n.recordedPrivateMessages().map { m -> [String: Any] in
                [
                    "id": m.id,
                    "senderFp": m.senderFingerprint.shortPrefixHex,
                    "recipientFp": m.recipientFingerprint.shortPrefixHex,
                    "content": m.content,
                    "state": "\(m.deliveryState)",
                    "outgoing": m.senderFingerprint == lt.fingerprint
                ]
            }
            let report = PassiveObserverEvaluator.evaluate(
                captures: captures,
                forbiddenSecrets: [lt.noiseStaticPublicKey, lt.signingPublicKey, lt.fingerprint.rawData]
            )
            return [
                "label": label,
                "fp": lt.fingerprint.hexString,
                "shortFp": lt.fingerprint.shortPrefixHex,
                "wiped": wiped,
                "epoch": id.map { Int($0.epoch) } ?? 0,
                "wireID": id?.networkPresenceID.hexString ?? "-",
                "appID": id.map { String($0.applicationPseudonym.hexString.prefix(16)) } ?? "-",
                "peers": peers,
                "publicMessages": pubMsgs,
                "privateMessages": privMsgs,
                "metrics": [
                    "totalFrames": captures.count,
                    "distinctWireIDs": report.distinctSenderWireIDs,
                    "crossEpochMatchRate": report.crossEpochDirectIDMatchRate,
                    "secretLeaks": report.permanentSecretLeakCount
                ]
            ]
        }
    }

    static func emitJSON(_ object: [String: Any]) {
        guard let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]) else {
            return
        }
        var line = Data(data)
        line.append(0x0A)
        FileHandle.standardOutput.write(line)
    }

    static func run() {
        let sandbox = SandboxState()
        let live = LiveNodeState()
        emitJSON(["ok": true, "ready": true, "sandbox": sandbox.snapshotJSON(), "live": live.stateJSON()])

        while let rawLine = readLine() {
            let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { continue }
            guard let lineData = trimmed.data(using: .utf8),
                  let req = (try? JSONSerialization.jsonObject(with: lineData)) as? [String: Any],
                  let op = req["op"] as? String else {
                emitJSON(["ok": false, "error": "Invalid JSON request"])
                continue
            }

            if op == "quit" {
                emitJSON(["ok": true, "bye": true])
                return
            }

            var response: [String: Any] = ["ok": true, "op": op]
            var outboundB64: [String] = []
            var detail = ""

            do {
                switch op {
                // ---- Sandbox Dynamic Mesh Ops ----
                case "state":
                    break
                case "reset":
                    sandbox.resetStarterTopology()
                case "add_node":
                    let name = (req["name"] as? String) ?? ""
                    try sandbox.addNode(named: name)
                case "remove_node":
                    let name = (req["name"] as? String) ?? ""
                    sandbox.removeNode(named: name)
                case "link":
                    let a = (req["a"] as? String) ?? ""
                    let b = (req["b"] as? String) ?? ""
                    let connected = (req["connected"] as? Bool) ?? true
                    sandbox.setLink(a, b, connected: connected)
                case "announce":
                    let from = (req["from"] as? String) ?? "Alice"
                    if let entry = sandbox.nodes[from] {
                        let frame = try entry.node.buildRestrictedAnnouncementFrame()
                        sandbox.floodFrames(from: from, frames: [frame], hopLabel: "announceV2")
                    }
                case "pub":
                    let from = (req["from"] as? String) ?? "Alice"
                    let text = (req["text"] as? String) ?? ""
                    if let entry = sandbox.nodes[from], !text.isEmpty {
                        let (msg, frames) = try entry.node.publishPublicMessage(text)
                        sandbox.events.append("\(from) published Mode A [\(msg.id.prefix(10))…]: \"\(text)\"")
                        sandbox.floodFrames(from: from, frames: frames, hopLabel: "ModeA")
                    }
                case "pair":
                    let from = (req["from"] as? String) ?? "Alice"
                    let to = (req["to"] as? String) ?? "Charlie"
                    guard let fromEntry = sandbox.nodes[from], let toEntry = sandbox.nodes[to] else {
                        throw NSError(domain: "DConn", code: 1, userInfo: [NSLocalizedDescriptionKey: "Select valid source & destination nodes"])
                    }
                    guard sandbox.shortestPath(from: from, to: to) != nil else {
                        throw NSError(domain: "DConn", code: 2, userInfo: [NSLocalizedDescriptionKey: "No connected path between \(from) and \(to) — link nodes first"])
                    }
                    let targetWire = try toEntry.node.activeIdentity().networkPresenceID
                    let hs = try fromEntry.node.initiatePrivateSession(to: targetWire)
                    sandbox.events.append("Started Noise XX pairing: \(from) -> \(to)")
                    sandbox.floodFrames(from: from, frames: hs, hopLabel: "NoiseXX")
                case "verify":
                    let from = (req["from"] as? String) ?? "Alice"
                    let to = (req["to"] as? String) ?? "Charlie"
                    guard let fromEntry = sandbox.nodes[from], let toEntry = sandbox.nodes[to] else {
                        throw NSError(domain: "DConn", code: 1, userInfo: [NSLocalizedDescriptionKey: "Invalid nodes"])
                    }
                    let frames = try fromEntry.node.initiateOutOfBandVerification(with: toEntry.node.longTermPublicIdentity().fingerprint)
                    sandbox.floodFrames(from: from, frames: frames, hopLabel: "OOBVerify")
                case "dm":
                    let from = (req["from"] as? String) ?? "Alice"
                    let to = (req["to"] as? String) ?? "Charlie"
                    let text = (req["text"] as? String) ?? ""
                    guard let fromEntry = sandbox.nodes[from], let toEntry = sandbox.nodes[to], !text.isEmpty else {
                        throw NSError(domain: "DConn", code: 1, userInfo: [NSLocalizedDescriptionKey: "Invalid sender/recipient/text"])
                    }
                    guard sandbox.shortestPath(from: from, to: to) != nil else {
                        throw NSError(domain: "DConn", code: 2, userInfo: [NSLocalizedDescriptionKey: "No path between \(from) and \(to)"])
                    }
                    let (_, frames) = try fromEntry.node.sendPrivateMessage(text, to: toEntry.node.longTermPublicIdentity().fingerprint)
                    sandbox.events.append("\(from) encrypted Mode B DM for \(to)")
                    sandbox.floodFrames(from: from, frames: frames, hopLabel: "ModeB")
                case "rotate":
                    let seconds = (req["seconds"] as? Double) ?? 3600.0
                    sandbox.clock.advance(by: seconds)
                    for name in sandbox.nodeOrder {
                        guard let entry = sandbox.nodes[name], !entry.node.identityManager.isWiped else { continue }
                        let (newId, ann, proofs) = try entry.node.emitEpochUpdatesForActiveSessions()
                        sandbox.events.append("\(name) rotated -> epoch=\(newId.epoch) wireID=\(newId.networkPresenceID.hexString)")
                        sandbox.floodFrames(from: name, frames: [ann] + proofs, hopLabel: "Rotate")
                    }
                case "wipe":
                    let name = (req["name"] as? String) ?? "Alice"
                    if let entry = sandbox.nodes[name] {
                        _ = entry.node.identityManager.wipeAllIdentityMaterial()
                        sandbox.events.append("PANIC WIPE executed on \(name)")
                    }

                // ---- Live Networked Node Ops ----
                case "live_init":
                    let label = (req["label"] as? String) ?? "Windows-Node"
                    live.reinit(label: label)
                    if let n = live.node {
                        let ann = try n.buildRestrictedAnnouncementFrame()
                        outboundB64 = live.encodeFrames([ann])
                    }
                case "live_announce":
                    if let n = live.node {
                        let ann = try n.buildRestrictedAnnouncementFrame()
                        outboundB64 = live.encodeFrames([ann])
                    }
                case "live_pub":
                    let text = (req["text"] as? String) ?? ""
                    if let n = live.node, !text.isEmpty {
                        let (_, frames) = try n.publishPublicMessage(text)
                        outboundB64 = live.encodeFrames(frames)
                    }
                case "live_pair":
                    let wireHex = ((req["peerWireId"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                    if let n = live.node, let wid = NetworkPresenceID(hexString: wireHex) {
                        let frames = try n.initiatePrivateSession(to: wid)
                        outboundB64 = live.encodeFrames(frames)
                        detail = "Initiated Noise XX with \(wireHex)"
                    } else {
                        throw NSError(domain: "DConn", code: 3, userInfo: [NSLocalizedDescriptionKey: "Invalid 16-hex peer wireID"])
                    }
                case "live_dm":
                    let fpHex = (req["peerFp"] as? String) ?? ""
                    let text = (req["text"] as? String) ?? ""
                    if let n = live.node, let fp = IdentityFingerprint(hexString: fpHex), !text.isEmpty {
                        let (_, frames) = try n.sendPrivateMessage(text, to: fp)
                        outboundB64 = live.encodeFrames(frames)
                    } else {
                        throw NSError(domain: "DConn", code: 4, userInfo: [NSLocalizedDescriptionKey: "Pair with peer before sending Mode B DM"])
                    }
                case "live_verify":
                    let fpHex = (req["peerFp"] as? String) ?? ""
                    if let n = live.node, let fp = IdentityFingerprint(hexString: fpHex) {
                        let frames = try n.initiateOutOfBandVerification(with: fp)
                        outboundB64 = live.encodeFrames(frames)
                    }
                case "live_rx":
                    let b64 = (req["frameB64"] as? String) ?? ""
                    let deg = (req["neighborDegree"] as? Int) ?? 2
                    if let n = live.node, let raw = Data(base64Encoded: b64) {
                        if let dec = try? DConnPacketCodec.decode(raw) {
                            let ep = (try? n.activeIdentity().epoch) ?? 0
                            live.captures.append(DConnObserverCapture(
                                logicalNodeID: dec.senderID.hexString,
                                epoch: ep,
                                packetTypeByte: dec.type.rawValue,
                                ttl: dec.ttl,
                                senderWireID: dec.senderID,
                                recipientWireID: dec.recipientID,
                                wireFrameBytes: raw,
                                declaredNeighborListCount: 0
                            ))
                        }
                        let res = n.receiveWireFrame(raw, neighborDegree: deg)
                        switch res {
                        case .announcementProcessed(let eval):
                            detail = "announceV2: \(eval)"
                        case .publicMessageReceived(let msg, let relays):
                            detail = "Mode A RX from \(msg.senderPresenceID.hexString): \(msg.content)"
                            outboundB64 = live.encodeFrames(relays)
                        case .fragmentBuffered(let i, let t, let relays):
                            detail = "Fragment \(i + 1)/\(t)"
                            outboundB64 = live.encodeFrames(relays)
                        case .noiseHandshakeProgressed(let outs, let fp):
                            detail = fp != nil ? "Noise XX established fp=\(fp!.shortPrefixHex)…" : "Noise XX flight"
                            outboundB64 = live.encodeFrames(outs)
                        case .transitionProofAccepted(let tr, let outs):
                            detail = "TransitionProof accepted epoch=\(tr.record.lastVerifiedEpoch) wire=\(tr.record.activeWirePresenceID.hexString)"
                            outboundB64 = live.encodeFrames(outs)
                        case .privateMessageReceived(let pm, let outs):
                            detail = "Mode B DM decrypted: \(pm.content)"
                            outboundB64 = live.encodeFrames(outs)
                        case .deliveryReceiptReceived(let mid, let rtype, _):
                            detail = "Receipt \(rtype) for \(mid)"
                        case .verificationChallengeProcessed(let fp, let outs):
                            detail = "OOB Challenge verified fp=\(fp.shortPrefixHex)…"
                            outboundB64 = live.encodeFrames(outs)
                        case .peerOutOfBandVerified(let fp):
                            detail = "Peer fp=\(fp.shortPrefixHex)… verified"
                        case .relayedBlindly(let ptype, _, let ttl, let fwds):
                            detail = "BLIND RELAY \(ptype) TTL=\(ttl)"
                            outboundB64 = live.encodeFrames(fwds)
                        case .droppedDuplicateOrSelfOrInvalid:
                            detail = "dropped"
                        }
                    }
                case "live_rotate":
                    let seconds = (req["seconds"] as? Double) ?? 3600.0
                    live.clock.advance(by: seconds)
                    if let n = live.node {
                        let (_, ann, proofs) = try n.emitEpochUpdatesForActiveSessions()
                        outboundB64 = live.encodeFrames([ann] + proofs)
                    }
                case "live_wipe":
                    _ = live.node?.identityManager.wipeAllIdentityMaterial()
                    live.reinit(label: live.label)
                default:
                    response["ok"] = false
                    response["error"] = "Unknown op: \(op)"
                }
            } catch {
                response["ok"] = false
                response["error"] = "\(error.localizedDescription)"
            }

            response["outboundFramesB64"] = outboundB64
            if !detail.isEmpty { response["detail"] = detail }
            response["sandbox"] = sandbox.snapshotJSON()
            response["live"] = live.stateJSON()
            emitJSON(response)
        }
    }
}
#endif
