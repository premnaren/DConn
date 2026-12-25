//
// DConnApp.swift
// DConnApp
//
// Primary application entry point for DConn (iOS 18+ / macOS 15+ SwiftUI baseline).
// Off-Apple platforms compile `DConnHeadlessEntry`, supporting both CI self-check mode
// and `--interactive` multi-node offline mesh simulation CLI for Windows/Linux usage.
//

import DConnIdentity
import DConnMessaging
import DConnNetworking
import DConnPrivacy
import DConnSecurity
import Foundation
import Synchronization

#if os(iOS) || os(macOS)
import DConnApple
#endif

#if canImport(SwiftUI)
import DConnUI
import SwiftUI

@main
struct DConnApp: App {
    var body: some Scene {
        WindowGroup {
            DConnRootView()
        }
    }
}
#else
@main
enum DConnHeadlessEntry {
    /// Ephemeral non-Apple vault compiled strictly inside `#else` (excluded on iOS/macOS)
    /// so Windows/Linux users can interactively simulate offline nodes without Keychain.
    final class EphemeralSimulationVault: IdentitySecretStoring, Sendable {
        private let state = Mutex<[String: Data]>([:])

        func readSecret(forKey key: String) -> SecretStoreReadResult {
            state.withLock { storage in
                if let value = storage[key] {
                    return .success(value)
                }
                return .notFound
            }
        }

        func saveSecret(_ data: Data, forKey key: String) -> SecretStoreSaveResult {
            state.withLock { storage in
                storage[key] = Data(data)
                return .success
            }
        }

        @discardableResult
        func deleteSecret(forKey key: String) -> Bool {
            state.withLock { storage in
                if var old = storage.removeValue(forKey: key) {
                    if !old.isEmpty {
                        old.resetBytes(in: old.startIndex..<old.endIndex)
                    }
                }
                return true
            }
        }

        @discardableResult
        func deleteAllSecrets() -> Bool {
            state.withLock { storage in
                for k in Array(storage.keys) {
                    if var old = storage.removeValue(forKey: k) {
                        if !old.isEmpty {
                            old.resetBytes(in: old.startIndex..<old.endIndex)
                        }
                    }
                }
                return true
            }
        }
    }

    private struct CapturedAirFrame: Sendable {
        let index: Int
        let hop: String
        let byteCount: Int
        let decoded: DConnPacket
        let containsLeakedLongTermKey: Bool
    }

    private final class SimulatedClock: Sendable {
        private let lock: Mutex<Date>

        init(_ initial: Date) {
            self.lock = Mutex(initial)
        }

        var currentDate: Date {
            lock.withLock { $0 }
        }

        func advance(by seconds: TimeInterval) {
            lock.withLock { $0 = $0.addingTimeInterval(seconds) }
        }
    }

    private final class SimulatedMeshEnvironment {
        private let clock: SimulatedClock
        let alice: DConnMeshNode
        let bob: DConnMeshNode
        let charlie: DConnMeshNode
        private(set) var passiveCaptures: [CapturedAirFrame] = []
        private(set) var observerCaptures: [DConnObserverCapture] = []
        private var linkBobCharlieConnected = true

        init() throws {
            let sharedClock = SimulatedClock(Date())
            self.clock = sharedClock
            let now: @Sendable () -> Date = { [sharedClock] in sharedClock.currentDate }

            self.alice = try DConnMeshNode(label: "Alice", secretStore: EphemeralSimulationVault(), now: now)
            self.bob = try DConnMeshNode(label: "Bob(Relay)", secretStore: EphemeralSimulationVault(), now: now)
            self.charlie = try DConnMeshNode(label: "Charlie", secretStore: EphemeralSimulationVault(), now: now)
        }

        var currentDate: Date {
            clock.currentDate
        }

        func node(named raw: String) -> DConnMeshNode? {
            switch raw.lowercased() {
            case "alice", "a": return alice
            case "bob", "b": return bob
            case "charlie", "c": return charlie
            default: return nil
            }
        }

        func advanceEpoch(bySeconds seconds: TimeInterval = 3600) {
            clock.advance(by: seconds)
        }

        func toggleRelayLink(connected: Bool) {
            linkBobCharlieConnected = connected
        }

        var isRelayLinkConnected: Bool {
            linkBobCharlieConnected
        }

        func recordCapture(hop: String, rawFrame: Data) {
            guard let pkt = try? DConnPacketCodec.decode(rawFrame) else { return }
            let forbidden = [alice, bob, charlie].flatMap { node in
                let lt = node.longTermPublicIdentity()
                return [lt.noiseStaticPublicKey, lt.signingPublicKey, lt.fingerprint.rawData]
            }
            let leaked = alice.metadataPrivacy.containsSensitiveIdentityMaterial(in: rawFrame, forbiddenBuffers: forbidden)
            passiveCaptures.append(CapturedAirFrame(
                index: passiveCaptures.count + 1,
                hop: hop,
                byteCount: rawFrame.count,
                decoded: pkt,
                containsLeakedLongTermKey: leaked
            ))
            let epochNow = EpochManager().snapshot(at: currentDate).epoch
            let logicalNode = resolveOriginLabel(for: pkt.senderID)
            observerCaptures.append(DConnObserverCapture(
                logicalNodeID: logicalNode,
                epoch: epochNow,
                packetTypeByte: pkt.type.rawValue,
                ttl: pkt.ttl,
                senderWireID: pkt.senderID,
                recipientWireID: pkt.recipientID,
                wireFrameBytes: rawFrame,
                declaredNeighborListCount: 0
            ))
        }

        private func resolveOriginLabel(for wireID: NetworkPresenceID) -> String {
            for candidate in [alice, bob, charlie] {
                if let accepted = try? candidate.identityManager.acceptedLocalPresenceIDs(at: currentDate),
                   accepted.contains(wireID) {
                    return candidate.label
                }
            }
            return "unknown"
        }

        func relayFromAlice(_ initialFrames: [Data]) -> [String] {
            var events: [String] = []
            var queueBobToCharlie: [Data] = []
            for frame in initialFrames {
                recordCapture(hop: "Alice -> Bob", rawFrame: frame)
                let res = bob.receiveWireFrame(frame)
                events.append("  Bob ingress: \(describe(res))")
                switch res {
                case .relayedBlindly(_, _, _, let fwd),
                     .publicMessageReceived(_, let fwd),
                     .fragmentBuffered(_, _, let fwd):
                    queueBobToCharlie.append(contentsOf: fwd)
                default:
                    break
                }
            }
            guard !queueBobToCharlie.isEmpty else { return events }
            if !linkBobCharlieConnected {
                events.append("  [Link Bob<->Charlie DOWN] Dropped \(queueBobToCharlie.count) forwarded frame(s).")
                return events
            }
            var replyToAlice: [Data] = []
            for frame in queueBobToCharlie {
                recordCapture(hop: "Bob -> Charlie", rawFrame: frame)
                let res = charlie.receiveWireFrame(frame)
                events.append("  Charlie ingress: \(describe(res))")
                switch res {
                case .noiseHandshakeProgressed(let reply, _),
                     .transitionProofAccepted(_, let reply),
                     .privateMessageReceived(_, let reply),
                     .verificationChallengeProcessed(_, let reply):
                    replyToAlice.append(contentsOf: reply)
                default:
                    break
                }
            }
            if !replyToAlice.isEmpty {
                events.append(contentsOf: relayFromCharlie(replyToAlice))
            }
            return events
        }

        func relayFromCharlie(_ initialFrames: [Data]) -> [String] {
            var events: [String] = []
            var queueBobToAlice: [Data] = []
            for frame in initialFrames {
                if !linkBobCharlieConnected {
                    events.append("  [Link Charlie<->Bob DOWN] Delivery halted.")
                    return events
                }
                recordCapture(hop: "Charlie -> Bob", rawFrame: frame)
                let res = bob.receiveWireFrame(frame)
                events.append("  Bob ingress: \(describe(res))")
                switch res {
                case .relayedBlindly(_, _, _, let fwd),
                     .publicMessageReceived(_, let fwd),
                     .fragmentBuffered(_, _, let fwd):
                    queueBobToAlice.append(contentsOf: fwd)
                default:
                    break
                }
            }
            var replyToCharlie: [Data] = []
            for frame in queueBobToAlice {
                recordCapture(hop: "Bob -> Alice", rawFrame: frame)
                let res = alice.receiveWireFrame(frame)
                events.append("  Alice ingress: \(describe(res))")
                switch res {
                case .noiseHandshakeProgressed(let reply, _),
                     .transitionProofAccepted(_, let reply),
                     .privateMessageReceived(_, let reply),
                     .verificationChallengeProcessed(_, let reply):
                    replyToCharlie.append(contentsOf: reply)
                default:
                    break
                }
            }
            if !replyToCharlie.isEmpty {
                events.append(contentsOf: relayFromAlice(replyToCharlie))
            }
            return events
        }

        func broadcastFromBob(_ initialFrames: [Data]) -> [String] {
            var events: [String] = []
            for frame in initialFrames {
                recordCapture(hop: "Bob -> Alice", rawFrame: frame)
                events.append("  Alice ingress: \(describe(alice.receiveWireFrame(frame)))")
                if linkBobCharlieConnected {
                    recordCapture(hop: "Bob -> Charlie", rawFrame: frame)
                    events.append("  Charlie ingress: \(describe(charlie.receiveWireFrame(frame)))")
                }
            }
            return events
        }

        private func describe(_ result: DConnMeshIngressResult) -> String {
            switch result {
            case .droppedDuplicateOrSelfOrInvalid:
                return "dropped (duplicate/self/invalid)"
            case .announcementProcessed(let eval):
                switch eval {
                case .recognizedPeerHint(let m, let ep):
                    return "announceV2 -> recognizedHint peer=\(m.fingerprint.shortPrefixHex)… wireID=\(m.wirePresenceID.hexString) epoch=\(ep)"
                case .unrecognizedPresence(let wire, let ep):
                    return "announceV2 -> unrecognized ephemeral wireID=\(wire.hexString) epoch=\(ep)"
                case .rejectedLegacyCleartextDisabled:
                    return "blocked legacy cleartext announce"
                case .rejectedMalformed:
                    return "rejected malformed announce"
                }
            case .fragmentBuffered(let idx, let total, _):
                return "fragment \(idx + 1)/\(total) buffered"
            case .publicMessageReceived(let msg, _):
                return "Mode A PublicMsg[\(msg.id.prefix(10))…] from wire=\(msg.senderPresenceID.hexString): \"\(msg.content)\""
            case .noiseHandshakeProgressed(_, let peer):
                if let peer {
                    return "Noise XX established with peerFP=\(peer.shortPrefixHex)… (sent bound IdentityTransitionProof)"
                }
                return "Noise XX handshake flight processed"
            case .transitionProofAccepted(let r, _):
                return "IdentityTransitionProof verified epoch=\(r.record.lastVerifiedEpoch) wireID=\(r.record.activeWirePresenceID.hexString)"
            case .peerOutOfBandVerified(let peerFP):
                return "Peer upgraded to .outOfBandVerified fp=\(peerFP.shortPrefixHex)…"
            case .privateMessageReceived(let pm, _):
                return "Mode B PrivateMsg decrypted from peerFP=\(pm.senderFingerprint.shortPrefixHex)…: \"\(pm.content)\""
            case .deliveryReceiptReceived(let id, let rtype, _):
                return "Noise receipt \(rtype) for \(id)"
            case .verificationChallengeProcessed(let peerFP, _):
                return "Out-of-band challenge signed for peerFP=\(peerFP.shortPrefixHex)…"
            case .relayedBlindly(let ptype, let sender, let ttl, _):
                return "BLIND RELAY type=\(ptype) wireSender=\(sender.hexString) nextTTL=\(ttl) (cannot decrypt)"
            }
        }
    }

    static func main() {
        let args = Set(CommandLine.arguments.dropFirst())
        if args.contains("--engine") {
            DConnEngineRunner.run()
            return
        }
        if args.contains("--demo") {
            runOneShotGuidedTour()
            return
        }
        if args.contains("--interactive") || args.contains("-i") {
            runInteractiveCLI()
            return
        }
        runSelfCheck()
    }

    private static func runSelfCheck() {
        let now = Date()
        let config = EpochConfiguration.balanced
        let epochManager = EpochManager(configuration: config)
        let snapshot = epochManager.snapshot(at: now)

        print("DConn Headless Verification Mode (Non-Apple Host)")
        print("App: \(DConnBrand.appName) | Bundle: \(DConnBrand.bundleIdentifier)")
        print("Primary UI/BLE target: iOS 18+ / macOS 15+ (SwiftUI & CoreBluetooth require macOS/Xcode).")
        print("Active Epoch Snapshot: epoch=\(snapshot.epoch) E8=\(snapshot.epochBytesBE.dconnHexString())")

        let sampleSecret = Data((0..<32).map { UInt8($0 + 1) })
        if let samplePseudonym = try? IdentityDerivationService.deriveApplicationPseudonym(
            deviceSecret: sampleSecret,
            epoch: snapshot.epoch
        ) {
            let sampleWire = IdentityDerivationService.deriveNetworkPresenceID(from: samplePseudonym)
            let sampleMessage = DConnPublicMessage(
                senderPresenceID: sampleWire,
                content: "DConn Core Self-Check",
                timestampMs: UInt64(now.timeIntervalSince1970 * 1000)
            )
            let packet = DConnPacket(
                version: .dconnPrivacyV3,
                type: .message,
                ttl: MetadataPrivacyManager(policy: .dconnDefault).selectOriginTTL(),
                timestampMs: sampleMessage.timestampMs,
                senderID: sampleWire,
                payload: Data(sampleMessage.content.utf8)
            )
            let wireSize = DConnPacketCodec.encode(packet)?.count ?? 0
            print("Sample Epoch Derivation OK: wireID=\(sampleWire.hexString) msgID=\(sampleMessage.id.prefix(12))… paddedFrame=\(wireSize)B")
        }
        print("Tip: Run `.\\scripts\\run-dconn-app.ps1` (or `swift run DConnApp --interactive`) for the live 3-node interactive mesh console.")
    }

    private static func runOneShotGuidedTour() {
        do {
            let env = try SimulatedMeshEnvironment()
            executeTour(on: env)
        } catch {
            print("Failed to start DConn simulation: \(error)")
        }
    }

    private static func executeTour(on env: SimulatedMeshEnvironment) {
        print("\n=== DConn Guided 3-Node Mesh Walkthrough (Alice <-> BobRelay <-> Charlie) ===")
        do {
            print("\n[1] Epoch 0 Status:")
            printStatuses(env)

            print("\n[2] Restricted Announcement (Alice -> Bob):")
            let ann0 = try env.alice.buildRestrictedAnnouncementFrame()
            env.recordCapture(hop: "Alice -> Bob (announceV2)", rawFrame: ann0)
            print("  Emitted \(ann0.count)B restricted announceV2 (leaks zero static keys/fingerprints).")
            print("  Bob saw: Alice wireID \((try env.alice.activeIdentity()).networkPresenceID.hexString)")

            print("\n[3] Mode A Public Mesh Broadcast (Alice -> Bob -> Charlie):")
            let (_, pubFrames) = try env.alice.publishPublicMessage("Water & charging station open at North Hall.")
            for line in env.relayFromAlice(pubFrames) { print(line) }

            print("\n[4] Mode B Private P2P Noise XX Pair (Alice <-> BobRelay <-> Charlie):")
            let charlieWire = try env.charlie.activeIdentity().networkPresenceID
            let hsFrames = try env.alice.initiatePrivateSession(to: charlieWire)
            for line in env.relayFromAlice(hsFrames) { print(line) }

            print("\n[5] Mode B Encrypted Direct Message (Alice -> BobRelay -> Charlie):")
            let charlieFP = env.charlie.longTermPublicIdentity().fingerprint
            let (_, dm1) = try env.alice.sendPrivateMessage("Meet behind the library at 18:00.", to: charlieFP)
            for line in env.relayFromAlice(dm1) { print(line) }

            print("\n[6] Advance Epoch (+3600s) & Verify Cross-Epoch Continuity:")
            let oldAliceWire = try env.alice.activeIdentity().networkPresenceID
            env.advanceEpoch(bySeconds: 3600)
            let (newAliceID, ann1, proofFrames1) = try env.alice.emitEpochUpdatesForActiveSessions()
            print("  Alice wireID rotated: \(oldAliceWire.hexString) -> \(newAliceID.networkPresenceID.hexString) (epoch \(newAliceID.epoch))")
            env.recordCapture(hop: "Alice -> Charlie (epoch+1 announceV2)", rawFrame: ann1)
            print("  Charlie announce eval: \(env.charlie.receiveWireFrame(ann1))")
            for line in env.relayFromAlice(proofFrames1) { print(line) }

            print("\n[7] Post-Rotation Encrypted Reply (Charlie -> BobRelay -> Alice):")
            let aliceFP = env.alice.longTermPublicIdentity().fingerprint
            let (_, dm2) = try env.charlie.sendPrivateMessage("On my way! Verified epoch rotation seamlessly.", to: aliceFP)
            for line in env.relayFromCharlie(dm2) { print(line) }

            print("\n[8] Security Check:")
            print("  BobRelay decrypted private messages count: \(env.bob.recordedPrivateMessages().count) (expected 0)")
            print("  BobRelay blindly forwarded ciphertext frames: \(env.bob.blindlyRelayedPacketCount)")
            let leaks = env.passiveCaptures.filter(\.containsLeakedLongTermKey).count
            print("  Passive air-frame permanent-key leak count: \(leaks) across \(env.passiveCaptures.count) captured frames.\n")
        } catch {
            print("Tour failed: \(error)")
        }
    }

    private static func runInteractiveCLI() {
        let env: SimulatedMeshEnvironment
        do {
            env = try SimulatedMeshEnvironment()
        } catch {
            print("Failed to initialize interactive mesh environment: \(error)")
            return
        }

        print("=== DConn Interactive Offline Mesh Console ===")
        print("Topology: Alice <---> BobRelay <---> Charlie   (No direct Alice-Charlie link)")
        print("Mode: DConnCore (Swift 6) | 5-layer Dynamic Identity + Noise XX + Restricted Announces")
        printHelp()

        while true {
            print("\ndconn> ", terminator: "")
            guard let line = readLine() else { break }
            let whitespaceAndBOM = CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: "\u{FEFF}"))
            let trimmed = line.trimmingCharacters(in: whitespaceAndBOM)
            if trimmed.isEmpty { continue }

            let parts = trimmed.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
            let cmd = parts[0].lowercased()

            switch cmd {
            case "help", "?":
                printHelp()
            case "quit", "exit", "q":
                print("Exiting DConn Console.")
                return
            case "demo":
                executeTour(on: env)
            case "status":
                printStatuses(env)
            case "announce":
                do {
                    let ann = try env.alice.buildRestrictedAnnouncementFrame()
                    env.recordCapture(hop: "Alice announceV2", rawFrame: ann)
                    print("Alice emitted \(ann.count)B announceV2 -> Bob: \(env.bob.receiveWireFrame(ann))")
                    print("Alice emitted \(ann.count)B announceV2 -> Charlie: \(env.charlie.receiveWireFrame(ann))")
                } catch {
                    print("Error: \(error)")
                }
            case "pair":
                do {
                    let charlieWire = try env.charlie.activeIdentity().networkPresenceID
                    let hs = try env.alice.initiatePrivateSession(to: charlieWire)
                    for ev in env.relayFromAlice(hs) { print(ev) }
                } catch {
                    print("Pairing error: \(error)")
                }
            case "pub":
                guard parts.count >= 3, let sender = env.node(named: String(parts[1])) else {
                    print("Usage: pub <alice|bob|charlie> <message>")
                    continue
                }
                let text = trimmed.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)[2]
                do {
                    let (msg, frames) = try sender.publishPublicMessage(String(text))
                    print("\(sender.label) published Mode A broadcast [\(msg.id.prefix(12))…] TTL=\(msg.ttlAtReceipt) (\(frames.count) frame(s)):")
                    if sender === env.alice {
                        for ev in env.relayFromAlice(frames) { print(ev) }
                    } else if sender === env.charlie {
                        for ev in env.relayFromCharlie(frames) { print(ev) }
                    } else {
                        for ev in env.broadcastFromBob(frames) { print(ev) }
                    }
                } catch {
                    print("Publish error: \(error)")
                }
            case "dm":
                let split3 = trimmed.split(separator: " ", maxSplits: 3, omittingEmptySubsequences: true)
                guard split3.count == 4,
                      let from = env.node(named: String(split3[1])),
                      let to = env.node(named: String(split3[2])),
                      from !== to else {
                    print("Usage: dm <alice|charlie> <alice|charlie> <secret message>")
                    continue
                }
                do {
                    let (_, frames) = try from.sendPrivateMessage(String(split3[3]), to: to.longTermPublicIdentity().fingerprint)
                    print("\(from.label) encrypted Mode B DM for \(to.label) (\(frames.count) frame(s)):")
                    if from === env.alice && to === env.charlie {
                        for ev in env.relayFromAlice(frames) { print(ev) }
                    } else if from === env.charlie && to === env.alice {
                        for ev in env.relayFromCharlie(frames) { print(ev) }
                    } else {
                        print("  Tip: Pair Alice and Charlie first with `pair`, then send between `alice` and `charlie`.")
                    }
                } catch {
                    print("DM error (hint: run `pair` first if not paired): \(error)")
                }
            case "rotate":
                env.advanceEpoch(bySeconds: 3600)
                do {
                    let (newA, annA, proofsA) = try env.alice.emitEpochUpdatesForActiveSessions()
                    print("Epoch advanced to \(newA.epoch). Alice wireID=\(newA.networkPresenceID.hexString)")
                    env.recordCapture(hop: "Alice announceV2 (new epoch)", rawFrame: annA)
                    _ = env.bob.receiveWireFrame(annA)
                    _ = env.charlie.receiveWireFrame(annA)
                    for ev in env.relayFromAlice(proofsA) { print(ev) }
                    let (newC, annC, proofsC) = try env.charlie.emitEpochUpdatesForActiveSessions()
                    env.recordCapture(hop: "Charlie announceV2 (new epoch)", rawFrame: annC)
                    _ = env.bob.receiveWireFrame(annC)
                    _ = env.alice.receiveWireFrame(annC)
                    for ev in env.relayFromCharlie(proofsC) { print(ev) }
                    print("Charlie wireID=\(newC.networkPresenceID.hexString)")
                } catch {
                    print("Rotation error: \(error)")
                }
            case "link":
                let arg = parts.count > 1 ? parts[1].lowercased() : ""
                if arg == "up" {
                    env.toggleRelayLink(connected: true)
                    print("Link BobRelay <-> Charlie restored (UP).")
                } else if arg == "down" {
                    env.toggleRelayLink(connected: false)
                    print("Link BobRelay <-> Charlie disconnected (DOWN).")
                } else {
                    print("Link BobRelay <-> Charlie is currently: \(env.isRelayLinkConnected ? "UP" : "DOWN"). Use `link up` or `link down`.")
                }
            case "verify":
                do {
                    let frames = try env.alice.initiateOutOfBandVerification(with: env.charlie.longTermPublicIdentity().fingerprint)
                    print("Alice sent signed verification challenge to Charlie:")
                    for ev in env.relayFromAlice(frames) { print(ev) }
                } catch {
                    print("Verify error (pair Alice <-> Charlie first with `pair`): \(error)")
                }
            case "inbox":
                for node in [env.alice, env.bob, env.charlie] {
                    print("-- \(node.label) --")
                    print("  Public (\(node.recordedPublicMessages().count)): \(node.recordedPublicMessages().map { "\($0.senderPresenceID.hexString.prefix(8)): \"\($0.content)\"" })")
                    print("  Private (\(node.recordedPrivateMessages().count)): \(node.recordedPrivateMessages().map { "[\($0.deliveryState)] \"\($0.content)\"" })")
                }
            case "observer":
                print("-- Passive Air Observer Log (\(env.passiveCaptures.count) frames captured) --")
                for cap in env.passiveCaptures.suffix(12) {
                    print("  #\(cap.index) [\(cap.hop)] \(cap.decoded.type) \(cap.byteCount)B TTL=\(cap.decoded.ttl) src=\(cap.decoded.senderID.hexString) dst=\(cap.decoded.recipientID?.hexString ?? "broadcast") leak=\(cap.containsLeakedLongTermKey)")
                }
                let forbidden = [env.alice, env.bob, env.charlie].flatMap { node in
                    let lt = node.longTermPublicIdentity()
                    return [lt.noiseStaticPublicKey, lt.signingPublicKey, lt.fingerprint.rawData]
                }
                let report = PassiveObserverEvaluator.evaluate(captures: env.observerCaptures, forbiddenSecrets: forbidden)
                print("  Metrics: distinctWireIDs=\(report.distinctSenderWireIDs) crossEpochMatchRate=\(report.crossEpochDirectIDMatchRate) exposedNeighborEdges=\(report.exposedNeighborEdges) originTTLs=\(report.observedOriginTTLs.sorted()) frameSizes=\(report.distinctFrameByteLengths.sorted()) secretLeaks=\(report.permanentSecretLeakCount)")
            case "wipe":
                guard parts.count >= 2, let target = env.node(named: String(parts[1])) else {
                    print("Usage: wipe <alice|bob|charlie>")
                    continue
                }
                let ok = target.identityManager.wipeAllIdentityMaterial()
                print("\(target.label) panic wipe completed: success=\(ok), isWiped=\(target.identityManager.isWiped)")
            default:
                print("Unknown command '\(cmd)'. Type `help` for commands.")
            }
        }
    }

    private static func printStatuses(_ env: SimulatedMeshEnvironment) {
        let formatter = ISO8601DateFormatter()
        print("Sim Clock: \(formatter.string(from: env.currentDate)) | Link Bob<->Charlie: \(env.isRelayLinkConnected ? "UP" : "DOWN")")
        for node in [env.alice, env.bob, env.charlie] {
            let fp = node.longTermPublicIdentity().fingerprint.shortPrefixHex
            let wiped = node.identityManager.isWiped
            if wiped {
                print("  \(node.label): [WIPED] fp=\(fp)…")
                continue
            }
            let id = try? node.activeIdentity()
            let peers = node.knownPeerSummaries().map { "\($0.fingerprint.shortPrefixHex)…(\($0.trustTier.rawValue)@\($0.activeWireID.hexString))" }
            print("  \(node.label): fp=\(fp)… epoch=\(id?.epoch ?? 0) wireID=\(id?.networkPresenceID.hexString ?? "-") ID(i,e)=\(id?.applicationPseudonym.hexString.prefix(12) ?? "-")… peers=\(peers)")
        }
    }

    private static func printHelp() {
        print("""
        Commands:
          demo                          Run automated Mode A, Mode B, Noise XX, and epoch-rotation walkthrough
          status                        Show each node's fingerprint, active epoch, wireID, and authenticated peers
          announce                      Emit restricted announceV2 (identity-free 64B tagBlock)
          pub <alice|bob|charlie> <msg> Send Mode A Public Mesh broadcast across relays
          pair                          Establish Noise XX E2E session + IdentityTransitionProofs (Alice <-> Charlie)
          verify                        Confirm peer identity out-of-band (.sessionAuthenticated -> .outOfBandVerified)
          dm <alice|charlie> <to> <msg> Send Mode B Private P2P encrypted message + delivery ACK
          rotate                        Advance epoch +3600s, emit announceV2 hints, and prove continuity over Noise
          link [up|down]                Simulate BobRelay <-> Charlie disconnection/reconnection
          inbox                         Inspect public and private message histories on all nodes
          observer                      Inspect passive over-the-air frame headers & verify zero key leakage
          wipe <alice|bob|charlie>      Execute panic wipe on a node's secrets
          quit                          Exit interactive console
        """)
    }
}
#endif
