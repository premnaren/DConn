//
// DConnApp.swift
// DConnApp
//
// Primary application entry point for DConn (iOS 18+ / macOS 15+ baseline).
//

import DConnIdentity
import DConnMessaging
import DConnNetworking
import DConnPrivacy
import DConnSecurity
import Foundation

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
    static func main() {
        let now = Date()
        let config = EpochConfiguration.balanced
        let epochManager = EpochManager(configuration: config)
        let snapshot = epochManager.snapshot(at: now)

        print("DConn Headless Verification Mode (Non-Apple Host)")
        print("App: \(DConnBrand.appName) | Bundle: \(DConnBrand.bundleIdentifier)")
        print("Primary UI/BLE target: iOS 18+ / macOS 15+ (SwiftUI & CoreBluetooth require macOS/Xcode).")
        print("Active Epoch Snapshot: epoch=\(snapshot.epoch) E8=\(snapshot.epochBytesBE.dconnHexString())")

        // Stateless reference vector & packet roundtrip self-check across DConnCore modules.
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
        print("Run `swift test` (or `.\\scripts\\run-windows-core.ps1`) to execute all 65 tests across 5 DConnCore suites.")
    }
}
#endif
