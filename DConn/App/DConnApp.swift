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

        // Stateless reference vector self-check using DConnCore (no secret store selected).
        let sampleSecret = Data((0..<32).map { UInt8($0 + 1) })
        if let samplePseudonym = try? IdentityDerivationService.deriveApplicationPseudonym(
            deviceSecret: sampleSecret,
            epoch: snapshot.epoch
        ) {
            let sampleWire = IdentityDerivationService.deriveNetworkPresenceID(from: samplePseudonym)
            print("Sample Epoch Derivation OK: wireID=\(sampleWire.hexString) (truncated 8B)")
        }
        print("Run `swift test --filter DConnIdentityTests` to execute the full cross-platform test suite.")
    }
}
#endif
