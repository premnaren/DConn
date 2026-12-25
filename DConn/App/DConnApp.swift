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
import DConnUI

#if canImport(SwiftUI)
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
        // Non-Apple platform guard; primary target is iOS 18+ with SwiftUI.
    }
}
#endif
