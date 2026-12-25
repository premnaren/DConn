//
// DConnApplePlatform.swift
// DConnApple
//
// Platform-specific Apple integration target owning:
// - Production Apple Keychain secret storage (`KeychainIdentitySecretStore`)
// - Future CoreBluetooth central/peripheral transport adapters (Phase 1+)
// - iOS/macOS app lifecycle and background radio hooks (Phase 1+)
//

import DConnIdentity
import DConnMessaging
import DConnNetworking
import DConnPrivacy
import DConnSecurity
import Foundation

#if os(iOS) || os(macOS)
public enum DConnApplePlatform {
    public static let supportsCoreBluetoothTarget = true

    #if canImport(CoreBluetooth)
    /// Creates the Phase 1+ CoreBluetooth central/peripheral link driver.
    public static func makeCoreBluetoothLinkLayer() -> DConnCoreBluetoothLinkLayer {
        DConnCoreBluetoothLinkLayer()
    }
    #endif

    #if canImport(Security)
    /// Creates the sole production secret store allowed on Apple platforms (never plaintext files or test memory stores).
    public static func makeProductionSecretStore(
        service: String = "org.dconn.mesh.identity",
        accessGroup: String? = nil
    ) -> KeychainIdentitySecretStore {
        KeychainIdentitySecretStore(service: service, accessGroup: accessGroup)
    }
    #endif
}
#endif
