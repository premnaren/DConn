//
// NetworkingLayer.swift
// DConnNetworking
//
// Phase 0 module boundary for DConn's BLE link layer and mesh engine
// (adapting BitChat's BLELinkLayer / BLEMeshEngine / BLERadioController in Phases 1-2).
//

import DConnIdentity
import DConnPrivacy
import DConnSecurity
import Foundation

/// Explicit protocol versions supported by DConn's mesh transport roadmap.
public enum DConnProtocolVersion: UInt8, Codable, Sendable, Comparable {
    /// Baseline 14-byte header format (legacy compatibility reference).
    case legacyV1 = 1
    /// Source-routed 16-byte header format (baseline bring-up reference).
    case sourceRoutedV2 = 2
    /// DConn privacy-preserving mesh header and protocol extensions.
    case dconnPrivacyV3 = 3

    public static func < (lhs: DConnProtocolVersion, rhs: DConnProtocolVersion) -> Bool {
        lhs.rawValue < rhs.rawValue
    }
}

/// Distinct DConn BLE GATT service and characteristic identifiers.
/// Kept separate from BitChat's UUIDs so DConn forms an independent privacy mesh.
public enum DConnBLEConstants {
    public static let serviceUUIDString = "D8C0AA01-7B2E-4F19-9A3C-5E7D2B8F1001"
    public static let characteristicUUIDString = "D8C0AA02-7B2E-4F19-9A3C-5E7D2B8F1002"
    public static let centralRestorationID = "org.dconn.mesh.ble.central"
    public static let peripheralRestorationID = "org.dconn.mesh.ble.peripheral"
}
