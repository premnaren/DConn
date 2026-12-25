//
// DConnTransportConfig.swift
// DConnNetworking
//
// BLE link-layer budgets, RSSI thresholds, duty-cycle timings, and buffer caps.
// Adapted from BitChat `TransportConfig.swift` (Public Domain / The Unlicense),
// omitting Nostr, Tor, Cashu, and non-BLE constants.
//

import Foundation

/// Centralized configuration constants for DConn's BLE link layer and scheduler.
public enum DConnTransportConfig {
    // MARK: - Link Budgets & Fringe Reservation (5 normal + 1 fringe = 6 max)
    public static let bleMaxCentralLinks: Int = 6
    public static let bleReservedFringeLinks: Int = 1

    // MARK: - RSSI Admission Thresholds (dBm)
    public static let bleFringeLinkRSSICeiling: Int = -85
    public static let bleFringeLinkRSSIFloor: Int = -95
    public static let bleDynamicRSSIThresholdDefault: Int = -90

    // MARK: - Duty Cycle, Connect Rate Limiting & Backoff
    public static let bleDutyOnDuration: TimeInterval = 5.0
    public static let bleDutyOffDuration: TimeInterval = 10.0
    public static let bleAnnounceMinInterval: TimeInterval = 1.0
    public static let bleConnectRateLimitInterval: TimeInterval = 0.5
    public static let bleConnectTimeoutSeconds: TimeInterval = 8.0
    public static let bleInitialReconnectBackoffSeconds: TimeInterval = 1.0
    public static let bleMaxReconnectBackoffSeconds: TimeInterval = 32.0
    public static let bleConnectionCandidatesMax: Int = 100

    // MARK: - MTU, Fragmentation & Buffer Caps
    public static let bleDefaultFragmentSize: Int = 469
    public static let bleInboundWriteBufferCapBytes: Int = 1_048_576
    public static let blePendingWriteBufferCapBytes: Int = 1_000_000
    public static let blePendingNotificationsCapCount: Int = 128
    public static let bleNotificationRetryDelayMs: Int = 25
    public static let bleNotificationRetryMaxAttempts: Int = 80
    public static let bleAssemblerStallResetMs: Int = 250
}
