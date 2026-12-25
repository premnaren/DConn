//
// MessagingLayer.swift
// DConnMessaging
//
// Phase 0 module boundary for DConn's dual communication modes:
// Mode A (Public Mesh) and Mode B (Private P2P Mesh).
// Full implementation lands in Phase 3.
//

import DConnIdentity
import DConnNetworking
import DConnPrivacy
import DConnSecurity
import Foundation

/// Primary DConn communication modes sharing the underlying BLE mesh.
public enum DConnCommunicationMode: String, Codable, Sendable {
    /// Open, TTL-limited, duplicate-suppressed broadcast mesh communication.
    case publicMesh
    /// End-to-end encrypted, authenticated peer-to-peer mesh communication.
    case privateP2P
}
