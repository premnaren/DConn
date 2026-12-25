//
// SecurityLayer.swift
// DConnSecurity
//
// Phase 0 module boundary for DConn's cryptographic session and key management
// infrastructure (reusing BitChat's Noise XX / X + Curve25519 + ChaCha20-Poly1305
// + Ed25519 + Apple Keychain stack in Phases 1 and 3).
//

import DConnIdentity
import Foundation

/// Cryptographic suite identifiers enforced by DConn.
public enum DConnCryptoSuite: String, Sendable {
    case noiseXX = "Noise_XX_25519_ChaChaPoly_SHA256"
    case noiseX = "Noise_X_25519_ChaChaPoly_SHA256"
    case pseudonymHMAC = "HMAC-SHA256-Trunc16"
    case pairwiseHKDF = "HKDF-SHA256"
    case packetSigning = "Ed25519"
}

/// Security invariants required before BLE integration begins.
public enum DConnSecurityInvariants {
    public static let requiresKeychainProtection = true
    public static let prohibitsUserDefaultsSecrets = true
    public static let prohibitsCentralizedResolution = true
}
