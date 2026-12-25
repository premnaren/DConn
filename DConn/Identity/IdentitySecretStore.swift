//
// IdentitySecretStore.swift
// DConnIdentity
//
// Platform-independent secret storage boundary for DConn's identity keys (`Ki`,
// Noise static private key, Ed25519 signing private key, and minimal epoch metadata).
// Production Apple targets inject `KeychainIdentitySecretStore` from `DConnApple`;
// unit tests inject `InMemoryIdentitySecretStore` strictly within test targets so
// production builds never select an unencrypted in-memory store.
//

import Foundation

/// Result of reading a secret from protected storage, preserving lock/access diagnostics
/// so callers never mistake a locked Keychain for a fresh first run.
public enum SecretStoreReadResult: Equatable, Sendable {
    case success(Data)
    case notFound
    case temporarilyUnavailable
    case accessDenied
    case platformError(Int32)
}

/// Result of writing a secret to protected storage.
public enum SecretStoreSaveResult: Equatable, Sendable {
    case success
    case temporarilyUnavailable
    case accessDenied
    case platformError(Int32)
}

/// Abstraction for secure local persistence of device identity secrets (`Ki`,
/// Noise static private key, Ed25519 signing private key, and minimal epoch metadata).
public protocol IdentitySecretStoring: Sendable {
    func readSecret(forKey key: String) -> SecretStoreReadResult
    func saveSecret(_ data: Data, forKey key: String) -> SecretStoreSaveResult
    @discardableResult func deleteSecret(forKey key: String) -> Bool
    @discardableResult func deleteAllSecrets() -> Bool
}
