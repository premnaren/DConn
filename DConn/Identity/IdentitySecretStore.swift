//
// IdentitySecretStore.swift
// DConnIdentity
//
// Secure secret persistence abstraction separating secret storage (Apple Keychain
// on iOS/macOS with ThisDeviceOnly accessibility) from in-memory test stores.
// Never persists secrets in UserDefaults or ordinary application preferences.
//

import Foundation
import Synchronization
#if canImport(Security)
import Security
#endif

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

/// Thread-safe in-memory secret store for isolated unit tests and ephemeral sessions,
/// supporting fault injection for locked-device / Keychain-denied edge cases.
public final class InMemoryIdentitySecretStore: IdentitySecretStoring, Sendable {
    private struct State: Sendable {
        var storage: [String: Data] = [:]
        var simulatedReadFailure: SecretStoreReadResult?
        var simulatedSaveFailure: SecretStoreSaveResult?
        var simulatedDeleteAllResult = true
    }

    private let state = Mutex(State())

    public init() {}

    public func setSimulatedReadFailure(_ failure: SecretStoreReadResult?) {
        state.withLock { $0.simulatedReadFailure = failure }
    }

    public func setSimulatedSaveFailure(_ failure: SecretStoreSaveResult?) {
        state.withLock { $0.simulatedSaveFailure = failure }
    }

    public func setSimulatedDeleteAllResult(_ result: Bool) {
        state.withLock { $0.simulatedDeleteAllResult = result }
    }

    public func storedKeys() -> Set<String> {
        state.withLock { Set($0.storage.keys) }
    }

    public func readSecret(forKey key: String) -> SecretStoreReadResult {
        state.withLock { state in
            if let failure = state.simulatedReadFailure {
                return failure
            }
            if let value = state.storage[key] {
                return .success(value)
            }
            return .notFound
        }
    }

    public func saveSecret(_ data: Data, forKey key: String) -> SecretStoreSaveResult {
        state.withLock { state in
            if let failure = state.simulatedSaveFailure {
                return failure
            }
            state.storage[key] = Data(data)
            return .success
        }
    }

    @discardableResult
    public func deleteSecret(forKey key: String) -> Bool {
        state.withLock { state in
            state.storage.removeValue(forKey: key)
            return true
        }
    }

    @discardableResult
    public func deleteAllSecrets() -> Bool {
        state.withLock { state in
            guard state.simulatedDeleteAllResult else { return false }
            state.storage.removeAll()
            return true
        }
    }
}

#if canImport(Security)
/// Apple Keychain-backed secret store configured with `AfterFirstUnlockThisDeviceOnly`
/// and explicit non-synchronizable attributes so keys never migrate through iCloud backups.
public final class KeychainIdentitySecretStore: IdentitySecretStoring, Sendable {
    private let service: String
    private let accessGroup: String?

    public init(service: String = "org.dconn.mesh.identity", accessGroup: String? = nil) {
        self.service = service
        self.accessGroup = accessGroup
    }

    private func baseQuery(forKey key: String?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrSynchronizable as String: false
        ]
        if let key {
            query[kSecAttrAccount as String] = key
        }
        if let accessGroup, !accessGroup.isEmpty {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }

    public func readSecret(forKey key: String) -> SecretStoreReadResult {
        var query = baseQuery(forKey: key)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            guard let data = result as? Data else {
                return .platformError(Int32(errSecInternalError))
            }
            return .success(data)
        case errSecItemNotFound:
            return .notFound
        case errSecInteractionNotAllowed, errSecAuthFailed:
            return .temporarilyUnavailable
        case -34018: // errSecMissingEntitlement
            return .accessDenied
        default:
            return .platformError(Int32(status))
        }
    }

    public func saveSecret(_ data: Data, forKey key: String) -> SecretStoreSaveResult {
        var query = baseQuery(forKey: key)
        query[kSecValueData as String] = data
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly

        let addStatus = SecItemAdd(query as CFDictionary, nil)
        if addStatus == errSecSuccess {
            return .success
        }
        if addStatus == errSecDuplicateItem {
            let matchQuery = baseQuery(forKey: key)
            let attributesToUpdate: [String: Any] = [
                kSecValueData as String: data,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            ]
            let updateStatus = SecItemUpdate(matchQuery as CFDictionary, attributesToUpdate as CFDictionary)
            return mapSaveStatus(updateStatus)
        }
        return mapSaveStatus(addStatus)
    }

    @discardableResult
    public func deleteSecret(forKey key: String) -> Bool {
        let status = SecItemDelete(baseQuery(forKey: key) as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }

    @discardableResult
    public func deleteAllSecrets() -> Bool {
        let status = SecItemDelete(baseQuery(forKey: nil) as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }

    private func mapSaveStatus(_ status: OSStatus) -> SecretStoreSaveResult {
        switch status {
        case errSecSuccess:
            return .success
        case errSecInteractionNotAllowed, errSecAuthFailed:
            return .temporarilyUnavailable
        case -34018:
            return .accessDenied
        default:
            return .platformError(Int32(status))
        }
    }
}
#endif
