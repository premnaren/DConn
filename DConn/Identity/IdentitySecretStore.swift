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
        var simulatedReadFailureKeys: Set<String>?
        var simulatedSaveFailure: SecretStoreSaveResult?
        var simulatedSaveFailureKeys: Set<String>?
        var simulatedDeleteFailure = false
        var simulatedDeleteAllResult = true
    }

    private let state = Mutex(State())

    public init() {}

    public func setSimulatedReadFailure(_ failure: SecretStoreReadResult?, forKeys keys: Set<String>? = nil) {
        state.withLock {
            $0.simulatedReadFailure = failure
            $0.simulatedReadFailureKeys = keys
        }
    }

    public func setSimulatedSaveFailure(_ failure: SecretStoreSaveResult?, forKeys keys: Set<String>? = nil) {
        state.withLock {
            $0.simulatedSaveFailure = failure
            $0.simulatedSaveFailureKeys = keys
        }
    }

    public func setSimulatedDeleteFailure(_ failed: Bool) {
        state.withLock { $0.simulatedDeleteFailure = failed }
    }

    public func setSimulatedDeleteAllResult(_ result: Bool) {
        state.withLock { $0.simulatedDeleteAllResult = result }
    }

    public func storedKeys() -> Set<String> {
        state.withLock { Set($0.storage.keys) }
    }

    public func readSecret(forKey key: String) -> SecretStoreReadResult {
        state.withLock { state in
            if let failure = state.simulatedReadFailure,
               state.simulatedReadFailureKeys?.contains(key) ?? true {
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
            if let failure = state.simulatedSaveFailure,
               state.simulatedSaveFailureKeys?.contains(key) ?? true {
                return failure
            }
            state.storage[key] = Data(data)
            return .success
        }
    }

    @discardableResult
    public func deleteSecret(forKey key: String) -> Bool {
        state.withLock { state in
            guard !state.simulatedDeleteFailure else { return false }
            if var old = state.storage.removeValue(forKey: key) {
                IdentityDerivationService.zeroBytes(&old)
            }
            return true
        }
    }

    @discardableResult
    public func deleteAllSecrets() -> Bool {
        state.withLock { state in
            guard state.simulatedDeleteAllResult && !state.simulatedDeleteFailure else { return false }
            for key in Array(state.storage.keys) {
                if var value = state.storage.removeValue(forKey: key) {
                    IdentityDerivationService.zeroBytes(&value)
                }
            }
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
        case -34018, errSecNotAvailable:
            return .accessDenied
        default:
            return .platformError(Int32(status))
        }
    }

    public func saveSecret(_ data: Data, forKey key: String) -> SecretStoreSaveResult {
        // Prefer atomic update first (single XPC call on rotation/metadata updates).
        let matchQuery = baseQuery(forKey: key)
        let attributesToUpdate: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        var status = SecItemUpdate(matchQuery as CFDictionary, attributesToUpdate as CFDictionary)
        if status == errSecItemNotFound {
            var addQuery = matchQuery
            addQuery[kSecValueData as String] = data
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            status = SecItemAdd(addQuery as CFDictionary, nil)
            if status == errSecDuplicateItem {
                status = SecItemUpdate(matchQuery as CFDictionary, attributesToUpdate as CFDictionary)
            }
        }
        return mapSaveStatus(status)
    }

    @discardableResult
    public func deleteSecret(forKey key: String) -> Bool {
        let status = SecItemDelete(baseQuery(forKey: key) as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }

    @discardableResult
    public func deleteAllSecrets() -> Bool {
        var deletedAll = true

        // Enumerate service items first so macOS Keychain never stops after deleting one item.
        var searchQuery = baseQuery(forKey: nil)
        searchQuery[kSecMatchLimit as String] = kSecMatchLimitAll
        searchQuery[kSecReturnAttributes as String] = true

        var inventory: AnyObject?
        let searchStatus = SecItemCopyMatching(searchQuery as CFDictionary, &inventory)
        switch searchStatus {
        case errSecSuccess:
            guard let items = inventory as? [[String: Any]] else {
                deletedAll = false
                break
            }
            for item in items {
                var itemQuery = baseQuery(forKey: item[kSecAttrAccount as String] as? String)
                if let itemGroup = item[kSecAttrAccessGroup as String] as? String, !itemGroup.isEmpty {
                    itemQuery[kSecAttrAccessGroup as String] = itemGroup
                }
                let status = SecItemDelete(itemQuery as CFDictionary)
                if status != errSecSuccess && status != errSecItemNotFound {
                    deletedAll = false
                }
            }
        case errSecItemNotFound:
            break
        default:
            deletedAll = false
        }

        // Authoritative service-wide sweep as belt-and-suspenders.
        let bulkStatus = SecItemDelete(baseQuery(forKey: nil) as CFDictionary)
        let bulkSuccess = bulkStatus == errSecSuccess || bulkStatus == errSecItemNotFound
        return deletedAll && bulkSuccess
    }

    private func mapSaveStatus(_ status: OSStatus) -> SecretStoreSaveResult {
        switch status {
        case errSecSuccess:
            return .success
        case errSecInteractionNotAllowed, errSecAuthFailed:
            return .temporarilyUnavailable
        case -34018, errSecNotAvailable:
            return .accessDenied
        default:
            return .platformError(Int32(status))
        }
    }
}
#endif
