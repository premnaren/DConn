//
// KeychainIdentitySecretStore.swift
// DConnApple
//
// Production Apple Keychain-backed implementation of `IdentitySecretStoring`.
// Isolated strictly inside `DConnApple` so core platform-independent targets
// remain free of `Security.framework`, and test-only stores never leak into
// production Apple builds.
//

import DConnIdentity
import Foundation

#if canImport(Security)
import Security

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
