//
// InMemoryIdentitySecretStore.swift
// DConnTestSupport
//
// Test-only in-memory implementation of `IdentitySecretStoring` with fault-injection
// hooks for locked-Keychain, partial-save, and delete-failure regression tests.
// Kept strictly inside test targets (`Tests/`) so production builds on iOS/macOS
// cannot accidentally instantiate an unencrypted in-memory store.
//

import DConnIdentity
import Foundation
import Synchronization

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
                Self.zeroBuffer(&old)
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
                    Self.zeroBuffer(&value)
                }
            }
            return true
        }
    }

    private static func zeroBuffer(_ data: inout Data) {
        if !data.isEmpty {
            data.resetBytes(in: data.startIndex..<data.endIndex)
        }
        data = Data()
    }
}
