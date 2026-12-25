package org.dconn.mesh

import org.dconn.mesh.platform.Clock
import org.dconn.mesh.platform.SecretStoreReadResult
import org.dconn.mesh.platform.SecretStoreSaveResult
import org.dconn.mesh.platform.SecureKeyStore

internal class TestClock(private var nowMillis: Long = 1_784_000_000_000L) : Clock {
    override fun currentEpochSeconds(): Long = nowMillis / 1000L
    override fun currentTimeMillis(): Long = nowMillis

    fun advanceSeconds(seconds: Double) {
        nowMillis += (seconds * 1000.0).toLong()
    }

    fun setSeconds(unixSeconds: Double) {
        nowMillis = (unixSeconds * 1000.0).toLong()
    }

    fun setMillis(millis: Long) {
        nowMillis = millis
    }
}

/**
 * Test-only fault-injectable `SecureKeyStore`.
 * Must stay strictly inside `commonTest` so production builds can never select an unencrypted store.
 */
internal class InMemorySecureKeyStore : SecureKeyStore {
    private val storage = mutableMapOf<String, ByteArray>()

    var simulateTemporarilyUnavailable: Boolean = false
    var simulateAccessDenied: Boolean = false
    var failNextSaveKey: String? = null
    var failAllSaves: Boolean = false
    var failDeleteForKey: String? = null

    fun putRawForTest(key: String, bytes: ByteArray) {
        storage[key] = bytes.copyOf()
    }

    fun rawKeys(): Set<String> = storage.keys.toSet()

    override fun readSecret(key: String): SecretStoreReadResult {
        if (simulateAccessDenied) return SecretStoreReadResult.AccessDenied
        if (simulateTemporarilyUnavailable) return SecretStoreReadResult.TemporarilyUnavailable
        val raw = storage[key] ?: return SecretStoreReadResult.NotFound
        return SecretStoreReadResult.Success(raw.copyOf())
    }

    override fun saveSecret(data: ByteArray, key: String): SecretStoreSaveResult {
        if (simulateAccessDenied) return SecretStoreSaveResult.AccessDenied
        if (simulateTemporarilyUnavailable) return SecretStoreSaveResult.TemporarilyUnavailable
        if (failAllSaves || failNextSaveKey == key) {
            if (failNextSaveKey == key) failNextSaveKey = null
            return SecretStoreSaveResult.Error("Injected save failure for $key")
        }
        storage[key] = data.copyOf()
        return SecretStoreSaveResult.Success
    }

    override fun deleteSecret(key: String): Boolean {
        if (failDeleteForKey == key) return false
        storage.remove(key)
        return true
    }

    override fun deleteAllSecrets(): Boolean {
        if (failDeleteForKey != null) {
            val retained = storage[failDeleteForKey!!]
            storage.clear()
            if (retained != null) storage[failDeleteForKey!!] = retained
            return false
        }
        storage.clear()
        return true
    }
}
