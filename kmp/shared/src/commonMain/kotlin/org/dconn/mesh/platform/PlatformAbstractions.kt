package org.dconn.mesh.platform

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow

enum class BleRadioState {
    UNKNOWN,
    UNSUPPORTED,
    UNAUTHORIZED,
    POWERED_OFF,
    POWERED_ON,
}

sealed interface BleLinkEvent {
    data class RadioStateChanged(val state: BleRadioState) : BleLinkEvent
    data class PeerDiscovered(val peerHandle: String, val rssi: Int) : BleLinkEvent
    data class PeerConnected(val peerHandle: String) : BleLinkEvent
    data class PeerDisconnected(val peerHandle: String) : BleLinkEvent
    data class FrameReceived(val fromPeerHandle: String, val frameBytes: ByteArray) : BleLinkEvent {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is FrameReceived) return false
            return fromPeerHandle == other.fromPeerHandle && frameBytes.contentEquals(other.frameBytes)
        }

        override fun hashCode(): Int = 31 * fromPeerHandle.hashCode() + frameBytes.contentHashCode()
    }
}

/**
 * Platform-independent BLE link transport abstraction implemented separately by
 * `androidApp`/`androidMain` (Android BLE GATT) and `windowsApp`/`windows-ble-host` (WinRT).
 */
interface BleTransport {
    val radioState: StateFlow<BleRadioState>
    val events: Flow<BleLinkEvent>
    suspend fun start()
    suspend fun stop()
    suspend fun sendFrame(frameBytes: ByteArray, toPeerHandle: String? = null): Boolean
}

sealed interface SecretStoreReadResult {
    data class Success(val data: ByteArray) : SecretStoreReadResult {
        override fun equals(other: Any?): Boolean =
            this === other || (other is Success && data.contentEquals(other.data))

        override fun hashCode(): Int = data.contentHashCode()
    }
    data object NotFound : SecretStoreReadResult
    data object TemporarilyUnavailable : SecretStoreReadResult
    data object AccessDenied : SecretStoreReadResult
    data class Error(val message: String) : SecretStoreReadResult
}

sealed interface SecretStoreSaveResult {
    data object Success : SecretStoreSaveResult
    data object TemporarilyUnavailable : SecretStoreSaveResult
    data object AccessDenied : SecretStoreSaveResult
    data class Error(val message: String) : SecretStoreSaveResult
}

/**
 * Protected storage contract (`IdentitySecretStoring` equivalent).
 * Android implementations must back secrets with Android Keystore;
 * Windows implementations must back secrets with DPAPI/CNG.
 * Production code must fail closed when unavailable and never store plaintext secrets in prefs/files.
 */
interface SecureKeyStore {
    fun readSecret(key: String): SecretStoreReadResult
    fun saveSecret(data: ByteArray, key: String): SecretStoreSaveResult
    fun deleteSecret(key: String): Boolean
    fun deleteAllSecrets(): Boolean
}

/** Monotonic / wall-clock Unix time abstraction for deterministic Epoch tests. */
interface Clock {
    fun currentEpochSeconds(): Long
    fun currentTimeMillis(): Long
}

enum class LogLevel {
    DEBUG,
    INFO,
    WARN,
    ERROR,
}

interface PlatformLogger {
    fun log(level: LogLevel, category: String, message: String)
}

data class StoredMeshMessage(
    val id: String,
    val senderWireIdHex: String,
    val content: String,
    val isPrivate: Boolean,
    val isOutgoing: Boolean,
    val timestampMillis: Long,
)

/** Shared persistence boundary implemented across platforms without exposing OS SQLite APIs to `commonMain`. */
interface MessageRepository {
    val messages: StateFlow<List<StoredMeshMessage>>
    suspend fun append(message: StoredMeshMessage)
    suspend fun clearAll()
}
