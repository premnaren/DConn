package org.dconn.mesh.storage

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.dconn.mesh.platform.MessageRepository
import org.dconn.mesh.platform.SecretStoreReadResult
import org.dconn.mesh.platform.SecretStoreSaveResult
import org.dconn.mesh.platform.SecureKeyStore
import org.dconn.mesh.platform.StoredMeshMessage

@Serializable
private data class PersistedMessageRecord(
    val id: String,
    val senderWireIdHex: String,
    val content: String,
    val isPrivate: Boolean,
    val isOutgoing: Boolean,
    val timestampMillis: Long,
) {
    fun toModel(): StoredMeshMessage = StoredMeshMessage(
        id = id,
        senderWireIdHex = senderWireIdHex,
        content = content,
        isPrivate = isPrivate,
        isOutgoing = isOutgoing,
        timestampMillis = timestampMillis,
    )

    companion object {
        fun fromModel(m: StoredMeshMessage): PersistedMessageRecord = PersistedMessageRecord(
            id = m.id,
            senderWireIdHex = m.senderWireIdHex,
            content = m.content,
            isPrivate = m.isPrivate,
            isOutgoing = m.isOutgoing,
            timestampMillis = m.timestampMillis,
        )
    }
}

/**
 * Local encrypted [MessageRepository] persisted via [SecureKeyStore] (`AndroidKeystoreSecretStore`
 * on Android and `WindowsDpapiSecretStore` on Windows). Never writes plaintext message history to disk.
 */
class EncryptedMessageRepository(
    private val secretStore: SecureKeyStore,
    private val storageKey: String = DEFAULT_STORAGE_KEY,
    private val maxEntries: Int = DEFAULT_MAX_ENTRIES,
) : MessageRepository {

    companion object {
        const val DEFAULT_STORAGE_KEY = "dconn.messages.history.v1"
        const val DEFAULT_MAX_ENTRIES = 500
    }

    private val mutex = Mutex()
    private val json = Json { ignoreUnknownKeys = true }

    var lastPersistenceHealthy: Boolean = true
        private set

    private val _messages = MutableStateFlow<List<StoredMeshMessage>>(loadInitialMessages())
    override val messages: StateFlow<List<StoredMeshMessage>> = _messages.asStateFlow()

    override suspend fun append(message: StoredMeshMessage) {
        mutex.withLock {
            val current = _messages.value
            if (current.any { it.id == message.id }) return@withLock

            val updated = (current + message).let { list ->
                if (list.size > maxEntries) list.takeLast(maxEntries) else list
            }
            _messages.value = updated
            persistLocked(updated)
        }
    }

    override suspend fun clearAll() {
        mutex.withLock {
            _messages.value = emptyList()
            lastPersistenceHealthy = secretStore.deleteSecret(storageKey)
        }
    }

    private fun loadInitialMessages(): List<StoredMeshMessage> {
        return when (val read = secretStore.readSecret(storageKey)) {
            is SecretStoreReadResult.Success -> {
                try {
                    val decoded = json.decodeFromString<List<PersistedMessageRecord>>(read.data.decodeToString())
                    lastPersistenceHealthy = true
                    decoded.map { it.toModel() }
                } catch (_: Exception) {
                    lastPersistenceHealthy = false
                    emptyList()
                }
            }
            SecretStoreReadResult.NotFound -> {
                lastPersistenceHealthy = true
                emptyList()
            }
            SecretStoreReadResult.TemporarilyUnavailable,
            SecretStoreReadResult.AccessDenied,
            is SecretStoreReadResult.Error -> {
                lastPersistenceHealthy = false
                emptyList()
            }
        }
    }

    private fun persistLocked(items: List<StoredMeshMessage>) {
        val records = items.map { PersistedMessageRecord.fromModel(it) }
        val encoded = json.encodeToString(records).encodeToByteArray()
        lastPersistenceHealthy =
            secretStore.saveSecret(encoded, storageKey) == SecretStoreSaveResult.Success
    }
}
