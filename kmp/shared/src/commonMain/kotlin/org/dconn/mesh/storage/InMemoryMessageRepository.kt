package org.dconn.mesh.storage

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.dconn.mesh.platform.MessageRepository
import org.dconn.mesh.platform.StoredMeshMessage

/** Thread-safe in-memory repository used in Phase A foundation and unit tests. */
class InMemoryMessageRepository : MessageRepository {
    private val mutex = Mutex()
    private val _messages = MutableStateFlow<List<StoredMeshMessage>>(emptyList())
    override val messages: StateFlow<List<StoredMeshMessage>> = _messages.asStateFlow()

    override suspend fun append(message: StoredMeshMessage) {
        mutex.withLock {
            _messages.update { current ->
                if (current.any { it.id == message.id }) current else current + message
            }
        }
    }

    override suspend fun clearAll() {
        mutex.withLock {
            _messages.value = emptyList()
        }
    }
}
