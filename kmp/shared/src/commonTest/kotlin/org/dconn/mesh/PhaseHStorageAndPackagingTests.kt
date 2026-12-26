package org.dconn.mesh

import kotlinx.coroutines.test.runTest
import org.dconn.mesh.platform.StoredMeshMessage
import org.dconn.mesh.storage.EncryptedMessageRepository
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PhaseHStorageAndPackagingTests {
    @Test
    fun encryptedMessageRepositoryPersistsDeduplicatesCapsAndFailsClosed() = runTest {
        val store = InMemorySecureKeyStore()
        val repo1 = EncryptedMessageRepository(secretStore = store, maxEntries = 3)
        assertTrue(repo1.lastPersistenceHealthy)

        val m1 = StoredMeshMessage("id-1", "aaaa111122223333", "First", isPrivate = false, isOutgoing = true, timestampMillis = 100L)
        val m2 = StoredMeshMessage("id-2", "bbbb111122223333", "Second", isPrivate = true, isOutgoing = false, timestampMillis = 200L)
        val m3 = StoredMeshMessage("id-3", "cccc111122223333", "Third", isPrivate = false, isOutgoing = false, timestampMillis = 300L)
        val m4 = StoredMeshMessage("id-4", "dddd111122223333", "Fourth", isPrivate = true, isOutgoing = true, timestampMillis = 400L)

        repo1.append(m1)
        repo1.append(m1) // duplicate ignored
        repo1.append(m2)
        repo1.append(m3)
        repo1.append(m4) // evicts oldest m1 (maxEntries = 3)
        assertEquals(listOf("id-2", "id-3", "id-4"), repo1.messages.value.map { it.id })

        // Reloading from same SecureKeyStore restores encrypted messages cleanly
        val repo2 = EncryptedMessageRepository(secretStore = store, maxEntries = 3)
        assertTrue(repo2.lastPersistenceHealthy)
        assertEquals(listOf(m2, m3, m4), repo2.messages.value)

        // Fail closed when backing keystore is temporarily unavailable
        store.simulateTemporarilyUnavailable = true
        val lockedRepo = EncryptedMessageRepository(secretStore = store, maxEntries = 3)
        assertFalse(lockedRepo.lastPersistenceHealthy)
        assertTrue(lockedRepo.messages.value.isEmpty())
        store.simulateTemporarilyUnavailable = false

        // Panic clear removes persisted history blob cleanly
        repo2.clearAll()
        assertTrue(repo2.messages.value.isEmpty())
        assertTrue(EncryptedMessageRepository(secretStore = store).messages.value.isEmpty())
    }
}
