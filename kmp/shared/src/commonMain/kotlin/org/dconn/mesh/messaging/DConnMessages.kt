package org.dconn.mesh.messaging

import org.dconn.mesh.identity.IdentityDerivationService
import org.dconn.mesh.identity.IdentityFingerprint
import org.dconn.mesh.identity.NetworkPresenceID
import org.dconn.mesh.identity.dconnHexString
import org.dconn.mesh.networking.DConnBigEndian
import org.dconn.mesh.networking.DConnPacketPayloadLimits
import org.dconn.mesh.platform.Clock
import org.dconn.mesh.platform.PlatformLock
import org.dconn.mesh.security.CryptoProvider
import org.dconn.mesh.security.DConnPrivateMessagePayload
import org.dconn.mesh.security.platformCryptoProvider

enum class DConnCommunicationMode {
    PUBLIC_MESH,
    PRIVATE_P2P,
}

sealed interface DConnDeliveryState {
    data object Pending : DConnDeliveryState
    data class Relayed(val hopCount: UByte) : DConnDeliveryState
    data class Delivered(val atMillis: Long) : DConnDeliveryState
    data class Read(val atMillis: Long) : DConnDeliveryState
    data class Failed(val reason: String) : DConnDeliveryState
}

data class DConnPublicMessage(
    val id: String,
    val senderPresenceID: NetworkPresenceID,
    val content: String,
    val timestampMs: ULong,
    val ttlAtReceipt: UByte = DConnPacketPayloadLimits.MAX_MESH_TTL,
) {
    companion object {
        private val DETERMINISTIC_ID_DOMAIN = "dconn-public-msg-id-v1".encodeToByteArray()

        fun create(
            senderPresenceID: NetworkPresenceID,
            content: String,
            timestampMs: ULong,
            ttlAtReceipt: UByte = DConnPacketPayloadLimits.MAX_MESH_TTL,
            id: String? = null,
            crypto: CryptoProvider = platformCryptoProvider(),
        ): DConnPublicMessage = DConnPublicMessage(
            id = id ?: deterministicID(senderPresenceID, timestampMs, content, crypto),
            senderPresenceID = senderPresenceID,
            content = content,
            timestampMs = timestampMs,
            ttlAtReceipt = ttlAtReceipt,
        )

        fun deterministicID(
            senderPresenceID: NetworkPresenceID,
            timestampMs: ULong,
            content: String,
            crypto: CryptoProvider = platformCryptoProvider(),
        ): String {
            val contentBytes = content.encodeToByteArray()
            val preimage = ByteArray(DETERMINISTIC_ID_DOMAIN.size + 8 + 8 + contentBytes.size)
            DETERMINISTIC_ID_DOMAIN.copyInto(preimage, 0)
            senderPresenceID.rawData.copyInto(preimage, DETERMINISTIC_ID_DOMAIN.size)
            DConnBigEndian.writeUInt64(timestampMs, preimage, DETERMINISTIC_ID_DOMAIN.size + 8)
            contentBytes.copyInto(preimage, DETERMINISTIC_ID_DOMAIN.size + 16)
            return crypto.sha256(preimage).copyOfRange(0, 16).dconnHexString()
        }
    }
}

data class DConnPrivateMessage(
    val id: String,
    val senderFingerprint: IdentityFingerprint,
    val recipientFingerprint: IdentityFingerprint,
    val content: String,
    val sentAtMillis: Long,
    var deliveryState: DConnDeliveryState = DConnDeliveryState.Pending,
) {
    fun toNoisePayload(): DConnPrivateMessagePayload? = DConnPrivateMessagePayload.create(id, content)
}

/** Bounded-capacity, TTL-expiring, thread-safe duplicate suppression filter for mesh packets/messages. */
class DConnMessageDeduplicator(
    maxEntries: Int = 4_096,
    ttlSeconds: Double = 300.0,
    private val clock: Clock,
) {
    private data class Entry(val id: String, val seenAtMillis: Long)

    val maxEntries: Int = maxEntries.coerceAtLeast(1)
    val ttlMillis: Long = ((if (ttlSeconds > 0.0) ttlSeconds else 0.001) * 1000.0).toLong().coerceAtLeast(1L)

    private val lock = PlatformLock()
    private val entriesByID = mutableMapOf<String, Long>()
    private val queue = mutableListOf<Entry>()
    private var headIndex = 0

    fun recordIfNew(messageID: String): Boolean {
        if (messageID.isEmpty()) return false
        val nowMs = clock.currentTimeMillis()
        return lock.withLock {
            purgeExpiredLocked(nowMs)
            val existing = entriesByID[messageID]
            if (existing != null && nowMs - existing < ttlMillis) {
                return@withLock false
            }
            evictExcessLocked(reservingForNewEntry = true)
            entriesByID[messageID] = nowMs
            queue.add(Entry(messageID, nowMs))
            true
        }
    }

    fun contains(messageID: String): Boolean {
        if (messageID.isEmpty()) return false
        val nowMs = clock.currentTimeMillis()
        return lock.withLock {
            purgeExpiredLocked(nowMs)
            val ts = entriesByID[messageID] ?: return@withLock false
            nowMs - ts < ttlMillis
        }
    }

    fun purgeExpired() {
        val nowMs = clock.currentTimeMillis()
        lock.withLock { purgeExpiredLocked(nowMs) }
    }

    fun reset() {
        lock.withLock {
            entriesByID.clear()
            queue.clear()
            headIndex = 0
        }
    }

    val activeCount: Int
        get() {
            val nowMs = clock.currentTimeMillis()
            return lock.withLock {
                purgeExpiredLocked(nowMs)
                entriesByID.size
            }
        }

    private fun purgeExpiredLocked(nowMs: Long) {
        while (headIndex < queue.size) {
            val head = queue[headIndex]
            val isExpired = nowMs - head.seenAtMillis >= ttlMillis
            val isSuperseded = entriesByID[head.id] != head.seenAtMillis
            if (isExpired || isSuperseded) {
                if (isExpired && entriesByID[head.id] == head.seenAtMillis) {
                    entriesByID.remove(head.id)
                }
                headIndex += 1
            } else {
                break
            }
        }
        compactQueueIfNeeded()
    }

    private fun evictExcessLocked(reservingForNewEntry: Boolean) {
        val limit = if (reservingForNewEntry) maxEntries - 1 else maxEntries
        while (entriesByID.size > limit && headIndex < queue.size) {
            val head = queue[headIndex]
            headIndex += 1
            if (entriesByID[head.id] == head.seenAtMillis) {
                entriesByID.remove(head.id)
            }
        }
        compactQueueIfNeeded()
    }

    private fun compactQueueIfNeeded() {
        if (headIndex > 1_024 && headIndex * 2 >= queue.size) {
            queue.subList(0, headIndex).clear()
            headIndex = 0
        } else if (headIndex == queue.size && queue.isNotEmpty()) {
            queue.clear()
            headIndex = 0
        }
    }
}
