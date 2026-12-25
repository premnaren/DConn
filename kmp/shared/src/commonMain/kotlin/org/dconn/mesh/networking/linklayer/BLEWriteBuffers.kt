package org.dconn.mesh.networking.linklayer

import org.dconn.mesh.networking.DConnBigEndian
import org.dconn.mesh.platform.Clock
import org.dconn.mesh.platform.PlatformLock

enum class BLEOutboundWritePriority(val level: Int) : Comparable<BLEOutboundWritePriority> {
    LOW(0),
    NORMAL(1),
    HIGH(2),
}

/**
 * Length-prefixed inbound GATT write assembler per connected central (`[UInt32BE length][payload]`).
 */
class BLEInboundWriteBuffer(
    hardCapBytes: Int = DConnTransportConfig.BLE_INBOUND_WRITE_BUFFER_CAP_BYTES,
    stallResetMs: Int = DConnTransportConfig.BLE_ASSEMBLER_STALL_RESET_MS,
    private val clock: Clock,
) {
    private class PeerBuffer(
        var data: ByteArray = ByteArray(0),
        var lastUpdatedAtMillis: Long,
    )

    private val lock = PlatformLock()
    private val buffers = mutableMapOf<String, PeerBuffer>()
    private val hardCapBytes = hardCapBytes.coerceAtLeast(1024)
    private val stallResetMillis = stallResetMs.coerceAtLeast(50).toLong()

    fun appendChunk(chunk: ByteArray, fromPeerHandle: String, nowMillis: Long = clock.currentTimeMillis()): List<ByteArray>? {
        if (chunk.isEmpty()) return emptyList()
        return lock.withLock {
            val entry = buffers.getOrPut(fromPeerHandle) { PeerBuffer(lastUpdatedAtMillis = nowMillis) }
            if (entry.data.isNotEmpty() && nowMillis - entry.lastUpdatedAtMillis > stallResetMillis) {
                entry.data = ByteArray(0)
            }
            if (entry.data.size + chunk.size > hardCapBytes) {
                buffers.remove(fromPeerHandle)
                return@withLock null
            }
            entry.data = entry.data + chunk
            entry.lastUpdatedAtMillis = nowMillis

            val completed = mutableListOf<ByteArray>()
            var cursor = 0
            while (entry.data.size - cursor >= 4) {
                val lenU32 = DConnBigEndian.readUInt32(entry.data, cursor, 4)!!
                if (lenU32 == 0u || lenU32 > hardCapBytes.toUInt()) {
                    buffers.remove(fromPeerHandle)
                    return@withLock null
                }
                val len = lenU32.toInt()
                if (entry.data.size - cursor < 4 + len) break
                completed.add(entry.data.copyOfRange(cursor + 4, cursor + 4 + len))
                cursor += 4 + len
            }

            if (cursor >= entry.data.size) {
                buffers.remove(fromPeerHandle)
            } else if (cursor > 0) {
                entry.data = entry.data.copyOfRange(cursor, entry.data.size)
            }
            completed
        }
    }

    fun clear(peerHandle: String) {
        lock.withLock { buffers.remove(peerHandle) }
    }

    companion object {
        fun frameForGATTWrite(payload: ByteArray): ByteArray {
            val framed = ByteArray(4 + payload.size)
            DConnBigEndian.writeUInt32(payload.size.toUInt(), framed, 0)
            payload.copyInto(framed, destinationOffset = 4)
            return framed
        }
    }
}

/** Prioritized, byte-capped outbound GATT write queue per peripheral. */
class BLEOutboundWriteBuffer(
    capBytes: Int = DConnTransportConfig.BLE_PENDING_WRITE_BUFFER_CAP_BYTES,
    private val clock: Clock,
) {
    private data class QueuedWrite(
        val data: ByteArray,
        val priority: BLEOutboundWritePriority,
        val enqueuedAtMillis: Long,
    )

    private val lock = PlatformLock()
    private val queues = mutableMapOf<String, MutableList<QueuedWrite>>()
    private var totalBytes = 0
    private val capBytes = capBytes.coerceAtLeast(1024)

    val currentTotalBytes: Int
        get() = lock.withLock { totalBytes }

    fun enqueue(
        data: ByteArray,
        forPeerHandle: String,
        priority: BLEOutboundWritePriority = BLEOutboundWritePriority.NORMAL,
        nowMillis: Long = clock.currentTimeMillis(),
    ): Boolean {
        if (data.isEmpty()) return false
        return lock.withLock {
            if (totalBytes + data.size > capBytes) return@withLock false
            val list = queues.getOrPut(forPeerHandle) { mutableListOf() }
            val item = QueuedWrite(data.copyOf(), priority, nowMillis)
            val insertIdx = list.indexOfFirst { it.priority < priority }
            if (insertIdx >= 0) {
                list.add(insertIdx, item)
            } else {
                list.add(item)
            }
            totalBytes += data.size
            true
        }
    }

    fun dequeueNext(forPeerHandle: String): ByteArray? = lock.withLock {
        val list = queues[forPeerHandle] ?: return@withLock null
        if (list.isEmpty()) return@withLock null
        val item = list.removeAt(0)
        totalBytes = (totalBytes - item.data.size).coerceAtLeast(0)
        if (list.isEmpty()) queues.remove(forPeerHandle)
        item.data
    }

    fun clear(peerHandle: String) {
        lock.withLock {
            val removed = queues.remove(peerHandle) ?: return@withLock
            val bytes = removed.sumOf { it.data.size }
            totalBytes = (totalBytes - bytes).coerceAtLeast(0)
        }
    }
}

/** Bounded outbound peripheral notification queue with retry tracking. */
class BLEOutboundNotificationBuffer(
    capCount: Int = DConnTransportConfig.BLE_PENDING_NOTIFICATIONS_CAP_COUNT,
    maxAttempts: Int = DConnTransportConfig.BLE_NOTIFICATION_RETRY_MAX_ATTEMPTS,
) {
    data class PendingNotification(
        val centralHandle: String,
        val data: ByteArray,
        var attempts: Int = 0,
    ) {
        override fun equals(other: Any?): Boolean =
            this === other || (other is PendingNotification &&
                centralHandle == other.centralHandle &&
                data.contentEquals(other.data) &&
                attempts == other.attempts)

        override fun hashCode(): Int = 31 * (31 * centralHandle.hashCode() + data.contentHashCode()) + attempts
    }

    private val lock = PlatformLock()
    private val queue = mutableListOf<PendingNotification>()
    private val capCount = capCount.coerceAtLeast(1)
    private val maxAttempts = maxAttempts.coerceAtLeast(1)

    val count: Int
        get() = lock.withLock { queue.size }

    fun enqueue(data: ByteArray, forCentralHandle: String): Boolean {
        if (data.isEmpty()) return false
        return lock.withLock {
            if (queue.size >= capCount) return@withLock false
            queue.add(PendingNotification(forCentralHandle, data.copyOf(), 0))
            true
        }
    }

    fun peek(): PendingNotification? = lock.withLock { queue.firstOrNull()?.let { it.copy(data = it.data.copyOf()) } }

    fun popFront() {
        lock.withLock {
            if (queue.isNotEmpty()) queue.removeAt(0)
        }
    }

    fun recordRetryOrDropFront(): Boolean = lock.withLock {
        if (queue.isEmpty()) return@withLock false
        queue[0].attempts += 1
        if (queue[0].attempts >= maxAttempts) {
            queue.removeAt(0)
            return@withLock false
        }
        true
    }

    fun clear(centralHandle: String) {
        lock.withLock {
            queue.removeAll { it.centralHandle == centralHandle }
        }
    }
}
