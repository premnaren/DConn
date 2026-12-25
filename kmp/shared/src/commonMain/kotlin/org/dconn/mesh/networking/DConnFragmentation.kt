package org.dconn.mesh.networking

import org.dconn.mesh.identity.NetworkPresenceID
import org.dconn.mesh.platform.Clock
import org.dconn.mesh.platform.PlatformLock

sealed class DConnFragmentException(message: String) : Exception(message) {
    class InvalidChunkLimit : DConnFragmentException("Invalid fragment chunk limit")
    class EmptyInput : DConnFragmentException("Cannot fragment empty input")
    class PacketTooLargeForFragmentation : DConnFragmentException("Packet exceeds max fragment count")
    class MalformedFragmentPayload : DConnFragmentException("Malformed fragment payload")
}

data class DConnFragmentKey(
    val senderID: NetworkPresenceID,
    val streamID: ULong,
)

class DConnFragmentHeader private constructor(
    val key: DConnFragmentKey,
    val index: Int,
    val total: Int,
    val originalType: DConnMessageType,
    val fragmentData: ByteArray,
    val isBroadcast: Boolean,
    val isRSR: Boolean,
) {
    companion object {
        const val HEADER_BYTE_COUNT = 13
        const val MAX_TOTAL_FRAGMENTS = 10_000

        fun parse(packet: DConnPacket): DConnFragmentHeader? {
            if (packet.type != DConnMessageType.FRAGMENT || packet.payload.size <= HEADER_BYTE_COUNT) {
                return null
            }
            val p = packet.payload
            val streamID = DConnBigEndian.readUInt64(p, offset = 0, length = 8) ?: return null
            val index = DConnBigEndian.readUInt16(p, offset = 8, length = 2)?.toInt() ?: return null
            val total = DConnBigEndian.readUInt16(p, offset = 10, length = 2)?.toInt() ?: return null
            val originalType = DConnMessageType.fromRawValue(p[12].toUByte()) ?: return null

            if (total <= 0 || total > MAX_TOTAL_FRAGMENTS || index < 0 || index >= total) return null
            if (originalType == DConnMessageType.FRAGMENT || !originalType.isRelayEligible) return null

            val chunk = p.copyOfRange(HEADER_BYTE_COUNT, p.size)
            if (chunk.isEmpty()) return null

            return DConnFragmentHeader(
                key = DConnFragmentKey(packet.senderID, streamID),
                index = index,
                total = total,
                originalType = originalType,
                fragmentData = chunk,
                isBroadcast = packet.recipientID == null,
                isRSR = packet.isRSR,
            )
        }
    }
}

object DConnFragmentCodec {
    const val DEFAULT_CHUNK_PAYLOAD_LIMIT = 469

    fun fragment(
        serializedPacket: ByteArray,
        senderID: NetworkPresenceID,
        recipientID: NetworkPresenceID?,
        originalType: DConnMessageType,
        streamID: ULong,
        maxChunkPayloadBytes: Int = DEFAULT_CHUNK_PAYLOAD_LIMIT,
        ttl: UByte = DConnPacketPayloadLimits.MAX_MESH_TTL,
        timestampMs: ULong,
        version: DConnProtocolVersion = DConnProtocolVersion.DCONN_PRIVACY_V3,
    ): List<DConnPacket> {
        if (serializedPacket.isEmpty()) throw DConnFragmentException.EmptyInput()
        val maxCeiling = DConnPacketPayloadLimits.ceiling(DConnMessageType.FRAGMENT)
        if (maxChunkPayloadBytes < 64 || DConnFragmentHeader.HEADER_BYTE_COUNT + maxChunkPayloadBytes > maxCeiling) {
            throw DConnFragmentException.InvalidChunkLimit()
        }
        if (originalType == DConnMessageType.FRAGMENT || !originalType.isRelayEligible) {
            throw DConnFragmentException.MalformedFragmentPayload()
        }

        val totalFragments = (serializedPacket.size + maxChunkPayloadBytes - 1) / maxChunkPayloadBytes
        if (totalFragments > DConnFragmentHeader.MAX_TOTAL_FRAGMENTS) {
            throw DConnFragmentException.PacketTooLargeForFragmentation()
        }

        val out = ArrayList<DConnPacket>(totalFragments)
        var offset = 0
        for (index in 0 until totalFragments) {
            val end = minOf(offset + maxChunkPayloadBytes, serializedPacket.size)
            val chunkLen = end - offset
            val payload = ByteArray(DConnFragmentHeader.HEADER_BYTE_COUNT + chunkLen)
            DConnBigEndian.writeUInt64(streamID, payload, 0)
            DConnBigEndian.writeUInt16(index.toUShort(), payload, 8)
            DConnBigEndian.writeUInt16(totalFragments.toUShort(), payload, 10)
            payload[12] = originalType.rawValue.toByte()
            serializedPacket.copyInto(payload, destinationOffset = DConnFragmentHeader.HEADER_BYTE_COUNT, startIndex = offset, endIndex = end)
            offset = end

            out.add(
                DConnPacket(
                    version = version,
                    type = DConnMessageType.FRAGMENT,
                    ttl = ttl,
                    timestampMs = timestampMs,
                    senderID = senderID,
                    recipientID = recipientID,
                    payload = payload,
                ),
            )
        }
        return out
    }
}

sealed interface DConnFragmentIngestionResult {
    data object RejectedMalformed : DConnFragmentIngestionResult
    data class RejectedMismatchedHeader(val expectedTotal: Int, val expectedType: DConnMessageType) : DConnFragmentIngestionResult
    data class RejectedOversized(val projectedSize: Int, val limit: Int) : DConnFragmentIngestionResult
    data object RejectedInnerValidation : DConnFragmentIngestionResult
    data class Stored(val index: Int, val total: Int, val startedNewAssembly: Boolean) : DConnFragmentIngestionResult
    data class Reassembled(val packet: DConnPacket, val startedNewAssembly: Boolean) : DConnFragmentIngestionResult
}

class DConnFragmentAssembler(
    maxInFlightAssemblies: Int = DEFAULT_MAX_IN_FLIGHT_ASSEMBLIES,
    maxTotalBufferedBytes: Int = DEFAULT_MAX_TOTAL_BUFFERED_BYTES,
    assemblyTimeoutSeconds: Double = DEFAULT_ASSEMBLY_TIMEOUT_SECONDS,
    private val clock: Clock,
) {
    private data class Chunk(val data: ByteArray, val isRSR: Boolean)

    private class Assembly(
        val total: Int,
        val originalType: DConnMessageType,
        val isBroadcast: Boolean,
        val createdAtMillis: Long,
        var lastFragmentAtMillis: Long,
        var totalBytes: Int = 0,
        val chunks: MutableMap<Int, Chunk> = mutableMapOf(),
    )

    val maxInFlightAssemblies: Int = maxInFlightAssemblies.coerceAtLeast(1)
    val maxTotalBufferedBytes: Int = maxTotalBufferedBytes.coerceAtLeast(1024)
    val assemblyTimeoutMillis: Long = (assemblyTimeoutSeconds.coerceAtLeast(1.0) * 1000.0).toLong()

    private val lock = PlatformLock()
    private val assembliesByKey = mutableMapOf<DConnFragmentKey, Assembly>()
    private var totalBufferedBytes = 0

    val activeAssemblyCount: Int
        get() = lock.withLock {
            pruneExpiredLocked(clock.currentTimeMillis())
            assembliesByKey.size
        }

    val bufferedByteCount: Int
        get() = lock.withLock {
            pruneExpiredLocked(clock.currentTimeMillis())
            totalBufferedBytes
        }

    fun removeAll() {
        lock.withLock {
            assembliesByKey.clear()
            totalBufferedBytes = 0
        }
    }

    private sealed interface AssemblyStep {
        data class Done(val result: DConnFragmentIngestionResult) : AssemblyStep
        data class Assembled(
            val raw: ByteArray,
            val expectedType: DConnMessageType,
            val allChunksRSR: Boolean,
            val started: Boolean,
        ) : AssemblyStep
    }

    fun ingest(fragmentPacket: DConnPacket): DConnFragmentIngestionResult {
        val header = DConnFragmentHeader.parse(fragmentPacket) ?: return DConnFragmentIngestionResult.RejectedMalformed
        val currentMillis = clock.currentTimeMillis()

        val step: AssemblyStep = lock.withLock {
            pruneExpiredLocked(currentMillis)
            val existing = assembliesByKey.remove(header.key)
            val started = existing == null
            val assembly: Assembly
            if (existing != null) {
                totalBufferedBytes = (totalBufferedBytes - existing.totalBytes).coerceAtLeast(0)
                if (header.total != existing.total ||
                    header.originalType != existing.originalType ||
                    header.isBroadcast != existing.isBroadcast
                ) {
                    assembliesByKey[header.key] = existing
                    totalBufferedBytes += existing.totalBytes
                    return@withLock AssemblyStep.Done(
                        DConnFragmentIngestionResult.RejectedMismatchedHeader(existing.total, existing.originalType),
                    )
                }
                assembly = existing
            } else {
                assembly = Assembly(
                    total = header.total,
                    originalType = header.originalType,
                    isBroadcast = header.isBroadcast,
                    createdAtMillis = currentMillis,
                    lastFragmentAtMillis = currentMillis,
                )
            }

            val perTypeCap = DConnPacketPayloadLimits.ceiling(assembly.originalType)
            val effectiveLimit = minOf(maxTotalBufferedBytes, perTypeCap + 256)

            if (assembly.chunks[header.index] != null) {
                assembliesByKey[header.key] = assembly
                totalBufferedBytes += assembly.totalBytes
                return@withLock AssemblyStep.Done(
                    DConnFragmentIngestionResult.Stored(header.index, assembly.total, startedNewAssembly = false),
                )
            }

            val projected = assembly.totalBytes + header.fragmentData.size
            if (projected > effectiveLimit) {
                if (!started) {
                    assembliesByKey[header.key] = assembly
                    totalBufferedBytes += assembly.totalBytes
                }
                return@withLock AssemblyStep.Done(DConnFragmentIngestionResult.RejectedOversized(projected, effectiveLimit))
            }

            assembly.chunks[header.index] = Chunk(header.fragmentData, header.isRSR)
            assembly.totalBytes = projected
            assembly.lastFragmentAtMillis = currentMillis

            if (assembly.chunks.size != assembly.total) {
                storeIncompleteLocked(assembly, header.key, started)
                return@withLock AssemblyStep.Done(
                    DConnFragmentIngestionResult.Stored(header.index, assembly.total, startedNewAssembly = started),
                )
            }

            val out = ByteArray(assembly.totalBytes)
            var outPos = 0
            var allRSR = true
            for (idx in 0 until assembly.total) {
                val c = assembly.chunks[idx]
                if (c == null) {
                    storeIncompleteLocked(assembly, header.key, started)
                    return@withLock AssemblyStep.Done(
                        DConnFragmentIngestionResult.Stored(header.index, assembly.total, startedNewAssembly = started),
                    )
                }
                if (!c.isRSR) allRSR = false
                c.data.copyInto(out, destinationOffset = outPos)
                outPos += c.data.size
            }
            AssemblyStep.Assembled(out, assembly.originalType, allRSR, started)
        }

        return when (step) {
            is AssemblyStep.Done -> step.result
            is AssemblyStep.Assembled -> {
                val inner = try {
                    DConnPacketCodec.decode(step.raw)
                } catch (_: Exception) {
                    return DConnFragmentIngestionResult.RejectedInnerValidation
                }
                if (inner.type != step.expectedType || (inner.isRSR && !step.allChunksRSR)) {
                    return DConnFragmentIngestionResult.RejectedInnerValidation
                }
                DConnFragmentIngestionResult.Reassembled(inner, step.started)
            }
        }
    }

    private fun pruneExpiredLocked(currentMillis: Long) {
        val cutoff = currentMillis - assemblyTimeoutMillis
        var removedBytes = 0
        val iter = assembliesByKey.entries.iterator()
        while (iter.hasNext()) {
            val entry = iter.next()
            if (entry.value.lastFragmentAtMillis < cutoff) {
                removedBytes += entry.value.totalBytes
                iter.remove()
            }
        }
        totalBufferedBytes = (totalBufferedBytes - removedBytes).coerceAtLeast(0)
    }

    private fun storeIncompleteLocked(assembly: Assembly, key: DConnFragmentKey, started: Boolean) {
        if (started && assembliesByKey.size >= maxInFlightAssemblies) {
            val oldestKey = assembliesByKey.minByOrNull { it.value.createdAtMillis }?.key
            if (oldestKey != null) {
                val evicted = assembliesByKey.remove(oldestKey)
                if (evicted != null) {
                    totalBufferedBytes = (totalBufferedBytes - evicted.totalBytes).coerceAtLeast(0)
                }
            }
        }
        while (totalBufferedBytes + assembly.totalBytes > maxTotalBufferedBytes) {
            val oldestKey = assembliesByKey.minByOrNull { it.value.createdAtMillis }?.key ?: break
            val evicted = assembliesByKey.remove(oldestKey) ?: break
            totalBufferedBytes = (totalBufferedBytes - evicted.totalBytes).coerceAtLeast(0)
        }
        assembliesByKey[key] = assembly
        totalBufferedBytes += assembly.totalBytes
    }

    companion object {
        const val DEFAULT_MAX_IN_FLIGHT_ASSEMBLIES = 128
        const val DEFAULT_MAX_TOTAL_BUFFERED_BYTES = 16 * 1024 * 1024
        const val DEFAULT_ASSEMBLY_TIMEOUT_SECONDS = 30.0
    }
}
