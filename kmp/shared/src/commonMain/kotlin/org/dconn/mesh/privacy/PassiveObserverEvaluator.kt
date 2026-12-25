package org.dconn.mesh.privacy

import org.dconn.mesh.identity.NetworkPresenceID

data class DConnObserverCapture(
    val logicalNodeID: String,
    val epoch: ULong,
    val packetTypeByte: UByte,
    val ttl: UByte,
    val senderWireID: NetworkPresenceID,
    val recipientWireID: NetworkPresenceID?,
    val wireFrameBytes: ByteArray,
    val declaredNeighborListCount: Int = 0,
) {
    val normalizedDeclaredNeighborCount: Int = declaredNeighborListCount.coerceAtLeast(0)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DConnObserverCapture) return false
        return logicalNodeID == other.logicalNodeID &&
            epoch == other.epoch &&
            packetTypeByte == other.packetTypeByte &&
            ttl == other.ttl &&
            senderWireID == other.senderWireID &&
            recipientWireID == other.recipientWireID &&
            wireFrameBytes.contentEquals(other.wireFrameBytes) &&
            declaredNeighborListCount == other.declaredNeighborListCount
    }

    override fun hashCode(): Int {
        var r = logicalNodeID.hashCode()
        r = 31 * r + epoch.hashCode()
        r = 31 * r + packetTypeByte.hashCode()
        r = 31 * r + ttl.hashCode()
        r = 31 * r + senderWireID.hashCode()
        r = 31 * r + (recipientWireID?.hashCode() ?: 0)
        r = 31 * r + wireFrameBytes.contentHashCode()
        r = 31 * r + declaredNeighborListCount
        return r
    }
}

data class PassiveObserverReport(
    val totalFrames: Int,
    val distinctSenderWireIDs: Int,
    val distinctFrameByteLengths: Set<Int>,
    val observedOriginTTLs: Set<UByte>,
    val exposedNeighborEdges: Int,
    val permanentSecretLeakCount: Int,
    val crossEpochDirectIDMatchRate: Double,
)

object PassiveObserverEvaluator {
    fun evaluate(
        captures: List<DConnObserverCapture>,
        forbiddenSecrets: List<ByteArray>,
    ): PassiveObserverReport {
        val uniqueWireIDs = mutableSetOf<NetworkPresenceID>()
        val lengths = mutableSetOf<Int>()
        val originTTLs = mutableSetOf<UByte>()
        var disclosedEdges = 0
        var leakCount = 0
        val epochsByNode = mutableMapOf<String, MutableMap<ULong, MutableSet<NetworkPresenceID>>>()

        for (capture in captures) {
            uniqueWireIDs.add(capture.senderWireID)
            lengths.add(capture.wireFrameBytes.size)
            if (capture.ttl > 0u) {
                originTTLs.add(capture.ttl)
            }
            disclosedEdges += capture.normalizedDeclaredNeighborCount
            if (containsAnyForbiddenBuffer(capture.wireFrameBytes, forbiddenSecrets)) {
                leakCount += 1
            }
            val nodeEpochs = epochsByNode.getOrPut(capture.logicalNodeID) { mutableMapOf() }
            val ids = nodeEpochs.getOrPut(capture.epoch) { mutableSetOf() }
            ids.add(capture.senderWireID)
        }

        var crossEpochPairs = 0
        var directReuses = 0
        for (epochMap in epochsByNode.values) {
            val sortedEpochs = epochMap.keys.sorted()
            if (sortedEpochs.size < 2) continue
            for (idx in 1 until sortedEpochs.size) {
                val prevIDs = epochMap[sortedEpochs[idx - 1]].orEmpty()
                val currIDs = epochMap[sortedEpochs[idx]].orEmpty()
                crossEpochPairs += 1
                if (prevIDs.any { it in currIDs }) {
                    directReuses += 1
                }
            }
        }

        val matchRate = if (crossEpochPairs > 0) directReuses.toDouble() / crossEpochPairs.toDouble() else 0.0
        return PassiveObserverReport(
            totalFrames = captures.size,
            distinctSenderWireIDs = uniqueWireIDs.size,
            distinctFrameByteLengths = lengths,
            observedOriginTTLs = originTTLs,
            exposedNeighborEdges = disclosedEdges,
            permanentSecretLeakCount = leakCount,
            crossEpochDirectIDMatchRate = matchRate,
        )
    }

    private fun containsAnyForbiddenBuffer(frame: ByteArray, secrets: List<ByteArray>): Boolean {
        for (secret in secrets) {
            if (secret.size >= 16 && MetadataPrivacyManager.containsSubarray(frame, secret)) {
                return true
            }
        }
        return false
    }
}
