package org.dconn.mesh.networking

import kotlin.random.Random

data class DConnRelayDecision(
    val shouldRelay: Boolean,
    val nextTTL: UByte,
    val suggestedDelayMs: Int,
)

object DConnRelayPolicy {
    const val DEFAULT_HIGH_DEGREE_THRESHOLD = 6
    const val DENSE_BROADCAST_TTL_CAP: UByte = 5u
    const val DEFAULT_BROADCAST_TTL_CAP: UByte = 6u

    fun decide(
        packet: DConnPacket,
        senderIsSelf: Boolean,
        recipientIsSelf: Boolean,
        isNewMessage: Boolean,
        neighborDegree: Int,
        highDegreeThreshold: Int = DEFAULT_HIGH_DEGREE_THRESHOLD,
        jitterGenerator: (IntRange) -> Int = { range -> Random.nextInt(range.first, range.last + 1) },
    ): DConnRelayDecision {
        val clampedTTL = minOf(packet.ttl.toInt(), DConnPacketPayloadLimits.MAX_MESH_TTL.toInt()).toUByte()

        if (!packet.type.isRelayEligible ||
            !isNewMessage ||
            senderIsSelf ||
            recipientIsSelf ||
            clampedTTL <= 1u
        ) {
            return DConnRelayDecision(shouldRelay = false, nextTTL = clampedTTL, suggestedDelayMs = 0)
        }

        val isDirected = packet.recipientID != null
        if (packet.type == DConnMessageType.NOISE_HANDSHAKE ||
            (isDirected && (packet.type == DConnMessageType.NOISE_ENCRYPTED || packet.type == DConnMessageType.FRAGMENT))
        ) {
            val range = if (packet.type == DConnMessageType.NOISE_HANDSHAKE) 10..35 else 20..60
            return DConnRelayDecision(
                shouldRelay = true,
                nextTTL = (clampedTTL.toInt() - 1).toUByte(),
                suggestedDelayMs = jitterGenerator(range),
            )
        }

        val effectiveCap: Int = when {
            neighborDegree >= highDegreeThreshold -> maxOf(2, minOf(clampedTTL.toInt(), DENSE_BROADCAST_TTL_CAP.toInt()))
            neighborDegree <= 2 -> clampedTTL.toInt()
            else -> maxOf(2, minOf(clampedTTL.toInt(), DEFAULT_BROADCAST_TTL_CAP.toInt()))
        }

        val delayRange = when {
            neighborDegree <= 2 -> 10..40
            neighborDegree <= 5 -> 60..150
            neighborDegree <= 9 -> 80..180
            else -> 100..220
        }

        return DConnRelayDecision(
            shouldRelay = true,
            nextTTL = (effectiveCap - 1).toUByte(),
            suggestedDelayMs = jitterGenerator(delayRange),
        )
    }
}
