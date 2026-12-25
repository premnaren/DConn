package org.dconn.mesh.privacy

import org.dconn.mesh.identity.DConnIdentityConstants
import org.dconn.mesh.identity.DynamicEpochIdentity
import org.dconn.mesh.identity.EpochManager
import org.dconn.mesh.identity.IdentityDerivationService
import org.dconn.mesh.identity.NetworkPresenceID
import org.dconn.mesh.identity.PeerAuthenticationManager
import org.dconn.mesh.identity.RecognitionHintMatch
import org.dconn.mesh.security.CryptoProvider
import org.dconn.mesh.security.platformCryptoProvider
import kotlin.jvm.JvmInline

@JvmInline
value class DConnAnnouncementCapabilities(val rawValue: UByte) {
    operator fun contains(flag: DConnAnnouncementCapabilities): Boolean = (rawValue and flag.rawValue) == flag.rawValue
    operator fun plus(other: DConnAnnouncementCapabilities): DConnAnnouncementCapabilities =
        DConnAnnouncementCapabilities(rawValue or other.rawValue)

    companion object {
        val NONE = DConnAnnouncementCapabilities(0u)
        val PRIVACY_V3 = DConnAnnouncementCapabilities(1u)
        val MESH_RELAY = DConnAnnouncementCapabilities((1 shl 1).toUByte())
        val NOISE_XX = DConnAnnouncementCapabilities((1 shl 2).toUByte())
        val DCONN_DEFAULT = DConnAnnouncementCapabilities((PRIVACY_V3.rawValue or MESH_RELAY.rawValue or NOISE_XX.rawValue))
    }
}

class DConnRestrictedAnnouncement private constructor(
    val epoch: ULong,
    val tagBlock: ByteArray,
    val capabilities: DConnAnnouncementCapabilities,
) {
    fun encode(): ByteArray? {
        if (tagBlock.size != DConnIdentityConstants.TAG_BLOCK_BYTE_COUNT) return null
        val out = ByteArray(2 + 8 + 2 + DConnIdentityConstants.TAG_BLOCK_BYTE_COUNT + 3)
        var pos = 0
        // TLV 0x01: 8-byte big-endian E8
        out[pos++] = TLV_EPOCH8
        out[pos++] = 8
        EpochManager.encodeEpochBigEndian(epoch).copyInto(out, destinationOffset = pos)
        pos += 8
        // TLV 0x02: 64-byte fixed-width shuffled tagBlock
        out[pos++] = TLV_TAG_BLOCK
        out[pos++] = DConnIdentityConstants.TAG_BLOCK_BYTE_COUNT.toByte()
        tagBlock.copyInto(out, destinationOffset = pos)
        pos += DConnIdentityConstants.TAG_BLOCK_BYTE_COUNT
        // TLV 0x03: 1-byte capabilities bitmask
        out[pos++] = TLV_CAPABILITIES
        out[pos++] = 1
        out[pos] = capabilities.rawValue.toByte()
        return out
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DConnRestrictedAnnouncement) return false
        return epoch == other.epoch &&
            tagBlock.contentEquals(other.tagBlock) &&
            capabilities == other.capabilities
    }

    override fun hashCode(): Int {
        var r = epoch.hashCode()
        r = 31 * r + tagBlock.contentHashCode()
        r = 31 * r + capabilities.hashCode()
        return r
    }

    companion object {
        const val MAXIMUM_ENCODED_PAYLOAD_BYTES = 256
        private const val TLV_EPOCH8: Byte = 0x01
        private const val TLV_TAG_BLOCK: Byte = 0x02
        private const val TLV_CAPABILITIES: Byte = 0x03

        fun create(
            epoch: ULong,
            tagBlock: ByteArray,
            capabilities: DConnAnnouncementCapabilities = DConnAnnouncementCapabilities.DCONN_DEFAULT,
        ): DConnRestrictedAnnouncement? {
            if (tagBlock.size != DConnIdentityConstants.TAG_BLOCK_BYTE_COUNT) return null
            return DConnRestrictedAnnouncement(epoch, tagBlock.copyOf(), capabilities)
        }

        fun decode(data: ByteArray): DConnRestrictedAnnouncement? {
            if (data.size < 2 + 8 + 2 + DConnIdentityConstants.TAG_BLOCK_BYTE_COUNT ||
                data.size > MAXIMUM_ENCODED_PAYLOAD_BYTES
            ) {
                return null
            }

            var cursor = 0
            var epoch: ULong? = null
            var tagBlock: ByteArray? = null
            var capabilities: DConnAnnouncementCapabilities? = null

            while (cursor < data.size) {
                if (data.size - cursor < 2) return null
                val rawType = data[cursor++]
                val length = data[cursor++].toInt() and 0xFF
                if (data.size - cursor < length) return null
                val slice = data.copyOfRange(cursor, cursor + length)
                cursor += length

                when (rawType) {
                    TLV_EPOCH8 -> {
                        if (epoch != null || length != 8) return null
                        epoch = EpochManager.decodeEpochBigEndian(slice) ?: return null
                    }
                    TLV_TAG_BLOCK -> {
                        if (tagBlock != null || length != DConnIdentityConstants.TAG_BLOCK_BYTE_COUNT) return null
                        tagBlock = slice
                    }
                    TLV_CAPABILITIES -> {
                        if (capabilities != null || length != 1) return null
                        capabilities = DConnAnnouncementCapabilities(slice[0].toUByte())
                    }
                    else -> {
                        // Reject forbidden legacy identity/topology TLVs (0x10..0x3F) outright.
                        if ((rawType.toInt() and 0xFF) < 0x40) return null
                    }
                }
            }

            val parsedEpoch = epoch ?: return null
            val parsedTagBlock = tagBlock ?: return null
            return DConnRestrictedAnnouncement(
                epoch = parsedEpoch,
                tagBlock = parsedTagBlock,
                capabilities = capabilities ?: DConnAnnouncementCapabilities.NONE,
            )
        }
    }
}

sealed interface RestrictedAnnouncementEvaluation {
    data object RejectedLegacyCleartextDisabled : RestrictedAnnouncementEvaluation
    data object RejectedMalformed : RestrictedAnnouncementEvaluation
    data class UnrecognizedPresence(val wirePresenceID: NetworkPresenceID, val epoch: ULong) : RestrictedAnnouncementEvaluation
    data class RecognizedPeerHint(val match: RecognitionHintMatch, val epoch: ULong) : RestrictedAnnouncementEvaluation
}

class RestrictedAnnouncementPolicy(
    val mode: AnnouncementPrivacyMode = AnnouncementPrivacyMode.RESTRICTED,
    private val crypto: CryptoProvider = platformCryptoProvider(),
) {
    fun buildRestrictedAnnouncement(
        identity: DynamicEpochIdentity,
        localNoiseStaticPublicKey: ByteArray,
        peerAuthentication: PeerAuthenticationManager,
        cycleIndex: ULong = 0uL,
        capabilities: DConnAnnouncementCapabilities = DConnAnnouncementCapabilities.DCONN_DEFAULT,
        randomBytes: (Int) -> ByteArray = { IdentityDerivationService.secureRandomBytes(it, crypto) },
    ): DConnRestrictedAnnouncement {
        val tagBlock = peerAuthentication.buildRestrictedTagBlock(
            epoch = identity.epoch,
            localNoiseStaticPublicKey = localNoiseStaticPublicKey,
            localWirePresenceID = identity.networkPresenceID,
            cycleIndex = cycleIndex,
            randomBytes = randomBytes,
        )
        return DConnRestrictedAnnouncement.create(
            epoch = identity.epoch,
            tagBlock = tagBlock,
            capabilities = capabilities,
        )!!
    }

    fun evaluateIncoming(
        isLegacyCleartextAnnounce: Boolean,
        payload: ByteArray,
        announcedWirePresenceID: NetworkPresenceID,
        localNoiseStaticPublicKey: ByteArray,
        peerAuthentication: PeerAuthenticationManager,
        atMillis: Long,
    ): RestrictedAnnouncementEvaluation {
        if (isLegacyCleartextAnnounce && mode == AnnouncementPrivacyMode.RESTRICTED) {
            return RestrictedAnnouncementEvaluation.RejectedLegacyCleartextDisabled
        }
        val decoded = DConnRestrictedAnnouncement.decode(payload)
            ?: return RestrictedAnnouncementEvaluation.RejectedMalformed
        val hint = peerAuthentication.matchRestrictedTagBlock(
            tagBlock = decoded.tagBlock,
            announcedWirePresenceID = announcedWirePresenceID,
            localNoiseStaticPublicKey = localNoiseStaticPublicKey,
            atMillis = atMillis,
        )
        return if (hint != null) {
            RestrictedAnnouncementEvaluation.RecognizedPeerHint(hint, decoded.epoch)
        } else {
            RestrictedAnnouncementEvaluation.UnrecognizedPresence(announcedWirePresenceID, decoded.epoch)
        }
    }
}
