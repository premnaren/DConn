package org.dconn.mesh.networking

import org.dconn.mesh.identity.DConnIdentityConstants
import org.dconn.mesh.identity.NetworkPresenceID
import org.dconn.mesh.privacy.AnnouncementPrivacyMode
import org.dconn.mesh.privacy.DConnMessagePadding
import org.dconn.mesh.privacy.DConnRestrictedAnnouncement
import org.dconn.mesh.privacy.MetadataPrivacyManager
import org.dconn.mesh.privacy.PrivacyPolicySnapshot

sealed class DConnPacketException(message: String) : Exception(message) {
    class UnsupportedVersion(val rawVersion: UByte) : DConnPacketException("Unsupported protocol version: $rawVersion")
    class UnsupportedMessageType(val rawType: UByte) : DConnPacketException("Unsupported message type: $rawType")
    class UnsupportedCompression : DConnPacketException("Compressed packets are unsupported")
    class TruncatedFrame : DConnPacketException("Truncated DConn wire frame")
    class TrailingUnexpectedBytes : DConnPacketException("Trailing unexpected bytes in DConn wire frame")
    class PayloadExceedsLimit(val type: DConnMessageType, val actual: Int, val limit: Int) :
        DConnPacketException("Payload size $actual exceeds ceiling $limit for $type")
    class InvalidRouteHeader : DConnPacketException("Malformed source route header")
    class InvalidSignatureLength : DConnPacketException("Invalid signature length")
    class LegacyAnnounceRejectedByPolicy : DConnPacketException("Legacy cleartext announce rejected under restricted policy")
    class SourceRouteDisallowedInRestrictedPrivacyV3 :
        DConnPacketException("Explicit source routes are disallowed in restricted v3 privacy mode")
    class InvalidRestrictedAnnouncementPayload :
        DConnPacketException("Invalid restricted announceV2 TLV payload")
    class TimestampOutOfSkewWindow(val packetMs: ULong, val localMs: ULong, val toleranceMs: ULong) :
        DConnPacketException("Packet timestamp $packetMs outside [$localMs ± $toleranceMs]")
}

object DConnPacketCodec {
    const val V1_HEADER_SIZE = 14
    const val V2_AND_V3_HEADER_SIZE = 16
    const val ID_BYTE_COUNT = DConnIdentityConstants.NETWORK_PRESENCE_ID_BYTE_COUNT // 8 bytes
    const val SIGNATURE_BYTE_COUNT = DConnIdentityConstants.SIGNATURE_BYTE_COUNT   // 64 bytes

    fun headerSize(version: DConnProtocolVersion): Int = when (version) {
        DConnProtocolVersion.LEGACY_V1 -> V1_HEADER_SIZE
        DConnProtocolVersion.SOURCE_ROUTED_V2, DConnProtocolVersion.DCONN_PRIVACY_V3 -> V2_AND_V3_HEADER_SIZE
    }

    fun encode(
        packet: DConnPacket,
        metadataPrivacy: MetadataPrivacyManager = MetadataPrivacyManager(PrivacyPolicySnapshot.dconnDefault),
        padOverride: Boolean? = null,
    ): ByteArray? {
        if (packet.signature != null && packet.signature.size != SIGNATURE_BYTE_COUNT) return null
        if (packet.payload.size > DConnPacketPayloadLimits.ceiling(packet.type)) return null
        if (packet.version == DConnProtocolVersion.LEGACY_V1 && packet.payload.size > 65_535) return null
        if (packet.route.size > 255) return null

        val hasRoute = packet.version >= DConnProtocolVersion.SOURCE_ROUTED_V2 && packet.route.isNotEmpty()
        var flags = DConnPacketFlags.NONE
        if (packet.recipientID != null) flags += DConnPacketFlags.HAS_RECIPIENT
        if (packet.signature != null) flags += DConnPacketFlags.HAS_SIGNATURE
        if (hasRoute) flags += DConnPacketFlags.HAS_ROUTE
        if (packet.isRSR) flags += DConnPacketFlags.IS_RSR

        val hdrSize = headerSize(packet.version)
        val routeBytesCount = if (hasRoute) 1 + packet.route.size * ID_BYTE_COUNT else 0
        val totalUnpadded = hdrSize +
            ID_BYTE_COUNT +
            (if (packet.recipientID == null) 0 else ID_BYTE_COUNT) +
            routeBytesCount +
            packet.payload.size +
            (if (packet.signature == null) 0 else SIGNATURE_BYTE_COUNT)

        val raw = ByteArray(totalUnpadded)
        var pos = 0
        raw[pos++] = packet.version.rawValue.toByte()
        raw[pos++] = packet.type.rawValue.toByte()
        raw[pos++] = packet.ttl.toByte()
        DConnBigEndian.writeUInt64(packet.timestampMs, raw, pos)
        pos += 8
        raw[pos++] = flags.rawValue.toByte()

        when (packet.version) {
            DConnProtocolVersion.LEGACY_V1 -> {
                DConnBigEndian.writeUInt16(packet.payload.size.toUShort(), raw, pos)
                pos += 2
            }
            DConnProtocolVersion.SOURCE_ROUTED_V2, DConnProtocolVersion.DCONN_PRIVACY_V3 -> {
                DConnBigEndian.writeUInt32(packet.payload.size.toUInt(), raw, pos)
                pos += 4
            }
        }

        packet.senderID.rawData.copyInto(raw, destinationOffset = pos)
        pos += ID_BYTE_COUNT
        packet.recipientID?.let {
            it.rawData.copyInto(raw, destinationOffset = pos)
            pos += ID_BYTE_COUNT
        }
        if (hasRoute) {
            raw[pos++] = packet.route.size.toByte()
            for (hop in packet.route) {
                hop.rawData.copyInto(raw, destinationOffset = pos)
                pos += ID_BYTE_COUNT
            }
        }
        packet.payload.copyInto(raw, destinationOffset = pos)
        pos += packet.payload.size
        packet.signature?.copyInto(raw, destinationOffset = pos)

        val shouldPad = padOverride ?: metadataPrivacy.shouldPadFrame(isNoiseFrame = packet.type.isNoiseFrame)
        return if (shouldPad) {
            val bucket = DConnMessagePadding.optimalBlockSize(raw.size)
            DConnMessagePadding.pad(raw, toSize = bucket)
        } else {
            raw
        }
    }

    fun decode(data: ByteArray): DConnPacket {
        return try {
            decodeCore(data, validCount = data.size)
        } catch (firstError: DConnPacketException) {
            val unpaddedLength = DConnMessagePadding.unpaddedCount(data)
            if (unpaddedLength != null && unpaddedLength < data.size) {
                decodeCore(data, validCount = unpaddedLength)
            } else {
                throw firstError
            }
        }
    }

    fun decodeAndValidate(
        data: ByteArray,
        privacyPolicy: PrivacyPolicySnapshot = PrivacyPolicySnapshot.dconnDefault,
        nowMs: ULong,
        timestampToleranceMs: ULong = DConnPacketPayloadLimits.DEFAULT_TIMESTAMP_SKEW_MS,
        validateTimestamp: Boolean = true,
    ): DConnPacket {
        val packet = decode(data)
        validatePolicy(
            packet = packet,
            privacyPolicy = privacyPolicy,
            nowMs = nowMs,
            timestampToleranceMs = timestampToleranceMs,
            validateTimestamp = validateTimestamp,
        )
        return packet
    }

    fun validatePolicy(
        packet: DConnPacket,
        privacyPolicy: PrivacyPolicySnapshot = PrivacyPolicySnapshot.dconnDefault,
        nowMs: ULong,
        timestampToleranceMs: ULong = DConnPacketPayloadLimits.DEFAULT_TIMESTAMP_SKEW_MS,
        validateTimestamp: Boolean = true,
    ) {
        if (packet.type == DConnMessageType.ANNOUNCE && privacyPolicy.announcementMode == AnnouncementPrivacyMode.RESTRICTED) {
            throw DConnPacketException.LegacyAnnounceRejectedByPolicy()
        }
        if (packet.version == DConnProtocolVersion.DCONN_PRIVACY_V3 &&
            privacyPolicy.announcementMode == AnnouncementPrivacyMode.RESTRICTED &&
            packet.route.isNotEmpty()
        ) {
            throw DConnPacketException.SourceRouteDisallowedInRestrictedPrivacyV3()
        }
        if (packet.type == DConnMessageType.ANNOUNCE_V2) {
            if (DConnRestrictedAnnouncement.decode(packet.payload) == null) {
                throw DConnPacketException.InvalidRestrictedAnnouncementPayload()
            }
        }
        if (validateTimestamp) {
            val diff = if (packet.timestampMs >= nowMs) packet.timestampMs - nowMs else nowMs - packet.timestampMs
            if (diff > timestampToleranceMs) {
                throw DConnPacketException.TimestampOutOfSkewWindow(packet.timestampMs, nowMs, timestampToleranceMs)
            }
        }
    }

    private fun decodeCore(data: ByteArray, validCount: Int): DConnPacket {
        if (validCount > data.size || validCount < V1_HEADER_SIZE + ID_BYTE_COUNT) {
            throw DConnPacketException.TruncatedFrame()
        }
        val rawVersion = data[0].toUByte()
        val version = DConnProtocolVersion.fromRawValue(rawVersion)
            ?: throw DConnPacketException.UnsupportedVersion(rawVersion)
        val hdrSize = headerSize(version)
        if (validCount < hdrSize + ID_BYTE_COUNT) {
            throw DConnPacketException.TruncatedFrame()
        }

        val rawType = data[1].toUByte()
        val type = DConnMessageType.fromRawValue(rawType)
            ?: throw DConnPacketException.UnsupportedMessageType(rawType)
        val ttl = data[2].toUByte()
        val timestampMs = DConnBigEndian.readUInt64(data, offset = 3, length = 8)
            ?: throw DConnPacketException.TruncatedFrame()
        val flags = DConnPacketFlags(data[11].toUByte())
        if (DConnPacketFlags.IS_COMPRESSED in flags) {
            throw DConnPacketException.UnsupportedCompression()
        }

        val hasRecipient = DConnPacketFlags.HAS_RECIPIENT in flags
        val hasSignature = DConnPacketFlags.HAS_SIGNATURE in flags
        val hasRoute = version >= DConnProtocolVersion.SOURCE_ROUTED_V2 && (DConnPacketFlags.HAS_ROUTE in flags)
        val isRSR = DConnPacketFlags.IS_RSR in flags

        val payloadLength: Int = if (version == DConnProtocolVersion.LEGACY_V1) {
            DConnBigEndian.readUInt16(data, offset = 12, length = 2)?.toInt()
                ?: throw DConnPacketException.TruncatedFrame()
        } else {
            val u32 = DConnBigEndian.readUInt32(data, offset = 12, length = 4)
                ?: throw DConnPacketException.TruncatedFrame()
            if (u32 > Int.MAX_VALUE.toUInt()) throw DConnPacketException.TruncatedFrame()
            u32.toInt()
        }

        val limit = DConnPacketPayloadLimits.ceiling(type)
        if (payloadLength > limit) {
            throw DConnPacketException.PayloadExceedsLimit(type, payloadLength, limit)
        }

        var cursor = hdrSize
        fun readSlice(byteCount: Int): ByteArray {
            if (cursor > validCount || validCount - cursor < byteCount) {
                throw DConnPacketException.TruncatedFrame()
            }
            val slice = data.copyOfRange(cursor, cursor + byteCount)
            cursor += byteCount
            return slice
        }

        val senderID = NetworkPresenceID.fromBytes(readSlice(ID_BYTE_COUNT))
            ?: throw DConnPacketException.TruncatedFrame()

        val recipientID: NetworkPresenceID? = if (hasRecipient) {
            NetworkPresenceID.fromBytes(readSlice(ID_BYTE_COUNT))
                ?: throw DConnPacketException.TruncatedFrame()
        } else {
            null
        }

        val route = mutableListOf<NetworkPresenceID>()
        if (hasRoute) {
            val hopCount = readSlice(1)[0].toInt() and 0xFF
            for (i in 0 until hopCount) {
                val hop = NetworkPresenceID.fromBytes(readSlice(ID_BYTE_COUNT))
                    ?: throw DConnPacketException.InvalidRouteHeader()
                route.add(hop)
            }
        }

        val payload = readSlice(payloadLength)
        val signature: ByteArray? = if (hasSignature) {
            val sigBytes = readSlice(SIGNATURE_BYTE_COUNT)
            if (sigBytes.size != SIGNATURE_BYTE_COUNT) throw DConnPacketException.InvalidSignatureLength()
            sigBytes
        } else {
            null
        }

        if (cursor != validCount) {
            throw DConnPacketException.TrailingUnexpectedBytes()
        }

        return DConnPacket(
            version = version,
            type = type,
            ttl = ttl,
            timestampMs = timestampMs,
            senderID = senderID,
            recipientID = recipientID,
            payload = payload,
            signature = signature,
            route = route,
            isRSR = isRSR,
        )
    }
}
