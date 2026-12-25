package org.dconn.mesh.networking

import org.dconn.mesh.DConnSharedInfo
import org.dconn.mesh.identity.NetworkPresenceID
import org.dconn.mesh.privacy.DConnRestrictedAnnouncement
import kotlin.jvm.JvmInline

enum class DConnProtocolVersion(val rawValue: UByte) : Comparable<DConnProtocolVersion> {
    LEGACY_V1(1u),
    SOURCE_ROUTED_V2(2u),
    DCONN_PRIVACY_V3(3u);

    companion object {
        fun fromRawValue(byte: UByte): DConnProtocolVersion? = entries.firstOrNull { it.rawValue == byte }
    }
}

object DConnBLEConstants {
    const val SERVICE_UUID_STRING = DConnSharedInfo.BLE_SERVICE_UUID
    const val CHARACTERISTIC_UUID_STRING = DConnSharedInfo.BLE_CHARACTERISTIC_UUID
    const val CENTRAL_RESTORATION_ID = "org.dconn.mesh.ble.central"
    const val PERIPHERAL_RESTORATION_ID = "org.dconn.mesh.ble.peripheral"
}

enum class DConnMessageType(val rawValue: UByte) {
    ANNOUNCE(0x01u),
    MESSAGE(0x02u),
    LEAVE(0x03u),
    NOISE_HANDSHAKE(0x10u),
    NOISE_ENCRYPTED(0x11u),
    FRAGMENT(0x20u),
    REQUEST_SYNC(0x21u),
    ANNOUNCE_V2(0x2Cu);

    val isNoiseFrame: Boolean
        get() = this == NOISE_HANDSHAKE || this == NOISE_ENCRYPTED

    /** Link-local packets (`announce`, `announceV2`, `requestSync`, `leave`) are never multi-hop relayed. */
    val isRelayEligible: Boolean
        get() = when (this) {
            MESSAGE, NOISE_HANDSHAKE, NOISE_ENCRYPTED, FRAGMENT -> true
            ANNOUNCE, ANNOUNCE_V2, REQUEST_SYNC, LEAVE -> false
        }

    companion object {
        fun fromRawValue(byte: UByte): DConnMessageType? = entries.firstOrNull { it.rawValue == byte }
    }
}

@JvmInline
value class DConnPacketFlags(val rawValue: UByte) {
    operator fun contains(flag: DConnPacketFlags): Boolean = (rawValue and flag.rawValue) == flag.rawValue
    operator fun plus(other: DConnPacketFlags): DConnPacketFlags = DConnPacketFlags(rawValue or other.rawValue)

    companion object {
        val NONE = DConnPacketFlags(0u)
        val HAS_RECIPIENT = DConnPacketFlags((1 shl 0).toUByte())
        val HAS_SIGNATURE = DConnPacketFlags((1 shl 1).toUByte())
        val IS_COMPRESSED = DConnPacketFlags((1 shl 2).toUByte())
        val HAS_ROUTE = DConnPacketFlags((1 shl 3).toUByte())
        val IS_RSR = DConnPacketFlags((1 shl 4).toUByte())
    }
}

object DConnPacketPayloadLimits {
    const val MAX_FRAMED_PACKET_BYTES = 1_048_576
    const val DEFAULT_TIMESTAMP_SKEW_MS: ULong = 120_000uL
    const val MAX_MESH_TTL: UByte = 7u

    fun ceiling(type: DConnMessageType): Int = when (type) {
        DConnMessageType.NOISE_ENCRYPTED -> 1_048_576
        DConnMessageType.MESSAGE -> 131_072
        DConnMessageType.REQUEST_SYNC, DConnMessageType.NOISE_HANDSHAKE -> 8_192
        DConnMessageType.ANNOUNCE -> 4_096
        DConnMessageType.FRAGMENT -> 1_280
        DConnMessageType.ANNOUNCE_V2 -> DConnRestrictedAnnouncement.MAXIMUM_ENCODED_PAYLOAD_BYTES
        DConnMessageType.LEAVE -> 256
    }
}

data class DConnPacket(
    val version: DConnProtocolVersion = DConnProtocolVersion.DCONN_PRIVACY_V3,
    val type: DConnMessageType,
    val ttl: UByte,
    val timestampMs: ULong,
    val senderID: NetworkPresenceID,
    val recipientID: NetworkPresenceID? = null,
    val payload: ByteArray,
    val signature: ByteArray? = null,
    val route: List<NetworkPresenceID> = emptyList(),
    val isRSR: Boolean = false,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DConnPacket) return false
        return version == other.version &&
            type == other.type &&
            ttl == other.ttl &&
            timestampMs == other.timestampMs &&
            senderID == other.senderID &&
            recipientID == other.recipientID &&
            payload.contentEquals(other.payload) &&
            ((signature == null && other.signature == null) ||
                (signature != null && other.signature != null && signature.contentEquals(other.signature))) &&
            route == other.route &&
            isRSR == other.isRSR
    }

    override fun hashCode(): Int {
        var r = version.hashCode()
        r = 31 * r + type.hashCode()
        r = 31 * r + ttl.hashCode()
        r = 31 * r + timestampMs.hashCode()
        r = 31 * r + senderID.hashCode()
        r = 31 * r + (recipientID?.hashCode() ?: 0)
        r = 31 * r + payload.contentHashCode()
        r = 31 * r + (signature?.contentHashCode() ?: 0)
        r = 31 * r + route.hashCode()
        r = 31 * r + isRSR.hashCode()
        return r
    }
}
