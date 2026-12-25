package org.dconn.mesh.core

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Cross-platform DConn cryptographic primitives & binary wire codec.
 * Matches `DConnIdentity` & `DConnNetworking` (Swift 6) reference vectors byte-for-byte.
 */
object DConnCrypto {
    val SERVICE_UUID: UUID = UUID.fromString("D8C0AA01-7B2E-4F19-9A3C-5E7D2B8F1001")
    val CHARACTERISTIC_UUID: UUID = UUID.fromString("D8C0AA02-7B2E-4F19-9A3C-5E7D2B8F1002")

    private val C_APP = "dconn-app-identity-v1".toByteArray(Charsets.UTF_8)
    private val C_NET = "dconn-wire-presence-v1".toByteArray(Charsets.UTF_8)

    fun generateDeviceSecret(): ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }

    fun encodeEpochBE(epoch: Long): ByteArray {
        val buf = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN)
        buf.putLong(epoch)
        return buf.array()
    }

    /** ID(i,e) = Trunc16(HMAC-SHA256(Ki, C_app || E8)) */
    fun deriveApplicationPseudonym(deviceSecret: ByteArray, epoch: Long): ByteArray {
        require(deviceSecret.size == 32) { "Ki must be 32 bytes" }
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(deviceSecret, "HmacSHA256"))
        mac.update(C_APP)
        mac.update(encodeEpochBE(epoch))
        return mac.doFinal().copyOfRange(0, 16)
    }

    /** wireID(i,e) = Trunc8(SHA-256(C_net || ID(i,e))) */
    fun deriveNetworkPresenceID(appIdentity: ByteArray): ByteArray {
        require(appIdentity.size == 16) { "ID(i,e) must be 16 bytes" }
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(C_NET)
        digest.update(appIdentity)
        return digest.digest().copyOfRange(0, 8)
    }

    fun computeEpoch(unixSeconds: Long, intervalSeconds: Long = 3600L, originSeconds: Long = 0L): Long {
        if (unixSeconds <= originSeconds) return 0L
        return (unixSeconds - originSeconds) / intervalSeconds
    }

    fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
}

enum class DConnMessageType(val code: Byte) {
    MESSAGE(0x02),
    NOISE_HANDSHAKE(0x10),
    NOISE_ENCRYPTED(0x11),
    ANNOUNCE_V2(0x2C);

    companion object {
        fun fromCode(code: Byte): DConnMessageType? = entries.firstOrNull { it.code == code }
    }
}

data class DConnPacket(
    val version: Byte = 3,
    val type: DConnMessageType,
    val ttl: Byte,
    val timestampMs: Long,
    val senderID: ByteArray,
    val recipientID: ByteArray? = null,
    val payload: ByteArray
) {
    fun encode(): ByteArray {
        require(senderID.size == 8)
        require(recipientID == null || recipientID.size == 8)
        val hasRecipient = recipientID != null
        val flags: Byte = if (hasRecipient) 0x01 else 0x00
        val headerSize = 1 + 1 + 1 + 8 + 1 + 2 + 8 + (if (hasRecipient) 8 else 0)
        val buf = ByteBuffer.allocate(headerSize + payload.size).order(ByteOrder.BIG_ENDIAN)
        buf.put(version)
        buf.put(type.code)
        buf.put(ttl)
        buf.putLong(timestampMs)
        buf.put(flags)
        buf.putShort(payload.size.toShort())
        buf.put(senderID)
        if (recipientID != null) buf.put(recipientID)
        buf.put(payload)
        return buf.array()
    }

    fun frameForGatt(): ByteArray {
        val raw = encode()
        return ByteBuffer.allocate(4 + raw.size)
            .order(ByteOrder.BIG_ENDIAN)
            .putInt(raw.size)
            .put(raw)
            .array()
    }

    companion object {
        fun decode(bytes: ByteArray): DConnPacket? {
            if (bytes.size < 22) return null
            val buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
            val version = buf.get()
            if (version != 2.toByte() && version != 3.toByte()) return null
            val type = DConnMessageType.fromCode(buf.get()) ?: return null
            val ttl = buf.get()
            val timestampMs = buf.getLong()
            val flags = buf.get().toInt() and 0xFF
            val payloadLen = buf.getShort().toInt() and 0xFFFF
            val hasRecipient = (flags and 0x01) != 0
            val expectedRemaining = 8 + (if (hasRecipient) 8 else 0) + payloadLen
            if (buf.remaining() < expectedRemaining) return null
            val sender = ByteArray(8).also { buf.get(it) }
            val recipient = if (hasRecipient) ByteArray(8).also { buf.get(it) } else null
            val payload = ByteArray(payloadLen).also { buf.get(it) }
            return DConnPacket(version, type, ttl, timestampMs, sender, recipient, payload)
        }
    }
}
