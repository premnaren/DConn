package org.dconn.mesh.core

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Cross-platform DConn cryptographic primitives & binary v3 wire codec.
 * Matches `DConnIdentity`, `DConnPrivacy`, and `DConnPacketCodec` (Swift 6) byte-for-byte
 * so Android and Windows/Apple DConn nodes parse identical v3 wire frames.
 */
object DConnCrypto {
    val SERVICE_UUID: UUID = UUID.fromString("D8C0AA01-7B2E-4F19-9A3C-5E7D2B8F1001")
    val CHARACTERISTIC_UUID: UUID = UUID.fromString("D8C0AA02-7B2E-4F19-9A3C-5E7D2B8F1002")
    const val LAN_UDP_PORT = 47891

    private val C_APP = "dconn-app-identity-v1".toByteArray(Charsets.UTF_8)
    private val C_NET = "dconn-wire-presence-v1".toByteArray(Charsets.UTF_8)
    private val C_E2E = "dconn-p2p-chacha-v1".toByteArray(Charsets.UTF_8)

    private val PADDING_BUCKETS = intArrayOf(256, 512, 768, 1024, 1280, 1536, 1792, 2048)

    fun generateDeviceSecret(): ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }

    fun encodeEpochBE(epoch: Long): ByteArray =
        ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(epoch).array()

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

    // MARK: - X25519 + HKDF-SHA256 + ChaCha20-Poly1305 End-to-End Encryption

    data class X25519KeyPair(val privateBytes: ByteArray, val publicBytes: ByteArray)

    fun generateX25519KeyPair(): X25519KeyPair {
        val priv = X25519PrivateKeyParameters(SecureRandom())
        return X25519KeyPair(priv.encoded, priv.generatePublicKey().encoded)
    }

    fun deriveSharedAEADKey(localPrivateBytes: ByteArray, remotePublicBytes: ByteArray): ByteArray {
        require(localPrivateBytes.size == 32 && remotePublicBytes.size == 32) { "Invalid X25519 key length" }
        val priv = X25519PrivateKeyParameters(localPrivateBytes, 0)
        val pub = X25519PublicKeyParameters(remotePublicBytes, 0)
        val agreement = X25519Agreement()
        agreement.init(priv)
        val rawShared = ByteArray(agreement.agreementSize)
        agreement.calculateAgreement(pub, rawShared, 0)
        require(rawShared.any { it != 0.toByte() }) { "Low-order X25519 key rejected" }

        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(rawShared, null, C_E2E))
        val aeadKey = ByteArray(32)
        hkdf.generateBytes(aeadKey, 0, 32)
        rawShared.fill(0)
        return aeadKey
    }

    fun encryptChaChaPoly(key32: ByteArray, plaintext: ByteArray, aad: ByteArray = ByteArray(0)): ByteArray {
        require(key32.size == 32)
        val nonce = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val cipher = ChaCha20Poly1305()
        cipher.init(true, AEADParameters(KeyParameter(key32), 128, nonce, aad))
        val out = ByteArray(cipher.getOutputSize(plaintext.size))
        val len = cipher.processBytes(plaintext, 0, plaintext.size, out, 0)
        cipher.doFinal(out, len)
        return nonce + out
    }

    fun decryptChaChaPoly(key32: ByteArray, combined: ByteArray, aad: ByteArray = ByteArray(0)): ByteArray? {
        if (key32.size != 32 || combined.size < 12 + 16) return null
        val nonce = combined.copyOfRange(0, 12)
        val body = combined.copyOfRange(12, combined.size)
        return try {
            val cipher = ChaCha20Poly1305()
            cipher.init(false, AEADParameters(KeyParameter(key32), 128, nonce, aad))
            val out = ByteArray(cipher.getOutputSize(body.size))
            val len = cipher.processBytes(body, 0, body.size, out, 0)
            cipher.doFinal(out, len)
            out
        } catch (_: Exception) {
            null
        }
    }

    // MARK: - Restricted Announcement TLV (0x2C) & PKCS#7 Bucket Padding

    /**
     * Canonical `DConnRestrictedAnnouncement` TLV matching Swift `RestrictedAnnouncementPolicy.swift`:
     * `[0x01, 8, E8] [0x02, 64, tagBlock] [0x03, 1, capabilities]`.
     */
    fun buildRestrictedAnnouncementPayload(epoch: Long, capabilities: Byte = 0x07): ByteArray {
        val tagBlock = ByteArray(64).also { SecureRandom().nextBytes(it) }
        val buf = ByteBuffer.allocate(2 + 8 + 2 + 64 + 3)
        buf.put(0x01.toByte()); buf.put(8.toByte()); buf.put(encodeEpochBE(epoch))
        buf.put(0x02.toByte()); buf.put(64.toByte()); buf.put(tagBlock)
        buf.put(0x03.toByte()); buf.put(1.toByte()); buf.put(capabilities)
        return buf.array()
    }

    fun parseRestrictedAnnouncementEpoch(payload: ByteArray): Long? {
        var idx = 0
        var epoch: Long? = null
        var sawTagBlock = false
        while (idx + 2 <= payload.size) {
            val tlvType = payload[idx].toInt() and 0xFF
            val len = payload[idx + 1].toInt() and 0xFF
            idx += 2
            if (idx + len > payload.size) return null
            when (tlvType) {
                0x01 -> if (len == 8) epoch = ByteBuffer.wrap(payload, idx, 8).order(ByteOrder.BIG_ENDIAN).long else return null
                0x02 -> if (len == 64) sawTagBlock = true else return null
                0x03 -> if (len != 1) return null
                else -> if (tlvType in 0x10..0x2F) return null // reject forbidden legacy cleartext identity TLVs
            }
            idx += len
        }
        return if (epoch != null && sawTagBlock) epoch else null
    }

    fun padToBucket(raw: ByteArray): ByteArray {
        val target = PADDING_BUCKETS.firstOrNull { it > raw.size } ?: return raw
        val padLen = target - raw.size
        if (padLen !in 1..255) return raw
        return raw + ByteArray(padLen) { padLen.toByte() }
    }

    fun unpadIfValid(data: ByteArray): ByteArray {
        if (data.isEmpty()) return data
        val last = data.last().toInt() and 0xFF
        if (last == 0 || last > data.size || last > 255) return data
        val start = data.size - last
        for (i in start until data.size) {
            if ((data[i].toInt() and 0xFF) != last) return data
        }
        return data.copyOfRange(0, start)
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

/**
 * Binary packet layout matching Swift `DConnPacketCodec.swift` v3 (`v2AndV3HeaderSize = 16`):
 * `[version 1B][type 1B][ttl 1B][timestampMs 8B BE][flags 1B][payloadLen 4B BE][senderID 8B][recipientID? 8B][payload]`
 * followed by PKCS#7 256-byte bucket padding.
 */
data class DConnPacket(
    val version: Byte = 3,
    val type: DConnMessageType,
    val ttl: Byte,
    val timestampMs: Long,
    val senderID: ByteArray,
    val recipientID: ByteArray? = null,
    val payload: ByteArray
) {
    fun encode(applyPadding: Boolean = true): ByteArray {
        require(senderID.size == 8)
        require(recipientID == null || recipientID.size == 8)
        val hasRecipient = recipientID != null
        val flags: Byte = if (hasRecipient) 0x01 else 0x00
        val headerSize = 16
        val idBlock = 8 + (if (hasRecipient) 8 else 0)
        val buf = ByteBuffer.allocate(headerSize + idBlock + payload.size).order(ByteOrder.BIG_ENDIAN)
        buf.put(version)
        buf.put(type.code)
        buf.put(ttl)
        buf.putLong(timestampMs)
        buf.put(flags)
        if (version == 1.toByte()) {
            buf.putShort(payload.size.toShort())
        } else {
            buf.putInt(payload.size)
        }
        buf.put(senderID)
        if (recipientID != null) buf.put(recipientID)
        buf.put(payload)
        val raw = buf.array()
        return if (applyPadding) DConnCrypto.padToBucket(raw) else raw
    }

    fun frameForGatt(): ByteArray {
        val wire = encode(applyPadding = true)
        return ByteBuffer.allocate(4 + wire.size)
            .order(ByteOrder.BIG_ENDIAN)
            .putInt(wire.size)
            .put(wire)
            .array()
    }

    companion object {
        fun decode(paddedOrRaw: ByteArray): DConnPacket? {
            if (paddedOrRaw.size < 22) return null
            val bytes = DConnCrypto.unpadIfValid(paddedOrRaw)
            if (bytes.size < 22) return null
            val buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
            val version = buf.get()
            if (version != 2.toByte() && version != 3.toByte()) return null
            val type = DConnMessageType.fromCode(buf.get()) ?: return null
            val ttl = buf.get()
            val timestampMs = buf.getLong()
            val flags = buf.get().toInt() and 0xFF
            val payloadLen = buf.getInt()
            if (payloadLen < 0 || payloadLen > 1_048_576) return null

            val hasRecipient = (flags and 0x01) != 0
            val hasSignature = (flags and 0x02) != 0
            val hasRoute = (flags and 0x08) != 0

            if (buf.remaining() < 8 + (if (hasRecipient) 8 else 0)) return null
            val sender = ByteArray(8).also { buf.get(it) }
            val recipient = if (hasRecipient) ByteArray(8).also { buf.get(it) } else null

            if (hasRoute) {
                if (buf.remaining() < 1) return null
                val hopCount = buf.get().toInt() and 0xFF
                val routeBytes = hopCount * 8
                if (buf.remaining() < routeBytes) return null
                buf.position(buf.position() + routeBytes)
            }

            val sigBytes = if (hasSignature) 64 else 0
            if (buf.remaining() < payloadLen + sigBytes) return null
            val payload = ByteArray(payloadLen).also { buf.get(it) }
            return DConnPacket(version, type, ttl, timestampMs, sender, recipient, payload)
        }
    }
}
