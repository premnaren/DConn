package org.dconn.mesh.security

import kotlin.jvm.JvmInline
import org.dconn.mesh.DConnSharedInfo
import org.dconn.mesh.identity.DConnIdentityConstants
import org.dconn.mesh.identity.IdentityDerivationService
import org.dconn.mesh.identity.IdentityTransitionProof
import org.dconn.mesh.identity.dconnHexString
import org.dconn.mesh.identity.decodeDConnHex

enum class DConnNoisePayloadType(val rawValue: Byte) {
    PRIVATE_MESSAGE(0x01),
    READ_RECEIPT(0x02),
    DELIVERED(0x03),
    VERIFY_CHALLENGE(0x10),
    VERIFY_RESPONSE(0x11),
    AUTHENTICATED_PEER_STATE(0x21),
    IDENTITY_TRANSITION_PROOF(0x26);

    companion object {
        fun fromRawValue(byte: Byte): DConnNoisePayloadType? = entries.firstOrNull { it.rawValue == byte }
    }
}

@JvmInline
value class DConnPeerCapabilities(val rawValue: UByte) {
    operator fun contains(flag: DConnPeerCapabilities): Boolean = (rawValue and flag.rawValue) == flag.rawValue
    operator fun plus(other: DConnPeerCapabilities): DConnPeerCapabilities = DConnPeerCapabilities(rawValue or other.rawValue)

    companion object {
        val DCONN_PRIVACY_V3 = DConnPeerCapabilities(1u)
        val AUTHENTICATED_TRANSITIONS = DConnPeerCapabilities((1 shl 1).toUByte())
        val FRAGMENTATION = DConnPeerCapabilities((1 shl 2).toUByte())
        val MESH_RELAY = DConnPeerCapabilities((1 shl 3).toUByte())
        val DCONN_DEFAULT = DConnPeerCapabilities((DCONN_PRIVACY_V3.rawValue or AUTHENTICATED_TRANSITIONS.rawValue or FRAGMENTATION.rawValue or MESH_RELAY.rawValue))
    }
}

data class DConnPrivateMessagePayload private constructor(
    val messageID: String,
    val content: String,
) {
    val fitsCompactWireLimit: Boolean
        get() = content.encodeToByteArray().size <= MAX_COMPACT_CONTENT_UTF8_BYTES

    fun encode(allowExtendedContent: Boolean = true): ByteArray? {
        val idBytes = messageID.encodeToByteArray()
        val contentBytes = content.encodeToByteArray()
        if (idBytes.isEmpty() || idBytes.size > MAX_MESSAGE_ID_UTF8_BYTES ||
            contentBytes.size > MAX_EXTENDED_CONTENT_UTF8_BYTES
        ) {
            return null
        }
        if (contentBytes.size > MAX_COMPACT_CONTENT_UTF8_BYTES && !allowExtendedContent) return null

        val out = mutableListOf<Byte>()
        if (!DConnSecurityTLV.appendOneByte(TAG_MESSAGE_ID, idBytes, out)) return null
        if (contentBytes.size <= MAX_COMPACT_CONTENT_UTF8_BYTES) {
            if (!DConnSecurityTLV.appendOneByte(TAG_CONTENT, contentBytes, out)) return null
        } else {
            if (!DConnSecurityTLV.appendTwoByte(TAG_EXTENDED_CONTENT, contentBytes, out)) return null
        }
        return out.toByteArray()
    }

    companion object {
        const val MAX_MESSAGE_ID_UTF8_BYTES = 255
        const val MAX_COMPACT_CONTENT_UTF8_BYTES = 255
        const val MAX_EXTENDED_CONTENT_UTF8_BYTES = 16_000
        private const val TAG_MESSAGE_ID: Byte = 0x00
        private const val TAG_CONTENT: Byte = 0x01
        private const val TAG_EXTENDED_CONTENT: Byte = 0x02

        fun create(messageID: String, content: String): DConnPrivateMessagePayload? {
            if (messageID.isEmpty() ||
                messageID.encodeToByteArray().size > MAX_MESSAGE_ID_UTF8_BYTES ||
                content.encodeToByteArray().size > MAX_EXTENDED_CONTENT_UTF8_BYTES
            ) {
                return null
            }
            return DConnPrivateMessagePayload(messageID, content)
        }

        fun decode(data: ByteArray): DConnPrivateMessagePayload? {
            var offset = 0
            var messageID: String? = null
            var content: String? = null
            val seenTags = mutableSetOf<Byte>()

            while (offset < data.size) {
                val rawTag = data[offset++]
                if (!seenTags.add(rawTag)) return null
                when (rawTag) {
                    TAG_MESSAGE_ID -> {
                        val (parsed, next) = DConnSecurityTLV.readOneByteValue(data, offset) ?: return null
                        offset = next
                        val decodedID = parsed.decodeUtf8StrictOrNull() ?: return null
                        if (decodedID.isEmpty() || parsed.size > MAX_MESSAGE_ID_UTF8_BYTES) return null
                        messageID = decodedID
                    }
                    TAG_CONTENT -> {
                        if (content != null) return null
                        val (parsed, next) = DConnSecurityTLV.readOneByteValue(data, offset) ?: return null
                        offset = next
                        content = parsed.decodeUtf8StrictOrNull() ?: return null
                    }
                    TAG_EXTENDED_CONTENT -> {
                        if (content != null) return null
                        val (parsed, next) = DConnSecurityTLV.readTwoByteValue(data, offset) ?: return null
                        offset = next
                        if (parsed.size <= MAX_COMPACT_CONTENT_UTF8_BYTES || parsed.size > MAX_EXTENDED_CONTENT_UTF8_BYTES) {
                            return null
                        }
                        content = parsed.decodeUtf8StrictOrNull() ?: return null
                    }
                    else -> return null
                }
            }
            val id = messageID ?: return null
            val body = content ?: return null
            return create(id, body)
        }
    }
}

data class DConnVerifyChallengePayload private constructor(
    val noiseStaticPublicKeyHex: String,
    val nonce: ByteArray,
) {
    fun encode(): ByteArray? {
        val keyBytes = noiseStaticPublicKeyHex.encodeToByteArray()
        if (nonce.size !in MINIMUM_NONCE_BYTE_COUNT..MAXIMUM_NONCE_BYTE_COUNT) return null
        val out = mutableListOf<Byte>()
        if (!DConnSecurityTLV.appendOneByte(TAG_KEY_HEX, keyBytes, out)) return null
        if (!DConnSecurityTLV.appendOneByte(TAG_NONCE, nonce, out)) return null
        return out.toByteArray()
    }

    override fun equals(other: Any?): Boolean =
        this === other || (other is DConnVerifyChallengePayload && noiseStaticPublicKeyHex == other.noiseStaticPublicKeyHex && nonce.contentEquals(other.nonce))

    override fun hashCode(): Int = 31 * noiseStaticPublicKeyHex.hashCode() + nonce.contentHashCode()

    companion object {
        const val MINIMUM_NONCE_BYTE_COUNT = 16
        const val MAXIMUM_NONCE_BYTE_COUNT = 64
        private const val TAG_KEY_HEX: Byte = 0x01
        private const val TAG_NONCE: Byte = 0x02

        fun create(noiseStaticPublicKeyHex: String, nonce: ByteArray): DConnVerifyChallengePayload? {
            val rawKey = noiseStaticPublicKeyHex.decodeDConnHex() ?: return null
            try {
                IdentityDerivationService.validateX25519PublicKey(rawKey)
            } catch (_: Exception) {
                return null
            }
            if (nonce.size !in MINIMUM_NONCE_BYTE_COUNT..MAXIMUM_NONCE_BYTE_COUNT) return null
            return DConnVerifyChallengePayload(rawKey.dconnHexString(), nonce.copyOf())
        }

        fun decode(data: ByteArray): DConnVerifyChallengePayload? {
            val fields = DConnSecurityTLV.readOneByteMap(data, setOf(TAG_KEY_HEX, TAG_NONCE)) ?: return null
            if (fields.size != 2) return null
            val hex = fields[TAG_KEY_HEX]?.decodeUtf8StrictOrNull() ?: return null
            if (hex != hex.lowercase()) return null
            val nonce = fields[TAG_NONCE] ?: return null
            return create(hex, nonce)
        }
    }
}

data class DConnVerifyResponsePayload private constructor(
    val noiseStaticPublicKeyHex: String,
    val nonce: ByteArray,
    val signature: ByteArray,
) {
    fun verifySignature(signingPublicKey: ByteArray, crypto: CryptoProvider = platformCryptoProvider()): Boolean {
        val msg = signedMessage(noiseStaticPublicKeyHex, nonce) ?: return false
        return try {
            val validated = IdentityDerivationService.validateEd25519PublicKey(signingPublicKey, crypto)
            crypto.ed25519Verify(validated, signature, msg)
        } catch (_: Exception) {
            false
        }
    }

    fun encode(): ByteArray? {
        val out = mutableListOf<Byte>()
        if (!DConnSecurityTLV.appendOneByte(TAG_KEY_HEX, noiseStaticPublicKeyHex.encodeToByteArray(), out)) return null
        if (!DConnSecurityTLV.appendOneByte(TAG_NONCE, nonce, out)) return null
        if (!DConnSecurityTLV.appendOneByte(TAG_SIGNATURE, signature, out)) return null
        return out.toByteArray()
    }

    override fun equals(other: Any?): Boolean =
        this === other || (other is DConnVerifyResponsePayload &&
            noiseStaticPublicKeyHex == other.noiseStaticPublicKeyHex &&
            nonce.contentEquals(other.nonce) &&
            signature.contentEquals(other.signature))

    override fun hashCode(): Int {
        var r = noiseStaticPublicKeyHex.hashCode()
        r = 31 * r + nonce.contentHashCode()
        r = 31 * r + signature.contentHashCode()
        return r
    }

    companion object {
        val SIGNATURE_CONTEXT = DConnSharedInfo.CONTEXT_VERIFY_RESPONSE.encodeToByteArray()
        private const val TAG_KEY_HEX: Byte = 0x01
        private const val TAG_NONCE: Byte = 0x02
        private const val TAG_SIGNATURE: Byte = 0x03

        fun create(noiseStaticPublicKeyHex: String, nonce: ByteArray, signature: ByteArray): DConnVerifyResponsePayload? {
            val rawKey = noiseStaticPublicKeyHex.decodeDConnHex() ?: return null
            try {
                IdentityDerivationService.validateX25519PublicKey(rawKey)
            } catch (_: Exception) {
                return null
            }
            if (nonce.size !in DConnVerifyChallengePayload.MINIMUM_NONCE_BYTE_COUNT..DConnVerifyChallengePayload.MAXIMUM_NONCE_BYTE_COUNT) {
                return null
            }
            if (signature.size != DConnIdentityConstants.SIGNATURE_BYTE_COUNT) return null
            return DConnVerifyResponsePayload(rawKey.dconnHexString(), nonce.copyOf(), signature.copyOf())
        }

        fun signedMessage(noiseStaticPublicKeyHex: String, nonce: ByteArray): ByteArray? {
            val keyUtf8 = noiseStaticPublicKeyHex.lowercase().encodeToByteArray()
            if (keyUtf8.size > 255 ||
                nonce.size !in DConnVerifyChallengePayload.MINIMUM_NONCE_BYTE_COUNT..DConnVerifyChallengePayload.MAXIMUM_NONCE_BYTE_COUNT
            ) {
                return null
            }
            return SIGNATURE_CONTEXT + byteArrayOf(keyUtf8.size.toByte()) + keyUtf8 + nonce
        }

        fun createSigned(
            noiseStaticPublicKeyHex: String,
            nonce: ByteArray,
            signingPrivateKey: ByteArray,
            crypto: CryptoProvider = platformCryptoProvider(),
        ): DConnVerifyResponsePayload {
            if (signingPrivateKey.size != DConnIdentityConstants.PRIVATE_KEY_BYTE_COUNT) {
                throw DConnNoiseException.MissingLocalStaticKey()
            }
            val rawKey = noiseStaticPublicKeyHex.decodeDConnHex() ?: throw DConnNoiseException.InvalidPublicKey()
            IdentityDerivationService.validateX25519PublicKey(rawKey)
            val canonicalHex = rawKey.dconnHexString()
            val message = signedMessage(canonicalHex, nonce) ?: throw DConnNoiseException.InvalidMessage()
            val signature = crypto.ed25519Sign(signingPrivateKey, message)
            return create(canonicalHex, nonce, signature) ?: throw DConnNoiseException.InvalidMessage()
        }

        fun decode(data: ByteArray): DConnVerifyResponsePayload? {
            val fields = DConnSecurityTLV.readOneByteMap(data, setOf(TAG_KEY_HEX, TAG_NONCE, TAG_SIGNATURE)) ?: return null
            if (fields.size != 3) return null
            val hex = fields[TAG_KEY_HEX]?.decodeUtf8StrictOrNull() ?: return null
            if (hex != hex.lowercase()) return null
            val nonce = fields[TAG_NONCE] ?: return null
            val sig = fields[TAG_SIGNATURE] ?: return null
            return create(hex, nonce, sig)
        }
    }
}

data class DConnAuthenticatedPeerStatePayload private constructor(
    val capabilities: DConnPeerCapabilities,
    val signingPublicKey: ByteArray,
) {
    fun encode(): ByteArray? {
        if (capabilities.rawValue == 0u.toUByte()) return null
        val out = mutableListOf(CURRENT_VERSION)
        if (!DConnSecurityTLV.appendOneByte(TAG_CAPABILITIES, byteArrayOf(capabilities.rawValue.toByte()), out)) return null
        if (!DConnSecurityTLV.appendOneByte(TAG_SIGNING_KEY, signingPublicKey, out)) return null
        return out.toByteArray()
    }

    override fun equals(other: Any?): Boolean =
        this === other || (other is DConnAuthenticatedPeerStatePayload &&
            capabilities == other.capabilities &&
            signingPublicKey.contentEquals(other.signingPublicKey))

    override fun hashCode(): Int = 31 * capabilities.hashCode() + signingPublicKey.contentHashCode()

    companion object {
        const val CURRENT_VERSION: Byte = 1
        private const val TAG_CAPABILITIES: Byte = 0x01
        private const val TAG_SIGNING_KEY: Byte = 0x02

        fun create(
            capabilities: DConnPeerCapabilities,
            signingPublicKey: ByteArray,
            crypto: CryptoProvider = platformCryptoProvider(),
        ): DConnAuthenticatedPeerStatePayload? {
            if (capabilities.rawValue == 0u.toUByte()) return null
            try {
                IdentityDerivationService.validateEd25519PublicKey(signingPublicKey, crypto)
            } catch (_: Exception) {
                return null
            }
            return DConnAuthenticatedPeerStatePayload(capabilities, signingPublicKey.copyOf())
        }

        fun decode(data: ByteArray): DConnAuthenticatedPeerStatePayload? {
            if (data.isEmpty() || data[0] != CURRENT_VERSION) return null
            val body = data.copyOfRange(1, data.size)
            val fields = DConnSecurityTLV.readOneByteMap(body, setOf(TAG_CAPABILITIES, TAG_SIGNING_KEY)) ?: return null
            if (fields.size != 2) return null
            val capBytes = fields[TAG_CAPABILITIES] ?: return null
            if (capBytes.isEmpty() || capBytes.size > 8) return null
            var capMask = 0uL
            for (b in capBytes) {
                capMask = (capMask shl 8) or b.toUByte().toULong()
            }
            if (capMask > 255uL) return null
            val sigKey = fields[TAG_SIGNING_KEY] ?: return null
            return create(DConnPeerCapabilities(capMask.toUByte()), sigKey)
        }
    }
}

sealed interface DConnNoisePayload {
    val type: DConnNoisePayloadType

    data class PrivateMessage(val payload: DConnPrivateMessagePayload) : DConnNoisePayload {
        override val type = DConnNoisePayloadType.PRIVATE_MESSAGE
    }
    data class ReadReceipt(val messageID: String) : DConnNoisePayload {
        override val type = DConnNoisePayloadType.READ_RECEIPT
    }
    data class Delivered(val messageID: String) : DConnNoisePayload {
        override val type = DConnNoisePayloadType.DELIVERED
    }
    data class VerifyChallenge(val challenge: DConnVerifyChallengePayload) : DConnNoisePayload {
        override val type = DConnNoisePayloadType.VERIFY_CHALLENGE
    }
    data class VerifyResponse(val response: DConnVerifyResponsePayload) : DConnNoisePayload {
        override val type = DConnNoisePayloadType.VERIFY_RESPONSE
    }
    data class AuthenticatedPeerState(val peerState: DConnAuthenticatedPeerStatePayload) : DConnNoisePayload {
        override val type = DConnNoisePayloadType.AUTHENTICATED_PEER_STATE
    }
    data class TransitionProof(val proof: IdentityTransitionProof) : DConnNoisePayload {
        override val type = DConnNoisePayloadType.IDENTITY_TRANSITION_PROOF
    }
}

sealed class DConnNoisePayloadException(message: String) : Exception(message) {
    class EmptyPayload : DConnNoisePayloadException("Empty Noise payload")
    class UnsupportedType(val rawByte: Byte) : DConnNoisePayloadException("Unsupported Noise payload type $rawByte")
    class MalformedPayload(val type: DConnNoisePayloadType) : DConnNoisePayloadException("Malformed $type payload")
    class EncodingFailed(val type: DConnNoisePayloadType) : DConnNoisePayloadException("Failed encoding $type payload")
}

object DConnNoisePayloadCodec {
    fun encode(payload: DConnNoisePayload, allowExtendedPrivateMessage: Boolean = true): ByteArray {
        val body: ByteArray? = when (payload) {
            is DConnNoisePayload.PrivateMessage -> payload.payload.encode(allowExtendedPrivateMessage)
            is DConnNoisePayload.ReadReceipt -> encodeAck(payload.messageID)
            is DConnNoisePayload.Delivered -> encodeAck(payload.messageID)
            is DConnNoisePayload.VerifyChallenge -> payload.challenge.encode()
            is DConnNoisePayload.VerifyResponse -> payload.response.encode()
            is DConnNoisePayload.AuthenticatedPeerState -> payload.peerState.encode()
            is DConnNoisePayload.TransitionProof -> payload.proof.encode()
        }
        val b = body ?: throw DConnNoisePayloadException.EncodingFailed(payload.type)
        return byteArrayOf(payload.type.rawValue) + b
    }

    fun decode(data: ByteArray): DConnNoisePayload {
        if (data.isEmpty()) throw DConnNoisePayloadException.EmptyPayload()
        val type = DConnNoisePayloadType.fromRawValue(data[0])
            ?: throw DConnNoisePayloadException.UnsupportedType(data[0])
        val body = data.copyOfRange(1, data.size)
        return when (type) {
            DConnNoisePayloadType.PRIVATE_MESSAGE ->
                DConnNoisePayload.PrivateMessage(
                    DConnPrivateMessagePayload.decode(body)
                        ?: throw DConnNoisePayloadException.MalformedPayload(type),
                )
            DConnNoisePayloadType.READ_RECEIPT ->
                DConnNoisePayload.ReadReceipt(
                    decodeAck(body) ?: throw DConnNoisePayloadException.MalformedPayload(type),
                )
            DConnNoisePayloadType.DELIVERED ->
                DConnNoisePayload.Delivered(
                    decodeAck(body) ?: throw DConnNoisePayloadException.MalformedPayload(type),
                )
            DConnNoisePayloadType.VERIFY_CHALLENGE ->
                DConnNoisePayload.VerifyChallenge(
                    DConnVerifyChallengePayload.decode(body)
                        ?: throw DConnNoisePayloadException.MalformedPayload(type),
                )
            DConnNoisePayloadType.VERIFY_RESPONSE ->
                DConnNoisePayload.VerifyResponse(
                    DConnVerifyResponsePayload.decode(body)
                        ?: throw DConnNoisePayloadException.MalformedPayload(type),
                )
            DConnNoisePayloadType.AUTHENTICATED_PEER_STATE ->
                DConnNoisePayload.AuthenticatedPeerState(
                    DConnAuthenticatedPeerStatePayload.decode(body)
                        ?: throw DConnNoisePayloadException.MalformedPayload(type),
                )
            DConnNoisePayloadType.IDENTITY_TRANSITION_PROOF ->
                DConnNoisePayload.TransitionProof(
                    IdentityTransitionProof.decode(body)
                        ?: throw DConnNoisePayloadException.MalformedPayload(type),
                )
        }
    }

    private fun encodeAck(messageID: String): ByteArray? {
        val bytes = messageID.encodeToByteArray()
        return if (bytes.isEmpty() || bytes.size > DConnPrivateMessagePayload.MAX_MESSAGE_ID_UTF8_BYTES) null else bytes
    }

    private fun decodeAck(body: ByteArray): String? {
        if (body.isEmpty() || body.size > DConnPrivateMessagePayload.MAX_MESSAGE_ID_UTF8_BYTES) return null
        val s = body.decodeUtf8StrictOrNull() ?: return null
        return s.ifEmpty { null }
    }
}

private fun ByteArray.decodeUtf8StrictOrNull(): String? = try {
    decodeToString(throwOnInvalidSequence = true)
} catch (_: Exception) {
    null
}

private object DConnSecurityTLV {
    fun appendOneByte(tag: Byte, value: ByteArray, out: MutableList<Byte>): Boolean {
        if (value.size > 255) return false
        out.add(tag)
        out.add(value.size.toByte())
        for (b in value) out.add(b)
        return true
    }

    fun appendTwoByte(tag: Byte, value: ByteArray, out: MutableList<Byte>): Boolean {
        if (value.size > 65_535) return false
        out.add(tag)
        out.add(((value.size ushr 8) and 0xFF).toByte())
        out.add((value.size and 0xFF).toByte())
        for (b in value) out.add(b)
        return true
    }

    fun readOneByteValue(data: ByteArray, offset: Int): Pair<ByteArray, Int>? {
        if (offset >= data.size) return null
        val len = data[offset].toInt() and 0xFF
        val start = offset + 1
        if (start + len > data.size) return null
        return data.copyOfRange(start, start + len) to (start + len)
    }

    fun readTwoByteValue(data: ByteArray, offset: Int): Pair<ByteArray, Int>? {
        if (offset + 2 > data.size) return null
        val len = ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
        val start = offset + 2
        if (start + len > data.size) return null
        return data.copyOfRange(start, start + len) to (start + len)
    }

    fun readOneByteMap(data: ByteArray, allowedTags: Set<Byte>): Map<Byte, ByteArray>? {
        var offset = 0
        val out = mutableMapOf<Byte, ByteArray>()
        while (offset < data.size) {
            val tag = data[offset++]
            if (tag !in allowedTags || out.containsKey(tag)) return null
            val (value, next) = readOneByteValue(data, offset) ?: return null
            out[tag] = value
            offset = next
        }
        return if (offset == data.size) out else null
    }
}
