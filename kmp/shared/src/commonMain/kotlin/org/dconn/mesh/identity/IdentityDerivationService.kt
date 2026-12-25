package org.dconn.mesh.identity

import org.dconn.mesh.DConnSharedInfo
import org.dconn.mesh.security.CryptoProvider
import org.dconn.mesh.security.platformCryptoProvider

object DConnIdentityConstants {
    const val DEVICE_SECRET_BYTE_COUNT = DConnSharedInfo.DEVICE_SECRET_BYTES
    const val APPLICATION_PSEUDONYM_BYTE_COUNT = DConnSharedInfo.APPLICATION_PSEUDONYM_BYTES
    const val NETWORK_PRESENCE_ID_BYTE_COUNT = DConnSharedInfo.NETWORK_PRESENCE_ID_BYTES
    const val PUBLIC_KEY_BYTE_COUNT = 32
    const val PRIVATE_KEY_BYTE_COUNT = 32
    const val SIGNATURE_BYTE_COUNT = 64
    const val BINDING_CONTEXT_BYTE_COUNT = 32
    const val TAG_SLOT_COUNT = DConnSharedInfo.TAG_SLOT_COUNT
    const val TAG_BLOCK_BYTE_COUNT = DConnSharedInfo.TAG_BLOCK_BYTES

    val APPLICATION_IDENTITY_CONTEXT = DConnSharedInfo.CONTEXT_APP_IDENTITY.encodeToByteArray()
    val WIRE_PRESENCE_CONTEXT = DConnSharedInfo.CONTEXT_WIRE_PRESENCE.encodeToByteArray()
    val RECOGNITION_KEY_INFO = DConnSharedInfo.CONTEXT_PAIRWISE_RECOGNITION.encodeToByteArray()
    val IDENTITY_TRANSITION_CONTEXT = DConnSharedInfo.CONTEXT_IDENTITY_TRANSITION.encodeToByteArray()
    val CHALLENGE_CONTEXT = DConnSharedInfo.CONTEXT_CHALLENGE.encodeToByteArray()
}

sealed class IdentityDerivationException(message: String) : IllegalArgumentException(message) {
    class InvalidDeviceSecretLength(val expected: Int, val actual: Int) :
        IdentityDerivationException("Invalid Ki length: expected $expected, got $actual")
    class InvalidPublicKey : IdentityDerivationException("Invalid Curve25519/Ed25519 public key")
    class InvalidPrivateKey : IdentityDerivationException("Invalid Curve25519/Ed25519 private key")
    class InvalidRecognitionKeyLength(val expected: Int, val actual: Int) :
        IdentityDerivationException("Invalid recognition key length: expected $expected, got $actual")
    class InvalidBindingContextLength(val expected: Int, val actual: Int) :
        IdentityDerivationException("Invalid bindingContext length: expected $expected, got $actual")
    class InvalidChallengeNonceLength(val minimum: Int, val actual: Int) :
        IdentityDerivationException("Invalid challenge nonce length: min $minimum, got $actual")
    class InvalidDomainSeparationConstant : IdentityDerivationException("Domain separation constant must be non-empty")
}

class ApplicationPseudonym private constructor(val rawData: ByteArray) {
    val hexString: String get() = rawData.dconnHexString()
    override fun equals(other: Any?): Boolean =
        this === other || (other is ApplicationPseudonym && rawData.contentEquals(other.rawData))
    override fun hashCode(): Int = rawData.contentHashCode()
    override fun toString(): String = hexString

    companion object {
        fun fromBytes(rawData: ByteArray): ApplicationPseudonym? =
            if (rawData.size == DConnIdentityConstants.APPLICATION_PSEUDONYM_BYTE_COUNT) {
                ApplicationPseudonym(rawData.copyOf())
            } else null

        fun fromHex(hexString: String): ApplicationPseudonym? =
            hexString.decodeDConnHex()?.let { fromBytes(it) }
    }
}

class NetworkPresenceID private constructor(val rawData: ByteArray) : Comparable<NetworkPresenceID> {
    val hexString: String get() = rawData.dconnHexString()
    override fun compareTo(other: NetworkPresenceID): Int = hexString.compareTo(other.hexString)
    override fun equals(other: Any?): Boolean =
        this === other || (other is NetworkPresenceID && rawData.contentEquals(other.rawData))
    override fun hashCode(): Int = rawData.contentHashCode()
    override fun toString(): String = hexString

    companion object {
        fun fromBytes(rawData: ByteArray): NetworkPresenceID? =
            if (rawData.size == DConnIdentityConstants.NETWORK_PRESENCE_ID_BYTE_COUNT) {
                NetworkPresenceID(rawData.copyOf())
            } else null

        fun fromHex(hexString: String): NetworkPresenceID? =
            hexString.decodeDConnHex()?.let { fromBytes(it) }
    }
}

class IdentityFingerprint private constructor(val rawData: ByteArray) {
    val hexString: String get() = rawData.dconnHexString()
    val shortPrefixHex: String get() = hexString.take(16)
    override fun equals(other: Any?): Boolean =
        this === other || (other is IdentityFingerprint && rawData.contentEquals(other.rawData))
    override fun hashCode(): Int = rawData.contentHashCode()
    override fun toString(): String = hexString

    companion object {
        fun fromBytes(rawData: ByteArray): IdentityFingerprint? =
            if (rawData.size == 32) IdentityFingerprint(rawData.copyOf()) else null

        fun fromHex(hexString: String): IdentityFingerprint? =
            hexString.decodeDConnHex()?.let { fromBytes(it) }
    }
}

object IdentityDerivationService {
    private fun filled(byte: Int): ByteArray = ByteArray(32) { byte.toByte() }
    private fun prefixSuffix(prefix: IntArray, fillByte: Int, tailByte: Int): ByteArray {
        val out = ByteArray(32) { fillByte.toByte() }
        for (i in prefix.indices) out[i] = prefix[i].toByte()
        out[31] = tailByte.toByte()
        return out
    }

    /** Complete 15 RFC 7748 Curve25519 low-order / non-canonical points rejected in constant time. */
    private val lowOrderCurve25519Points: List<ByteArray> = listOf(
        filled(0x00),
        prefixSuffix(intArrayOf(0x01), 0x00, 0x00),
        byteArrayOf(
            0xe0.toByte(), 0xeb.toByte(), 0x7a, 0x7c, 0x3b, 0x41, 0xb8.toByte(), 0xae.toByte(),
            0x16, 0x56, 0xe3.toByte(), 0xfa.toByte(), 0xf1.toByte(), 0x9f.toByte(), 0xc4.toByte(), 0x6a,
            0xda.toByte(), 0x09, 0x8d.toByte(), 0xeb.toByte(), 0x9c.toByte(), 0x32, 0xb1.toByte(), 0xfd.toByte(),
            0x86.toByte(), 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8.toByte(), 0x00,
        ),
        byteArrayOf(
            0x5f, 0x9c.toByte(), 0x95.toByte(), 0xbc.toByte(), 0xa3.toByte(), 0x50, 0x8c.toByte(), 0x24,
            0xb1.toByte(), 0xd0.toByte(), 0xb1.toByte(), 0x55, 0x9c.toByte(), 0x83.toByte(), 0xef.toByte(), 0x5b,
            0x04, 0x44, 0x5c, 0xc4.toByte(), 0x58, 0x1c, 0x8e.toByte(), 0x86.toByte(),
            0xd8.toByte(), 0x22, 0x4e, 0xdd.toByte(), 0xd0.toByte(), 0x9f.toByte(), 0x11, 0x57,
        ),
        prefixSuffix(intArrayOf(0xec), 0xff, 0x7f),
        prefixSuffix(intArrayOf(0xed), 0xff, 0x7f),
        prefixSuffix(intArrayOf(0xee), 0xff, 0x7f),
        prefixSuffix(intArrayOf(0x00), 0x00, 0x80),
        prefixSuffix(intArrayOf(0x01), 0x00, 0x80),
        byteArrayOf(
            0xe0.toByte(), 0xeb.toByte(), 0x7a, 0x7c, 0x3b, 0x41, 0xb8.toByte(), 0xae.toByte(),
            0x16, 0x56, 0xe3.toByte(), 0xfa.toByte(), 0xf1.toByte(), 0x9f.toByte(), 0xc4.toByte(), 0x6a,
            0xda.toByte(), 0x09, 0x8d.toByte(), 0xeb.toByte(), 0x9c.toByte(), 0x32, 0xb1.toByte(), 0xfd.toByte(),
            0x86.toByte(), 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8.toByte(), 0x80.toByte(),
        ),
        byteArrayOf(
            0x5f, 0x9c.toByte(), 0x95.toByte(), 0xbc.toByte(), 0xa3.toByte(), 0x50, 0x8c.toByte(), 0x24,
            0xb1.toByte(), 0xd0.toByte(), 0xb1.toByte(), 0x55, 0x9c.toByte(), 0x83.toByte(), 0xef.toByte(), 0x5b,
            0x04, 0x44, 0x5c, 0xc4.toByte(), 0x58, 0x1c, 0x8e.toByte(), 0x86.toByte(),
            0xd8.toByte(), 0x22, 0x4e, 0xdd.toByte(), 0xd0.toByte(), 0x9f.toByte(), 0x11, 0xd7.toByte(),
        ),
        prefixSuffix(intArrayOf(0xec), 0xff, 0xff),
        prefixSuffix(intArrayOf(0xed), 0xff, 0xff),
        prefixSuffix(intArrayOf(0xee), 0xff, 0xff),
        filled(0xff),
    )

    fun deriveApplicationPseudonym(
        deviceSecret: ByteArray,
        epoch: ULong,
        applicationDomain: ByteArray = DConnIdentityConstants.APPLICATION_IDENTITY_CONTEXT,
        crypto: CryptoProvider = platformCryptoProvider(),
    ): ApplicationPseudonym {
        if (deviceSecret.size != DConnIdentityConstants.DEVICE_SECRET_BYTE_COUNT) {
            throw IdentityDerivationException.InvalidDeviceSecretLength(
                DConnIdentityConstants.DEVICE_SECRET_BYTE_COUNT,
                deviceSecret.size,
            )
        }
        if (applicationDomain.isEmpty()) {
            throw IdentityDerivationException.InvalidDomainSeparationConstant()
        }
        val msg = applicationDomain + EpochManager.encodeEpochBigEndian(epoch)
        val mac = crypto.hmacSha256(deviceSecret, msg)
        val truncated = mac.copyOfRange(0, DConnIdentityConstants.APPLICATION_PSEUDONYM_BYTE_COUNT)
        return ApplicationPseudonym.fromBytes(truncated)
            ?: throw IdentityDerivationException.InvalidDeviceSecretLength(
                DConnIdentityConstants.APPLICATION_PSEUDONYM_BYTE_COUNT,
                truncated.size,
            )
    }

    fun deriveNetworkPresenceID(
        pseudonym: ApplicationPseudonym,
        crypto: CryptoProvider = platformCryptoProvider(),
    ): NetworkPresenceID {
        val digest = crypto.sha256(DConnIdentityConstants.WIRE_PRESENCE_CONTEXT + pseudonym.rawData)
        return NetworkPresenceID.fromBytes(digest.copyOfRange(0, DConnIdentityConstants.NETWORK_PRESENCE_ID_BYTE_COUNT))!!
    }

    fun validateX25519PublicKey(rawPublicKey: ByteArray): ByteArray {
        if (rawPublicKey.size != DConnIdentityConstants.PUBLIC_KEY_BYTE_COUNT) {
            throw IdentityDerivationException.InvalidPublicKey()
        }
        val normalized = rawPublicKey.copyOf()
        if (constantTimeIsZero(normalized)) {
            throw IdentityDerivationException.InvalidPublicKey()
        }
        var matchedBadPoint = false
        for (point in lowOrderCurve25519Points) {
            if (constantTimeEquals(normalized, point)) {
                matchedBadPoint = true
            }
        }
        if (matchedBadPoint) {
            throw IdentityDerivationException.InvalidPublicKey()
        }
        return normalized
    }

    fun validateEd25519PublicKey(
        rawPublicKey: ByteArray,
        crypto: CryptoProvider = platformCryptoProvider(),
    ): ByteArray {
        if (rawPublicKey.size != DConnIdentityConstants.PUBLIC_KEY_BYTE_COUNT) {
            throw IdentityDerivationException.InvalidPublicKey()
        }
        val normalized = rawPublicKey.copyOf()
        if (constantTimeIsZero(normalized) || !crypto.validateEd25519PublicKey(normalized)) {
            throw IdentityDerivationException.InvalidPublicKey()
        }
        return normalized
    }

    fun sha256Digest(data: ByteArray, crypto: CryptoProvider = platformCryptoProvider()): ByteArray =
        crypto.sha256(data)

    fun deriveFingerprint(
        noiseStaticPublicKey: ByteArray,
        crypto: CryptoProvider = platformCryptoProvider(),
    ): IdentityFingerprint {
        val validated = validateX25519PublicKey(noiseStaticPublicKey)
        return IdentityFingerprint.fromBytes(sha256Digest(validated, crypto))!!
    }

    fun derivePairwiseRecognitionKey(
        localNoiseStaticPrivateKey: ByteArray,
        remoteNoiseStaticPublicKey: ByteArray,
        crypto: CryptoProvider = platformCryptoProvider(),
    ): ByteArray {
        if (localNoiseStaticPrivateKey.size != DConnIdentityConstants.PRIVATE_KEY_BYTE_COUNT) {
            throw IdentityDerivationException.InvalidPrivateKey()
        }
        val remotePub = validateX25519PublicKey(remoteNoiseStaticPublicKey)
        val sharedBytes = try {
            crypto.x25519SharedSecret(localNoiseStaticPrivateKey, remotePub)
        } catch (_: Exception) {
            throw IdentityDerivationException.InvalidPublicKey()
        }
        try {
            if (constantTimeIsZero(sharedBytes)) {
                throw IdentityDerivationException.InvalidPublicKey()
            }
            return crypto.hkdfSha256(
                ikm = sharedBytes,
                info = DConnIdentityConstants.RECOGNITION_KEY_INFO,
                outputLength = 32,
            )
        } finally {
            zeroBytes(sharedBytes)
        }
    }

    fun deriveRecognitionTag(
        recognitionKey: ByteArray,
        epoch: ULong,
        senderNoiseStaticPublicKey: ByteArray,
        recipientNoiseStaticPublicKey: ByteArray,
        wirePresenceID: NetworkPresenceID,
        crypto: CryptoProvider = platformCryptoProvider(),
    ): ByteArray {
        if (recognitionKey.size != 32) {
            throw IdentityDerivationException.InvalidRecognitionKeyLength(32, recognitionKey.size)
        }
        if (senderNoiseStaticPublicKey.size != DConnIdentityConstants.PUBLIC_KEY_BYTE_COUNT ||
            recipientNoiseStaticPublicKey.size != DConnIdentityConstants.PUBLIC_KEY_BYTE_COUNT
        ) {
            throw IdentityDerivationException.InvalidPublicKey()
        }
        val message = EpochManager.encodeEpochBigEndian(epoch) +
            senderNoiseStaticPublicKey +
            recipientNoiseStaticPublicKey +
            wirePresenceID.rawData
        return crypto.hmacSha256(recognitionKey, message)
            .copyOfRange(0, DConnIdentityConstants.NETWORK_PRESENCE_ID_BYTE_COUNT)
    }

    fun buildTagBlock(
        tags: List<ByteArray>,
        randomBytes: (Int) -> ByteArray = { secureRandomBytes(it) },
    ): ByteArray {
        val slotWidth = DConnIdentityConstants.NETWORK_PRESENCE_ID_BYTE_COUNT
        val totalSlots = DConnIdentityConstants.TAG_SLOT_COUNT

        val slots = tags.take(totalSlots).map { raw ->
            if (raw.size >= slotWidth) raw.copyOfRange(0, slotWidth)
            else raw + ByteArray(slotWidth - raw.size)
        }.shuffled()

        val block = ByteArray(totalSlots * slotWidth)
        var offset = 0
        for (slot in slots) {
            slot.copyInto(block, destinationOffset = offset)
            offset += slotWidth
        }
        val paddingBytes = (totalSlots - slots.size) * slotWidth
        if (paddingBytes > 0) {
            randomBytes(paddingBytes).copyInto(block, destinationOffset = offset, startIndex = 0, endIndex = paddingBytes)
        }
        return block
    }

    fun extractTags(block: ByteArray): List<ByteArray>? {
        if (block.size != DConnIdentityConstants.TAG_BLOCK_BYTE_COUNT) return null
        val width = DConnIdentityConstants.NETWORK_PRESENCE_ID_BYTE_COUNT
        val out = ArrayList<ByteArray>(DConnIdentityConstants.TAG_SLOT_COUNT)
        for (offset in 0 until block.size step width) {
            out.add(block.copyOfRange(offset, offset + width))
        }
        return out
    }

    fun blockMatches(
        block: ByteArray,
        recognitionKey: ByteArray,
        senderNoiseStaticPublicKey: ByteArray,
        recipientNoiseStaticPublicKey: ByteArray,
        wirePresenceID: NetworkPresenceID,
        candidateEpochs: List<ULong>,
        crypto: CryptoProvider = platformCryptoProvider(),
    ): Boolean {
        val slots = extractTags(block) ?: return false
        if (candidateEpochs.isEmpty()) return false
        val expectedTags = ArrayList<ByteArray>(candidateEpochs.size)
        for (ep in candidateEpochs) {
            val tag = try {
                deriveRecognitionTag(
                    recognitionKey = recognitionKey,
                    epoch = ep,
                    senderNoiseStaticPublicKey = senderNoiseStaticPublicKey,
                    recipientNoiseStaticPublicKey = recipientNoiseStaticPublicKey,
                    wirePresenceID = wirePresenceID,
                    crypto = crypto,
                )
            } catch (_: Exception) {
                return false
            }
            expectedTags.add(tag)
        }
        var matched = false
        for (slot in slots) {
            for (candidate in expectedTags) {
                if (constantTimeEquals(slot, candidate)) {
                    matched = true
                }
            }
        }
        return matched
    }

    fun canonicalTransitionBindingMessage(
        epoch: ULong,
        wirePresenceID: NetworkPresenceID,
        applicationPseudonym: ApplicationPseudonym,
        noiseStaticPublicKey: ByteArray,
        bindingContext: ByteArray,
    ): ByteArray {
        if (noiseStaticPublicKey.size != DConnIdentityConstants.PUBLIC_KEY_BYTE_COUNT) {
            throw IdentityDerivationException.InvalidPublicKey()
        }
        if (bindingContext.size != DConnIdentityConstants.BINDING_CONTEXT_BYTE_COUNT) {
            throw IdentityDerivationException.InvalidBindingContextLength(
                DConnIdentityConstants.BINDING_CONTEXT_BYTE_COUNT,
                bindingContext.size,
            )
        }
        return DConnIdentityConstants.IDENTITY_TRANSITION_CONTEXT +
            EpochManager.encodeEpochBigEndian(epoch) +
            wirePresenceID.rawData +
            applicationPseudonym.rawData +
            noiseStaticPublicKey +
            bindingContext
    }

    fun challengeBindingContext(
        verifierNoiseStaticPublicKey: ByteArray,
        challengeNonce: ByteArray,
        crypto: CryptoProvider = platformCryptoProvider(),
    ): ByteArray {
        validateX25519PublicKey(verifierNoiseStaticPublicKey)
        if (challengeNonce.size < 16) {
            throw IdentityDerivationException.InvalidChallengeNonceLength(16, challengeNonce.size)
        }
        return crypto.sha256(
            DConnIdentityConstants.CHALLENGE_CONTEXT + verifierNoiseStaticPublicKey + challengeNonce
        )
    }

    fun secureRandomBytes(count: Int, crypto: CryptoProvider = platformCryptoProvider()): ByteArray =
        crypto.secureRandomBytes(count)

    fun constantTimeEquals(lhs: ByteArray, rhs: ByteArray): Boolean {
        if (lhs.size != rhs.size) return false
        var diff = 0
        for (i in lhs.indices) {
            diff = diff or (lhs[i].toInt() xor rhs[i].toInt())
        }
        return diff == 0
    }

    fun constantTimeIsZero(data: ByteArray): Boolean {
        var acc = 0
        for (b in data) {
            acc = acc or b.toInt()
        }
        return acc == 0
    }

    fun zeroBytes(data: ByteArray) {
        data.fill(0)
    }
}

private val HEX_ALPHABET = charArrayOf('0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f')

fun ByteArray.dconnHexString(): String {
    val chars = CharArray(size * 2)
    for (i in indices) {
        val v = this[i].toInt() and 0xFF
        chars[i * 2] = HEX_ALPHABET[v ushr 4]
        chars[i * 2 + 1] = HEX_ALPHABET[v and 0x0F]
    }
    return chars.concatToString()
}

fun String.decodeDConnHex(): ByteArray? {
    val trimmed = trim()
    val stripped = if (trimmed.startsWith("0x", ignoreCase = true)) trimmed.substring(2) else trimmed
    if (stripped.length % 2 != 0) return null
    if (stripped.isEmpty()) return ByteArray(0)
    val out = ByteArray(stripped.length / 2)
    for (i in out.indices) {
        val hi = stripped[i * 2].digitToIntOrNull(16) ?: return null
        val lo = stripped[i * 2 + 1].digitToIntOrNull(16) ?: return null
        out[i] = ((hi shl 4) or lo).toByte()
    }
    return out
}
