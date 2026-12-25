package org.dconn.mesh.security

import org.dconn.mesh.identity.DynamicIdentityManager
import org.dconn.mesh.identity.IdentityDerivationService
import org.dconn.mesh.platform.Clock
import org.dconn.mesh.platform.PlatformLock

object DConnNoiseSecurityConstants {
    const val MAX_MESSAGE_SIZE = 65_535
    const val TRANSPORT_CIPHERTEXT_OVERHEAD = 20
    const val MAX_HANDSHAKE_MESSAGE_SIZE = 2_048
    const val SESSION_TIMEOUT_MILLIS = 86_400_000L
    const val MAX_MESSAGES_PER_SESSION: ULong = 1_000_000_000uL
}

enum class DConnNoiseRole {
    INITIATOR,
    RESPONDER,
}

enum class DConnNoisePattern(val patternName: String) {
    XX("XX"),
    X("X");

    internal val messagePatterns: List<List<NoiseToken>>
        get() = when (this) {
            XX -> listOf(
                listOf(NoiseToken.E),
                listOf(NoiseToken.E, NoiseToken.EE, NoiseToken.S, NoiseToken.ES),
                listOf(NoiseToken.S, NoiseToken.SE),
            )
            X -> listOf(
                listOf(NoiseToken.E, NoiseToken.ES, NoiseToken.S, NoiseToken.SS),
            )
        }
}

internal enum class NoiseToken {
    E,
    S,
    EE,
    ES,
    SE,
    SS,
}

enum class DConnNoiseSessionState {
    UNINITIALIZED,
    HANDSHAKING,
    ESTABLISHED,
}

sealed class DConnNoiseException(message: String) : Exception(message) {
    class UninitializedCipher : DConnNoiseException("Noise cipher uninitialized")
    class InvalidCiphertext : DConnNoiseException("Invalid ciphertext framing")
    class HandshakeComplete : DConnNoiseException("Noise handshake already complete")
    class HandshakeNotComplete : DConnNoiseException("Noise handshake not yet complete")
    class MissingLocalStaticKey : DConnNoiseException("Missing or invalid local static key")
    class MissingKeys : DConnNoiseException("Missing required handshake keys")
    class InvalidMessage : DConnNoiseException("Invalid Noise handshake message")
    class AuthenticationFailure : DConnNoiseException("ChaCha20-Poly1305 AEAD authentication failed")
    class InvalidPublicKey : DConnNoiseException("Invalid or low-order Curve25519 public key")
    class ReplayDetected : DConnNoiseException("Replayed or stale out-of-window nonce detected")
    class NonceExceeded : DConnNoiseException("Nonce limit exceeded")
    class InvalidState : DConnNoiseException("Invalid Noise session state")
    class NotEstablished : DConnNoiseException("Noise session not established")
    class SessionExpired : DConnNoiseException("Noise session expired")
    class SessionExhausted : DConnNoiseException("Noise session message limit reached")
    class MessageTooLarge : DConnNoiseException("Noise payload exceeds maximum allowed size")
}

interface DConnNoiseStaticKeyProvider {
    val localStaticPublicKeyData: ByteArray
    fun computeStaticSharedSecret(remotePublicKey: ByteArray): ByteArray
}

class DynamicIdentityNoiseKeyProvider(
    private val identityManager: DynamicIdentityManager,
) : DConnNoiseStaticKeyProvider {
    override val localStaticPublicKeyData: ByteArray
        get() = identityManager.longTermPublicIdentity.noiseStaticPublicKey

    override fun computeStaticSharedSecret(remotePublicKey: ByteArray): ByteArray =
        identityManager.performNoiseStaticKeyAgreement(remotePublicKey)
}

class RawCurve25519StaticKeyProvider(
    privateKeyData: ByteArray,
    private val crypto: CryptoProvider = platformCryptoProvider(),
) : DConnNoiseStaticKeyProvider {
    private val privateKeyCopy: ByteArray
    override val localStaticPublicKeyData: ByteArray

    init {
        if (privateKeyData.size != 32) {
            throw DConnNoiseException.MissingLocalStaticKey()
        }
        this.privateKeyCopy = privateKeyData.copyOf()
        this.localStaticPublicKeyData = try {
            crypto.x25519PublicFromPrivate(this.privateKeyCopy)
        } catch (_: Exception) {
            throw DConnNoiseException.MissingLocalStaticKey()
        }
    }

    override fun computeStaticSharedSecret(remotePublicKey: ByteArray): ByteArray {
        val validated = try {
            IdentityDerivationService.validateX25519PublicKey(remotePublicKey)
        } catch (_: Exception) {
            throw DConnNoiseException.InvalidPublicKey()
        }
        val shared = crypto.x25519SharedSecret(privateKeyCopy, validated)
        if (IdentityDerivationService.constantTimeIsZero(shared)) {
            throw DConnNoiseException.InvalidPublicKey()
        }
        return shared
    }
}

class DConnNoiseCipherState(
    key: ByteArray? = null,
    private val useExtractedNonce: Boolean = false,
    private val crypto: CryptoProvider = platformCryptoProvider(),
) {
    private var keyBytes: ByteArray? = key?.copyOf()
    private var nonce: ULong = 0uL
    private var highestReceivedNonce: ULong = 0uL
    private val replayRing = ULongArray(REPLAY_RING_WORDS)

    fun initializeKey(key: ByteArray) {
        keyBytes?.fill(0)
        keyBytes = key.copyOf()
        nonce = 0uL
    }

    fun hasKey(): Boolean = keyBytes != null

    fun encrypt(plaintext: ByteArray, associatedData: ByteArray = ByteArray(0)): ByteArray {
        val k = keyBytes ?: throw DConnNoiseException.UninitializedCipher()
        val currentNonce = nonce
        if (currentNonce > UInt.MAX_VALUE.toULong() - 1uL) {
            throw DConnNoiseException.NonceExceeded()
        }

        val chachaNonce = makeChaChaNonce(currentNonce)
        val sealed = crypto.chacha20Poly1305Encrypt(k, chachaNonce, plaintext, associatedData)
        nonce += 1uL

        return if (useExtractedNonce) {
            val out = ByteArray(NONCE_SIZE_BYTES + sealed.size)
            val n32 = currentNonce.toUInt()
            out[0] = ((n32 shr 24) and 0xFFu).toByte()
            out[1] = ((n32 shr 16) and 0xFFu).toByte()
            out[2] = ((n32 shr 8) and 0xFFu).toByte()
            out[3] = (n32 and 0xFFu).toByte()
            sealed.copyInto(out, destinationOffset = NONCE_SIZE_BYTES)
            out
        } else {
            sealed
        }
    }

    fun decrypt(ciphertext: ByteArray, associatedData: ByteArray = ByteArray(0)): ByteArray {
        val k = keyBytes ?: throw DConnNoiseException.UninitializedCipher()
        if (ciphertext.size < 16) throw DConnNoiseException.InvalidCiphertext()

        val encryptedBody: ByteArray
        val decryptionNonce: ULong

        if (useExtractedNonce) {
            if (ciphertext.size < NONCE_SIZE_BYTES + 16) {
                throw DConnNoiseException.InvalidCiphertext()
            }
            val extracted = ((ciphertext[0].toUByte().toULong()) shl 24) or
                ((ciphertext[1].toUByte().toULong()) shl 16) or
                ((ciphertext[2].toUByte().toULong()) shl 8) or
                ciphertext[3].toUByte().toULong()
            if (!isValidNonce(extracted)) {
                throw DConnNoiseException.ReplayDetected()
            }
            encryptedBody = ciphertext.copyOfRange(NONCE_SIZE_BYTES, ciphertext.size)
            decryptionNonce = extracted
        } else {
            encryptedBody = ciphertext
            decryptionNonce = nonce
        }

        val chachaNonce = makeChaChaNonce(decryptionNonce)
        val plaintext = try {
            crypto.chacha20Poly1305Decrypt(k, chachaNonce, encryptedBody, associatedData)
        } catch (_: Exception) {
            throw DConnNoiseException.AuthenticationFailure()
        }

        if (useExtractedNonce) {
            markNonceAsSeen(decryptionNonce)
        }
        nonce += 1uL
        return plaintext
    }

    fun clearSensitiveData() {
        keyBytes?.fill(0)
        keyBytes = null
        nonce = 0uL
        highestReceivedNonce = 0uL
        replayRing.fill(0uL)
    }

    private fun isValidNonce(receivedNonce: ULong): Boolean {
        if (highestReceivedNonce >= REPLAY_WINDOW_SIZE &&
            receivedNonce <= highestReceivedNonce - REPLAY_WINDOW_SIZE
        ) {
            return false
        }
        if (receivedNonce > highestReceivedNonce) {
            return true
        }
        val wordIndex = ((receivedNonce shr 6) and REPLAY_RING_MASK).toInt()
        val bitMask = 1uL shl (receivedNonce and 63uL).toInt()
        return (replayRing[wordIndex] and bitMask) == 0uL
    }

    private fun markNonceAsSeen(receivedNonce: ULong) {
        if (receivedNonce > highestReceivedNonce) {
            val oldWord = highestReceivedNonce shr 6
            val newWord = receivedNonce shr 6
            val wordDelta = newWord - oldWord
            if (wordDelta >= REPLAY_RING_WORDS.toULong()) {
                replayRing.fill(0uL)
            } else if (wordDelta > 0uL) {
                var w = oldWord + 1uL
                while (w <= newWord) {
                    replayRing[(w and REPLAY_RING_MASK).toInt()] = 0uL
                    w += 1uL
                }
            }
            highestReceivedNonce = receivedNonce
            replayRing[(newWord and REPLAY_RING_MASK).toInt()] =
                replayRing[(newWord and REPLAY_RING_MASK).toInt()] or (1uL shl (receivedNonce and 63uL).toInt())
        } else {
            if (highestReceivedNonce >= REPLAY_WINDOW_SIZE &&
                receivedNonce <= highestReceivedNonce - REPLAY_WINDOW_SIZE
            ) {
                return
            }
            val wordIndex = ((receivedNonce shr 6) and REPLAY_RING_MASK).toInt()
            replayRing[wordIndex] = replayRing[wordIndex] or (1uL shl (receivedNonce and 63uL).toInt())
        }
    }

    private fun makeChaChaNonce(value: ULong): ByteArray {
        val out = ByteArray(12)
        // First 4 bytes remain 0; bytes 4..11 encode 64-bit counter in little-endian.
        var v = value
        for (i in 0 until 8) {
            out[4 + i] = (v and 0xFFuL).toByte()
            v = v shr 8
        }
        return out
    }

    companion object {
        private const val NONCE_SIZE_BYTES = 4
        private const val REPLAY_WINDOW_SIZE: ULong = 1024uL
        private const val REPLAY_RING_WORDS = 32
        private const val REPLAY_RING_MASK: ULong = 31uL
    }
}

private class DConnNoiseSymmetricState(
    protocolName: String,
    private val crypto: CryptoProvider,
) {
    private val cipherState = DConnNoiseCipherState(useExtractedNonce = false, crypto = crypto)
    private var chainingKey: ByteArray
    private var hash: ByteArray

    init {
        val nameData = protocolName.encodeToByteArray()
        this.hash = if (nameData.size <= 32) {
            nameData + ByteArray(32 - nameData.size)
        } else {
            crypto.sha256(nameData)
        }
        this.chainingKey = this.hash.copyOf()
    }

    fun mixKey(inputKeyMaterial: ByteArray) {
        val (ck, tempKey) = hkdf2(chainingKey, inputKeyMaterial)
        chainingKey.fill(0)
        chainingKey = ck
        cipherState.initializeKey(tempKey)
        tempKey.fill(0)
    }

    fun mixHash(data: ByteArray) {
        hash = crypto.sha256(hash + data)
    }

    fun hasCipherKey(): Boolean = cipherState.hasKey()

    fun getHandshakeHash(): ByteArray = hash.copyOf()

    fun encryptAndHash(plaintext: ByteArray): ByteArray {
        return if (cipherState.hasKey()) {
            val ciphertext = cipherState.encrypt(plaintext, associatedData = hash)
            mixHash(ciphertext)
            ciphertext
        } else {
            mixHash(plaintext)
            plaintext
        }
    }

    fun decryptAndHash(ciphertext: ByteArray): ByteArray {
        return if (cipherState.hasKey()) {
            val plaintext = cipherState.decrypt(ciphertext, associatedData = hash)
            mixHash(ciphertext)
            plaintext
        } else {
            mixHash(ciphertext)
            ciphertext
        }
    }

    fun split(useExtractedNonce: Boolean): Pair<DConnNoiseCipherState, DConnNoiseCipherState> {
        val (t1, t2) = hkdf2(chainingKey, ByteArray(0))
        val c1 = DConnNoiseCipherState(key = t1, useExtractedNonce = useExtractedNonce, crypto = crypto)
        val c2 = DConnNoiseCipherState(key = t2, useExtractedNonce = useExtractedNonce, crypto = crypto)
        t1.fill(0)
        t2.fill(0)
        clearSensitiveData()
        return c1 to c2
    }

    fun clearSensitiveData() {
        chainingKey.fill(0)
        hash.fill(0)
        cipherState.clearSensitiveData()
    }

    private fun hkdf2(chainingKey: ByteArray, inputKeyMaterial: ByteArray): Pair<ByteArray, ByteArray> {
        val prk = crypto.hmacSha256(chainingKey, inputKeyMaterial)
        return try {
            val t1 = crypto.hmacSha256(prk, byteArrayOf(0x01))
            val t2 = crypto.hmacSha256(prk, t1 + byteArrayOf(0x02))
            t1 to t2
        } finally {
            prk.fill(0)
        }
    }
}

class DConnNoiseHandshakeState(
    private val role: DConnNoiseRole,
    private val pattern: DConnNoisePattern = DConnNoisePattern.XX,
    private val staticKeyProvider: DConnNoiseStaticKeyProvider,
    remoteStaticPublicKey: ByteArray? = null,
    prologue: ByteArray = ByteArray(0),
    predeterminedEphemeralPrivateKey: ByteArray? = null,
    private val crypto: CryptoProvider = platformCryptoProvider(),
) {
    private val symmetricState = DConnNoiseSymmetricState(
        protocolName = "Noise_${pattern.patternName}_25519_ChaChaPoly_SHA256",
        crypto = crypto,
    )
    private var localEphemeralPrivate: ByteArray? = null
    private var remoteStaticPublicKeyData: ByteArray? = null
    private var remoteEphemeralPublicKeyData: ByteArray? = null

    private val messagePatterns = pattern.messagePatterns
    private var currentPatternIndex = 0
    private var predeterminedEphemeral: ByteArray? = predeterminedEphemeralPrivateKey?.copyOf()

    init {
        if (remoteStaticPublicKey != null) {
            validatePublicKey(remoteStaticPublicKey)
            this.remoteStaticPublicKeyData = remoteStaticPublicKey.copyOf()
        }

        symmetricState.mixHash(prologue)
        if (pattern == DConnNoisePattern.X) {
            when (role) {
                DConnNoiseRole.INITIATOR -> {
                    val remote = this.remoteStaticPublicKeyData ?: throw DConnNoiseException.MissingKeys()
                    symmetricState.mixHash(remote)
                }
                DConnNoiseRole.RESPONDER -> {
                    symmetricState.mixHash(staticKeyProvider.localStaticPublicKeyData)
                }
            }
        }
    }

    val isComplete: Boolean
        get() = currentPatternIndex >= messagePatterns.size

    val remoteStaticKeyData: ByteArray?
        get() = remoteStaticPublicKeyData?.copyOf()

    fun writeMessage(payload: ByteArray = ByteArray(0)): ByteArray {
        if (currentPatternIndex >= messagePatterns.size) {
            throw DConnNoiseException.HandshakeComplete()
        }
        val chunks = mutableListOf<ByteArray>()
        for (token in messagePatterns[currentPatternIndex]) {
            when (token) {
                NoiseToken.E -> {
                    val eph = predeterminedEphemeral ?: crypto.generateX25519PrivateKey()
                    predeterminedEphemeral = null
                    localEphemeralPrivate = eph
                    val pub = crypto.x25519PublicFromPrivate(eph)
                    chunks.add(pub)
                    symmetricState.mixHash(pub)
                }
                NoiseToken.S -> {
                    chunks.add(symmetricState.encryptAndHash(staticKeyProvider.localStaticPublicKeyData))
                }
                NoiseToken.EE, NoiseToken.ES, NoiseToken.SE, NoiseToken.SS -> performDH(token)
            }
        }
        chunks.add(symmetricState.encryptAndHash(payload))
        currentPatternIndex += 1
        return chunks.fold(ByteArray(0)) { acc, b -> acc + b }
    }

    fun readMessage(message: ByteArray): ByteArray {
        if (currentPatternIndex >= messagePatterns.size) {
            throw DConnNoiseException.HandshakeComplete()
        }
        if (message.size > DConnNoiseSecurityConstants.MAX_HANDSHAKE_MESSAGE_SIZE) {
            throw DConnNoiseException.MessageTooLarge()
        }

        var cursor = 0
        fun take(count: Int): ByteArray {
            if (cursor + count > message.size) throw DConnNoiseException.InvalidMessage()
            val slice = message.copyOfRange(cursor, cursor + count)
            cursor += count
            return slice
        }

        for (token in messagePatterns[currentPatternIndex]) {
            when (token) {
                NoiseToken.E -> {
                    val eph = take(32)
                    validatePublicKey(eph)
                    remoteEphemeralPublicKeyData = eph
                    symmetricState.mixHash(eph)
                }
                NoiseToken.S -> {
                    val expected = if (symmetricState.hasCipherKey()) 48 else 32
                    val field = take(expected)
                    val decrypted = symmetricState.decryptAndHash(field)
                    validatePublicKey(decrypted)
                    remoteStaticPublicKeyData = decrypted
                }
                NoiseToken.EE, NoiseToken.ES, NoiseToken.SE, NoiseToken.SS -> performDH(token)
            }
        }
        val payloadBytes = message.copyOfRange(cursor, message.size)
        val decryptedPayload = symmetricState.decryptAndHash(payloadBytes)
        currentPatternIndex += 1
        return decryptedPayload
    }

    data class FinalizedTransport(
        val send: DConnNoiseCipherState,
        val receive: DConnNoiseCipherState,
        val handshakeHash: ByteArray,
    )

    fun finalizeTransportCiphers(useExtractedNonce: Boolean = true): FinalizedTransport {
        if (!isComplete) throw DConnNoiseException.HandshakeNotComplete()
        val finalHash = symmetricState.getHandshakeHash()
        val (c1, c2) = symmetricState.split(useExtractedNonce)
        localEphemeralPrivate?.fill(0)
        localEphemeralPrivate = null
        return when (role) {
            DConnNoiseRole.INITIATOR -> FinalizedTransport(send = c1, receive = c2, handshakeHash = finalHash)
            DConnNoiseRole.RESPONDER -> FinalizedTransport(send = c2, receive = c1, handshakeHash = finalHash)
        }
    }

    private fun performDH(token: NoiseToken) {
        val shared = when {
            token == NoiseToken.EE -> ephemeralDH(localEphemeralPrivate, remoteEphemeralPublicKeyData)
            (token == NoiseToken.ES && role == DConnNoiseRole.INITIATOR) ||
                (token == NoiseToken.SE && role == DConnNoiseRole.RESPONDER) ->
                ephemeralDH(localEphemeralPrivate, remoteStaticPublicKeyData)
            (token == NoiseToken.ES && role == DConnNoiseRole.RESPONDER) ||
                (token == NoiseToken.SE && role == DConnNoiseRole.INITIATOR) -> {
                val remoteEph = remoteEphemeralPublicKeyData ?: throw DConnNoiseException.MissingKeys()
                staticKeyProvider.computeStaticSharedSecret(remoteEph)
            }
            token == NoiseToken.SS -> {
                val remoteStatic = remoteStaticPublicKeyData ?: throw DConnNoiseException.MissingKeys()
                staticKeyProvider.computeStaticSharedSecret(remoteStatic)
            }
            else -> return
        }
        try {
            symmetricState.mixKey(shared)
        } finally {
            shared.fill(0)
        }
    }

    private fun ephemeralDH(localPriv: ByteArray?, remotePub: ByteArray?): ByteArray {
        val l = localPriv ?: throw DConnNoiseException.MissingKeys()
        val r = remotePub ?: throw DConnNoiseException.MissingKeys()
        validatePublicKey(r)
        val raw = crypto.x25519SharedSecret(l, r)
        if (IdentityDerivationService.constantTimeIsZero(raw)) {
            throw DConnNoiseException.InvalidPublicKey()
        }
        return raw
    }

    private fun validatePublicKey(keyData: ByteArray) {
        try {
            IdentityDerivationService.validateX25519PublicKey(keyData)
        } catch (_: Exception) {
            throw DConnNoiseException.InvalidPublicKey()
        }
    }
}

class DConnNoiseSession(
    val role: DConnNoiseRole,
    private val staticKeyProvider: DConnNoiseStaticKeyProvider,
    private val prologue: ByteArray = ByteArray(0),
    private val clock: Clock,
    private val crypto: CryptoProvider = platformCryptoProvider(),
) {
    private val lock = PlatformLock()
    private var sessionState = DConnNoiseSessionState.UNINITIALIZED
    private var handshakeState: DConnNoiseHandshakeState? = null
    private var sendCipher: DConnNoiseCipherState? = null
    private var receiveCipher: DConnNoiseCipherState? = null
    private var _remoteStaticPublicKeyData: ByteArray? = null
    private var _handshakeHash: ByteArray? = null
    private var messageCount: ULong = 0uL
    private var sessionStartTimeMillis: Long = clock.currentTimeMillis()
    private var lastActivityTimeMillis: Long = sessionStartTimeMillis

    val currentState: DConnNoiseSessionState get() = lock.withLock { sessionState }
    val isEstablished: Boolean get() = lock.withLock { sessionState == DConnNoiseSessionState.ESTABLISHED }
    val handshakeHash: ByteArray? get() = lock.withLock { _handshakeHash?.copyOf() }
    val remoteStaticPublicKeyData: ByteArray? get() = lock.withLock { _remoteStaticPublicKeyData?.copyOf() }

    fun startHandshake(): ByteArray = lock.withLock {
        if (sessionState != DConnNoiseSessionState.UNINITIALIZED) {
            throw DConnNoiseException.InvalidState()
        }
        val hs = DConnNoiseHandshakeState(
            role = role,
            pattern = DConnNoisePattern.XX,
            staticKeyProvider = staticKeyProvider,
            prologue = prologue,
            crypto = crypto,
        )
        handshakeState = hs
        sessionState = DConnNoiseSessionState.HANDSHAKING
        if (role == DConnNoiseRole.RESPONDER) ByteArray(0) else hs.writeMessage()
    }

    fun processHandshakeMessage(message: ByteArray): ByteArray? = lock.withLock {
        if (sessionState == DConnNoiseSessionState.UNINITIALIZED && role == DConnNoiseRole.RESPONDER) {
            handshakeState = DConnNoiseHandshakeState(
                role = role,
                pattern = DConnNoisePattern.XX,
                staticKeyProvider = staticKeyProvider,
                prologue = prologue,
                crypto = crypto,
            )
            sessionState = DConnNoiseSessionState.HANDSHAKING
        }
        val hs = handshakeState
        if (sessionState != DConnNoiseSessionState.HANDSHAKING || hs == null) {
            throw DConnNoiseException.InvalidState()
        }
        hs.readMessage(message)
        if (hs.isComplete) {
            completeHandshake(hs)
            return@withLock null
        }
        val response = hs.writeMessage()
        if (hs.isComplete) {
            completeHandshake(hs)
        }
        response
    }

    fun encrypt(plaintext: ByteArray): ByteArray = lock.withLock {
        val nowMs = clock.currentTimeMillis()
        if (nowMs - sessionStartTimeMillis > DConnNoiseSecurityConstants.SESSION_TIMEOUT_MILLIS) {
            throw DConnNoiseException.SessionExpired()
        }
        if (messageCount >= DConnNoiseSecurityConstants.MAX_MESSAGES_PER_SESSION) {
            throw DConnNoiseException.SessionExhausted()
        }
        if (plaintext.size > DConnNoiseSecurityConstants.MAX_MESSAGE_SIZE) {
            throw DConnNoiseException.MessageTooLarge()
        }
        val cipher = sendCipher
        if (sessionState != DConnNoiseSessionState.ESTABLISHED || cipher == null) {
            throw DConnNoiseException.NotEstablished()
        }
        val encrypted = cipher.encrypt(plaintext)
        messageCount += 1uL
        lastActivityTimeMillis = nowMs
        encrypted
    }

    fun decrypt(ciphertext: ByteArray): ByteArray = lock.withLock {
        val nowMs = clock.currentTimeMillis()
        if (nowMs - sessionStartTimeMillis > DConnNoiseSecurityConstants.SESSION_TIMEOUT_MILLIS) {
            throw DConnNoiseException.SessionExpired()
        }
        if (ciphertext.size > DConnNoiseSecurityConstants.MAX_MESSAGE_SIZE + DConnNoiseSecurityConstants.TRANSPORT_CIPHERTEXT_OVERHEAD) {
            throw DConnNoiseException.MessageTooLarge()
        }
        val cipher = receiveCipher
        if (sessionState != DConnNoiseSessionState.ESTABLISHED || cipher == null) {
            throw DConnNoiseException.NotEstablished()
        }
        val plaintext = cipher.decrypt(ciphertext)
        lastActivityTimeMillis = nowMs
        plaintext
    }

    fun encryptPayload(payload: DConnNoisePayload, allowExtendedPrivateMessage: Boolean = true): ByteArray {
        val encoded = DConnNoisePayloadCodec.encode(payload, allowExtendedPrivateMessage)
        return encrypt(encoded)
    }

    fun decryptPayload(ciphertext: ByteArray): DConnNoisePayload {
        val plaintext = decrypt(ciphertext)
        return DConnNoisePayloadCodec.decode(plaintext)
    }

    fun needsRenegotiation(): Boolean = lock.withLock {
        val msgThreshold = (DConnNoiseSecurityConstants.MAX_MESSAGES_PER_SESSION.toDouble() * 0.9).toULong()
        if (messageCount >= msgThreshold) return@withLock true
        val elapsed = clock.currentTimeMillis() - sessionStartTimeMillis
        elapsed.toDouble() > DConnNoiseSecurityConstants.SESSION_TIMEOUT_MILLIS.toDouble() * 0.9
    }

    fun reset() {
        lock.withLock {
            sessionState = DConnNoiseSessionState.UNINITIALIZED
            handshakeState = null
            sendCipher?.clearSensitiveData()
            receiveCipher?.clearSensitiveData()
            sendCipher = null
            receiveCipher = null
            _handshakeHash = null
            messageCount = 0uL
            val nowMs = clock.currentTimeMillis()
            sessionStartTimeMillis = nowMs
            lastActivityTimeMillis = nowMs
        }
    }

    private fun completeHandshake(hs: DConnNoiseHandshakeState) {
        val fin = hs.finalizeTransportCiphers(useExtractedNonce = true)
        sendCipher = fin.send
        receiveCipher = fin.receive
        _remoteStaticPublicKeyData = hs.remoteStaticKeyData
        _handshakeHash = fin.handshakeHash
        sessionState = DConnNoiseSessionState.ESTABLISHED
        handshakeState = null
        lastActivityTimeMillis = clock.currentTimeMillis()
    }
}
