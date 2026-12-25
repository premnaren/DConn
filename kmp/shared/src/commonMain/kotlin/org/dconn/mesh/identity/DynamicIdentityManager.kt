package org.dconn.mesh.identity

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.dconn.mesh.DConnSharedInfo
import org.dconn.mesh.platform.Clock
import org.dconn.mesh.platform.PlatformLock
import org.dconn.mesh.platform.SecretStoreReadResult
import org.dconn.mesh.platform.SecretStoreSaveResult
import org.dconn.mesh.platform.SecureKeyStore
import org.dconn.mesh.security.CryptoProvider
import org.dconn.mesh.security.platformCryptoProvider

sealed class DynamicIdentityException(message: String) : Exception(message) {
    class SecretStoreUnavailable : DynamicIdentityException("Protected key store is unavailable")
    class SecretStoreWriteFailed : DynamicIdentityException("Failed to write protected key store")
    class CorruptedPersistedSecret : DynamicIdentityException("Corrupted persisted identity secret or metadata")
    class IdentityWiped : DynamicIdentityException("Device identity has been wiped")
    class InvalidBindingContextLength : DynamicIdentityException("Invalid bindingContext or verification prefix")
    class DerivationFailed(cause: IdentityDerivationException) : DynamicIdentityException(cause.message ?: "Derivation failed")
}

data class LongTermPublicIdentity(
    val noiseStaticPublicKey: ByteArray,
    val signingPublicKey: ByteArray,
    val fingerprint: IdentityFingerprint,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is LongTermPublicIdentity) return false
        return noiseStaticPublicKey.contentEquals(other.noiseStaticPublicKey) &&
            signingPublicKey.contentEquals(other.signingPublicKey) &&
            fingerprint == other.fingerprint
    }

    override fun hashCode(): Int {
        var r = noiseStaticPublicKey.contentHashCode()
        r = 31 * r + signingPublicKey.contentHashCode()
        r = 31 * r + fingerprint.hashCode()
        return r
    }
}

data class DynamicEpochIdentity(
    val epoch: ULong,
    val applicationPseudonym: ApplicationPseudonym,
    val networkPresenceID: NetworkPresenceID,
    val validFromMillis: Long,
    val validUntilMillis: Long,
)

data class IdentityEpochTransitionEvent(
    val previousIdentity: DynamicEpochIdentity,
    val currentIdentity: DynamicEpochIdentity,
    val transitionedAtMillis: Long,
    val didDetectClockRollback: Boolean,
)

@Serializable
data class PersistedIdentityMetadata(
    val lastIssuedEpoch: ULong? = null,
    val secretGeneration: ULong = 1uL,
    val configuration: EpochConfiguration = EpochConfiguration.balanced,
)

class DynamicIdentityManager(
    private val secretStore: SecureKeyStore,
    epochManager: EpochManager? = null,
    defaultConfiguration: EpochConfiguration = EpochConfiguration.balanced,
    private val clock: Clock,
    private val crypto: CryptoProvider = platformCryptoProvider(),
) {
    internal object StorageKeys {
        const val DEVICE_PSEUDONYM_SECRET = "dconn.identity.pseudonymRootSecret.v1"
        const val NOISE_STATIC_PRIVATE_KEY = "dconn.identity.noiseStaticPrivateKey.v1"
        const val SIGNING_PRIVATE_KEY = "dconn.identity.signingPrivateKey.v1"
        const val METADATA = "dconn.identity.metadata.v1"

        val allKeys = listOf(
            DEVICE_PSEUDONYM_SECRET,
            NOISE_STATIC_PRIVATE_KEY,
            SIGNING_PRIVATE_KEY,
            METADATA,
        )
    }

    private data class RetiringPresence(
        val presenceID: NetworkPresenceID,
        val validUntilMillis: Long,
    )

    private val lock = PlatformLock()
    private val json = Json { ignoreUnknownKeys = false }

    val epochManager: EpochManager
    private var deviceSecret: ByteArray
    private var noiseStaticPrivateKey: ByteArray
    private var signingPrivateKey: ByteArray
    private var _longTermPublic: LongTermPublicIdentity
    private var metadata: PersistedIdentityMetadata
    private var persistedLastIssuedEpoch: ULong?
    private var cachedEpochIdentity: DynamicEpochIdentity? = null
    private var retiringPresence: RetiringPresence? = null
    private var _isWiped: Boolean = false
    private val transitionObservers = mutableMapOf<String, (IdentityEpochTransitionEvent) -> Unit>()
    private var nextObserverId = 1L

    init {
        val loadedMetadata: PersistedIdentityMetadata
        val metadataNeedsInitialWrite: Boolean
        when (val readMeta = secretStore.readSecret(StorageKeys.METADATA)) {
            is SecretStoreReadResult.Success -> {
                loadedMetadata = try {
                    json.decodeFromString<PersistedIdentityMetadata>(readMeta.data.decodeToString())
                } catch (_: Exception) {
                    throw DynamicIdentityException.CorruptedPersistedSecret()
                }
                metadataNeedsInitialWrite = false
            }
            SecretStoreReadResult.NotFound -> {
                val initCfg = epochManager?.configuration ?: defaultConfiguration
                loadedMetadata = PersistedIdentityMetadata(
                    lastIssuedEpoch = null,
                    secretGeneration = 1uL,
                    configuration = initCfg,
                )
                metadataNeedsInitialWrite = true
            }
            SecretStoreReadResult.TemporarilyUnavailable,
            SecretStoreReadResult.AccessDenied,
            is SecretStoreReadResult.Error -> throw DynamicIdentityException.SecretStoreUnavailable()
        }

        this.epochManager = epochManager ?: EpochManager(
            configuration = loadedMetadata.configuration,
            initialHighestIssuedEpoch = loadedMetadata.lastIssuedEpoch,
        )
        epochManager?.restoreHighestIssuedEpoch(loadedMetadata.lastIssuedEpoch)

        this.deviceSecret = loadOrProvisionSecret(
            key = StorageKeys.DEVICE_PSEUDONYM_SECRET,
            expectedLength = DConnIdentityConstants.DEVICE_SECRET_BYTE_COUNT,
        ) { crypto.secureRandomBytes(DConnIdentityConstants.DEVICE_SECRET_BYTE_COUNT) }

        this.noiseStaticPrivateKey = loadOrProvisionSecret(
            key = StorageKeys.NOISE_STATIC_PRIVATE_KEY,
            expectedLength = DConnIdentityConstants.PRIVATE_KEY_BYTE_COUNT,
        ) { crypto.generateX25519PrivateKey() }

        this.signingPrivateKey = loadOrProvisionSecret(
            key = StorageKeys.SIGNING_PRIVATE_KEY,
            expectedLength = DConnIdentityConstants.PRIVATE_KEY_BYTE_COUNT,
        ) { crypto.generateEd25519PrivateKey() }

        if (metadataNeedsInitialWrite) {
            val encoded = json.encodeToString(loadedMetadata).encodeToByteArray()
            if (secretStore.saveSecret(encoded, StorageKeys.METADATA) != SecretStoreSaveResult.Success) {
                throw DynamicIdentityException.SecretStoreWriteFailed()
            }
        }

        val noisePub: ByteArray
        val signingPub: ByteArray
        try {
            noisePub = crypto.x25519PublicFromPrivate(noiseStaticPrivateKey)
            signingPub = crypto.ed25519PublicFromPrivate(signingPrivateKey)
        } catch (_: Exception) {
            throw DynamicIdentityException.CorruptedPersistedSecret()
        }

        val fp = IdentityDerivationService.deriveFingerprint(noisePub, crypto)
        this._longTermPublic = LongTermPublicIdentity(noisePub, signingPub, fp)
        this.metadata = loadedMetadata
        this.persistedLastIssuedEpoch = loadedMetadata.lastIssuedEpoch
    }

    val longTermPublicIdentity: LongTermPublicIdentity
        get() = lock.withLock { _longTermPublic }

    val secretGeneration: ULong
        get() = lock.withLock { metadata.secretGeneration }

    val lastIssuedEpoch: ULong?
        get() = lock.withLock { metadata.lastIssuedEpoch }

    val isWiped: Boolean
        get() = lock.withLock { _isWiped }

    fun addEpochTransitionObserver(handler: (IdentityEpochTransitionEvent) -> Unit): String {
        return lock.withLock {
            if (_isWiped) return@withLock ""
            val token = "obs-${nextObserverId++}"
            transitionObservers[token] = handler
            token
        }
    }

    fun removeEpochTransitionObserver(token: String) {
        lock.withLock { transitionObservers.remove(token) }
    }

    fun currentIdentity(atMillis: Long? = null): DynamicEpochIdentity {
        val evalMillis = atMillis ?: clock.currentTimeMillis()
        val evalSec = evalMillis.toDouble() / 1000.0
        val snapshot = epochManager.snapshot(atUnixSeconds = evalSec)
        val config = epochManager.configuration

        val (identity, event, observers) = lock.withLock {
            if (_isWiped) throw DynamicIdentityException.IdentityWiped()

            retiringPresence?.let { ret ->
                if (evalMillis >= ret.validUntilMillis) retiringPresence = null
            }

            val cached = cachedEpochIdentity
            if (cached != null && cached.epoch == snapshot.epoch) {
                syncPersistedEpochIfNeeded(cached.epoch)
                return@withLock Triple(cached, null, emptyList())
            }

            val pseudonym = try {
                IdentityDerivationService.deriveApplicationPseudonym(deviceSecret, snapshot.epoch, crypto = crypto)
            } catch (e: IdentityDerivationException) {
                throw DynamicIdentityException.DerivationFailed(e)
            }
            val presenceID = IdentityDerivationService.deriveNetworkPresenceID(pseudonym, crypto)
            val fresh = DynamicEpochIdentity(
                epoch = snapshot.epoch,
                applicationPseudonym = pseudonym,
                networkPresenceID = presenceID,
                validFromMillis = (snapshot.windowStartSeconds * 1000.0).toLong(),
                validUntilMillis = (snapshot.windowEndSeconds * 1000.0).toLong(),
            )

            var transitionEvent: IdentityEpochTransitionEvent? = null
            val previous = cachedEpochIdentity
            if (previous != null && previous.epoch != fresh.epoch) {
                val grace = config.effectiveGraceWindowSeconds
                if (fresh.epoch == previous.epoch + 1uL && grace > 0.0) {
                    retiringPresence = RetiringPresence(
                        presenceID = previous.networkPresenceID,
                        validUntilMillis = evalMillis + (grace * 1000.0).toLong(),
                    )
                } else {
                    retiringPresence = null
                }
                transitionEvent = IdentityEpochTransitionEvent(
                    previousIdentity = previous,
                    currentIdentity = fresh,
                    transitionedAtMillis = evalMillis,
                    didDetectClockRollback = snapshot.didDetectRollback,
                )
            }

            cachedEpochIdentity = fresh
            val prevIssued = metadata.lastIssuedEpoch
            if (prevIssued == null || fresh.epoch > prevIssued) {
                metadata = metadata.copy(lastIssuedEpoch = fresh.epoch)
            }
            syncPersistedEpochIfNeeded(fresh.epoch)
            val obsList = if (transitionEvent != null) transitionObservers.values.toList() else emptyList()
            Triple(fresh, transitionEvent, obsList)
        }

        if (event != null) {
            for (obs in observers) {
                obs(event)
            }
        }
        return identity
    }

    fun acceptedLocalPresenceIDs(atMillis: Long? = null): List<NetworkPresenceID> {
        val evalMillis = atMillis ?: clock.currentTimeMillis()
        val active = currentIdentity(evalMillis)
        return lock.withLock {
            val retiring = retiringPresence
            if (retiring != null) {
                if (evalMillis < retiring.validUntilMillis && retiring.presenceID != active.networkPresenceID) {
                    return@withLock listOf(active.networkPresenceID, retiring.presenceID)
                }
                retiringPresence = null
            }
            listOf(active.networkPresenceID)
        }
    }

    fun purgeRetiringPresenceID() {
        lock.withLock { retiringPresence = null }
    }

    fun updateRotationConfiguration(newConfiguration: EpochConfiguration) {
        lock.withLock {
            if (_isWiped) throw DynamicIdentityException.IdentityWiped()
            val candidate = metadata.copy(configuration = newConfiguration)
            val encoded = json.encodeToString(candidate).encodeToByteArray()
            if (secretStore.saveSecret(encoded, StorageKeys.METADATA) != SecretStoreSaveResult.Success) {
                throw DynamicIdentityException.SecretStoreWriteFailed()
            }
            metadata = candidate
            cachedEpochIdentity = null
            retiringPresence = null
            epochManager.updateConfiguration(newConfiguration)
        }
    }

    fun signTransitionProof(bindingContext: ByteArray, atMillis: Long? = null): IdentityTransitionProof {
        if (bindingContext.size != DConnIdentityConstants.BINDING_CONTEXT_BYTE_COUNT) {
            throw DynamicIdentityException.InvalidBindingContextLength()
        }
        val active = currentIdentity(atMillis)
        val (signingPrivCopy, ltPub) = lock.withLock {
            if (_isWiped) throw DynamicIdentityException.IdentityWiped()
            signingPrivateKey.copyOf() to _longTermPublic
        }
        try {
            val preimage = IdentityDerivationService.canonicalTransitionBindingMessage(
                epoch = active.epoch,
                wirePresenceID = active.networkPresenceID,
                applicationPseudonym = active.applicationPseudonym,
                noiseStaticPublicKey = ltPub.noiseStaticPublicKey,
                bindingContext = bindingContext,
            )
            val signature = crypto.ed25519Sign(signingPrivCopy, preimage)
            return IdentityTransitionProof(
                epoch = active.epoch,
                wirePresenceID = active.networkPresenceID,
                applicationPseudonym = active.applicationPseudonym,
                noiseStaticPublicKey = ltPub.noiseStaticPublicKey,
                signingPublicKey = ltPub.signingPublicKey,
                bindingContext = bindingContext.copyOf(),
                signature = signature,
            )
        } finally {
            IdentityDerivationService.zeroBytes(signingPrivCopy)
        }
    }

    fun signVerificationChallengeMessage(message: ByteArray): ByteArray {
        val prefix = DConnSharedInfo.CONTEXT_VERIFY_RESPONSE.encodeToByteArray()
        if (message.size <= prefix.size + 16 || !message.copyOfRange(0, prefix.size).contentEquals(prefix)) {
            throw DynamicIdentityException.InvalidBindingContextLength()
        }
        val signingPrivCopy = lock.withLock {
            if (_isWiped) throw DynamicIdentityException.IdentityWiped()
            signingPrivateKey.copyOf()
        }
        try {
            return crypto.ed25519Sign(signingPrivCopy, message)
        } finally {
            IdentityDerivationService.zeroBytes(signingPrivCopy)
        }
    }

    fun performNoiseStaticKeyAgreement(remotePublicKey: ByteArray): ByteArray {
        val remotePub = IdentityDerivationService.validateX25519PublicKey(remotePublicKey)
        val localPrivCopy = lock.withLock {
            if (_isWiped) throw DynamicIdentityException.IdentityWiped()
            noiseStaticPrivateKey.copyOf()
        }
        try {
            val shared = crypto.x25519SharedSecret(localPrivCopy, remotePub)
            if (IdentityDerivationService.constantTimeIsZero(shared)) {
                throw IdentityDerivationException.InvalidPublicKey()
            }
            return shared
        } finally {
            IdentityDerivationService.zeroBytes(localPrivCopy)
        }
    }

    fun derivePairwiseRecognitionKey(peerNoiseStaticPublicKey: ByteArray): ByteArray {
        val localPrivCopy = lock.withLock {
            if (_isWiped) throw DynamicIdentityException.IdentityWiped()
            noiseStaticPrivateKey.copyOf()
        }
        try {
            return IdentityDerivationService.derivePairwiseRecognitionKey(
                localNoiseStaticPrivateKey = localPrivCopy,
                remoteNoiseStaticPublicKey = peerNoiseStaticPublicKey,
                crypto = crypto,
            )
        } finally {
            IdentityDerivationService.zeroBytes(localPrivCopy)
        }
    }

    fun rotateDeviceRootSecret(atMillis: Long? = null) {
        val evalMillis = atMillis ?: clock.currentTimeMillis()
        lock.withLock {
            if (_isWiped) throw DynamicIdentityException.IdentityWiped()
            val freshSecret = crypto.secureRandomBytes(DConnIdentityConstants.DEVICE_SECRET_BYTE_COUNT)
            try {
                val nextMeta = metadata.copy(secretGeneration = metadata.secretGeneration + 1uL)
                val encodedMeta = json.encodeToString(nextMeta).encodeToByteArray()
                if (secretStore.saveSecret(freshSecret, StorageKeys.DEVICE_PSEUDONYM_SECRET) != SecretStoreSaveResult.Success) {
                    throw DynamicIdentityException.SecretStoreWriteFailed()
                }
                if (secretStore.saveSecret(encodedMeta, StorageKeys.METADATA) != SecretStoreSaveResult.Success) {
                    secretStore.saveSecret(deviceSecret, StorageKeys.DEVICE_PSEUDONYM_SECRET)
                    throw DynamicIdentityException.SecretStoreWriteFailed()
                }
                IdentityDerivationService.zeroBytes(deviceSecret)
                deviceSecret = freshSecret.copyOf()
                metadata = nextMeta
                cachedEpochIdentity = null
                retiringPresence = null
            } finally {
                IdentityDerivationService.zeroBytes(freshSecret)
            }
        }
        currentIdentity(evalMillis)
    }

    fun wipeAllIdentityMaterial(): Boolean {
        var allDeleted = true
        for (k in StorageKeys.allKeys) {
            if (!secretStore.deleteSecret(k)) {
                allDeleted = false
            }
        }
        if (!secretStore.deleteAllSecrets()) {
            allDeleted = false
        }
        lock.withLock {
            IdentityDerivationService.zeroBytes(deviceSecret)
            IdentityDerivationService.zeroBytes(noiseStaticPrivateKey)
            IdentityDerivationService.zeroBytes(signingPrivateKey)
            cachedEpochIdentity = null
            retiringPresence = null
            persistedLastIssuedEpoch = null
            metadata = PersistedIdentityMetadata()
            transitionObservers.clear()
            _isWiped = true
        }
        epochManager.restoreHighestIssuedEpoch(null)
        return allDeleted
    }

    private fun syncPersistedEpochIfNeeded(activeEpoch: ULong) {
        val prev = persistedLastIssuedEpoch
        if (prev != null && activeEpoch <= prev) return
        val encoded = json.encodeToString(metadata).encodeToByteArray()
        if (secretStore.saveSecret(encoded, StorageKeys.METADATA) == SecretStoreSaveResult.Success) {
            persistedLastIssuedEpoch = metadata.lastIssuedEpoch
        }
    }

    private fun loadOrProvisionSecret(
        key: String,
        expectedLength: Int,
        generate: () -> ByteArray,
    ): ByteArray {
        return when (val res = secretStore.readSecret(key)) {
            is SecretStoreReadResult.Success -> {
                if (res.data.size != expectedLength) throw DynamicIdentityException.CorruptedPersistedSecret()
                res.data.copyOf()
            }
            SecretStoreReadResult.NotFound -> {
                val generated = generate()
                if (generated.size != expectedLength ||
                    secretStore.saveSecret(generated, key) != SecretStoreSaveResult.Success
                ) {
                    throw DynamicIdentityException.SecretStoreWriteFailed()
                }
                generated
            }
            SecretStoreReadResult.TemporarilyUnavailable,
            SecretStoreReadResult.AccessDenied,
            is SecretStoreReadResult.Error -> throw DynamicIdentityException.SecretStoreUnavailable()
        }
    }
}
