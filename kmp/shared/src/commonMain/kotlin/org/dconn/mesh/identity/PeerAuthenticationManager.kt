package org.dconn.mesh.identity

import org.dconn.mesh.platform.PlatformLock
import org.dconn.mesh.security.CryptoProvider
import org.dconn.mesh.security.platformCryptoProvider

sealed class PeerAuthenticationException(message: String) : Exception(message) {
    class CannotRegisterSelf : PeerAuthenticationException("Cannot register local identity key as a remote peer")
}

enum class PeerTrustTier(val rank: Int) : Comparable<PeerTrustTier> {
    UNAUTHENTICATED(0),
    RECOGNIZED_HINT(1),
    SESSION_AUTHENTICATED(2),
    OUT_OF_BAND_VERIFIED(3),
}

data class TrustedPeerCredential(
    val fingerprint: IdentityFingerprint,
    val noiseStaticPublicKey: ByteArray,
    val signingPublicKey: ByteArray?,
    val pairwiseRecognitionKey: ByteArray,
    val isMutualTrust: Boolean,
    val trustTier: PeerTrustTier,
    val lastHintedWirePresenceID: NetworkPresenceID?,
    val lastAuthenticatedWirePresenceID: NetworkPresenceID?,
    val lastAuthenticatedEpoch: ULong?,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is TrustedPeerCredential) return false
        return fingerprint == other.fingerprint &&
            noiseStaticPublicKey.contentEquals(other.noiseStaticPublicKey) &&
            ((signingPublicKey == null && other.signingPublicKey == null) ||
                (signingPublicKey != null && other.signingPublicKey != null && signingPublicKey.contentEquals(other.signingPublicKey))) &&
            pairwiseRecognitionKey.contentEquals(other.pairwiseRecognitionKey) &&
            isMutualTrust == other.isMutualTrust &&
            trustTier == other.trustTier &&
            lastHintedWirePresenceID == other.lastHintedWirePresenceID &&
            lastAuthenticatedWirePresenceID == other.lastAuthenticatedWirePresenceID &&
            lastAuthenticatedEpoch == other.lastAuthenticatedEpoch
    }

    override fun hashCode(): Int {
        var r = fingerprint.hashCode()
        r = 31 * r + isMutualTrust.hashCode()
        r = 31 * r + trustTier.hashCode()
        return r
    }
}

data class RecognitionHintMatch(
    val fingerprint: IdentityFingerprint,
    val wirePresenceID: NetworkPresenceID,
    val resultingTrustTier: PeerTrustTier,
)

class PeerAuthenticationManager(
    epochConfiguration: EpochConfiguration = EpochConfiguration.balanced,
    private val crypto: CryptoProvider = platformCryptoProvider(),
) {
    private val lock = PlatformLock()
    private val credentialsByFingerprint = mutableMapOf<IdentityFingerprint, TrustedPeerCredential>()
    private var epochConfiguration: EpochConfiguration = epochConfiguration

    fun updateEpochConfiguration(configuration: EpochConfiguration) {
        lock.withLock { this.epochConfiguration = configuration }
    }

    fun registerTrustedPeer(
        peerNoiseStaticPublicKey: ByteArray,
        peerSigningPublicKey: ByteArray?,
        identityManager: DynamicIdentityManager,
        isMutualTrust: Boolean,
        trustTier: PeerTrustTier = PeerTrustTier.SESSION_AUTHENTICATED,
    ): TrustedPeerCredential {
        val localPub = identityManager.longTermPublicIdentity.noiseStaticPublicKey
        val recKey = identityManager.derivePairwiseRecognitionKey(peerNoiseStaticPublicKey)
        return storeTrustedPeer(
            peerNoiseStaticPublicKey = peerNoiseStaticPublicKey,
            peerSigningPublicKey = peerSigningPublicKey,
            localNoiseStaticPublicKey = localPub,
            recognitionKey = recKey,
            isMutualTrust = isMutualTrust,
            trustTier = trustTier,
        )
    }

    fun registerTrustedPeer(
        peerNoiseStaticPublicKey: ByteArray,
        peerSigningPublicKey: ByteArray?,
        localNoiseStaticPrivateKey: ByteArray,
        isMutualTrust: Boolean,
        trustTier: PeerTrustTier = PeerTrustTier.SESSION_AUTHENTICATED,
    ): TrustedPeerCredential {
        if (localNoiseStaticPrivateKey.size != DConnIdentityConstants.PRIVATE_KEY_BYTE_COUNT) {
            throw IdentityDerivationException.InvalidPrivateKey()
        }
        val localPub = try {
            crypto.x25519PublicFromPrivate(localNoiseStaticPrivateKey)
        } catch (_: Exception) {
            throw IdentityDerivationException.InvalidPrivateKey()
        }
        val recKey = IdentityDerivationService.derivePairwiseRecognitionKey(
            localNoiseStaticPrivateKey = localNoiseStaticPrivateKey,
            remoteNoiseStaticPublicKey = peerNoiseStaticPublicKey,
            crypto = crypto,
        )
        return storeTrustedPeer(
            peerNoiseStaticPublicKey = peerNoiseStaticPublicKey,
            peerSigningPublicKey = peerSigningPublicKey,
            localNoiseStaticPublicKey = localPub,
            recognitionKey = recKey,
            isMutualTrust = isMutualTrust,
            trustTier = trustTier,
        )
    }

    private fun storeTrustedPeer(
        peerNoiseStaticPublicKey: ByteArray,
        peerSigningPublicKey: ByteArray?,
        localNoiseStaticPublicKey: ByteArray,
        recognitionKey: ByteArray,
        isMutualTrust: Boolean,
        trustTier: PeerTrustTier,
    ): TrustedPeerCredential {
        val fingerprint = IdentityDerivationService.deriveFingerprint(peerNoiseStaticPublicKey, crypto)
        if (IdentityDerivationService.constantTimeEquals(localNoiseStaticPublicKey, peerNoiseStaticPublicKey)) {
            throw PeerAuthenticationException.CannotRegisterSelf()
        }
        if (peerSigningPublicKey != null) {
            IdentityDerivationService.validateEd25519PublicKey(peerSigningPublicKey, crypto)
        }
        return lock.withLock {
            val existing = credentialsByFingerprint[fingerprint]
            val resolvedTier = if (existing != null && existing.trustTier > trustTier) existing.trustTier else trustTier
            val cred = TrustedPeerCredential(
                fingerprint = fingerprint,
                noiseStaticPublicKey = peerNoiseStaticPublicKey.copyOf(),
                signingPublicKey = peerSigningPublicKey?.copyOf() ?: existing?.signingPublicKey,
                pairwiseRecognitionKey = recognitionKey,
                isMutualTrust = isMutualTrust,
                trustTier = resolvedTier,
                lastHintedWirePresenceID = existing?.lastHintedWirePresenceID,
                lastAuthenticatedWirePresenceID = existing?.lastAuthenticatedWirePresenceID,
                lastAuthenticatedEpoch = existing?.lastAuthenticatedEpoch,
            )
            credentialsByFingerprint[fingerprint] = cred
            cred
        }
    }

    fun credential(fingerprint: IdentityFingerprint): TrustedPeerCredential? =
        lock.withLock { credentialsByFingerprint[fingerprint] }

    fun allPeers(): List<TrustedPeerCredential> =
        lock.withLock { credentialsByFingerprint.values.sortedBy { it.fingerprint.hexString } }

    fun removePeer(fingerprint: IdentityFingerprint) {
        lock.withLock {
            credentialsByFingerprint.remove(fingerprint)?.let {
                IdentityDerivationService.zeroBytes(it.pairwiseRecognitionKey)
            }
        }
    }

    fun mutualPeersForAnnouncement(
        cycleIndex: ULong,
        epoch: ULong = 0uL,
        maxSlots: Int = DConnIdentityConstants.TAG_SLOT_COUNT,
    ): List<TrustedPeerCredential> {
        if (maxSlots <= 0) return emptyList()
        val mutual = lock.withLock { credentialsByFingerprint.values.filter { it.isMutualTrust } }
        if (mutual.isEmpty()) return emptyList()

        val epochBytes = EpochManager.encodeEpochBigEndian(epoch)
        val ordered = mutual.sortedWith { lhs, rhs ->
            val lHex = crypto.sha256(epochBytes + lhs.fingerprint.rawData).dconnHexString()
            val rHex = crypto.sha256(epochBytes + rhs.fingerprint.rawData).dconnHexString()
            lHex.compareTo(rHex)
        }
        if (ordered.size <= maxSlots) return ordered

        val countU64 = ordered.size.toULong()
        val strideU64 = maxSlots.toULong() % countU64
        val offset = (((cycleIndex % countU64) * strideU64) % countU64).toInt()
        val selected = ArrayList<TrustedPeerCredential>(maxSlots)
        for (i in 0 until maxSlots) {
            selected.add(ordered[(offset + i) % ordered.size])
        }
        return selected
    }

    fun buildRestrictedTagBlock(
        epoch: ULong,
        localNoiseStaticPublicKey: ByteArray,
        localWirePresenceID: NetworkPresenceID,
        cycleIndex: ULong = 0uL,
        randomBytes: (Int) -> ByteArray = { IdentityDerivationService.secureRandomBytes(it, crypto) },
    ): ByteArray {
        IdentityDerivationService.validateX25519PublicKey(localNoiseStaticPublicKey)
        val selected = mutualPeersForAnnouncement(cycleIndex = cycleIndex, epoch = epoch)
        val tags = selected.map { peer ->
            IdentityDerivationService.deriveRecognitionTag(
                recognitionKey = peer.pairwiseRecognitionKey,
                epoch = epoch,
                senderNoiseStaticPublicKey = localNoiseStaticPublicKey,
                recipientNoiseStaticPublicKey = peer.noiseStaticPublicKey,
                wirePresenceID = localWirePresenceID,
                crypto = crypto,
            )
        }
        return IdentityDerivationService.buildTagBlock(tags, randomBytes)
    }

    fun matchRestrictedTagBlock(
        tagBlock: ByteArray,
        announcedWirePresenceID: NetworkPresenceID,
        localNoiseStaticPublicKey: ByteArray,
        atMillis: Long,
    ): RecognitionHintMatch? {
        if (tagBlock.size != DConnIdentityConstants.TAG_BLOCK_BYTE_COUNT) return null
        try {
            IdentityDerivationService.validateX25519PublicKey(localNoiseStaticPublicKey)
        } catch (_: Exception) {
            return null
        }

        val (candidates, cfg) = lock.withLock {
            val mutual = credentialsByFingerprint.values
                .filter { it.isMutualTrust }
                .sortedBy { it.fingerprint.hexString }
            mutual to epochConfiguration
        }
        if (candidates.isEmpty()) return null

        val candidateEpochs = EpochManager.candidateEpochs(atMillis.toDouble() / 1000.0, cfg)
        var matchedFp: IdentityFingerprint? = null
        for (peer in candidates) {
            val hit = IdentityDerivationService.blockMatches(
                block = tagBlock,
                recognitionKey = peer.pairwiseRecognitionKey,
                senderNoiseStaticPublicKey = peer.noiseStaticPublicKey,
                recipientNoiseStaticPublicKey = localNoiseStaticPublicKey,
                wirePresenceID = announcedWirePresenceID,
                candidateEpochs = candidateEpochs,
                crypto = crypto,
            )
            if (hit && matchedFp == null) {
                matchedFp = peer.fingerprint
            }
        }
        val fp = matchedFp ?: return null
        lock.withLock {
            credentialsByFingerprint[fp]?.let { existing ->
                val tier = if (existing.trustTier > PeerTrustTier.RECOGNIZED_HINT) {
                    existing.trustTier
                } else PeerTrustTier.RECOGNIZED_HINT
                credentialsByFingerprint[fp] = existing.copy(
                    trustTier = tier,
                    lastHintedWirePresenceID = announcedWirePresenceID,
                )
            }
        }
        return RecognitionHintMatch(fp, announcedWirePresenceID, PeerTrustTier.RECOGNIZED_HINT)
    }

    fun markSessionAuthenticated(
        fingerprint: IdentityFingerprint,
        epoch: ULong,
        wirePresenceID: NetworkPresenceID,
    ) {
        lock.withLock {
            val existing = credentialsByFingerprint[fingerprint] ?: return@withLock
            val tier = if (existing.trustTier > PeerTrustTier.SESSION_AUTHENTICATED) {
                existing.trustTier
            } else PeerTrustTier.SESSION_AUTHENTICATED
            val maxEp = existing.lastAuthenticatedEpoch?.let { if (it > epoch) it else epoch } ?: epoch
            credentialsByFingerprint[fingerprint] = existing.copy(
                trustTier = tier,
                lastAuthenticatedWirePresenceID = wirePresenceID,
                lastAuthenticatedEpoch = maxEp,
            )
        }
    }

    fun markOutOfBandVerified(fingerprint: IdentityFingerprint) {
        lock.withLock {
            val existing = credentialsByFingerprint[fingerprint] ?: return@withLock
            if (existing.trustTier < PeerTrustTier.SESSION_AUTHENTICATED) return@withLock
            credentialsByFingerprint[fingerprint] = existing.copy(trustTier = PeerTrustTier.OUT_OF_BAND_VERIFIED)
        }
    }

    fun purgeAll() {
        lock.withLock {
            for (cred in credentialsByFingerprint.values) {
                IdentityDerivationService.zeroBytes(cred.pairwiseRecognitionKey)
            }
            credentialsByFingerprint.clear()
        }
    }
}
