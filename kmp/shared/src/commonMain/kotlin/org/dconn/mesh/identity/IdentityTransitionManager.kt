package org.dconn.mesh.identity

import org.dconn.mesh.platform.Clock
import org.dconn.mesh.platform.PlatformLock
import org.dconn.mesh.security.CryptoProvider
import org.dconn.mesh.security.platformCryptoProvider

data class IdentityTransitionProof(
    val epoch: ULong,
    val wirePresenceID: NetworkPresenceID,
    val applicationPseudonym: ApplicationPseudonym,
    val noiseStaticPublicKey: ByteArray,
    val signingPublicKey: ByteArray,
    val bindingContext: ByteArray,
    val signature: ByteArray,
) {
    fun encode(): ByteArray? {
        if (noiseStaticPublicKey.size != DConnIdentityConstants.PUBLIC_KEY_BYTE_COUNT ||
            signingPublicKey.size != DConnIdentityConstants.PUBLIC_KEY_BYTE_COUNT ||
            bindingContext.size != DConnIdentityConstants.BINDING_CONTEXT_BYTE_COUNT ||
            signature.size != DConnIdentityConstants.SIGNATURE_BYTE_COUNT
        ) {
            return null
        }
        val out = ByteArray(193)
        out[0] = WIRE_VERSION
        EpochManager.encodeEpochBigEndian(epoch).copyInto(out, destinationOffset = 1)
        wirePresenceID.rawData.copyInto(out, destinationOffset = 9)
        applicationPseudonym.rawData.copyInto(out, destinationOffset = 17)
        noiseStaticPublicKey.copyInto(out, destinationOffset = 33)
        signingPublicKey.copyInto(out, destinationOffset = 65)
        bindingContext.copyInto(out, destinationOffset = 97)
        signature.copyInto(out, destinationOffset = 129)
        return out
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is IdentityTransitionProof) return false
        return epoch == other.epoch &&
            wirePresenceID == other.wirePresenceID &&
            applicationPseudonym == other.applicationPseudonym &&
            noiseStaticPublicKey.contentEquals(other.noiseStaticPublicKey) &&
            signingPublicKey.contentEquals(other.signingPublicKey) &&
            bindingContext.contentEquals(other.bindingContext) &&
            signature.contentEquals(other.signature)
    }

    override fun hashCode(): Int {
        var r = epoch.hashCode()
        r = 31 * r + wirePresenceID.hashCode()
        r = 31 * r + applicationPseudonym.hashCode()
        r = 31 * r + noiseStaticPublicKey.contentHashCode()
        r = 31 * r + signingPublicKey.contentHashCode()
        r = 31 * r + bindingContext.contentHashCode()
        r = 31 * r + signature.contentHashCode()
        return r
    }

    companion object {
        const val WIRE_VERSION: Byte = 1

        fun decode(data: ByteArray): IdentityTransitionProof? {
            if (data.size != 193 || data[0] != WIRE_VERSION) return null
            val epoch = EpochManager.decodeEpochBigEndian(data.copyOfRange(1, 9)) ?: return null
            val wireID = NetworkPresenceID.fromBytes(data.copyOfRange(9, 17)) ?: return null
            val appID = ApplicationPseudonym.fromBytes(data.copyOfRange(17, 33)) ?: return null
            return IdentityTransitionProof(
                epoch = epoch,
                wirePresenceID = wireID,
                applicationPseudonym = appID,
                noiseStaticPublicKey = data.copyOfRange(33, 65),
                signingPublicKey = data.copyOfRange(65, 97),
                bindingContext = data.copyOfRange(97, 129),
                signature = data.copyOfRange(129, 193),
            )
        }
    }
}

sealed class IdentityTransitionException(message: String) : Exception(message) {
    class MalformedProof : IdentityTransitionException("Malformed IdentityTransitionProof")
    class StaticKeyMismatch : IdentityTransitionException("Static public key does not match Noise session key")
    class BindingContextMismatch : IdentityTransitionException("Binding context does not match session")
    class PresenceIDDerivationMismatch : IdentityTransitionException("wireID does not derive from ID(i, e)")
    class PresenceIDCollision : IdentityTransitionException("Active wireID collides with another peer")
    class EpochOutOfWindow(val received: ULong, val minAccepted: ULong, val maxAccepted: ULong) :
        IdentityTransitionException("Epoch $received outside [$minAccepted..$maxAccepted]")
    class InvalidSignature : IdentityTransitionException("Invalid Ed25519 transition signature")
    class SigningKeyMismatch : IdentityTransitionException("Ed25519 signing key conflicts with pinned key")
    class ReplayedOrStaleEpoch(val received: ULong, val lastAccepted: ULong) :
        IdentityTransitionException("Stale epoch $received < $lastAccepted")
    class ConflictingSameEpochIdentity : IdentityTransitionException("Conflicting pseudonym/wireID for same epoch")
    class ReplayedProof : IdentityTransitionException("Replayed transition proof")
}

data class PeerContinuityRecord(
    val fingerprint: IdentityFingerprint,
    val noiseStaticPublicKey: ByteArray,
    val pinnedSigningPublicKey: ByteArray,
    val lastVerifiedEpoch: ULong,
    val activeApplicationPseudonym: ApplicationPseudonym,
    val activeWirePresenceID: NetworkPresenceID,
    val previousWirePresenceID: NetworkPresenceID?,
    val previousGraceValidUntilMillis: Long?,
    val transitionCount: ULong,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PeerContinuityRecord) return false
        return fingerprint == other.fingerprint &&
            noiseStaticPublicKey.contentEquals(other.noiseStaticPublicKey) &&
            pinnedSigningPublicKey.contentEquals(other.pinnedSigningPublicKey) &&
            lastVerifiedEpoch == other.lastVerifiedEpoch &&
            activeApplicationPseudonym == other.activeApplicationPseudonym &&
            activeWirePresenceID == other.activeWirePresenceID &&
            previousWirePresenceID == other.previousWirePresenceID &&
            previousGraceValidUntilMillis == other.previousGraceValidUntilMillis &&
            transitionCount == other.transitionCount
    }

    override fun hashCode(): Int {
        var r = fingerprint.hashCode()
        r = 31 * r + activeWirePresenceID.hashCode()
        r = 31 * r + lastVerifiedEpoch.hashCode()
        return r
    }
}

data class IdentityTransitionResult(
    val record: PeerContinuityRecord,
    val previousWirePresenceID: NetworkPresenceID?,
    val isEpochRotation: Boolean,
    val isFirstAuthenticatedBinding: Boolean,
)

class IdentityTransitionManager(
    configuration: EpochConfiguration = EpochConfiguration.balanced,
    private val crypto: CryptoProvider = platformCryptoProvider(),
) {
    private data class RetiringAlias(
        val fingerprint: IdentityFingerprint,
        val validUntilMillis: Long,
    )

    private val lock = PlatformLock()
    private var configuration: EpochConfiguration = configuration
    private val recordsByFingerprint = mutableMapOf<IdentityFingerprint, PeerContinuityRecord>()
    private val pinnedSigningKeysByFingerprint = mutableMapOf<IdentityFingerprint, ByteArray>()
    private val activeFingerprintByPresenceID = mutableMapOf<NetworkPresenceID, IdentityFingerprint>()
    private val retiringAliasesByPresenceID = mutableMapOf<NetworkPresenceID, RetiringAlias>()
    private val seenProofDigestsByFingerprint = mutableMapOf<IdentityFingerprint, MutableSet<String>>()
    private val seenProofOrderByFingerprint = mutableMapOf<IdentityFingerprint, ArrayDeque<String>>()

    fun updateConfiguration(configuration: EpochConfiguration) {
        lock.withLock { this.configuration = configuration }
    }

    fun pinSigningKey(signingPublicKey: ByteArray, fingerprint: IdentityFingerprint) {
        val normalized = try {
            IdentityDerivationService.validateEd25519PublicKey(signingPublicKey, crypto)
        } catch (_: Exception) {
            throw IdentityTransitionException.MalformedProof()
        }
        lock.withLock {
            val existing = pinnedSigningKeysByFingerprint[fingerprint]
            if (existing != null && !IdentityDerivationService.constantTimeEquals(existing, normalized)) {
                throw IdentityTransitionException.SigningKeyMismatch()
            }
            pinnedSigningKeysByFingerprint[fingerprint] = normalized
        }
    }

    fun removePeer(fingerprint: IdentityFingerprint) {
        lock.withLock {
            val rec = recordsByFingerprint.remove(fingerprint)
            if (rec != null) {
                if (activeFingerprintByPresenceID[rec.activeWirePresenceID] == fingerprint) {
                    activeFingerprintByPresenceID.remove(rec.activeWirePresenceID)
                }
                val prev = rec.previousWirePresenceID
                if (prev != null && retiringAliasesByPresenceID[prev]?.fingerprint == fingerprint) {
                    retiringAliasesByPresenceID.remove(prev)
                }
            }
            val keysToRemove = retiringAliasesByPresenceID.filterValues { it.fingerprint == fingerprint }.keys
            for (k in keysToRemove) retiringAliasesByPresenceID.remove(k)
            pinnedSigningKeysByFingerprint.remove(fingerprint)
            seenProofDigestsByFingerprint.remove(fingerprint)
            seenProofOrderByFingerprint.remove(fingerprint)
        }
    }

    fun verifyAndApplyTransitionProof(
        proof: IdentityTransitionProof,
        expectedSessionNoisePublicKey: ByteArray,
        expectedBindingContext: ByteArray,
        atMillis: Long,
    ): IdentityTransitionResult {
        if (proof.noiseStaticPublicKey.size != DConnIdentityConstants.PUBLIC_KEY_BYTE_COUNT ||
            proof.signingPublicKey.size != DConnIdentityConstants.PUBLIC_KEY_BYTE_COUNT ||
            proof.bindingContext.size != DConnIdentityConstants.BINDING_CONTEXT_BYTE_COUNT ||
            proof.signature.size != DConnIdentityConstants.SIGNATURE_BYTE_COUNT
        ) {
            throw IdentityTransitionException.MalformedProof()
        }

        // 1. Static key match
        if (!IdentityDerivationService.constantTimeEquals(proof.noiseStaticPublicKey, expectedSessionNoisePublicKey)) {
            throw IdentityTransitionException.StaticKeyMismatch()
        }
        // 2. Session binding context match
        if (!IdentityDerivationService.constantTimeEquals(proof.bindingContext, expectedBindingContext)) {
            throw IdentityTransitionException.BindingContextMismatch()
        }
        // 3. Structural wireID derivation
        val expectedWire = IdentityDerivationService.deriveNetworkPresenceID(proof.applicationPseudonym, crypto)
        if (expectedWire != proof.wirePresenceID) {
            throw IdentityTransitionException.PresenceIDDerivationMismatch()
        }

        // 4. Key validation & fingerprint
        val fingerprint = try {
            val fp = IdentityDerivationService.deriveFingerprint(proof.noiseStaticPublicKey, crypto)
            IdentityDerivationService.validateEd25519PublicKey(proof.signingPublicKey, crypto)
            fp
        } catch (_: Exception) {
            throw IdentityTransitionException.MalformedProof()
        }

        // 5. Canonical 124B preimage & Ed25519 signature check
        val preimage = try {
            IdentityDerivationService.canonicalTransitionBindingMessage(
                epoch = proof.epoch,
                wirePresenceID = proof.wirePresenceID,
                applicationPseudonym = proof.applicationPseudonym,
                noiseStaticPublicKey = proof.noiseStaticPublicKey,
                bindingContext = proof.bindingContext,
            )
        } catch (_: Exception) {
            throw IdentityTransitionException.MalformedProof()
        }
        if (!crypto.ed25519Verify(proof.signingPublicKey, proof.signature, preimage)) {
            throw IdentityTransitionException.InvalidSignature()
        }

        val proofDigestHex = crypto.sha256(preimage + proof.signature).dconnHexString()
        val evalSec = atMillis.toDouble() / 1000.0

        return lock.withLock {
            val (minAcc, maxAcc) = EpochManager.candidateEpochRange(evalSec, configuration)
            if (proof.epoch < minAcc || proof.epoch > maxAcc) {
                throw IdentityTransitionException.EpochOutOfWindow(proof.epoch, minAcc, maxAcc)
            }

            val pinned = pinnedSigningKeysByFingerprint[fingerprint]
            if (pinned != null && !IdentityDerivationService.constantTimeEquals(pinned, proof.signingPublicKey)) {
                throw IdentityTransitionException.SigningKeyMismatch()
            }

            val seen = seenProofDigestsByFingerprint[fingerprint]
            if (seen != null && seen.contains(proofDigestHex)) {
                throw IdentityTransitionException.ReplayedProof()
            }

            val existing = recordsByFingerprint[fingerprint]
            if (existing != null) {
                if (proof.epoch < existing.lastVerifiedEpoch) {
                    throw IdentityTransitionException.ReplayedOrStaleEpoch(proof.epoch, existing.lastVerifiedEpoch)
                }
                if (proof.epoch == existing.lastVerifiedEpoch &&
                    (proof.wirePresenceID != existing.activeWirePresenceID ||
                        proof.applicationPseudonym != existing.activeApplicationPseudonym)
                ) {
                    throw IdentityTransitionException.ConflictingSameEpochIdentity()
                }
            }

            val currentOwner = activeFingerprintByPresenceID[proof.wirePresenceID]
            if (currentOwner != null && currentOwner != fingerprint) {
                throw IdentityTransitionException.PresenceIDCollision()
            }

            pinnedSigningKeysByFingerprint[fingerprint] = proof.signingPublicKey.copyOf()
            recordSeenDigest(proofDigestHex, fingerprint)

            val prevWireID = existing?.activeWirePresenceID
            val isRotation = prevWireID != null && prevWireID != proof.wirePresenceID
            val isAdjacent = existing != null && proof.epoch == existing.lastVerifiedEpoch + 1uL
            val graceSec = configuration.effectiveGraceWindowSeconds
            val graceEndMillis: Long? = if (isRotation && isAdjacent && graceSec > 0.0) {
                atMillis + (graceSec * 1000.0).toLong()
            } else null

            if (isRotation && prevWireID != null) {
                val priorRetiring = existing?.previousWirePresenceID
                if (priorRetiring != null && retiringAliasesByPresenceID[priorRetiring]?.fingerprint == fingerprint) {
                    retiringAliasesByPresenceID.remove(priorRetiring)
                }
                activeFingerprintByPresenceID.remove(prevWireID)
                if (graceEndMillis != null) {
                    retiringAliasesByPresenceID[prevWireID] = RetiringAlias(fingerprint, graceEndMillis)
                }
            }

            if (retiringAliasesByPresenceID[proof.wirePresenceID]?.fingerprint == fingerprint) {
                retiringAliasesByPresenceID.remove(proof.wirePresenceID)
            }
            activeFingerprintByPresenceID[proof.wirePresenceID] = fingerprint

            val updated = PeerContinuityRecord(
                fingerprint = fingerprint,
                noiseStaticPublicKey = proof.noiseStaticPublicKey.copyOf(),
                pinnedSigningPublicKey = proof.signingPublicKey.copyOf(),
                lastVerifiedEpoch = proof.epoch,
                activeApplicationPseudonym = proof.applicationPseudonym,
                activeWirePresenceID = proof.wirePresenceID,
                previousWirePresenceID = if (isRotation) (if (graceEndMillis != null) prevWireID else null) else existing?.previousWirePresenceID,
                previousGraceValidUntilMillis = if (isRotation) graceEndMillis else existing?.previousGraceValidUntilMillis,
                transitionCount = (existing?.transitionCount ?: 0uL) + (if (isRotation) 1uL else 0uL),
            )
            recordsByFingerprint[fingerprint] = updated

            IdentityTransitionResult(
                record = updated,
                previousWirePresenceID = prevWireID,
                isEpochRotation = isRotation,
                isFirstAuthenticatedBinding = existing == null,
            )
        }
    }

    fun resolveFingerprint(presenceID: NetworkPresenceID, atMillis: Long): IdentityFingerprint? = lock.withLock {
        activeFingerprintByPresenceID[presenceID]?.let { return@withLock it }
        val retiring = retiringAliasesByPresenceID[presenceID]
        if (retiring != null) {
            if (atMillis < retiring.validUntilMillis) return@withLock retiring.fingerprint
            retiringAliasesByPresenceID.remove(presenceID)
        }
        null
    }

    fun continuityRecord(fingerprint: IdentityFingerprint): PeerContinuityRecord? =
        lock.withLock { recordsByFingerprint[fingerprint] }

    fun purgeExpiredAliases(atMillis: Long) {
        lock.withLock {
            val expired = retiringAliasesByPresenceID.filterValues { atMillis >= it.validUntilMillis }.keys
            for (k in expired) retiringAliasesByPresenceID.remove(k)
        }
    }

    fun purgeAll() {
        lock.withLock {
            recordsByFingerprint.clear()
            pinnedSigningKeysByFingerprint.clear()
            activeFingerprintByPresenceID.clear()
            retiringAliasesByPresenceID.clear()
            seenProofDigestsByFingerprint.clear()
            seenProofOrderByFingerprint.clear()
        }
    }

    private fun recordSeenDigest(digestHex: String, fingerprint: IdentityFingerprint) {
        val set = seenProofDigestsByFingerprint.getOrPut(fingerprint) { mutableSetOf() }
        val order = seenProofOrderByFingerprint.getOrPut(fingerprint) { ArrayDeque() }
        if (set.add(digestHex)) {
            order.addLast(digestHex)
            if (order.size > MAX_SEEN_PROOFS_PER_PEER) {
                val evicted = order.removeFirst()
                set.remove(evicted)
            }
        }
    }

    companion object {
        private const val MAX_SEEN_PROOFS_PER_PEER = 32
    }
}
