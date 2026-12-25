package org.dconn.mesh.messaging

import org.dconn.mesh.identity.DynamicEpochIdentity
import org.dconn.mesh.identity.DynamicIdentityManager
import org.dconn.mesh.identity.EpochConfiguration
import org.dconn.mesh.identity.EpochManager
import org.dconn.mesh.identity.IdentityDerivationService
import org.dconn.mesh.identity.IdentityFingerprint
import org.dconn.mesh.identity.IdentityTransitionException
import org.dconn.mesh.identity.IdentityTransitionManager
import org.dconn.mesh.identity.IdentityTransitionResult
import org.dconn.mesh.identity.LongTermPublicIdentity
import org.dconn.mesh.identity.NetworkPresenceID
import org.dconn.mesh.identity.PeerAuthenticationManager
import org.dconn.mesh.identity.PeerTrustTier
import org.dconn.mesh.identity.dconnHexString
import org.dconn.mesh.networking.DConnBigEndian
import org.dconn.mesh.networking.DConnFragmentAssembler
import org.dconn.mesh.networking.DConnFragmentCodec
import org.dconn.mesh.networking.DConnFragmentIngestionResult
import org.dconn.mesh.networking.DConnMessageType
import org.dconn.mesh.networking.DConnPacket
import org.dconn.mesh.networking.DConnPacketCodec
import org.dconn.mesh.networking.DConnProtocolVersion
import org.dconn.mesh.networking.DConnRelayDecision
import org.dconn.mesh.networking.DConnRelayPolicy
import org.dconn.mesh.platform.Clock
import org.dconn.mesh.platform.PlatformLock
import org.dconn.mesh.platform.SecureKeyStore
import org.dconn.mesh.privacy.MetadataPrivacyManager
import org.dconn.mesh.privacy.PrivacyPolicySnapshot
import org.dconn.mesh.privacy.RestrictedAnnouncementEvaluation
import org.dconn.mesh.privacy.RestrictedAnnouncementPolicy
import org.dconn.mesh.security.CryptoProvider
import org.dconn.mesh.security.DConnNoiseException
import org.dconn.mesh.security.DConnNoisePayload
import org.dconn.mesh.security.DConnNoisePayloadType
import org.dconn.mesh.security.DConnNoiseRole
import org.dconn.mesh.security.DConnNoiseSession
import org.dconn.mesh.security.DConnVerifyChallengePayload
import org.dconn.mesh.security.DConnVerifyResponsePayload
import org.dconn.mesh.security.DynamicIdentityNoiseKeyProvider
import org.dconn.mesh.security.platformCryptoProvider

sealed class DConnMeshNodeException(message: String) : Exception(message) {
    class EncodingFailed : DConnMeshNodeException("Failed to encode DConn mesh frame")
    class PeerSessionNotEstablished : DConnMeshNodeException("Noise session is not established for recipient")
    class UnknownPeerWirePresenceID : DConnMeshNodeException("Unknown peer wirePresenceID")
    class PeerNotAuthenticated : DConnMeshNodeException("Peer has not completed authenticated identity proof")
    class InvalidPublicMessagePayload : DConnMeshNodeException("Invalid public message UTF-8 payload")
    class HandshakeProtocolError(val noiseError: DConnNoiseException) :
        DConnMeshNodeException("Noise handshake error: ${noiseError.message}")
    class TransitionError(val transitionError: IdentityTransitionException) :
        DConnMeshNodeException("Identity transition error: ${transitionError.message}")
}

data class DConnPeerSessionSummary(
    val fingerprint: IdentityFingerprint,
    val activeWireID: NetworkPresenceID,
    val lastVerifiedEpoch: ULong,
    val trustTier: PeerTrustTier,
    val isSessionEstablished: Boolean,
    val handshakeHashHex: String?,
)

sealed interface DConnMeshIngressResult {
    data object DroppedDuplicateOrSelfOrInvalid : DConnMeshIngressResult
    data class AnnouncementProcessed(val evaluation: RestrictedAnnouncementEvaluation) : DConnMeshIngressResult
    data class FragmentBuffered(val index: Int, val total: Int, val relayFrames: List<ByteArray>) : DConnMeshIngressResult
    data class PublicMessageReceived(val message: DConnPublicMessage, val relayFrames: List<ByteArray>) : DConnMeshIngressResult
    data class NoiseHandshakeProgressed(
        val outboundFrames: List<ByteArray>,
        val establishedPeer: IdentityFingerprint?,
    ) : DConnMeshIngressResult
    data class TransitionProofAccepted(
        val result: IdentityTransitionResult,
        val outboundFrames: List<ByteArray>,
    ) : DConnMeshIngressResult
    data class PeerOutOfBandVerified(val fingerprint: IdentityFingerprint) : DConnMeshIngressResult
    data class PrivateMessageReceived(
        val message: DConnPrivateMessage,
        val outboundReceiptFrames: List<ByteArray>,
    ) : DConnMeshIngressResult
    data class DeliveryReceiptReceived(
        val messageID: String,
        val receiptType: DConnNoisePayloadType,
        val peerFingerprint: IdentityFingerprint,
    ) : DConnMeshIngressResult
    data class VerificationChallengeProcessed(
        val peerFingerprint: IdentityFingerprint,
        val outboundResponseFrames: List<ByteArray>,
    ) : DConnMeshIngressResult
    data class RelayedBlindly(
        val packetType: DConnMessageType,
        val fromSender: NetworkPresenceID,
        val remainingTTL: UByte,
        val forwardedFrames: List<ByteArray>,
    ) : DConnMeshIngressResult
}

data class EpochUpdatesBundle(
    val identity: DynamicEpochIdentity,
    val announceFrame: ByteArray,
    val transitionProofFrames: List<ByteArray>,
)

/**
 * Transport-agnostic core mesh engine wiring DConn's 5-layer identity lifecycle,
 * Noise XX sessions (with 32-byte `handshakeHash` context binding), Ed25519 transition proofs,
 * restricted announcements, metadata padding/TTL privacy, fragmentation/reassembly,
 * duplicate suppression, and multi-hop blind relay policy.
 */
class DConnMeshNode(
    val label: String,
    secretStore: SecureKeyStore,
    epochConfiguration: EpochConfiguration = EpochConfiguration.balanced,
    privacyPolicy: PrivacyPolicySnapshot = PrivacyPolicySnapshot.dconnDefault,
    deduplicatorMaxEntries: Int = 4_096,
    deduplicatorTTLSeconds: Double = 300.0,
    private val clock: Clock,
    private val crypto: CryptoProvider = platformCryptoProvider(),
) {
    val identityManager: DynamicIdentityManager
    val transitionManager: IdentityTransitionManager
    val peerAuthentication: PeerAuthenticationManager
    val announcementPolicy: RestrictedAnnouncementPolicy
    val metadataPrivacy: MetadataPrivacyManager
    val deduplicator: DConnMessageDeduplicator
    val fragmentAssembler: DConnFragmentAssembler

    private val sessionLock = PlatformLock()
    private var nextFragmentStreamID: ULong = 1uL
    private var nextMessageSequence: ULong = 1uL
    private var announceCycleIndex: ULong = 0uL
    private val pendingHandshakesByWireID = mutableMapOf<NetworkPresenceID, DConnNoiseSession>()
    private val establishedSessionsByFingerprint = mutableMapOf<IdentityFingerprint, DConnNoiseSession>()
    private val unverifiedSessionFingerprintByWireID = mutableMapOf<NetworkPresenceID, IdentityFingerprint>()
    private val pendingVerificationChallengesByFingerprint = mutableMapOf<IdentityFingerprint, ByteArray>()
    private val sentProofForSessionEpoch = mutableMapOf<IdentityFingerprint, ULong>()
    private val publicMessages = mutableListOf<DConnPublicMessage>()
    private val privateMessages = mutableListOf<DConnPrivateMessage>()
    private var _blindlyRelayedCount: ULong = 0uL

    init {
        val epochMgr = EpochManager(configuration = epochConfiguration)
        identityManager = DynamicIdentityManager(
            secretStore = secretStore,
            epochManager = epochMgr,
            defaultConfiguration = epochConfiguration,
            clock = clock,
            crypto = crypto,
        )
        transitionManager = IdentityTransitionManager(configuration = epochConfiguration, crypto = crypto)
        peerAuthentication = PeerAuthenticationManager(epochConfiguration = epochConfiguration, crypto = crypto)
        announcementPolicy = RestrictedAnnouncementPolicy(mode = privacyPolicy.announcementMode, crypto = crypto)
        metadataPrivacy = MetadataPrivacyManager(policy = privacyPolicy, crypto = crypto)
        deduplicator = DConnMessageDeduplicator(deduplicatorMaxEntries, deduplicatorTTLSeconds, clock)
        fragmentAssembler = DConnFragmentAssembler(clock = clock)
    }

    fun longTermPublicIdentity(): LongTermPublicIdentity = identityManager.longTermPublicIdentity

    fun activeIdentity(atMillis: Long? = null): DynamicEpochIdentity = identityManager.currentIdentity(atMillis)

    fun knownPeerSummaries(): List<DConnPeerSessionSummary> {
        val establishedInfo = sessionLock.withLock {
            establishedSessionsByFingerprint.mapValues { (_, session) ->
                session.isEstablished to session.handshakeHash?.dconnHexString()
            }
        }
        return peerAuthentication.allPeers().mapNotNull { cred ->
            val record = transitionManager.continuityRecord(cred.fingerprint) ?: return@mapNotNull null
            val info = establishedInfo[cred.fingerprint]
            DConnPeerSessionSummary(
                fingerprint = cred.fingerprint,
                activeWireID = record.activeWirePresenceID,
                lastVerifiedEpoch = record.lastVerifiedEpoch,
                trustTier = cred.trustTier,
                isSessionEstablished = info?.first ?: false,
                handshakeHashHex = info?.second,
            )
        }
    }

    fun recordedPublicMessages(): List<DConnPublicMessage> = sessionLock.withLock { publicMessages.toList() }

    fun recordedPrivateMessages(): List<DConnPrivateMessage> = sessionLock.withLock { privateMessages.toList() }

    val blindlyRelayedPacketCount: ULong
        get() = sessionLock.withLock { _blindlyRelayedCount }

    fun buildRestrictedAnnouncementFrame(atMillis: Long? = null): ByteArray {
        val evalMillis = atMillis ?: clock.currentTimeMillis()
        val active = identityManager.currentIdentity(evalMillis)
        val cycle = sessionLock.withLock {
            val cur = announceCycleIndex
            announceCycleIndex += 1uL
            cur
        }
        val restricted = announcementPolicy.buildRestrictedAnnouncement(
            identity = active,
            localNoiseStaticPublicKey = identityManager.longTermPublicIdentity.noiseStaticPublicKey,
            peerAuthentication = peerAuthentication,
            cycleIndex = cycle,
        )
        val payload = restricted.encode() ?: throw DConnMeshNodeException.EncodingFailed()
        val packet = DConnPacket(
            version = DConnProtocolVersion.DCONN_PRIVACY_V3,
            type = DConnMessageType.ANNOUNCE_V2,
            ttl = 0u,
            timestampMs = evalMillis.coerceAtLeast(0L).toULong(),
            senderID = active.networkPresenceID,
            payload = payload,
        )
        return encodeSingleFrame(packet)
    }

    fun publishPublicMessage(
        content: String,
        atMillis: Long? = null,
    ): Pair<DConnPublicMessage, List<ByteArray>> {
        val evalMillis = atMillis ?: clock.currentTimeMillis()
        val active = identityManager.currentIdentity(evalMillis)
        val timestampMs = evalMillis.coerceAtLeast(0L).toULong()
        val originTTL = metadataPrivacy.selectOriginTTL()

        val message = DConnPublicMessage.create(
            senderPresenceID = active.networkPresenceID,
            content = content,
            timestampMs = timestampMs,
            ttlAtReceipt = originTTL,
            crypto = crypto,
        )
        sessionLock.withLock { publicMessages.add(message) }

        val packet = DConnPacket(
            version = DConnProtocolVersion.DCONN_PRIVACY_V3,
            type = DConnMessageType.MESSAGE,
            ttl = originTTL,
            timestampMs = timestampMs,
            senderID = active.networkPresenceID,
            payload = content.encodeToByteArray(),
        )
        deduplicator.recordIfNew(packetDeduplicationKey(packet, crypto))
        return message to encodeAndMaybeFragment(packet, timestampMs)
    }

    fun initiatePrivateSession(
        toTargetWireID: NetworkPresenceID,
        atMillis: Long? = null,
    ): List<ByteArray> {
        val evalMillis = atMillis ?: clock.currentTimeMillis()
        val active = identityManager.currentIdentity(evalMillis)
        val timestampMs = evalMillis.coerceAtLeast(0L).toULong()

        val session = DConnNoiseSession(
            role = DConnNoiseRole.INITIATOR,
            staticKeyProvider = DynamicIdentityNoiseKeyProvider(identityManager),
            clock = clock,
            crypto = crypto,
        )
        val flight1 = try {
            session.startHandshake()
        } catch (e: DConnNoiseException) {
            throw DConnMeshNodeException.HandshakeProtocolError(e)
        }

        sessionLock.withLock { pendingHandshakesByWireID[toTargetWireID] = session }

        val packet = DConnPacket(
            version = DConnProtocolVersion.DCONN_PRIVACY_V3,
            type = DConnMessageType.NOISE_HANDSHAKE,
            ttl = metadataPrivacy.selectOriginTTL(),
            timestampMs = timestampMs,
            senderID = active.networkPresenceID,
            recipientID = toTargetWireID,
            payload = flight1,
        )
        deduplicator.recordIfNew(packetDeduplicationKey(packet, crypto))
        return encodeAndMaybeFragment(packet, timestampMs)
    }

    fun sendPrivateMessage(
        content: String,
        toRecipientFingerprint: IdentityFingerprint,
        atMillis: Long? = null,
    ): Pair<DConnPrivateMessage, List<ByteArray>> {
        val evalMillis = atMillis ?: clock.currentTimeMillis()
        val active = identityManager.currentIdentity(evalMillis)

        val session = sessionLock.withLock { establishedSessionsByFingerprint[toRecipientFingerprint] }
        if (session == null || !session.isEstablished) {
            throw DConnMeshNodeException.PeerSessionNotEstablished()
        }
        val record = transitionManager.continuityRecord(toRecipientFingerprint)
            ?: throw DConnMeshNodeException.PeerNotAuthenticated()

        val seq = sessionLock.withLock {
            val cur = nextMessageSequence
            nextMessageSequence += 1uL
            cur
        }
        val msgID = "pm-${active.epoch}-$seq-${crypto.secureRandomBytes(4).dconnHexString()}"
        val model = DConnPrivateMessage(
            id = msgID,
            senderFingerprint = identityManager.longTermPublicIdentity.fingerprint,
            recipientFingerprint = toRecipientFingerprint,
            content = content,
            sentAtMillis = evalMillis,
            deliveryState = DConnDeliveryState.Pending,
        )
        val payload = model.toNoisePayload() ?: throw DConnMeshNodeException.EncodingFailed()

        val frames = sendEncryptedPayloadWithProofIfNeeded(
            payload = DConnNoisePayload.PrivateMessage(payload),
            toRecipientFingerprint = toRecipientFingerprint,
            active = active,
            session = session,
            record = record,
            evalMillis = evalMillis,
        )
        sessionLock.withLock { privateMessages.add(model) }
        return model to frames
    }

    fun sendReadReceipt(
        forMessageID: String,
        toRecipientFingerprint: IdentityFingerprint,
        atMillis: Long? = null,
    ): List<ByteArray> {
        val evalMillis = atMillis ?: clock.currentTimeMillis()
        val active = identityManager.currentIdentity(evalMillis)
        val session = sessionLock.withLock { establishedSessionsByFingerprint[toRecipientFingerprint] }
        if (session == null || !session.isEstablished) {
            throw DConnMeshNodeException.PeerSessionNotEstablished()
        }
        val record = transitionManager.continuityRecord(toRecipientFingerprint)
            ?: throw DConnMeshNodeException.PeerNotAuthenticated()

        val frames = sendEncryptedPayloadWithProofIfNeeded(
            payload = DConnNoisePayload.ReadReceipt(forMessageID),
            toRecipientFingerprint = toRecipientFingerprint,
            active = active,
            session = session,
            record = record,
            evalMillis = evalMillis,
        )
        updatePrivateMessageState(forMessageID, DConnDeliveryState.Read(evalMillis))
        return frames
    }

    fun initiateOutOfBandVerification(
        withRecipientFingerprint: IdentityFingerprint,
        atMillis: Long? = null,
    ): List<ByteArray> {
        val evalMillis = atMillis ?: clock.currentTimeMillis()
        val active = identityManager.currentIdentity(evalMillis)
        val session = sessionLock.withLock { establishedSessionsByFingerprint[withRecipientFingerprint] }
        if (session == null || !session.isEstablished) {
            throw DConnMeshNodeException.PeerSessionNotEstablished()
        }
        val record = transitionManager.continuityRecord(withRecipientFingerprint)
            ?: throw DConnMeshNodeException.PeerNotAuthenticated()

        val nonce = crypto.secureRandomBytes(32)
        val challenge = DConnVerifyChallengePayload.create(
            noiseStaticPublicKeyHex = identityManager.longTermPublicIdentity.noiseStaticPublicKey.dconnHexString(),
            nonce = nonce,
        ) ?: throw DConnMeshNodeException.EncodingFailed()

        sessionLock.withLock {
            pendingVerificationChallengesByFingerprint[withRecipientFingerprint] = nonce
        }
        return sendEncryptedPayloadWithProofIfNeeded(
            payload = DConnNoisePayload.VerifyChallenge(challenge),
            toRecipientFingerprint = withRecipientFingerprint,
            active = active,
            session = session,
            record = record,
            evalMillis = evalMillis,
        )
    }

    fun emitEpochUpdatesForActiveSessions(atMillis: Long? = null): EpochUpdatesBundle {
        val evalMillis = atMillis ?: clock.currentTimeMillis()
        val active = identityManager.currentIdentity(evalMillis)
        val timestampMs = evalMillis.coerceAtLeast(0L).toULong()
        val announceFrame = buildRestrictedAnnouncementFrame(evalMillis)

        val peerSessions = sessionLock.withLock { establishedSessionsByFingerprint.entries.toList() }
        val proofFrames = mutableListOf<ByteArray>()

        for ((fingerprint, session) in peerSessions) {
            if (!session.isEstablished) continue
            val bindingContext = session.handshakeHash ?: continue
            val record = transitionManager.continuityRecord(fingerprint) ?: continue

            val proof = identityManager.signTransitionProof(bindingContext = bindingContext, atMillis = evalMillis)
            val encoded = encryptNoisePayloadFrames(
                payload = DConnNoisePayload.TransitionProof(proof),
                overSession = session,
                senderWireID = active.networkPresenceID,
                recipientWireID = record.activeWirePresenceID,
                timestampMs = timestampMs,
            )
            proofFrames.addAll(encoded)
            sessionLock.withLock { sentProofForSessionEpoch[fingerprint] = active.epoch }
        }

        return EpochUpdatesBundle(active, announceFrame, proofFrames)
    }

    fun receiveWireFrame(
        frameBytes: ByteArray,
        neighborDegree: Int = 2,
        atMillis: Long? = null,
    ): DConnMeshIngressResult {
        val evalMillis = atMillis ?: clock.currentTimeMillis()
        val nowMs = evalMillis.coerceAtLeast(0L).toULong()

        val packet = try {
            DConnPacketCodec.decodeAndValidate(
                data = frameBytes,
                privacyPolicy = metadataPrivacy.policy,
                nowMs = nowMs,
            )
        } catch (_: Exception) {
            return DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
        }

        val (acceptedLocalIDs, activeLocal) = try {
            identityManager.acceptedLocalPresenceIDs(evalMillis) to identityManager.currentIdentity(evalMillis)
        } catch (_: Exception) {
            return DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
        }

        if (packet.senderID in acceptedLocalIDs) {
            return DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
        }
        val recipientIsSelf = packet.recipientID?.let { it in acceptedLocalIDs } ?: false

        if (!deduplicator.recordIfNew(packetDeduplicationKey(packet, crypto))) {
            return DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
        }

        if (packet.type == DConnMessageType.ANNOUNCE_V2) {
            val evaluation = announcementPolicy.evaluateIncoming(
                isLegacyCleartextAnnounce = false,
                payload = packet.payload,
                announcedWirePresenceID = packet.senderID,
                localNoiseStaticPublicKey = identityManager.longTermPublicIdentity.noiseStaticPublicKey,
                peerAuthentication = peerAuthentication,
                atMillis = evalMillis,
            )
            return DConnMeshIngressResult.AnnouncementProcessed(evaluation)
        }

        val relayDecision = DConnRelayPolicy.decide(
            packet = packet,
            senderIsSelf = false,
            recipientIsSelf = recipientIsSelf,
            isNewMessage = true,
            neighborDegree = neighborDegree,
        )
        val relayFrames = makeRelayedFramesIfNeeded(packet, relayDecision)

        if (packet.recipientID != null && !recipientIsSelf) {
            sessionLock.withLock { _blindlyRelayedCount += 1uL }
            return DConnMeshIngressResult.RelayedBlindly(
                packetType = packet.type,
                fromSender = packet.senderID,
                remainingTTL = relayDecision.nextTTL,
                forwardedFrames = relayFrames,
            )
        }

        if (packet.type == DConnMessageType.FRAGMENT) {
            return handleFragmentPacket(packet, relayFrames, activeLocal, evalMillis)
        }

        return handleLocalPacket(packet, relayFrames, activeLocal, evalMillis)
    }

    private fun handleFragmentPacket(
        packet: DConnPacket,
        relayFrames: List<ByteArray>,
        localIdentity: DynamicEpochIdentity,
        evalMillis: Long,
    ): DConnMeshIngressResult {
        return when (val res = fragmentAssembler.ingest(packet)) {
            is DConnFragmentIngestionResult.Stored ->
                DConnMeshIngressResult.FragmentBuffered(res.index, res.total, relayFrames)
            is DConnFragmentIngestionResult.Reassembled ->
                handleLocalPacket(res.packet, relayFrames, localIdentity, evalMillis)
            DConnFragmentIngestionResult.RejectedMalformed,
            is DConnFragmentIngestionResult.RejectedMismatchedHeader,
            is DConnFragmentIngestionResult.RejectedOversized,
            DConnFragmentIngestionResult.RejectedInnerValidation ->
                DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
        }
    }

    private fun handleLocalPacket(
        packet: DConnPacket,
        relayFrames: List<ByteArray>,
        localIdentity: DynamicEpochIdentity,
        evalMillis: Long,
    ): DConnMeshIngressResult {
        return when (packet.type) {
            DConnMessageType.MESSAGE -> {
                val text = try {
                    packet.payload.decodeToString(throwOnInvalidSequence = true)
                } catch (_: Exception) {
                    return DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
                }
                val message = DConnPublicMessage.create(
                    senderPresenceID = packet.senderID,
                    content = text,
                    timestampMs = packet.timestampMs,
                    ttlAtReceipt = packet.ttl,
                    crypto = crypto,
                )
                sessionLock.withLock { publicMessages.add(message) }
                DConnMeshIngressResult.PublicMessageReceived(message, relayFrames)
            }
            DConnMessageType.NOISE_HANDSHAKE -> handleNoiseHandshake(packet, localIdentity, evalMillis)
            DConnMessageType.NOISE_ENCRYPTED -> handleNoiseEncrypted(packet, localIdentity, evalMillis)
            DConnMessageType.ANNOUNCE,
            DConnMessageType.ANNOUNCE_V2,
            DConnMessageType.FRAGMENT,
            DConnMessageType.LEAVE,
            DConnMessageType.REQUEST_SYNC -> DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
        }
    }

    private fun handleNoiseHandshake(
        packet: DConnPacket,
        localIdentity: DynamicEpochIdentity,
        evalMillis: Long,
    ): DConnMeshIngressResult {
        val session = sessionLock.withLock {
            pendingHandshakesByWireID.getOrPut(packet.senderID) {
                DConnNoiseSession(
                    role = DConnNoiseRole.RESPONDER,
                    staticKeyProvider = DynamicIdentityNoiseKeyProvider(identityManager),
                    clock = clock,
                    crypto = crypto,
                )
            }
        }

        val responsePayload = try {
            session.processHandshakeMessage(packet.payload)
        } catch (_: Exception) {
            sessionLock.withLock { pendingHandshakesByWireID.remove(packet.senderID) }
            return DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
        }

        val outboundFrames = mutableListOf<ByteArray>()
        val timestampMs = evalMillis.coerceAtLeast(0L).toULong()
        if (responsePayload != null && responsePayload.isNotEmpty()) {
            val replyPacket = DConnPacket(
                version = DConnProtocolVersion.DCONN_PRIVACY_V3,
                type = DConnMessageType.NOISE_HANDSHAKE,
                ttl = metadataPrivacy.selectOriginTTL(),
                timestampMs = timestampMs,
                senderID = localIdentity.networkPresenceID,
                recipientID = packet.senderID,
                payload = responsePayload,
            )
            try {
                outboundFrames.addAll(encodeAndMaybeFragment(replyPacket, timestampMs))
            } catch (_: Exception) {
            }
        }

        val remoteStatic = session.remoteStaticPublicKeyData
        val handshakeHash = session.handshakeHash
        val peerFingerprint = if (session.isEstablished && remoteStatic != null && handshakeHash != null) {
            try {
                IdentityDerivationService.deriveFingerprint(remoteStatic, crypto)
            } catch (_: Exception) {
                null
            }
        } else {
            null
        }

        if (peerFingerprint == null || !session.isEstablished || handshakeHash == null) {
            return DConnMeshIngressResult.NoiseHandshakeProgressed(outboundFrames, null)
        }

        sessionLock.withLock {
            pendingHandshakesByWireID.remove(packet.senderID)
            establishedSessionsByFingerprint[peerFingerprint] = session
            unverifiedSessionFingerprintByWireID[packet.senderID] = peerFingerprint
        }

        try {
            val proof = identityManager.signTransitionProof(bindingContext = handshakeHash, atMillis = evalMillis)
            val proofFrames = encryptNoisePayloadFrames(
                payload = DConnNoisePayload.TransitionProof(proof),
                overSession = session,
                senderWireID = localIdentity.networkPresenceID,
                recipientWireID = packet.senderID,
                timestampMs = timestampMs,
            )
            sessionLock.withLock { sentProofForSessionEpoch[peerFingerprint] = localIdentity.epoch }
            outboundFrames.addAll(proofFrames)
        } catch (_: Exception) {
        }

        return DConnMeshIngressResult.NoiseHandshakeProgressed(outboundFrames, peerFingerprint)
    }

    private fun handleNoiseEncrypted(
        packet: DConnPacket,
        localIdentity: DynamicEpochIdentity,
        evalMillis: Long,
    ): DConnMeshIngressResult {
        val verifiedFingerprint = transitionManager.resolveFingerprint(packet.senderID, evalMillis)
        val candidateFingerprint = verifiedFingerprint ?: sessionLock.withLock {
            unverifiedSessionFingerprintByWireID[packet.senderID]
        }

        if (candidateFingerprint != null) {
            val session = sessionLock.withLock { establishedSessionsByFingerprint[candidateFingerprint] }
            if (session == null || !session.isEstablished) {
                return DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
            }
            val expectedStaticKey = session.remoteStaticPublicKeyData
                ?: return DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
            val bindingContext = session.handshakeHash
                ?: return DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
            val payload = try {
                session.decryptPayload(packet.payload)
            } catch (_: Exception) {
                return DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
            }
            return applyDecryptedNoisePayload(
                payload = payload,
                packet = packet,
                peerFingerprint = candidateFingerprint,
                verifiedFingerprint = verifiedFingerprint,
                session = session,
                expectedStaticKey = expectedStaticKey,
                bindingContext = bindingContext,
                localIdentity = localIdentity,
                evalMillis = evalMillis,
            )
        }

        val candidates = sessionLock.withLock { establishedSessionsByFingerprint.entries.toList() }
        for ((peerFingerprint, session) in candidates) {
            if (!session.isEstablished) continue
            val expectedStaticKey = session.remoteStaticPublicKeyData ?: continue
            val bindingContext = session.handshakeHash ?: continue
            val payload = try {
                session.decryptPayload(packet.payload)
            } catch (_: Exception) {
                continue
            }
            if (payload !is DConnNoisePayload.TransitionProof || payload.proof.wirePresenceID != packet.senderID) {
                continue
            }
            return applyDecryptedNoisePayload(
                payload = payload,
                packet = packet,
                peerFingerprint = peerFingerprint,
                verifiedFingerprint = null,
                session = session,
                expectedStaticKey = expectedStaticKey,
                bindingContext = bindingContext,
                localIdentity = localIdentity,
                evalMillis = evalMillis,
            )
        }

        return DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
    }

    private fun applyDecryptedNoisePayload(
        payload: DConnNoisePayload,
        packet: DConnPacket,
        peerFingerprint: IdentityFingerprint,
        verifiedFingerprint: IdentityFingerprint?,
        session: DConnNoiseSession,
        expectedStaticKey: ByteArray,
        bindingContext: ByteArray,
        localIdentity: DynamicEpochIdentity,
        evalMillis: Long,
    ): DConnMeshIngressResult {
        val timestampMs = evalMillis.coerceAtLeast(0L).toULong()
        return when (payload) {
            is DConnNoisePayload.TransitionProof -> {
                val proof = payload.proof
                if (proof.wirePresenceID != packet.senderID) {
                    return DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
                }
                try {
                    val result = transitionManager.verifyAndApplyTransitionProof(
                        proof = proof,
                        expectedSessionNoisePublicKey = expectedStaticKey,
                        expectedBindingContext = bindingContext,
                        atMillis = evalMillis,
                    )
                    try {
                        peerAuthentication.registerTrustedPeer(
                            peerNoiseStaticPublicKey = proof.noiseStaticPublicKey,
                            peerSigningPublicKey = proof.signingPublicKey,
                            identityManager = identityManager,
                            isMutualTrust = true,
                            trustTier = PeerTrustTier.SESSION_AUTHENTICATED,
                        )
                    } catch (_: Exception) {
                    }
                    peerAuthentication.markSessionAuthenticated(
                        fingerprint = result.record.fingerprint,
                        epoch = result.record.lastVerifiedEpoch,
                        wirePresenceID = result.record.activeWirePresenceID,
                    )
                    sessionLock.withLock { unverifiedSessionFingerprintByWireID.remove(packet.senderID) }
                    DConnMeshIngressResult.TransitionProofAccepted(result, emptyList())
                } catch (_: Exception) {
                    DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
                }
            }
            is DConnNoisePayload.PrivateMessage -> {
                if (verifiedFingerprint == null || transitionManager.continuityRecord(peerFingerprint) == null) {
                    return DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
                }
                val pm = payload.payload
                val received = DConnPrivateMessage(
                    id = pm.messageID,
                    senderFingerprint = peerFingerprint,
                    recipientFingerprint = identityManager.longTermPublicIdentity.fingerprint,
                    content = pm.content,
                    sentAtMillis = evalMillis,
                    deliveryState = DConnDeliveryState.Delivered(evalMillis),
                )
                sessionLock.withLock { privateMessages.add(received) }

                val receiptFrames = try {
                    encryptNoisePayloadFrames(
                        payload = DConnNoisePayload.Delivered(pm.messageID),
                        overSession = session,
                        senderWireID = localIdentity.networkPresenceID,
                        recipientWireID = packet.senderID,
                        timestampMs = timestampMs,
                    )
                } catch (_: Exception) {
                    emptyList()
                }
                DConnMeshIngressResult.PrivateMessageReceived(received, receiptFrames)
            }
            is DConnNoisePayload.Delivered -> {
                updatePrivateMessageState(payload.messageID, DConnDeliveryState.Delivered(evalMillis))
                DConnMeshIngressResult.DeliveryReceiptReceived(
                    messageID = payload.messageID,
                    receiptType = DConnNoisePayloadType.DELIVERED,
                    peerFingerprint = peerFingerprint,
                )
            }
            is DConnNoisePayload.ReadReceipt -> {
                updatePrivateMessageState(payload.messageID, DConnDeliveryState.Read(evalMillis))
                DConnMeshIngressResult.DeliveryReceiptReceived(
                    messageID = payload.messageID,
                    receiptType = DConnNoisePayloadType.READ_RECEIPT,
                    peerFingerprint = peerFingerprint,
                )
            }
            is DConnNoisePayload.VerifyChallenge -> {
                val challenge = payload.challenge
                if (verifiedFingerprint == null ||
                    challenge.noiseStaticPublicKeyHex != expectedStaticKey.dconnHexString()
                ) {
                    return DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
                }
                val signedMsg = DConnVerifyResponsePayload.signedMessage(
                    noiseStaticPublicKeyHex = challenge.noiseStaticPublicKeyHex,
                    nonce = challenge.nonce,
                ) ?: return DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
                val response = try {
                    val sig = identityManager.signVerificationChallengeMessage(signedMsg)
                    DConnVerifyResponsePayload.create(
                        noiseStaticPublicKeyHex = challenge.noiseStaticPublicKeyHex,
                        nonce = challenge.nonce,
                        signature = sig,
                    ) ?: return DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
                } catch (_: Exception) {
                    return DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
                }
                val responseFrames = try {
                    encryptNoisePayloadFrames(
                        payload = DConnNoisePayload.VerifyResponse(response),
                        overSession = session,
                        senderWireID = localIdentity.networkPresenceID,
                        recipientWireID = packet.senderID,
                        timestampMs = timestampMs,
                    )
                } catch (_: Exception) {
                    return DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
                }
                DConnMeshIngressResult.VerificationChallengeProcessed(peerFingerprint, responseFrames)
            }
            is DConnNoisePayload.VerifyResponse -> {
                val response = payload.response
                val expectedNonce = sessionLock.withLock {
                    pendingVerificationChallengesByFingerprint.remove(peerFingerprint)
                } ?: return DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
                val record = transitionManager.continuityRecord(peerFingerprint)
                    ?: return DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
                if (verifiedFingerprint == null ||
                    !IdentityDerivationService.constantTimeEquals(response.nonce, expectedNonce) ||
                    response.noiseStaticPublicKeyHex != identityManager.longTermPublicIdentity.noiseStaticPublicKey.dconnHexString() ||
                    !response.verifySignature(record.pinnedSigningPublicKey, crypto)
                ) {
                    return DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
                }
                peerAuthentication.markOutOfBandVerified(peerFingerprint)
                DConnMeshIngressResult.PeerOutOfBandVerified(peerFingerprint)
            }
            is DConnNoisePayload.AuthenticatedPeerState ->
                DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid
        }
    }

    private fun sendEncryptedPayloadWithProofIfNeeded(
        payload: DConnNoisePayload,
        toRecipientFingerprint: IdentityFingerprint,
        active: DynamicEpochIdentity,
        session: DConnNoiseSession,
        record: org.dconn.mesh.identity.PeerContinuityRecord,
        evalMillis: Long,
    ): List<ByteArray> {
        val timestampMs = evalMillis.coerceAtLeast(0L).toULong()
        val frames = mutableListOf<ByteArray>()
        val lastProofEpoch = sessionLock.withLock { sentProofForSessionEpoch[toRecipientFingerprint] }
        val bindingContext = session.handshakeHash
        if (lastProofEpoch != active.epoch && bindingContext != null) {
            val proof = identityManager.signTransitionProof(bindingContext = bindingContext, atMillis = evalMillis)
            frames.addAll(
                encryptNoisePayloadFrames(
                    payload = DConnNoisePayload.TransitionProof(proof),
                    overSession = session,
                    senderWireID = active.networkPresenceID,
                    recipientWireID = record.activeWirePresenceID,
                    timestampMs = timestampMs,
                ),
            )
            sessionLock.withLock { sentProofForSessionEpoch[toRecipientFingerprint] = active.epoch }
        }

        frames.addAll(
            encryptNoisePayloadFrames(
                payload = payload,
                overSession = session,
                senderWireID = active.networkPresenceID,
                recipientWireID = record.activeWirePresenceID,
                timestampMs = timestampMs,
            ),
        )
        return frames
    }

    private fun updatePrivateMessageState(id: String, newState: DConnDeliveryState) {
        sessionLock.withLock {
            for (msg in privateMessages) {
                if (msg.id == id) {
                    msg.deliveryState = newState
                }
            }
        }
    }

    private fun encryptNoisePayloadFrames(
        payload: DConnNoisePayload,
        overSession: DConnNoiseSession,
        senderWireID: NetworkPresenceID,
        recipientWireID: NetworkPresenceID,
        timestampMs: ULong,
    ): List<ByteArray> {
        val ciphertext = overSession.encryptPayload(payload)
        val packet = DConnPacket(
            version = DConnProtocolVersion.DCONN_PRIVACY_V3,
            type = DConnMessageType.NOISE_ENCRYPTED,
            ttl = metadataPrivacy.selectOriginTTL(),
            timestampMs = timestampMs,
            senderID = senderWireID,
            recipientID = recipientWireID,
            payload = ciphertext,
        )
        deduplicator.recordIfNew(packetDeduplicationKey(packet, crypto))
        return encodeAndMaybeFragment(packet, timestampMs)
    }

    private fun encodeSingleFrame(packet: DConnPacket): ByteArray =
        DConnPacketCodec.encode(packet, metadataPrivacy)
            ?: throw DConnMeshNodeException.EncodingFailed()

    private fun encodeAndMaybeFragment(packet: DConnPacket, timestampMs: ULong): List<ByteArray> {
        val unpadded = DConnPacketCodec.encode(packet, padOverride = false)
            ?: throw DConnMeshNodeException.EncodingFailed()
        if (unpadded.size <= SINGLE_FRAME_MAX_BYTES || !packet.type.isRelayEligible) {
            return listOf(encodeSingleFrame(packet))
        }
        val streamID = sessionLock.withLock {
            val cur = nextFragmentStreamID
            nextFragmentStreamID += 1uL
            cur
        }
        val fragments = DConnFragmentCodec.fragment(
            serializedPacket = unpadded,
            senderID = packet.senderID,
            recipientID = packet.recipientID,
            originalType = packet.type,
            streamID = streamID,
            ttl = packet.ttl,
            timestampMs = timestampMs,
            version = packet.version,
        )
        return fragments.map { encodeSingleFrame(it) }
    }

    private fun makeRelayedFramesIfNeeded(packet: DConnPacket, decision: DConnRelayDecision): List<ByteArray> {
        if (!decision.shouldRelay) return emptyList()
        val forwarded = packet.copy(ttl = decision.nextTTL)
        return try {
            listOf(encodeSingleFrame(forwarded))
        } catch (_: Exception) {
            emptyList()
        }
    }

    companion object {
        const val SINGLE_FRAME_MAX_BYTES = 512

        fun packetDeduplicationKey(
            packet: DConnPacket,
            crypto: CryptoProvider = platformCryptoProvider(),
        ): String {
            val recipientLen = if (packet.recipientID != null) 9 else 1
            val sigLen = packet.signature?.size ?: 0
            val out = ByteArray(1 + 1 + 8 + 8 + recipientLen + 4 + packet.payload.size + sigLen)
            var pos = 0
            out[pos++] = packet.version.rawValue.toByte()
            out[pos++] = packet.type.rawValue.toByte()
            DConnBigEndian.writeUInt64(packet.timestampMs, out, pos)
            pos += 8
            packet.senderID.rawData.copyInto(out, pos)
            pos += 8
            if (packet.recipientID != null) {
                out[pos++] = 0x01
                packet.recipientID.rawData.copyInto(out, pos)
                pos += 8
            } else {
                out[pos++] = 0x00
            }
            DConnBigEndian.writeUInt32(packet.payload.size.toUInt(), out, pos)
            pos += 4
            packet.payload.copyInto(out, pos)
            pos += packet.payload.size
            packet.signature?.copyInto(out, pos)
            return crypto.sha256(out).dconnHexString()
        }
    }
}
