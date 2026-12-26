package org.dconn.mesh.messaging

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.dconn.mesh.identity.IdentityFingerprint
import org.dconn.mesh.identity.NetworkPresenceID
import org.dconn.mesh.networking.DConnPacketCodec
import org.dconn.mesh.platform.BleLinkEvent
import org.dconn.mesh.platform.BleRadioState
import org.dconn.mesh.platform.BleTransport
import org.dconn.mesh.platform.LogLevel
import org.dconn.mesh.platform.MessageRepository
import org.dconn.mesh.platform.PlatformLock
import org.dconn.mesh.platform.PlatformLogger
import org.dconn.mesh.platform.StoredMeshMessage
import org.dconn.mesh.privacy.DConnObserverCapture
import org.dconn.mesh.privacy.PassiveObserverEvaluator
import org.dconn.mesh.privacy.PassiveObserverReport
import org.dconn.mesh.privacy.RestrictedAnnouncementEvaluation

data class DiscoveredWirePeer(
    val wireIDHex: String,
    val epoch: ULong,
    val recognizedFingerprintHex: String? = null,
    val lastSeenMillis: Long = 0L,
)

data class MeshRuntimeSnapshot(
    val radioState: BleRadioState = BleRadioState.UNKNOWN,
    val isRunning: Boolean = false,
    val isWiped: Boolean = false,
    val activeEpoch: ULong = 0uL,
    val activeWireIDHex: String = "",
    val shortFingerprintHex: String = "",
    val discoveredPeerHandles: Set<String> = emptySet(),
    val connectedPeerHandles: Set<String> = emptySet(),
    val discoveredWirePeers: List<DiscoveredWirePeer> = emptyList(),
    val authenticatedPeers: List<DConnPeerSessionSummary> = emptyList(),
    val authenticatedPeerCount: Int = 0,
    val publicMessageCount: Int = 0,
    val privateMessageCount: Int = 0,
    val blindlyRelayedCount: ULong = 0uL,
    val observerReport: PassiveObserverReport = PassiveObserverReport(
        totalFrames = 0,
        distinctSenderWireIDs = 0,
        distinctFrameByteLengths = emptySet(),
        observedOriginTTLs = emptySet(),
        exposedNeighborEdges = 0,
        permanentSecretLeakCount = 0,
        crossEpochDirectIDMatchRate = 0.0,
    ),
    val lastEventSummary: String = "Idle",
)

/**
 * Shared transport-agnostic coordinator connecting a platform [BleTransport]
 * (`AndroidBleTransport` in Phase D, `WindowsBleTransport` in Phase E) to [DConnMeshNode],
 * encrypted message persistence, and live [PassiveObserverEvaluator] privacy telemetry.
 */
class DConnMeshRuntime(
    val meshNode: DConnMeshNode,
    val transport: BleTransport,
    private val logger: PlatformLogger,
    private val messageRepository: MessageRepository? = null,
    private val scope: CoroutineScope,
    private val maxCapturedFrames: Int = 256,
) {
    private val lock = PlatformLock()
    private val discoveredPeers = mutableSetOf<String>()
    private val connectedPeers = mutableSetOf<String>()
    private val discoveredWireMap = mutableMapOf<String, DiscoveredWirePeer>()
    private val capturedAirFrames = mutableListOf<DConnObserverCapture>()
    private var collectorJob: Job? = null
    private var radioStateJob: Job? = null
    private var started = false
    private var wiped = false

    private val _snapshot = MutableStateFlow(buildSnapshot(lastEvent = "Initialized"))
    val snapshot: StateFlow<MeshRuntimeSnapshot> = _snapshot.asStateFlow()

    suspend fun start() {
        val canStart = lock.withLock {
            if (wiped || started) false else {
                started = true
                true
            }
        }
        if (!canStart) return

        radioStateJob = scope.launch {
            transport.radioState.collect { state ->
                refreshSnapshot("Radio state: $state")
            }
        }
        collectorJob = scope.launch {
            transport.events.collect { event ->
                handleLinkEvent(event)
            }
        }
        transport.start()
        refreshSnapshot("Transport started")
    }

    suspend fun stop() {
        val wasRunning = lock.withLock {
            if (!started) false else {
                started = false
                connectedPeers.clear()
                discoveredPeers.clear()
                true
            }
        }
        if (!wasRunning) return

        collectorJob?.cancel()
        collectorJob = null
        radioStateJob?.cancel()
        radioStateJob = null
        transport.stop()
        refreshSnapshot("Transport stopped")
    }

    suspend fun sendRestrictedAnnouncement(): ByteArray {
        val frame = meshNode.buildRestrictedAnnouncementFrame()
        recordWireFrameCapture(meshNode.label, frame)
        sendFrames(listOf(frame), excludePeerHandle = null)
        refreshSnapshot("Broadcast announceV2")
        return frame
    }

    suspend fun broadcastPublicMessage(content: String): DConnPublicMessage {
        val (message, frames) = meshNode.publishPublicMessage(content)
        for (frame in frames) recordWireFrameCapture(meshNode.label, frame)
        messageRepository?.append(
            StoredMeshMessage(
                id = message.id,
                senderWireIdHex = message.senderPresenceID.hexString,
                content = message.content,
                isPrivate = false,
                isOutgoing = true,
                timestampMillis = message.timestampMs.toLong(),
            ),
        )
        sendFrames(frames, excludePeerHandle = null)
        refreshSnapshot("Sent public mesh message (${frames.size} frame(s))")
        return message
    }

    suspend fun initiatePrivateSession(targetWireIDHex: String): Boolean {
        val wireID = NetworkPresenceID.fromHex(targetWireIDHex) ?: return false
        initiatePrivateSession(wireID)
        return true
    }

    suspend fun initiatePrivateSession(targetWireID: NetworkPresenceID) {
        val frames = meshNode.initiatePrivateSession(targetWireID)
        for (frame in frames) recordWireFrameCapture(meshNode.label, frame)
        sendFrames(frames, excludePeerHandle = null)
        refreshSnapshot("Initiated Noise_XX session to ${targetWireID.hexString}")
    }

    suspend fun sendPrivateMessage(content: String, toRecipientFingerprintHex: String): DConnPrivateMessage? {
        val fp = IdentityFingerprint.fromHex(toRecipientFingerprintHex) ?: return null
        return sendPrivateMessage(content, fp)
    }

    suspend fun sendPrivateMessage(content: String, toRecipientFingerprint: IdentityFingerprint): DConnPrivateMessage {
        val (msg, frames) = meshNode.sendPrivateMessage(content, toRecipientFingerprint)
        for (frame in frames) recordWireFrameCapture(meshNode.label, frame)
        messageRepository?.append(
            StoredMeshMessage(
                id = msg.id,
                senderWireIdHex = msg.senderFingerprint.shortPrefixHex,
                content = msg.content,
                isPrivate = true,
                isOutgoing = true,
                timestampMillis = msg.sentAtMillis,
            ),
        )
        sendFrames(frames, excludePeerHandle = null)
        refreshSnapshot("Sent encrypted DM (${frames.size} frame(s))")
        return msg
    }

    suspend fun verifyPeerOutOfBand(fingerprintHex: String): Boolean {
        val fp = IdentityFingerprint.fromHex(fingerprintHex) ?: return false
        val frames = meshNode.initiateOutOfBandVerification(fp)
        for (frame in frames) recordWireFrameCapture(meshNode.label, frame)
        sendFrames(frames, excludePeerHandle = null)
        refreshSnapshot("Sent OOB verification challenge to ${fp.shortPrefixHex}")
        return true
    }

    suspend fun sendReadReceipt(messageID: String, toRecipientFingerprintHex: String): Boolean {
        val fp = IdentityFingerprint.fromHex(toRecipientFingerprintHex) ?: return false
        val frames = meshNode.sendReadReceipt(messageID, fp)
        for (frame in frames) recordWireFrameCapture(meshNode.label, frame)
        sendFrames(frames, excludePeerHandle = null)
        refreshSnapshot("Sent read receipt for $messageID")
        return true
    }

    suspend fun rotateEpochAndBroadcastUpdates(): EpochUpdatesBundle {
        val updates = meshNode.emitEpochUpdatesForActiveSessions()
        recordWireFrameCapture(meshNode.label, updates.announceFrame)
        for (frame in updates.transitionProofFrames) recordWireFrameCapture(meshNode.label, frame)
        sendFrames(listOf(updates.announceFrame) + updates.transitionProofFrames, excludePeerHandle = null)
        refreshSnapshot("Rotated to epoch ${updates.identity.epoch} (${updates.identity.networkPresenceID.hexString})")
        return updates
    }

    fun evaluatePassivePrivacy(): PassiveObserverReport {
        val captures = lock.withLock { capturedAirFrames.toList() }
        val forbidden = if (lock.withLock { wiped }) {
            emptyList()
        } else {
            try {
                val lt = meshNode.longTermPublicIdentity()
                listOf(lt.noiseStaticPublicKey, lt.signingPublicKey, lt.fingerprint.rawData)
            } catch (_: Exception) {
                emptyList()
            }
        }
        return PassiveObserverEvaluator.evaluate(captures, forbidden)
    }

    suspend fun panicWipe(): Boolean {
        stop()
        val wipeOk = meshNode.identityManager.wipeAllIdentityMaterial()
        meshNode.transitionManager.purgeAll()
        meshNode.peerAuthentication.purgeAll()
        meshNode.deduplicator.reset()
        meshNode.fragmentAssembler.removeAll()
        messageRepository?.clearAll()
        lock.withLock {
            wiped = true
            discoveredWireMap.clear()
            capturedAirFrames.clear()
        }
        refreshSnapshot("Panic wipe executed (storeCleared=$wipeOk)")
        return wipeOk
    }

    private suspend fun handleLinkEvent(event: BleLinkEvent) {
        when (event) {
            is BleLinkEvent.RadioStateChanged -> refreshSnapshot("Radio ${event.state}")
            is BleLinkEvent.PeerDiscovered -> {
                lock.withLock { discoveredPeers.add(event.peerHandle) }
                refreshSnapshot("Discovered ${event.peerHandle} (${event.rssi} dBm)")
            }
            is BleLinkEvent.PeerConnected -> {
                lock.withLock { connectedPeers.add(event.peerHandle) }
                try {
                    val announceFrame = meshNode.buildRestrictedAnnouncementFrame()
                    recordWireFrameCapture(meshNode.label, announceFrame)
                    transport.sendFrame(announceFrame, toPeerHandle = event.peerHandle)
                } catch (e: Exception) {
                    logger.log(LogLevel.WARN, "MeshRuntime", "Failed sending initial announceV2: ${e.message}")
                }
                refreshSnapshot("Connected ${event.peerHandle}")
            }
            is BleLinkEvent.PeerDisconnected -> {
                lock.withLock { connectedPeers.remove(event.peerHandle) }
                refreshSnapshot("Disconnected ${event.peerHandle}")
            }
            is BleLinkEvent.FrameReceived -> {
                recordWireFrameCapture(event.fromPeerHandle, event.frameBytes)
                val peerCount = lock.withLock { connectedPeers.size }.coerceAtLeast(1)
                val result = meshNode.receiveWireFrame(event.frameBytes, neighborDegree = peerCount)
                handleIngressResult(result, fromPeerHandle = event.fromPeerHandle)
            }
        }
    }

    private suspend fun handleIngressResult(result: DConnMeshIngressResult, fromPeerHandle: String) {
        when (result) {
            DConnMeshIngressResult.DroppedDuplicateOrSelfOrInvalid -> Unit
            is DConnMeshIngressResult.AnnouncementProcessed -> {
                val nowMs = try {
                    meshNode.activeIdentity().validFromMillis
                } catch (_: Exception) {
                    0L
                }
                when (val eval = result.evaluation) {
                    is RestrictedAnnouncementEvaluation.UnrecognizedPresence -> {
                        lock.withLock {
                            discoveredWireMap[eval.wirePresenceID.hexString] = DiscoveredWirePeer(
                                wireIDHex = eval.wirePresenceID.hexString,
                                epoch = eval.epoch,
                                recognizedFingerprintHex = null,
                                lastSeenMillis = nowMs,
                            )
                        }
                    }
                    is RestrictedAnnouncementEvaluation.RecognizedPeerHint -> {
                        lock.withLock {
                            discoveredWireMap[eval.match.wirePresenceID.hexString] = DiscoveredWirePeer(
                                wireIDHex = eval.match.wirePresenceID.hexString,
                                epoch = eval.epoch,
                                recognizedFingerprintHex = eval.match.fingerprint.hexString,
                                lastSeenMillis = nowMs,
                            )
                        }
                    }
                    RestrictedAnnouncementEvaluation.RejectedLegacyCleartextDisabled,
                    RestrictedAnnouncementEvaluation.RejectedMalformed -> Unit
                }
                refreshSnapshot("Processed announceV2: ${result.evaluation}")
            }
            is DConnMeshIngressResult.FragmentBuffered -> {
                for (rf in result.relayFrames) recordWireFrameCapture(meshNode.label, rf)
                sendFrames(result.relayFrames, excludePeerHandle = fromPeerHandle)
                refreshSnapshot("Buffered fragment ${result.index + 1}/${result.total}")
            }
            is DConnMeshIngressResult.PublicMessageReceived -> {
                messageRepository?.append(
                    StoredMeshMessage(
                        id = result.message.id,
                        senderWireIdHex = result.message.senderPresenceID.hexString,
                        content = result.message.content,
                        isPrivate = false,
                        isOutgoing = false,
                        timestampMillis = result.message.timestampMs.toLong(),
                    ),
                )
                for (rf in result.relayFrames) recordWireFrameCapture(meshNode.label, rf)
                sendFrames(result.relayFrames, excludePeerHandle = fromPeerHandle)
                refreshSnapshot("Public msg from ${result.message.senderPresenceID.hexString}")
            }
            is DConnMeshIngressResult.NoiseHandshakeProgressed -> {
                for (of in result.outboundFrames) recordWireFrameCapture(meshNode.label, of)
                sendFrames(result.outboundFrames, excludePeerHandle = null)
                refreshSnapshot(
                    if (result.establishedPeer != null) {
                        "Noise session established with ${result.establishedPeer.shortPrefixHex}"
                    } else {
                        "Noise handshake progressed"
                    },
                )
            }
            is DConnMeshIngressResult.TransitionProofAccepted -> {
                for (of in result.outboundFrames) recordWireFrameCapture(meshNode.label, of)
                sendFrames(result.outboundFrames, excludePeerHandle = null)
                refreshSnapshot("Verified peer ${result.result.record.fingerprint.shortPrefixHex}")
            }
            is DConnMeshIngressResult.PeerOutOfBandVerified -> {
                refreshSnapshot("OOB verified ${result.fingerprint.shortPrefixHex}")
            }
            is DConnMeshIngressResult.PrivateMessageReceived -> {
                messageRepository?.append(
                    StoredMeshMessage(
                        id = result.message.id,
                        senderWireIdHex = result.message.senderFingerprint.shortPrefixHex,
                        content = result.message.content,
                        isPrivate = true,
                        isOutgoing = false,
                        timestampMillis = result.message.sentAtMillis,
                    ),
                )
                for (rf in result.outboundReceiptFrames) recordWireFrameCapture(meshNode.label, rf)
                sendFrames(result.outboundReceiptFrames, excludePeerHandle = null)
                refreshSnapshot("Encrypted DM from ${result.message.senderFingerprint.shortPrefixHex}")
            }
            is DConnMeshIngressResult.DeliveryReceiptReceived -> {
                refreshSnapshot("Receipt ${result.receiptType} for ${result.messageID}")
            }
            is DConnMeshIngressResult.VerificationChallengeProcessed -> {
                for (rf in result.outboundResponseFrames) recordWireFrameCapture(meshNode.label, rf)
                sendFrames(result.outboundResponseFrames, excludePeerHandle = null)
                refreshSnapshot("Answered OOB challenge for ${result.peerFingerprint.shortPrefixHex}")
            }
            is DConnMeshIngressResult.RelayedBlindly -> {
                for (rf in result.forwardedFrames) recordWireFrameCapture(meshNode.label, rf)
                sendFrames(result.forwardedFrames, excludePeerHandle = fromPeerHandle)
                refreshSnapshot("Relayed ${result.packetType} blindly (ttl=${result.remainingTTL})")
            }
        }
    }

    private suspend fun sendFrames(frames: List<ByteArray>, excludePeerHandle: String?) {
        if (frames.isEmpty()) return
        val targets = lock.withLock {
            if (excludePeerHandle == null) null else connectedPeers.filter { it != excludePeerHandle }
        }
        for (frame in frames) {
            if (targets == null) {
                transport.sendFrame(frame, toPeerHandle = null)
            } else {
                for (peer in targets) {
                    transport.sendFrame(frame, toPeerHandle = peer)
                }
            }
        }
    }

    private fun recordWireFrameCapture(nodeLabel: String, frame: ByteArray) {
        val pkt = try {
            DConnPacketCodec.decode(frame)
        } catch (_: Exception) {
            return
        }
        val activeEpoch = try {
            meshNode.activeIdentity().epoch
        } catch (_: Exception) {
            0uL
        }
        val capture = DConnObserverCapture(
            logicalNodeID = nodeLabel,
            epoch = activeEpoch,
            packetTypeByte = pkt.type.rawValue,
            ttl = pkt.ttl,
            senderWireID = pkt.senderID,
            recipientWireID = pkt.recipientID,
            wireFrameBytes = frame.copyOf(),
        )
        lock.withLock {
            capturedAirFrames.add(capture)
            if (capturedAirFrames.size > maxCapturedFrames) {
                capturedAirFrames.removeAt(0)
            }
        }
    }

    private fun refreshSnapshot(lastEvent: String) {
        _snapshot.value = buildSnapshot(lastEvent)
    }

    private fun buildSnapshot(lastEvent: String): MeshRuntimeSnapshot {
        val isNodeWiped = lock.withLock { wiped } || meshNode.identityManager.isWiped
        val identity = if (isNodeWiped) {
            null
        } else {
            try {
                meshNode.activeIdentity()
            } catch (_: Exception) {
                null
            }
        }
        val (running, disc, conn, wirePeers) = lock.withLock {
            listOf(started, discoveredPeers.toSet(), connectedPeers.toSet(), discoveredWireMap.values.toList())
        }
        @Suppress("UNCHECKED_CAST")
        val discSet = disc as Set<String>
        @Suppress("UNCHECKED_CAST")
        val connSet = conn as Set<String>
        @Suppress("UNCHECKED_CAST")
        val discoveredWireList = wirePeers as List<DiscoveredWirePeer>

        val authPeers = if (isNodeWiped) emptyList() else meshNode.knownPeerSummaries()
        return MeshRuntimeSnapshot(
            radioState = transport.radioState.value,
            isRunning = running as Boolean,
            isWiped = isNodeWiped,
            activeEpoch = identity?.epoch ?: 0uL,
            activeWireIDHex = identity?.networkPresenceID?.hexString ?: "wiped",
            shortFingerprintHex = if (isNodeWiped) {
                "wiped"
            } else {
                try {
                    meshNode.longTermPublicIdentity().fingerprint.shortPrefixHex
                } catch (_: Exception) {
                    "wiped"
                }
            },
            discoveredPeerHandles = discSet,
            connectedPeerHandles = connSet,
            discoveredWirePeers = discoveredWireList,
            authenticatedPeers = authPeers,
            authenticatedPeerCount = authPeers.size,
            publicMessageCount = meshNode.recordedPublicMessages().size,
            privateMessageCount = meshNode.recordedPrivateMessages().size,
            blindlyRelayedCount = meshNode.blindlyRelayedPacketCount,
            observerReport = evaluatePassivePrivacy(),
            lastEventSummary = lastEvent,
        )
    }
}
