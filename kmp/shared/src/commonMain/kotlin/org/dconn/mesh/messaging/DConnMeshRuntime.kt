package org.dconn.mesh.messaging

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.dconn.mesh.identity.IdentityFingerprint
import org.dconn.mesh.identity.NetworkPresenceID
import org.dconn.mesh.platform.BleLinkEvent
import org.dconn.mesh.platform.BleRadioState
import org.dconn.mesh.platform.BleTransport
import org.dconn.mesh.platform.LogLevel
import org.dconn.mesh.platform.MessageRepository
import org.dconn.mesh.platform.PlatformLock
import org.dconn.mesh.platform.PlatformLogger
import org.dconn.mesh.platform.StoredMeshMessage

data class MeshRuntimeSnapshot(
    val radioState: BleRadioState = BleRadioState.UNKNOWN,
    val isRunning: Boolean = false,
    val activeEpoch: ULong = 0uL,
    val activeWireIDHex: String = "",
    val shortFingerprintHex: String = "",
    val discoveredPeerHandles: Set<String> = emptySet(),
    val connectedPeerHandles: Set<String> = emptySet(),
    val authenticatedPeerCount: Int = 0,
    val publicMessageCount: Int = 0,
    val privateMessageCount: Int = 0,
    val blindlyRelayedCount: ULong = 0uL,
    val lastEventSummary: String = "Idle",
)

/**
 * Shared transport-agnostic coordinator connecting a platform [BleTransport]
 * (`AndroidBleTransport` in Phase D, `WindowsBleTransport` in Phase E) to [DConnMeshNode].
 */
class DConnMeshRuntime(
    val meshNode: DConnMeshNode,
    val transport: BleTransport,
    private val logger: PlatformLogger,
    private val messageRepository: MessageRepository? = null,
    private val scope: CoroutineScope,
) {
    private val lock = PlatformLock()
    private val discoveredPeers = mutableSetOf<String>()
    private val connectedPeers = mutableSetOf<String>()
    private var collectorJob: Job? = null
    private var radioStateJob: Job? = null
    private var started = false

    private val _snapshot = MutableStateFlow(buildSnapshot(lastEvent = "Initialized"))
    val snapshot: StateFlow<MeshRuntimeSnapshot> = _snapshot.asStateFlow()

    suspend fun start() {
        val alreadyRunning = lock.withLock {
            if (started) true else {
                started = true
                false
            }
        }
        if (alreadyRunning) return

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
        sendFrames(listOf(frame), excludePeerHandle = null)
        refreshSnapshot("Broadcast announceV2")
        return frame
    }

    suspend fun broadcastPublicMessage(content: String): DConnPublicMessage {
        val (message, frames) = meshNode.publishPublicMessage(content)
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

    suspend fun initiatePrivateSession(targetWireID: NetworkPresenceID) {
        val frames = meshNode.initiatePrivateSession(targetWireID)
        sendFrames(frames, excludePeerHandle = null)
        refreshSnapshot("Initiated Noise_XX session to ${targetWireID.hexString}")
    }

    suspend fun sendPrivateMessage(content: String, toRecipientFingerprint: IdentityFingerprint): DConnPrivateMessage {
        val (msg, frames) = meshNode.sendPrivateMessage(content, toRecipientFingerprint)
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

    suspend fun rotateEpochAndBroadcastUpdates(): EpochUpdatesBundle {
        val updates = meshNode.emitEpochUpdatesForActiveSessions()
        sendFrames(listOf(updates.announceFrame) + updates.transitionProofFrames, excludePeerHandle = null)
        refreshSnapshot("Rotated to epoch ${updates.identity.epoch} (${updates.identity.networkPresenceID.hexString})")
        return updates
    }

    private suspend fun handleLinkEvent(event: BleLinkEvent) {
        when (event) {
            is BleLinkEvent.RadioStateChanged -> {
                refreshSnapshot("Radio ${event.state}")
            }
            is BleLinkEvent.PeerDiscovered -> {
                lock.withLock { discoveredPeers.add(event.peerHandle) }
                refreshSnapshot("Discovered ${event.peerHandle} (${event.rssi} dBm)")
            }
            is BleLinkEvent.PeerConnected -> {
                lock.withLock { connectedPeers.add(event.peerHandle) }
                try {
                    val announceFrame = meshNode.buildRestrictedAnnouncementFrame()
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
                refreshSnapshot("Processed announceV2: ${result.evaluation}")
            }
            is DConnMeshIngressResult.FragmentBuffered -> {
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
                sendFrames(result.relayFrames, excludePeerHandle = fromPeerHandle)
                refreshSnapshot("Public msg from ${result.message.senderPresenceID.hexString}")
            }
            is DConnMeshIngressResult.NoiseHandshakeProgressed -> {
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
                sendFrames(result.outboundReceiptFrames, excludePeerHandle = null)
                refreshSnapshot("Encrypted DM from ${result.message.senderFingerprint.shortPrefixHex}")
            }
            is DConnMeshIngressResult.DeliveryReceiptReceived -> {
                refreshSnapshot("Receipt ${result.receiptType} for ${result.messageID}")
            }
            is DConnMeshIngressResult.VerificationChallengeProcessed -> {
                sendFrames(result.outboundResponseFrames, excludePeerHandle = null)
                refreshSnapshot("Answered OOB challenge for ${result.peerFingerprint.shortPrefixHex}")
            }
            is DConnMeshIngressResult.RelayedBlindly -> {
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

    private fun refreshSnapshot(lastEvent: String) {
        _snapshot.value = buildSnapshot(lastEvent)
    }

    private fun buildSnapshot(lastEvent: String): MeshRuntimeSnapshot {
        val identity = try {
            meshNode.activeIdentity()
        } catch (_: Exception) {
            null
        }
        val (running, disc, conn) = lock.withLock {
            Triple(started, discoveredPeers.toSet(), connectedPeers.toSet())
        }
        return MeshRuntimeSnapshot(
            radioState = transport.radioState.value,
            isRunning = running,
            activeEpoch = identity?.epoch ?: 0uL,
            activeWireIDHex = identity?.networkPresenceID?.hexString ?: "wiped",
            shortFingerprintHex = try {
                meshNode.longTermPublicIdentity().fingerprint.shortPrefixHex
            } catch (_: Exception) {
                "wiped"
            },
            discoveredPeerHandles = disc,
            connectedPeerHandles = conn,
            authenticatedPeerCount = meshNode.knownPeerSummaries().size,
            publicMessageCount = meshNode.recordedPublicMessages().size,
            privateMessageCount = meshNode.recordedPrivateMessages().size,
            blindlyRelayedCount = meshNode.blindlyRelayedPacketCount,
            lastEventSummary = lastEvent,
        )
    }
}
