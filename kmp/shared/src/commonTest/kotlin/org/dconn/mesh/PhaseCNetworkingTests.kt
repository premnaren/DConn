package org.dconn.mesh

import org.dconn.mesh.identity.NetworkPresenceID
import org.dconn.mesh.networking.DConnBigEndian
import org.dconn.mesh.networking.DConnFragmentAssembler
import org.dconn.mesh.networking.DConnFragmentCodec
import org.dconn.mesh.networking.DConnFragmentIngestionResult
import org.dconn.mesh.networking.DConnMessageType
import org.dconn.mesh.networking.DConnPacket
import org.dconn.mesh.networking.DConnPacketCodec
import org.dconn.mesh.networking.DConnPacketException
import org.dconn.mesh.networking.DConnProtocolVersion
import org.dconn.mesh.networking.DConnRelayPolicy
import org.dconn.mesh.networking.DConnTLVLengthWidth
import org.dconn.mesh.networking.DConnTLVReadStep
import org.dconn.mesh.networking.DConnTLVReader
import org.dconn.mesh.networking.DConnTLVWriter
import org.dconn.mesh.networking.linklayer.BLEConnectDecision
import org.dconn.mesh.networking.linklayer.BLEConnectionScheduler
import org.dconn.mesh.networking.linklayer.BLEInboundWriteBuffer
import org.dconn.mesh.networking.linklayer.BLELinkSlotTier
import org.dconn.mesh.networking.linklayer.BLEOutboundNotificationBuffer
import org.dconn.mesh.networking.linklayer.BLEOutboundWriteBuffer
import org.dconn.mesh.networking.linklayer.BLEOutboundWritePriority
import org.dconn.mesh.networking.linklayer.DConnPhase1PacketBuilder
import org.dconn.mesh.privacy.AnnouncementPrivacyMode
import org.dconn.mesh.privacy.PrivacyPolicySnapshot
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PhaseCNetworkingTests {
    private val sender = NetworkPresenceID.fromHex("aaaaaaaaaaaaaaaa")!!
    private val recipient = NetworkPresenceID.fromHex("bbbbbbbbbbbbbbbb")!!

    @Test
    fun wireCodingAndPacketCodecRoundTripAndEnforcePolicy() {
        val writer = DConnTLVWriter(DConnTLVLengthWidth.TWO_BYTES)
        assertTrue(writer.append(0x01u, byteArrayOf(1, 2, 3)))
        assertTrue(writer.appendUInt64(0x02u, 0x0102030405060708uL))
        val reader = DConnTLVReader(writer.data, DConnTLVLengthWidth.TWO_BYTES)
        assertEquals(DConnTLVReadStep.Entry(0x01u, byteArrayOf(1, 2, 3)), reader.next())
        val e2 = reader.next() as DConnTLVReadStep.Entry
        assertEquals(0x0102030405060708uL, DConnBigEndian.readUInt64(e2.value))
        assertEquals(DConnTLVReadStep.End, reader.next())

        val packet = DConnPacket(
            version = DConnProtocolVersion.DCONN_PRIVACY_V3,
            type = DConnMessageType.MESSAGE,
            ttl = 6u,
            timestampMs = 1_784_000_000_000uL,
            senderID = sender,
            recipientID = null,
            payload = "Offline mesh broadcast".encodeToByteArray(),
        )
        val paddedWire = DConnPacketCodec.encode(packet)!!
        assertEquals(256, paddedWire.size)
        val decoded = DConnPacketCodec.decodeAndValidate(
            data = paddedWire,
            privacyPolicy = PrivacyPolicySnapshot.dconnDefault,
            nowMs = 1_784_000_005_000uL,
        )
        assertEquals(packet, decoded)

        // Legacy cleartext ANNOUNCE rejected in RESTRICTED mode
        val legacyAnnounce = DConnPacketCodec.encode(
            DConnPacket(type = DConnMessageType.ANNOUNCE, ttl = 0u, timestampMs = 1_784_000_000_000uL, senderID = sender, payload = "bob".encodeToByteArray()),
        )!!
        assertFailsWith<DConnPacketException.LegacyAnnounceRejectedByPolicy> {
            DConnPacketCodec.decodeAndValidate(legacyAnnounce, PrivacyPolicySnapshot.dconnDefault, nowMs = 1_784_000_000_000uL)
        }

        // Source routes disallowed in RESTRICTED v3 mode
        val routedV3 = DConnPacketCodec.encode(
            DConnPacket(type = DConnMessageType.MESSAGE, ttl = 5u, timestampMs = 1_784_000_000_000uL, senderID = sender, payload = byteArrayOf(1), route = listOf(recipient)),
        )!!
        assertFailsWith<DConnPacketException.SourceRouteDisallowedInRestrictedPrivacyV3> {
            DConnPacketCodec.decodeAndValidate(routedV3, PrivacyPolicySnapshot.dconnDefault, nowMs = 1_784_000_000_000uL)
        }

        // Timestamp out of skew window rejected
        assertFailsWith<DConnPacketException.TimestampOutOfSkewWindow> {
            DConnPacketCodec.decodeAndValidate(paddedWire, PrivacyPolicySnapshot.dconnDefault, nowMs = 1_784_000_500_000uL)
        }

        // Unsupported version rejected cleanly
        val badVer = paddedWire.copyOf().also { it[0] = 99 }
        assertFailsWith<DConnPacketException.UnsupportedVersion> {
            DConnPacketCodec.decode(badVer)
        }
        assertEquals(AnnouncementPrivacyMode.RESTRICTED, PrivacyPolicySnapshot.dconnDefault.announcementMode)
    }

    @Test
    fun fragmentationReassemblesOutOfOrderAndBlocksSmuggling() {
        val clock = TestClock(1_784_000_000_000L)
        val bigPayload = ByteArray(1_300) { (it % 251).toByte() }
        val inner = DConnPacket(
            version = DConnProtocolVersion.DCONN_PRIVACY_V3,
            type = DConnMessageType.MESSAGE,
            ttl = 5u,
            timestampMs = 1_784_000_000_000uL,
            senderID = sender,
            recipientID = recipient,
            payload = bigPayload,
        )
        val unpadded = DConnPacketCodec.encode(inner, padOverride = false)!!
        val fragments = DConnFragmentCodec.fragment(
            serializedPacket = unpadded,
            senderID = sender,
            recipientID = recipient,
            originalType = DConnMessageType.MESSAGE,
            streamID = 77uL,
            timestampMs = 1_784_000_000_000uL,
        )
        assertEquals(3, fragments.size)

        val assembler = DConnFragmentAssembler(clock = clock)
        // Deliver reverse order + duplicate
        assertTrue(assembler.ingest(fragments[2]) is DConnFragmentIngestionResult.Stored)
        assertTrue(assembler.ingest(fragments[2]) is DConnFragmentIngestionResult.Stored)
        assertTrue(assembler.ingest(fragments[0]) is DConnFragmentIngestionResult.Stored)
        val done = assembler.ingest(fragments[1])
        assertTrue(done is DConnFragmentIngestionResult.Reassembled)
        assertEquals(inner, done.packet)

        // Nested fragment/announce smuggling blocked by header parser
        val smuggledPayload = fragments[0].payload.copyOf().also { it[12] = DConnMessageType.ANNOUNCE_V2.rawValue.toByte() }
        val smuggledPacket = fragments[0].copy(payload = smuggledPayload)
        assertEquals(DConnFragmentIngestionResult.RejectedMalformed, assembler.ingest(smuggledPacket))

        // Expiration prunes incomplete assembly after 30s
        assertTrue(assembler.ingest(fragments[0]) is DConnFragmentIngestionResult.Stored)
        assertEquals(1, assembler.activeAssemblyCount)
        clock.advanceSeconds(31.0)
        assertEquals(0, assembler.activeAssemblyCount)
    }

    @Test
    fun relayPolicyEnforcesLinkLocalDegreeCapsAndDirectedForwarding() {
        val announce = DConnPacket(type = DConnMessageType.ANNOUNCE_V2, ttl = 5u, timestampMs = 1uL, senderID = sender, payload = ByteArray(77))
        assertFalse(DConnRelayPolicy.decide(announce, false, false, true, 1).shouldRelay)

        val publicMsg = DConnPacket(type = DConnMessageType.MESSAGE, ttl = 7u, timestampMs = 1uL, senderID = sender, payload = byteArrayOf(1))
        val denseDecision = DConnRelayPolicy.decide(publicMsg, false, false, true, neighborDegree = 8)
        assertTrue(denseDecision.shouldRelay)
        assertEquals(4u.toUByte(), denseDecision.nextTTL) // capped at 5 -> 5-1 = 4

        val directedNoise = DConnPacket(type = DConnMessageType.NOISE_ENCRYPTED, ttl = 6u, timestampMs = 1uL, senderID = sender, recipientID = recipient, payload = byteArrayOf(1))
        val relayDirected = DConnRelayPolicy.decide(directedNoise, false, recipientIsSelf = false, true, neighborDegree = 8)
        assertTrue(relayDirected.shouldRelay)
        assertEquals(5u.toUByte(), relayDirected.nextTTL)
        assertFalse(DConnRelayPolicy.decide(directedNoise, false, recipientIsSelf = true, true, 8).shouldRelay)
    }

    @Test
    fun linkSchedulerAndBuffersRespectBudgetsPrioritiesAndChunking() {
        val clock = TestClock(1_000_000L)
        val scheduler = BLEConnectionScheduler(clock = clock)

        // Fill 5 normal slots (-50..-54 dBm) + 1 fringe (-90 dBm)
        for (i in 0 until 5) {
            clock.advanceSeconds(1.0)
            val d = scheduler.evaluateDiscovery("norm-$i", -55 - i)
            assertTrue(d is BLEConnectDecision.Connect && d.tier == BLELinkSlotTier.NORMAL)
            scheduler.markConnected("norm-$i", -55 - i)
        }
        // 6th normal rejected because 1 slot is reserved for fringe
        clock.advanceSeconds(1.0)
        assertEquals(BLEConnectDecision.RejectBudgetFull, scheduler.evaluateDiscovery("norm-5", -52))

        // Fringe peer claims the 6th slot
        clock.advanceSeconds(1.0)
        val fringeDecision = scheduler.evaluateDiscovery("fringe-1", -90)
        assertTrue(fringeDecision is BLEConnectDecision.Connect && fringeDecision.tier == BLELinkSlotTier.FRINGE)
        scheduler.markConnected("fringe-1", -90)

        // Stronger normal candidate (-45 dBm >= -59 + 6) evicts weakest normal
        clock.advanceSeconds(1.0)
        val evictDecision = scheduler.evaluateDiscovery("strong-norm", -45)
        assertTrue(evictDecision is BLEConnectDecision.Connect && evictDecision.evictPeerHandle == "norm-4")

        // Connect failure applies backoff
        scheduler.markConnectFailed("strong-norm")
        assertTrue(scheduler.evaluateDiscovery("strong-norm", -45) is BLEConnectDecision.DeferCooldown)

        // GATT framing + chunked inbound reassembly + priority outbound queue
        val ping = DConnPhase1PacketBuilder.makePingPacket(sender, "ping", 1_784_000_000_000uL)
        assertTrue(DConnPhase1PacketBuilder.validatePhase1Packet(ping))
        val gattFramed = DConnPhase1PacketBuilder.encodeForGATT(ping)!!

        val inbound = BLEInboundWriteBuffer(clock = clock)
        assertEquals(emptyList(), inbound.appendChunk(gattFramed.copyOfRange(0, 10), "p1"))
        val frames = inbound.appendChunk(gattFramed.copyOfRange(10, gattFramed.size), "p1")!!
        assertEquals(1, frames.size)
        assertEquals(ping, DConnPacketCodec.decode(frames[0]))

        val outbound = BLEOutboundWriteBuffer(clock = clock)
        outbound.enqueue(byteArrayOf(1), "p1", BLEOutboundWritePriority.LOW)
        outbound.enqueue(byteArrayOf(2), "p1", BLEOutboundWritePriority.HIGH)
        outbound.enqueue(byteArrayOf(3), "p1", BLEOutboundWritePriority.NORMAL)
        assertContentEquals(byteArrayOf(2), outbound.dequeueNext("p1"))
        assertContentEquals(byteArrayOf(3), outbound.dequeueNext("p1"))
        assertContentEquals(byteArrayOf(1), outbound.dequeueNext("p1"))
        assertNull(outbound.dequeueNext("p1"))

        val notif = BLEOutboundNotificationBuffer(capCount = 4, maxAttempts = 2)
        assertTrue(notif.enqueue(byteArrayOf(9), "c1"))
        assertNotNull(notif.peek())
        assertTrue(notif.recordRetryOrDropFront())
        assertFalse(notif.recordRetryOrDropFront())
        assertEquals(0, notif.count)
    }
}
