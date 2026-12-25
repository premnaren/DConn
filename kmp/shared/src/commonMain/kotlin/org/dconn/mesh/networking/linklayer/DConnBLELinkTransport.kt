package org.dconn.mesh.networking.linklayer

import org.dconn.mesh.identity.NetworkPresenceID
import org.dconn.mesh.networking.DConnMessageType
import org.dconn.mesh.networking.DConnPacket
import org.dconn.mesh.networking.DConnPacketCodec
import org.dconn.mesh.networking.DConnPacketPayloadLimits
import org.dconn.mesh.networking.DConnProtocolVersion

object DConnPhase1PacketBuilder {
    fun makePingPacket(
        sessionWireID: NetworkPresenceID,
        text: String,
        timestampMs: ULong,
    ): DConnPacket = DConnPacket(
        version = DConnProtocolVersion.DCONN_PRIVACY_V3,
        type = DConnMessageType.MESSAGE,
        ttl = 1u,
        timestampMs = timestampMs,
        senderID = sessionWireID,
        payload = text.encodeToByteArray(),
    )

    fun encodeForGATT(packet: DConnPacket): ByteArray? {
        val wire = DConnPacketCodec.encode(packet) ?: return null
        return BLEInboundWriteBuffer.frameForGATTWrite(wire)
    }

    fun validatePhase1Packet(packet: DConnPacket): Boolean {
        if (packet.version != DConnProtocolVersion.DCONN_PRIVACY_V3 &&
            packet.version != DConnProtocolVersion.SOURCE_ROUTED_V2
        ) {
            return false
        }
        return packet.payload.isNotEmpty() &&
            packet.payload.size <= DConnPacketPayloadLimits.ceiling(packet.type)
    }
}
