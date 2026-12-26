package org.dconn.mesh.ble

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.dconn.mesh.platform.BleRadioState
import java.util.Base64

data class WindowsBleCapabilities(
    val isWindowsHost: Boolean,
    val bridgeAvailable: Boolean,
    val hasAdapter: Boolean = false,
    val isLowEnergySupported: Boolean = false,
    val isCentralSupported: Boolean = false,
    val isPeripheralSupported: Boolean = false,
    val isExtendedAdvertisingSupported: Boolean = false,
    val maxAdvDataLength: Int = 0,
    val radioName: String = "",
    val radioState: BleRadioState = BleRadioState.UNKNOWN,
    val diagnosticMessage: String = "",
) {
    val canScanAndConnect: Boolean
        get() = isWindowsHost && bridgeAvailable && hasAdapter && isLowEnergySupported &&
            isCentralSupported && radioState == BleRadioState.POWERED_ON

    val canOperateFullMesh: Boolean
        get() = canScanAndConnect && isPeripheralSupported
}

sealed interface WindowsBleIpcEvent {
    data class Capabilities(val capabilities: WindowsBleCapabilities) : WindowsBleIpcEvent
    data class RadioStateChanged(val state: BleRadioState) : WindowsBleIpcEvent
    data class PeerDiscovered(val peerHandle: String, val rssi: Int) : WindowsBleIpcEvent
    data class PeerConnected(val peerHandle: String) : WindowsBleIpcEvent
    data class PeerDisconnected(val peerHandle: String) : WindowsBleIpcEvent
    data class ChunkReceived(val peerHandle: String, val chunkBytes: ByteArray) : WindowsBleIpcEvent {
        override fun equals(other: Any?): Boolean =
            this === other || (other is ChunkReceived && peerHandle == other.peerHandle && chunkBytes.contentEquals(other.chunkBytes))

        override fun hashCode(): Int = 31 * peerHandle.hashCode() + chunkBytes.contentHashCode()
    }
    data class BridgeError(val code: String, val message: String) : WindowsBleIpcEvent
}

object WindowsBleIpcCodec {
    private val json = Json { ignoreUnknownKeys = true }

    fun encodeProbeCommand(): String =
        buildJsonObject {
            put("v", 1)
            put("op", "probe")
        }.toString()

    fun encodeStartCommand(serviceUuid: String, characteristicUuid: String): String =
        buildJsonObject {
            put("v", 1)
            put("op", "start")
            put("serviceUuid", serviceUuid)
            put("characteristicUuid", characteristicUuid)
        }.toString()

    fun encodeConnectCommand(peerHandle: String): String =
        buildJsonObject {
            put("v", 1)
            put("op", "connect")
            put("peerHandle", peerHandle)
        }.toString()

    fun encodeDisconnectCommand(peerHandle: String): String =
        buildJsonObject {
            put("v", 1)
            put("op", "disconnect")
            put("peerHandle", peerHandle)
        }.toString()

    fun encodeSendCommand(peerHandle: String?, framedBytes: ByteArray): String =
        buildJsonObject {
            put("v", 1)
            put("op", "send")
            if (peerHandle != null) put("peerHandle", peerHandle)
            put("frameBase64", Base64.getEncoder().encodeToString(framedBytes))
        }.toString()

    fun encodeStopCommand(): String =
        buildJsonObject {
            put("v", 1)
            put("op", "stop")
        }.toString()

    fun mapRadioState(raw: String?): BleRadioState = when (raw?.uppercase()) {
        "POWERED_ON", "ON" -> BleRadioState.POWERED_ON
        "POWERED_OFF", "OFF", "DISABLED" -> BleRadioState.POWERED_OFF
        "UNSUPPORTED" -> BleRadioState.UNSUPPORTED
        "UNAUTHORIZED" -> BleRadioState.UNAUTHORIZED
        else -> BleRadioState.UNKNOWN
    }

    fun parseEvent(jsonLine: String, isWindowsHost: Boolean = true): WindowsBleIpcEvent? {
        val obj: JsonObject = try {
            json.parseToJsonElement(jsonLine).jsonObject
        } catch (_: Exception) {
            return null
        }
        val version = (obj["v"] as? JsonPrimitive)?.intOrNull ?: return null
        if (version != 1) return null
        val eventName = obj["event"]?.jsonPrimitive?.content ?: return null

        return when (eventName) {
            "capabilities" -> WindowsBleIpcEvent.Capabilities(
                WindowsBleCapabilities(
                    isWindowsHost = isWindowsHost,
                    bridgeAvailable = true,
                    hasAdapter = obj.boolField("hasAdapter"),
                    isLowEnergySupported = obj.boolField("hasLe"),
                    isCentralSupported = obj.boolField("hasCentral"),
                    isPeripheralSupported = obj.boolField("hasPeripheral"),
                    isExtendedAdvertisingSupported = obj.boolField("hasExtendedAdv"),
                    maxAdvDataLength = obj.intField("maxAdvLen"),
                    radioName = obj.strField("radioName"),
                    radioState = mapRadioState(obj.strField("radioState")),
                    diagnosticMessage = obj.strField("error"),
                ),
            )
            "radio_state" -> WindowsBleIpcEvent.RadioStateChanged(mapRadioState(obj.strField("state")))
            "peer_discovered" -> {
                val handle = obj.strField("peerHandle")
                val rssi = (obj["rssi"] as? JsonPrimitive)?.intOrNull ?: return null
                if (handle.isBlank()) return null
                WindowsBleIpcEvent.PeerDiscovered(handle, rssi)
            }
            "peer_connected" -> {
                val handle = obj.strField("peerHandle")
                if (handle.isBlank()) return null
                WindowsBleIpcEvent.PeerConnected(handle)
            }
            "peer_disconnected" -> {
                val handle = obj.strField("peerHandle")
                if (handle.isBlank()) return null
                WindowsBleIpcEvent.PeerDisconnected(handle)
            }
            "chunk_received" -> {
                val handle = obj.strField("peerHandle")
                val b64 = obj.strField("chunkBase64")
                if (handle.isBlank() || b64.isBlank()) return null
                val bytes = try {
                    Base64.getDecoder().decode(b64)
                } catch (_: Exception) {
                    return null
                }
                WindowsBleIpcEvent.ChunkReceived(handle, bytes)
            }
            "error" -> WindowsBleIpcEvent.BridgeError(
                code = obj.strField("code").ifBlank { "BRIDGE_ERROR" },
                message = obj.strField("message"),
            )
            else -> null
        }
    }

    private fun JsonObject.strField(name: String): String =
        (this[name] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: ""

    private fun JsonObject.boolField(name: String): Boolean =
        (this[name] as? JsonPrimitive)?.booleanOrNull ?: false

    private fun JsonObject.intField(name: String): Int =
        (this[name] as? JsonPrimitive)?.intOrNull ?: 0
}
