package org.dconn.mesh

/**
 * Authoritative protocol & BLE GATT identifiers matching Swift `DConnCore`
 * (`DConn/Networking/NetworkingLayer.swift` and `DConn/Identity/IdentityDerivationService.swift`).
 *
 * Kept strictly isolated from BitChat UUIDs (`F47B5E2D-...`).
 */
object DConnSharedInfo {
    const val APP_NAME = "DConn"
    const val BUNDLE_ID = "org.dconn.mesh"
    const val MIGRATION_PHASE = "v1.0 — KMP Android & Windows"

    // Dedicated DConn GATT Service & Characteristic UUIDs
    const val BLE_SERVICE_UUID = "D8C0AA01-7B2E-4F19-9A3C-5E7D2B8F1001"
    const val BLE_CHARACTERISTIC_UUID = "D8C0AA02-7B2E-4F19-9A3C-5E7D2B8F1002"

    // Domain separation & cryptographic widths (preserved unchanged for Phase B porting)
    const val DEVICE_SECRET_BYTES = 32
    const val APPLICATION_PSEUDONYM_BYTES = 16
    const val NETWORK_PRESENCE_ID_BYTES = 8
    const val TAG_SLOT_COUNT = 8
    const val TAG_BLOCK_BYTES = 64

    const val CONTEXT_APP_IDENTITY = "dconn-app-identity-v1"
    const val CONTEXT_WIRE_PRESENCE = "dconn-wire-presence-v1"
    const val CONTEXT_PAIRWISE_RECOGNITION = "dconn-pairwise-recognition-v1"
    const val CONTEXT_IDENTITY_TRANSITION = "dconn-identity-transition-v1"
    const val CONTEXT_CHALLENGE = "dconn-challenge-v1"
    const val CONTEXT_VERIFY_RESPONSE = "dconn-verify-resp-v1"

    // Packet versions
    const val PROTOCOL_VERSION_LEGACY_V1: Byte = 1
    const val PROTOCOL_VERSION_SOURCE_ROUTED_V2: Byte = 2
    const val PROTOCOL_VERSION_PRIVACY_V3: Byte = 3
}
