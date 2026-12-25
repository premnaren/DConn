package org.dconn.mesh.networking.linklayer

object DConnTransportConfig {
    // Link Budgets & Fringe Reservation (5 normal + 1 fringe = 6 max)
    const val BLE_MAX_CENTRAL_LINKS = 6
    const val BLE_RESERVED_FRINGE_LINKS = 1

    // RSSI Admission Thresholds (dBm)
    const val BLE_FRINGE_LINK_RSSI_CEILING = -85
    const val BLE_FRINGE_LINK_RSSI_FLOOR = -95
    const val BLE_DYNAMIC_RSSI_THRESHOLD_DEFAULT = -90

    // Duty Cycle, Connect Rate Limiting & Backoff
    const val BLE_DUTY_ON_DURATION_SECONDS = 5.0
    const val BLE_DUTY_OFF_DURATION_SECONDS = 10.0
    const val BLE_ANNOUNCE_MIN_INTERVAL_SECONDS = 1.0
    const val BLE_CONNECT_RATE_LIMIT_MILLIS = 500L
    const val BLE_CONNECT_TIMEOUT_SECONDS = 8.0
    const val BLE_INITIAL_RECONNECT_BACKOFF_MILLIS = 1_000L
    const val BLE_MAX_RECONNECT_BACKOFF_MILLIS = 32_000L
    const val BLE_CONNECTION_CANDIDATES_MAX = 100

    // MTU, Fragmentation & Buffer Caps
    const val BLE_DEFAULT_FRAGMENT_SIZE = 469
    const val BLE_INBOUND_WRITE_BUFFER_CAP_BYTES = 1_048_576
    const val BLE_PENDING_WRITE_BUFFER_CAP_BYTES = 1_000_000
    const val BLE_PENDING_NOTIFICATIONS_CAP_COUNT = 128
    const val BLE_NOTIFICATION_RETRY_DELAY_MS = 25
    const val BLE_NOTIFICATION_RETRY_MAX_ATTEMPTS = 80
    const val BLE_ASSEMBLER_STALL_RESET_MS = 250
}
