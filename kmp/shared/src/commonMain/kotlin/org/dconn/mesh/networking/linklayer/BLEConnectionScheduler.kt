package org.dconn.mesh.networking.linklayer

import org.dconn.mesh.platform.Clock
import org.dconn.mesh.platform.PlatformLock
import kotlin.math.pow

enum class BLELinkSlotTier {
    NORMAL,
    FRINGE,
}

data class BLEActiveLinkInfo(
    val peerHandle: String,
    var rssi: Int,
    val tier: BLELinkSlotTier,
    val connectedAtMillis: Long,
)

sealed interface BLEConnectDecision {
    data class Connect(val tier: BLELinkSlotTier, val evictPeerHandle: String?) : BLEConnectDecision
    data class DeferCooldown(val untilMillis: Long) : BLEConnectDecision
    data object RejectBelowRSSI : BLEConnectDecision
    data object RejectBudgetFull : BLEConnectDecision
    data object AlreadyConnectedOrPending : BLEConnectDecision
}

/**
 * Thread-safe BLE central connection scheduler enforcing 5 normal + 1 fringe link budget and backoff.
 */
class BLEConnectionScheduler(
    maxLinks: Int = DConnTransportConfig.BLE_MAX_CENTRAL_LINKS,
    reservedFringeLinks: Int = DConnTransportConfig.BLE_RESERVED_FRINGE_LINKS,
    private val rssiFloor: Int = DConnTransportConfig.BLE_FRINGE_LINK_RSSI_FLOOR,
    private val fringeCeiling: Int = DConnTransportConfig.BLE_FRINGE_LINK_RSSI_CEILING,
    private val clock: Clock,
) {
    private data class PeerAttemptState(
        var lastAttemptAtMillis: Long,
        var failureCount: Int,
        var cooldownUntilMillis: Long,
    )

    private val maxLinks = maxLinks.coerceAtLeast(1)
    private val reservedFringeLinks = reservedFringeLinks.coerceIn(0, this.maxLinks - 1)

    private val lock = PlatformLock()
    private val activeLinks = mutableMapOf<String, BLEActiveLinkInfo>()
    private val pendingConnects = mutableSetOf<String>()
    private val attemptStates = mutableMapOf<String, PeerAttemptState>()
    private var lastGlobalConnectAtMillis: Long? = null

    val activeLinkCount: Int get() = lock.withLock { activeLinks.size }
    val pendingConnectCount: Int get() = lock.withLock { pendingConnects.size }

    fun tierForRSSI(rssi: Int): BLELinkSlotTier? {
        if (rssi < rssiFloor || rssi > 0) return null
        return if (rssi <= fringeCeiling) BLELinkSlotTier.FRINGE else BLELinkSlotTier.NORMAL
    }

    fun evaluateDiscovery(
        peerHandle: String,
        rssi: Int,
        nowMillis: Long = clock.currentTimeMillis(),
    ): BLEConnectDecision {
        val tier = tierForRSSI(rssi) ?: return BLEConnectDecision.RejectBelowRSSI

        return lock.withLock {
            if (activeLinks.containsKey(peerHandle) || pendingConnects.contains(peerHandle)) {
                return@withLock BLEConnectDecision.AlreadyConnectedOrPending
            }

            val attempt = attemptStates[peerHandle]
            if (attempt != null && nowMillis < attempt.cooldownUntilMillis) {
                return@withLock BLEConnectDecision.DeferCooldown(attempt.cooldownUntilMillis)
            }

            val lastGlobal = lastGlobalConnectAtMillis
            if (lastGlobal != null && nowMillis - lastGlobal < DConnTransportConfig.BLE_CONNECT_RATE_LIMIT_MILLIS) {
                return@withLock BLEConnectDecision.DeferCooldown(
                    lastGlobal + DConnTransportConfig.BLE_CONNECT_RATE_LIMIT_MILLIS,
                )
            }

            val normalCap = maxLinks - reservedFringeLinks
            val currentNormal = activeLinks.values.count { it.tier == BLELinkSlotTier.NORMAL }
            val currentFringe = activeLinks.values.count { it.tier == BLELinkSlotTier.FRINGE }
            val totalUsed = activeLinks.size + pendingConnects.size

            var evictPeer: String? = null
            if (totalUsed >= maxLinks) {
                if (tier == BLELinkSlotTier.NORMAL) {
                    val weakest = activeLinks.values
                        .filter { it.tier == BLELinkSlotTier.NORMAL }
                        .minByOrNull { it.rssi }
                    if (weakest != null && rssi >= weakest.rssi + 6) {
                        evictPeer = weakest.peerHandle
                    } else {
                        return@withLock BLEConnectDecision.RejectBudgetFull
                    }
                } else {
                    if (currentFringe < reservedFringeLinks) {
                        val weakestNormal = activeLinks.values
                            .filter { it.tier == BLELinkSlotTier.NORMAL }
                            .minByOrNull { it.rssi }
                            ?: return@withLock BLEConnectDecision.RejectBudgetFull
                        evictPeer = weakestNormal.peerHandle
                    } else {
                        val weakestFringe = activeLinks.values
                            .filter { it.tier == BLELinkSlotTier.FRINGE }
                            .minByOrNull { it.rssi }
                        if (weakestFringe != null && rssi >= weakestFringe.rssi + 6) {
                            evictPeer = weakestFringe.peerHandle
                        } else {
                            return@withLock BLEConnectDecision.RejectBudgetFull
                        }
                    }
                }
            } else if (tier == BLELinkSlotTier.NORMAL && currentNormal >= normalCap && reservedFringeLinks > 0) {
                if (currentFringe == 0 && totalUsed >= normalCap) {
                    return@withLock BLEConnectDecision.RejectBudgetFull
                }
            }

            if (evictPeer != null) {
                activeLinks.remove(evictPeer)
            }
            pendingConnects.add(peerHandle)
            lastGlobalConnectAtMillis = nowMillis
            BLEConnectDecision.Connect(tier, evictPeer)
        }
    }

    fun markConnected(peerHandle: String, rssi: Int, nowMillis: Long = clock.currentTimeMillis()) {
        val tier = tierForRSSI(rssi) ?: BLELinkSlotTier.FRINGE
        lock.withLock {
            pendingConnects.remove(peerHandle)
            attemptStates.remove(peerHandle)
            activeLinks[peerHandle] = BLEActiveLinkInfo(peerHandle, rssi, tier, nowMillis)
        }
    }

    fun markConnectFailed(peerHandle: String, nowMillis: Long = clock.currentTimeMillis()) {
        lock.withLock {
            pendingConnects.remove(peerHandle)
            val prevFailures = attemptStates[peerHandle]?.failureCount ?: 0
            val nextFailures = minOf(prevFailures + 1, 10)
            val backoff = minOf(
                (DConnTransportConfig.BLE_INITIAL_RECONNECT_BACKOFF_MILLIS.toDouble() * 2.0.pow(nextFailures - 1)).toLong(),
                DConnTransportConfig.BLE_MAX_RECONNECT_BACKOFF_MILLIS,
            )
            attemptStates[peerHandle] = PeerAttemptState(nowMillis, nextFailures, nowMillis + backoff)
        }
    }

    fun markDisconnected(peerHandle: String, nowMillis: Long = clock.currentTimeMillis()) {
        lock.withLock {
            pendingConnects.remove(peerHandle)
            activeLinks.remove(peerHandle)
            attemptStates[peerHandle] = PeerAttemptState(
                lastAttemptAtMillis = nowMillis,
                failureCount = 0,
                cooldownUntilMillis = nowMillis + DConnTransportConfig.BLE_INITIAL_RECONNECT_BACKOFF_MILLIS,
            )
        }
    }

    fun updateRSSI(peerHandle: String, rssi: Int) {
        lock.withLock {
            activeLinks[peerHandle]?.let { it.rssi = rssi }
        }
    }

    fun activePeers(): List<BLEActiveLinkInfo> = lock.withLock { activeLinks.values.map { it.copy() } }
}
