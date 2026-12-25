package org.dconn.mesh.identity

import kotlinx.serialization.Serializable
import org.dconn.mesh.platform.PlatformLock
import kotlin.math.floor
import kotlin.math.max
import kotlin.math.min

sealed class EpochConfigurationException(message: String) : IllegalArgumentException(message) {
    class InvalidRotationInterval : EpochConfigurationException("Invalid epoch rotation interval")
    class InvalidGraceWindow : EpochConfigurationException("Invalid epoch grace window")
    class InvalidBoundaryTolerance : EpochConfigurationException("Invalid boundary tolerance epochs")
}

@Serializable
data class EpochConfiguration(
    val rotationIntervalSeconds: Double,
    val originTimestampSeconds: Double = 0.0,
    val boundaryToleranceEpochs: ULong = 1uL,
    val graceWindowSeconds: Double = 60.0,
    val enforceMonotonicEpoch: Boolean = true,
) {
    init {
        if (!rotationIntervalSeconds.isFinite() ||
            rotationIntervalSeconds < MINIMUM_INTERVAL_SECONDS ||
            rotationIntervalSeconds > MAXIMUM_INTERVAL_SECONDS ||
            !originTimestampSeconds.isFinite()
        ) {
            throw EpochConfigurationException.InvalidRotationInterval()
        }
        if (!graceWindowSeconds.isFinite() || graceWindowSeconds < 0.0) {
            throw EpochConfigurationException.InvalidGraceWindow()
        }
        if (boundaryToleranceEpochs > MAXIMUM_BOUNDARY_TOLERANCE_EPOCHS) {
            throw EpochConfigurationException.InvalidBoundaryTolerance()
        }
    }

    val effectiveGraceWindowSeconds: Double
        get() = min(graceWindowSeconds, rotationIntervalSeconds / 2.0)

    companion object {
        const val MINIMUM_INTERVAL_SECONDS = 1.0
        const val RECOMMENDED_MINIMUM_INTERVAL_SECONDS = 60.0
        const val MAXIMUM_INTERVAL_SECONDS = 86_400.0
        val MAXIMUM_BOUNDARY_TOLERANCE_EPOCHS: ULong = 12uL

        val highPrivacy = EpochConfiguration(900.0, 0.0, 1uL, 45.0, true)
        val balanced = EpochConfiguration(3600.0, 0.0, 1uL, 60.0, true)
        val lowChurn = EpochConfiguration(14_400.0, 0.0, 1uL, 90.0, true)

        fun create(
            rotationIntervalSeconds: Double,
            originTimestampSeconds: Double = 0.0,
            boundaryToleranceEpochs: ULong = 1uL,
            graceWindowSeconds: Double = 60.0,
            enforceMonotonicEpoch: Boolean = true,
        ): EpochConfiguration {
            val raw = EpochConfiguration(
                rotationIntervalSeconds = rotationIntervalSeconds,
                originTimestampSeconds = originTimestampSeconds,
                boundaryToleranceEpochs = boundaryToleranceEpochs,
                graceWindowSeconds = graceWindowSeconds,
                enforceMonotonicEpoch = enforceMonotonicEpoch,
            )
            return raw.copy(graceWindowSeconds = min(raw.graceWindowSeconds, raw.rotationIntervalSeconds / 2.0))
        }
    }
}

data class EpochSnapshot(
    val epoch: ULong,
    val epochBytesBE: ByteArray,
    val windowStartSeconds: Double,
    val windowEndSeconds: Double,
    val remainingSeconds: Double,
    val isInGraceOverlap: Boolean,
    val didDetectRollback: Boolean = false,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is EpochSnapshot) return false
        return epoch == other.epoch &&
            epochBytesBE.contentEquals(other.epochBytesBE) &&
            windowStartSeconds == other.windowStartSeconds &&
            windowEndSeconds == other.windowEndSeconds &&
            remainingSeconds == other.remainingSeconds &&
            isInGraceOverlap == other.isInGraceOverlap &&
            didDetectRollback == other.didDetectRollback
    }

    override fun hashCode(): Int {
        var r = epoch.hashCode()
        r = 31 * r + epochBytesBE.contentHashCode()
        r = 31 * r + windowStartSeconds.hashCode()
        r = 31 * r + windowEndSeconds.hashCode()
        r = 31 * r + isInGraceOverlap.hashCode()
        r = 31 * r + didDetectRollback.hashCode()
        return r
    }
}

data class EpochClockObservation(
    val wallClockEpoch: ULong,
    val effectiveEpoch: ULong,
    val didDetectRollback: Boolean,
)

class EpochManager(
    configuration: EpochConfiguration = EpochConfiguration.balanced,
    initialHighestIssuedEpoch: ULong? = null,
) {
    private val lock = PlatformLock()
    private var _configuration: EpochConfiguration = configuration
    private var _highestIssuedEpoch: ULong? = initialHighestIssuedEpoch

    val configuration: EpochConfiguration
        get() = lock.withLock { _configuration }

    val highestIssuedEpoch: ULong?
        get() = lock.withLock { _highestIssuedEpoch }

    fun updateConfiguration(newConfiguration: EpochConfiguration) {
        lock.withLock { _configuration = newConfiguration }
    }

    fun restoreHighestIssuedEpoch(epoch: ULong?) {
        lock.withLock {
            _highestIssuedEpoch = if (epoch != null) {
                val cur = _highestIssuedEpoch
                if (cur != null && cur > epoch) cur else epoch
            } else {
                null
            }
        }
    }

    fun observeClockEpoch(unixSeconds: Double): EpochClockObservation = lock.withLock {
        val cfg = _configuration
        val wallClock = epoch(atUnixSeconds = unixSeconds, configuration = cfg)
        val previous = _highestIssuedEpoch
        val rollback = previous != null && wallClock < previous
        val effective = if (cfg.enforceMonotonicEpoch && previous != null) {
            if (wallClock > previous) wallClock else previous
        } else {
            wallClock
        }
        _highestIssuedEpoch = if (previous != null && previous > effective) previous else effective
        EpochClockObservation(wallClock, effective, rollback)
    }

    fun peekEffectiveEpoch(unixSeconds: Double): ULong = lock.withLock {
        val cfg = _configuration
        val wallClock = epoch(atUnixSeconds = unixSeconds, configuration = cfg)
        val previous = _highestIssuedEpoch
        if (cfg.enforceMonotonicEpoch && previous != null && previous > wallClock) previous else wallClock
    }

    fun snapshot(atUnixSeconds: Double): EpochSnapshot {
        val (cfg, obs) = lock.withLock {
            val c = _configuration
            val wall = epoch(atUnixSeconds = atUnixSeconds, configuration = c)
            val prev = _highestIssuedEpoch
            val rollback = prev != null && wall < prev
            val eff = if (c.enforceMonotonicEpoch && prev != null && prev > wall) prev else wall
            _highestIssuedEpoch = if (prev != null && prev > eff) prev else eff
            c to EpochClockObservation(wall, eff, rollback)
        }
        val activeEpoch = obs.effectiveEpoch
        val startSec = cfg.originTimestampSeconds + activeEpoch.toDouble() * cfg.rotationIntervalSeconds
        val endSec = startSec + cfg.rotationIntervalSeconds
        val elapsedInWindow = max(0.0, atUnixSeconds - startSec)
        val remaining = max(0.0, endSec - atUnixSeconds)
        val grace = cfg.effectiveGraceWindowSeconds
        val inGrace = activeEpoch > 0uL && !obs.didDetectRollback && grace > 0.0 && elapsedInWindow < grace

        return EpochSnapshot(
            epoch = activeEpoch,
            epochBytesBE = encodeEpochBigEndian(activeEpoch),
            windowStartSeconds = startSec,
            windowEndSeconds = endSec,
            remainingSeconds = remaining,
            isInGraceOverlap = inGrace,
            didDetectRollback = obs.didDetectRollback,
        )
    }

    fun candidateEpochs(aroundUnixSeconds: Double): List<ULong> {
        val cfg = lock.withLock { _configuration }
        return candidateEpochs(aroundUnixSeconds = aroundUnixSeconds, configuration = cfg)
    }

    fun isEpochWithinWindow(candidate: ULong, atUnixSeconds: Double): Boolean {
        val cfg = lock.withLock { _configuration }
        return isEpochWithinWindow(candidate, atUnixSeconds = atUnixSeconds, configuration = cfg)
    }

    companion object {
        fun epoch(atUnixSeconds: Double, configuration: EpochConfiguration): ULong {
            val elapsed = max(0.0, atUnixSeconds - configuration.originTimestampSeconds)
            if (!elapsed.isFinite()) return 0uL
            val quantized = floor(elapsed / configuration.rotationIntervalSeconds)
            if (quantized < 0.0) return 0uL
            if (quantized >= 18446744073709551616.0) return ULong.MAX_VALUE
            return quantized.toULong()
        }

        fun encodeEpochBigEndian(epoch: ULong): ByteArray {
            val out = ByteArray(8)
            var v = epoch
            for (i in 7 downTo 0) {
                out[i] = (v and 0xFFuL).toByte()
                v = v shr 8
            }
            return out
        }

        fun decodeEpochBigEndian(data: ByteArray): ULong? {
            if (data.size != 8) return null
            var acc = 0uL
            for (b in data) {
                acc = (acc shl 8) or (b.toUByte().toULong())
            }
            return acc
        }

        fun candidateEpochRange(
            aroundUnixSeconds: Double,
            configuration: EpochConfiguration,
        ): Pair<ULong, ULong> {
            val center = epoch(atUnixSeconds = aroundUnixSeconds, configuration = configuration)
            val tol = minOf(configuration.boundaryToleranceEpochs, EpochConfiguration.MAXIMUM_BOUNDARY_TOLERANCE_EPOCHS)
            val low = if (center > tol) center - tol else 0uL
            val high = if (center <= ULong.MAX_VALUE - tol) center + tol else ULong.MAX_VALUE
            return low to high
        }

        fun candidateEpochs(
            aroundUnixSeconds: Double,
            configuration: EpochConfiguration,
        ): List<ULong> {
            val (low, high) = candidateEpochRange(aroundUnixSeconds, configuration)
            val out = mutableListOf<ULong>()
            var cur = low
            while (true) {
                out.add(cur)
                if (cur == high) break
                cur += 1uL
            }
            return out
        }

        fun isEpochWithinWindow(
            candidate: ULong,
            atUnixSeconds: Double,
            configuration: EpochConfiguration,
        ): Boolean {
            val (low, high) = candidateEpochRange(atUnixSeconds, configuration)
            return candidate in low..high
        }
    }
}
