package org.dconn.mesh.privacy

import org.dconn.mesh.security.CryptoProvider
import org.dconn.mesh.security.platformCryptoProvider

class MetadataPrivacyManager(
    val policy: PrivacyPolicySnapshot = PrivacyPolicySnapshot.dconnDefault,
    private val crypto: CryptoProvider = platformCryptoProvider(),
) {
    companion object {
        const val DEFAULT_ORIGIN_TTL: UByte = 7u
        const val MINIMUM_RANDOMIZED_ORIGIN_TTL: UByte = 4u
        const val MAXIMUM_RANDOMIZED_ORIGIN_TTL: UByte = 7u

        internal fun containsSubarray(haystack: ByteArray, needle: ByteArray): Boolean {
            if (needle.isEmpty() || needle.size > haystack.size) return false
            val limit = haystack.size - needle.size
            for (i in 0..limit) {
                var matched = true
                for (j in needle.indices) {
                    if (haystack[i + j] != needle[j]) {
                        matched = false
                        break
                    }
                }
                if (matched) return true
            }
            return false
        }
    }

    fun shouldPadFrame(isNoiseFrame: Boolean): Boolean =
        if (isNoiseFrame) true else policy.padNonNoiseFrames

    fun selectOriginTTL(
        minimumTTL: UByte = MINIMUM_RANDOMIZED_ORIGIN_TTL,
        maximumTTL: UByte = MAXIMUM_RANDOMIZED_ORIGIN_TTL,
        randomByteGenerator: () -> UByte = { crypto.secureRandomBytes(1)[0].toUByte() },
    ): UByte {
        val clampedMax = minOf(maximumTTL.toInt(), MAXIMUM_RANDOMIZED_ORIGIN_TTL.toInt()).coerceAtLeast(1)
        if (!policy.randomizeOriginTTL) {
            return clampedMax.toUByte()
        }
        val clampedMin = minOf(minimumTTL.toInt().coerceAtLeast(1), clampedMax)
        val span = clampedMax - clampedMin + 1
        if (span <= 1) return clampedMax.toUByte()
        val sample = randomByteGenerator().toInt() % span
        return (clampedMin + sample).toUByte()
    }

    fun applyFramePaddingIfEnabled(frame: ByteArray, isNoiseFrame: Boolean): ByteArray {
        if (!shouldPadFrame(isNoiseFrame) || frame.isEmpty()) return frame
        val target = DConnMessagePadding.optimalBlockSize(frame.size)
        return DConnMessagePadding.pad(frame, toSize = target)
    }

    fun containsSensitiveIdentityMaterial(
        wireBytes: ByteArray,
        forbiddenBuffers: List<ByteArray>,
    ): Boolean {
        for (secret in forbiddenBuffers) {
            if (secret.size >= 16 && containsSubarray(wireBytes, secret)) {
                return true
            }
        }
        return false
    }
}
