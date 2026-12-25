package org.dconn.mesh.privacy

/**
 * PKCS#7-style 256-byte-bucket padding to obscure exact message length up to 2048 bytes.
 *
 * Every bucket step (`256, 512, ..., 2048`) keeps required padding strictly within
 * `0..255` bytes, eliminating unpadded gaps present with exponential bucket widths.
 */
object DConnMessagePadding {
    val blockSizes: List<Int> = listOf(256, 512, 768, 1024, 1280, 1536, 1792, 2048)

    fun pad(data: ByteArray, toSize: Int): ByteArray {
        val oldCount = data.size
        if (oldCount >= toSize) return data.copyOf()
        val paddingNeeded = toSize - oldCount
        if (paddingNeeded <= 0 || paddingNeeded > 255) return data.copyOf()

        val out = ByteArray(toSize)
        data.copyInto(out, destinationOffset = 0)
        val padByte = paddingNeeded.toByte()
        for (i in oldCount until toSize) {
            out[i] = padByte
        }
        return out
    }

    /** Returns the unpadded prefix length when valid PKCS#7 padding is present, or `null`. */
    fun unpaddedCount(data: ByteArray): Int? {
        val count = data.size
        if (count <= 0) return null
        val last = data[count - 1]
        val paddingLength = last.toInt() and 0xFF
        if (paddingLength <= 0 || paddingLength > count) return null
        val startIdx = count - paddingLength
        for (i in startIdx until count) {
            if (data[i] != last) return null
        }
        return startIdx
    }

    fun unpad(data: ByteArray): ByteArray {
        val len = unpaddedCount(data) ?: return data.copyOf()
        return data.copyOfRange(0, len)
    }

    /** Selects the smallest 256-byte bucket `>= dataSize`, or `dataSize` if larger than 2048 bytes. */
    fun optimalBlockSize(forSize: Int): Int {
        for (blockSize in blockSizes) {
            if (forSize <= blockSize) return blockSize
        }
        return forSize
    }
}
