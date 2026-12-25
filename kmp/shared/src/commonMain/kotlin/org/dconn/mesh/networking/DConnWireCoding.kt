package org.dconn.mesh.networking

object DConnBigEndian {
    fun writeUInt16(value: UShort, out: ByteArray, offset: Int) {
        out[offset] = ((value.toInt() ushr 8) and 0xFF).toByte()
        out[offset + 1] = (value.toInt() and 0xFF).toByte()
    }

    fun writeUInt32(value: UInt, out: ByteArray, offset: Int) {
        out[offset] = ((value shr 24) and 0xFFu).toByte()
        out[offset + 1] = ((value shr 16) and 0xFFu).toByte()
        out[offset + 2] = ((value shr 8) and 0xFFu).toByte()
        out[offset + 3] = (value and 0xFFu).toByte()
    }

    fun writeUInt64(value: ULong, out: ByteArray, offset: Int) {
        var v = value
        for (i in 7 downTo 0) {
            out[offset + i] = (v and 0xFFuL).toByte()
            v = v shr 8
        }
    }

    fun appendUInt16(out: MutableList<Byte>, value: UShort) {
        out.add(((value.toInt() ushr 8) and 0xFF).toByte())
        out.add((value.toInt() and 0xFF).toByte())
    }

    fun appendUInt32(out: MutableList<Byte>, value: UInt) {
        out.add(((value shr 24) and 0xFFu).toByte())
        out.add(((value shr 16) and 0xFFu).toByte())
        out.add(((value shr 8) and 0xFFu).toByte())
        out.add((value and 0xFFu).toByte())
    }

    fun appendUInt64(out: MutableList<Byte>, value: ULong) {
        for (shift in 56 downTo 0 step 8) {
            out.add(((value shr shift) and 0xFFuL).toByte())
        }
    }

    fun readUInt16(data: ByteArray, offset: Int = 0, length: Int = data.size - offset): UShort? {
        if (offset < 0 || length != 2 || offset + 2 > data.size) return null
        val hi = data[offset].toInt() and 0xFF
        val lo = data[offset + 1].toInt() and 0xFF
        return ((hi shl 8) or lo).toUShort()
    }

    fun readUInt32(data: ByteArray, offset: Int = 0, length: Int = data.size - offset): UInt? {
        if (offset < 0 || length != 4 || offset + 4 > data.size) return null
        var acc = 0u
        for (i in 0 until 4) {
            acc = (acc shl 8) or data[offset + i].toUByte().toUInt()
        }
        return acc
    }

    fun readUInt64(data: ByteArray, offset: Int = 0, length: Int = data.size - offset): ULong? {
        if (offset < 0 || length != 8 || offset + 8 > data.size) return null
        var acc = 0uL
        for (i in 0 until 8) {
            acc = (acc shl 8) or data[offset + i].toUByte().toULong()
        }
        return acc
    }
}

enum class DConnTLVLengthWidth(val byteCount: Int, val maxValueCount: Int) {
    ONE_BYTE(1, 255),
    TWO_BYTES(2, 65_535),
}

class DConnTLVWriter(
    val lengthWidth: DConnTLVLengthWidth,
    initialCapacity: Int = 0,
) {
    private val buffer = ArrayList<Byte>(initialCapacity)

    val data: ByteArray
        get() = buffer.toByteArray()

    fun append(tag: UByte, value: ByteArray): Boolean {
        if (value.size > lengthWidth.maxValueCount) return false
        buffer.add(tag.toByte())
        when (lengthWidth) {
            DConnTLVLengthWidth.ONE_BYTE -> buffer.add(value.size.toByte())
            DConnTLVLengthWidth.TWO_BYTES -> DConnBigEndian.appendUInt16(buffer, value.size.toUShort())
        }
        for (b in value) buffer.add(b)
        return true
    }

    fun append(tag: UByte, byte: UByte): Boolean {
        buffer.add(tag.toByte())
        when (lengthWidth) {
            DConnTLVLengthWidth.ONE_BYTE -> buffer.add(1)
            DConnTLVLengthWidth.TWO_BYTES -> DConnBigEndian.appendUInt16(buffer, 1u)
        }
        buffer.add(byte.toByte())
        return true
    }

    fun appendUInt16(tag: UByte, value: UShort): Boolean {
        if (2 > lengthWidth.maxValueCount) return false
        buffer.add(tag.toByte())
        when (lengthWidth) {
            DConnTLVLengthWidth.ONE_BYTE -> buffer.add(2)
            DConnTLVLengthWidth.TWO_BYTES -> DConnBigEndian.appendUInt16(buffer, 2u)
        }
        DConnBigEndian.appendUInt16(buffer, value)
        return true
    }

    fun appendUInt64(tag: UByte, value: ULong): Boolean {
        if (8 > lengthWidth.maxValueCount) return false
        buffer.add(tag.toByte())
        when (lengthWidth) {
            DConnTLVLengthWidth.ONE_BYTE -> buffer.add(8)
            DConnTLVLengthWidth.TWO_BYTES -> DConnBigEndian.appendUInt16(buffer, 8u)
        }
        DConnBigEndian.appendUInt64(buffer, value)
        return true
    }
}

sealed interface DConnTLVReadStep {
    data class Entry(val type: UByte, val value: ByteArray) : DConnTLVReadStep {
        override fun equals(other: Any?): Boolean =
            this === other || (other is Entry && type == other.type && value.contentEquals(other.value))

        override fun hashCode(): Int = 31 * type.hashCode() + value.contentHashCode()
    }
    data object End : DConnTLVReadStep
    data object Malformed : DConnTLVReadStep
}

class DConnTLVReader(
    private val data: ByteArray,
    private val lengthWidth: DConnTLVLengthWidth,
    startOffset: Int = 0,
) {
    private var cursor: Int = startOffset.coerceIn(0, data.size)

    fun next(): DConnTLVReadStep {
        val remaining = data.size - cursor
        if (remaining <= 0) return DConnTLVReadStep.End
        val headerSize = 1 + lengthWidth.byteCount
        if (remaining < headerSize) return DConnTLVReadStep.Malformed

        val type = data[cursor++].toUByte()
        val length: Int = when (lengthWidth) {
            DConnTLVLengthWidth.ONE_BYTE -> data[cursor++].toInt() and 0xFF
            DConnTLVLengthWidth.TWO_BYTES -> {
                val hi = data[cursor++].toInt() and 0xFF
                val lo = data[cursor++].toInt() and 0xFF
                (hi shl 8) or lo
            }
        }
        if (data.size - cursor < length) return DConnTLVReadStep.Malformed
        val value = data.copyOfRange(cursor, cursor + length)
        cursor += length
        return DConnTLVReadStep.Entry(type, value)
    }
}
