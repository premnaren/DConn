//
// DConnWireCoding.swift
// DConnNetworking
//
// Adapted from BitChat `TLVCoding.swift` (Permissionless Tech, Unlicense / Public Domain).
// Provides safe big-endian integer helpers and bounds-checked 1-byte / 2-byte TLV codecs.
//

import Foundation

public extension Data {
    /// Appends a fixed-width integer in network byte order (big-endian).
    mutating func dconnAppendBigEndian<T: FixedWidthInteger>(_ value: T) {
        var big = value.bigEndian
        Swift.withUnsafeBytes(of: &big) { append(contentsOf: $0) }
    }
}

public extension Collection where Element == UInt8 {
    /// Decodes a fixed-width unsigned integer from exact-width big-endian bytes.
    func dconnReadBigEndian<T: FixedWidthInteger & UnsignedInteger>(_ _: T.Type = T.self) -> T? {
        let width = MemoryLayout<T>.size
        guard count == width else { return nil }
        var acc: T = 0
        for byte in self {
            acc = (acc << 8) | T(byte)
        }
        return acc
    }
}

/// Byte width of the TLV length field.
public enum DConnTLVLengthWidth: Sendable {
    case oneByte
    case twoBytes

    public var byteCount: Int {
        switch self {
        case .oneByte: return 1
        case .twoBytes: return 2
        }
    }

    public var maxValueCount: Int {
        switch self {
        case .oneByte: return Int(UInt8.max)
        case .twoBytes: return Int(UInt16.max)
        }
    }
}

/// Safe bounds-checked TLV encoder. Rejects oversized entries instead of truncating integer widths.
public struct DConnTLVWriter: Sendable {
    public private(set) var data: Data
    public let lengthWidth: DConnTLVLengthWidth

    public init(lengthWidth: DConnTLVLengthWidth, capacity: Int = 0) {
        self.lengthWidth = lengthWidth
        self.data = Data()
        if capacity > 0 {
            self.data.reserveCapacity(capacity)
        }
    }

    @discardableResult
    public mutating func append(_ tag: UInt8, _ value: Data) -> Bool {
        guard value.count <= lengthWidth.maxValueCount else { return false }
        data.append(tag)
        switch lengthWidth {
        case .oneByte:
            data.append(UInt8(value.count))
        case .twoBytes:
            data.dconnAppendBigEndian(UInt16(value.count))
        }
        data.append(value)
        return true
    }

    @discardableResult
    public mutating func append(_ tag: UInt8, byte: UInt8) -> Bool {
        data.append(tag)
        switch lengthWidth {
        case .oneByte:
            data.append(1)
        case .twoBytes:
            data.dconnAppendBigEndian(UInt16(1))
        }
        data.append(byte)
        return true
    }

    @discardableResult
    public mutating func append<T: FixedWidthInteger>(_ tag: UInt8, bigEndian value: T) -> Bool {
        let width = MemoryLayout<T>.size
        guard width <= lengthWidth.maxValueCount else { return false }
        data.append(tag)
        switch lengthWidth {
        case .oneByte:
            data.append(UInt8(width))
        case .twoBytes:
            data.dconnAppendBigEndian(UInt16(width))
        }
        data.dconnAppendBigEndian(value)
        return true
    }
}

/// Step yielded by `DConnTLVReader`.
public enum DConnTLVReadStep: Equatable, Sendable {
    case entry(type: UInt8, value: Data)
    case end
    case malformed
}

/// Bounds-checked TLV iterator for untrusted wire inputs.
public struct DConnTLVReader: Sendable {
    private let data: Data
    private let lengthWidth: DConnTLVLengthWidth
    private var cursor: Data.Index

    public init(_ data: Data, lengthWidth: DConnTLVLengthWidth, startOffset: Int = 0) {
        self.data = data
        self.lengthWidth = lengthWidth
        self.cursor = data.index(data.startIndex, offsetBy: min(max(0, startOffset), data.count))
    }

    public mutating func next() -> DConnTLVReadStep {
        let remaining = data.distance(from: cursor, to: data.endIndex)
        guard remaining > 0 else { return .end }
        let headerSize = 1 + lengthWidth.byteCount
        guard remaining >= headerSize else {
            return .malformed
        }

        let type = data[cursor]
        cursor = data.index(after: cursor)

        let length: Int
        switch lengthWidth {
        case .oneByte:
            length = Int(data[cursor])
            cursor = data.index(after: cursor)
        case .twoBytes:
            let hi = Int(data[cursor])
            let lo = Int(data[data.index(after: cursor)])
            length = (hi << 8) | lo
            cursor = data.index(cursor, offsetBy: 2)
        }

        guard data.distance(from: cursor, to: data.endIndex) >= length else {
            return .malformed
        }
        let valueEnd = data.index(cursor, offsetBy: length)
        let slice = Data(data[cursor..<valueEnd])
        cursor = valueEnd
        return .entry(type: type, value: slice)
    }
}
