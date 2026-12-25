//
// DConnMessagePadding.swift
// DConnPrivacy
//
// Adapted from BitChat `MessagePadding.swift` (Permissionless Tech, Unlicense / Public Domain).
// Modified for DConn to expose cross-platform bucket padding across all control,
// announce, and mesh frames rather than Noise frames alone.
//

import Foundation

/// PKCS#7-style 256-byte-bucket padding to obscure exact message length up to 2048 bytes.
///
/// Every bucket step (`256, 512, ..., 2048`) keeps required padding strictly within
/// `0...255` bytes, eliminating the unpadded gaps present with exponential bucket widths.
public enum DConnMessagePadding {
    public static let blockSizes: [Int] = [256, 512, 768, 1024, 1280, 1536, 1792, 2048]

    /// Adds PKCS#7-style padding in place to reach `targetSize` when `1 <= delta <= 255`.
    public static func padInPlace(_ data: inout Data, toSize targetSize: Int) {
        let oldCount = data.count
        guard oldCount < targetSize else { return }

        let paddingNeeded = targetSize - oldCount
        guard paddingNeeded > 0 && paddingNeeded <= 255 else { return }

        data.count = targetSize
        data.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return }
            base.advanced(by: oldCount)
                .initializeMemory(as: UInt8.self, repeating: UInt8(paddingNeeded), count: paddingNeeded)
        }
    }

    public static func pad(_ data: Data, toSize targetSize: Int) -> Data {
        var copy = data
        padInPlace(&copy, toSize: targetSize)
        return copy
    }

    /// Returns the unpadded prefix length when valid PKCS#7 padding is present, or `nil`.
    public static func unpaddedCount(for data: Data) -> Int? {
        let count = data.count
        guard count > 0 else { return nil }
        return data.withUnsafeBytes { raw -> Int? in
            guard let base = raw.baseAddress else { return nil }
            let bytes = base.assumingMemoryBound(to: UInt8.self)
            let last = bytes[count &- 1]
            let paddingLength = Int(last)
            guard paddingLength > 0 && paddingLength <= count else { return nil }
            let startIdx = count &- paddingLength
            var i = startIdx
            while i < count {
                if bytes[i] != last { return nil }
                i &+= 1
            }
            return startIdx
        }
    }

    public static func unpad(_ data: Data) -> Data {
        guard let unpaddedLength = unpaddedCount(for: data) else { return data }
        return Data(data[data.startIndex..<(data.startIndex + unpaddedLength)])
    }

    /// Selects the smallest 256-byte bucket `>= dataSize`, or `dataSize` if larger than 2048 bytes.
    public static func optimalBlockSize(for dataSize: Int) -> Int {
        for blockSize in blockSizes where dataSize <= blockSize {
            return blockSize
        }
        return dataSize
    }
}
