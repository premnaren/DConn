//
// MetadataPrivacyManager.swift
// DConnPrivacy
//
// Coordinates DConn's packet-metadata privacy controls:
// - Uniform 256-byte bucket padding coverage across non-Noise frames
// - Bounded origin TTL randomization to reduce originator distance inference
// - Sanity checks verifying permanent identities are not leaked in wire payloads
//

import DConnIdentity
import Foundation

/// Applies DConn metadata privacy controls configured by `PrivacyPolicySnapshot`.
public struct MetadataPrivacyManager: Sendable {
    public let policy: PrivacyPolicySnapshot
    public static let defaultOriginTTL: UInt8 = 7
    public static let minimumRandomizedOriginTTL: UInt8 = 4
    public static let maximumOriginTTL: UInt8 = 7

    public init(policy: PrivacyPolicySnapshot = .dconnDefault) {
        self.policy = policy
    }

    /// Returns whether frames with `isNoiseFrame` should be padded to 256-byte buckets.
    public func shouldPadFrame(isNoiseFrame: Bool) -> Bool {
        if isNoiseFrame {
            return true
        }
        return policy.padNonNoiseFrames
    }

    /// Selects an origin TTL for newly published mesh packets.
    /// When `randomizeOriginTTL` is enabled, chooses uniformly in `[minTTL, maxTTL]`
    /// to reduce deterministic `TTL = 7` hop-distance originator fingerprinting.
    public func selectOriginTTL(
        minimumTTL: UInt8 = minimumRandomizedOriginTTL,
        maximumTTL: UInt8 = maximumOriginTTL,
        randomByteGenerator: () -> UInt8 = { UInt8.random(in: 0...UInt8.max) }
    ) -> UInt8 {
        let clampedMax = max(1, min(maximumTTL, Self.maximumOriginTTL))
        guard policy.randomizeOriginTTL else {
            return clampedMax
        }
        let clampedMin = min(max(1, minimumTTL), clampedMax)
        let span = Int(clampedMax - clampedMin) + 1
        guard span > 1 else { return clampedMax }
        let sample = Int(randomByteGenerator()) % span
        return UInt8(Int(clampedMin) + sample)
    }

    /// Pads `frame` to DConn's 256-byte bucket ladder when policy requires it.
    public func applyFramePaddingIfEnabled(_ frame: Data, isNoiseFrame: Bool) -> Data {
        guard shouldPadFrame(isNoiseFrame: isNoiseFrame), !frame.isEmpty else {
            return frame
        }
        let target = DConnMessagePadding.optimalBlockSize(for: frame.count)
        return DConnMessagePadding.pad(frame, toSize: target)
    }

    /// Verifies that an outbound plaintext control/announcement buffer contains none of the
    /// local node's sensitive permanent identity values (`Ki`, Noise static key, signing key, fingerprint).
    public func containsSensitiveIdentityMaterial(
        in wireBytes: Data,
        forbiddenBuffers: [Data]
    ) -> Bool {
        for secret in forbiddenBuffers where secret.count >= 16 {
            if wireBytes.range(of: secret) != nil {
                return true
            }
        }
        return false
    }
}
