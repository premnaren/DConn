//
// PrivacyLayer.swift
// DConnPrivacy
//
// Phase 0 module boundary for DConn's privacy policy engine, restricted
// neighbour announcement policy, and metadata protection managers.
// Full implementation lands in Phase 5.
//

import DConnIdentity
import Foundation

/// Announcement privacy modes studied in DConn (aligned with research configurations B0-B3).
public enum AnnouncementPrivacyMode: String, Codable, Sendable, CaseIterable {
    /// Baseline compatibility posture (not recommended for production privacy).
    case ordinary
    /// DConn restricted announcements: omits explicit neighbour lists and permanent keys.
    case restricted
}

/// Phase 0 descriptor for DConn's privacy subsystem boundaries.
public struct PrivacyPolicySnapshot: Equatable, Sendable {
    public let announcementMode: AnnouncementPrivacyMode
    public let padNonNoiseFrames: Bool
    public let randomizeOriginTTL: Bool
    public let metadataMinimizationEnabled: Bool

    public static let dconnDefault = PrivacyPolicySnapshot(
        announcementMode: .restricted,
        padNonNoiseFrames: true,
        randomizeOriginTTL: true,
        metadataMinimizationEnabled: true
    )

    public init(
        announcementMode: AnnouncementPrivacyMode,
        padNonNoiseFrames: Bool,
        randomizeOriginTTL: Bool,
        metadataMinimizationEnabled: Bool
    ) {
        self.announcementMode = announcementMode
        self.padNonNoiseFrames = padNonNoiseFrames
        self.randomizeOriginTTL = randomizeOriginTTL
        self.metadataMinimizationEnabled = metadataMinimizationEnabled
    }
}
