//
// EpochManager.swift
// DConnIdentity
//
// Manages epoch quantization, 8-byte big-endian epoch encoding (E8),
// boundary-skew tolerance windows, and monotonic clock-rollback detection
// for DConn's dynamic application identity lifecycle.
//

import Foundation
import Synchronization

/// Errors raised when constructing an invalid epoch configuration.
public enum EpochConfigurationError: Error, Equatable, Sendable {
    case invalidRotationInterval
    case invalidGraceWindow
    case invalidBoundaryTolerance
}

/// Lifecycle rules governing epoch duration and boundary overlap across devices.
public struct EpochConfiguration: Equatable, Hashable, Codable, Sendable {
    /// Minimum rotation interval permitted by `EpochConfiguration` (1 second).
    public static let minimumIntervalSeconds: TimeInterval = 1.0
    /// Recommended minimum rotation interval for real-world BLE mesh stability.
    public static let recommendedMinimumIntervalSeconds: TimeInterval = 60.0
    /// Maximum rotation interval permitted (24 hours).
    public static let maximumIntervalSeconds: TimeInterval = 86_400.0
    /// Maximum permitted adjacent boundary skew tolerance (`±12` epochs) to prevent
    /// unbounded historical epoch acceptance and OOM allocation on `candidateEpochs`.
    public static let maximumBoundaryToleranceEpochs: UInt64 = 12

    /// Length of a single epoch in seconds.
    public let rotationIntervalSeconds: TimeInterval
    /// Reference Unix timestamp origin (default `0`, UTC Unix epoch).
    public let originTimestampSeconds: TimeInterval
    /// Number of adjacent epochs accepted on each side (`±tolerance`) to absorb clock skew.
    public let boundaryToleranceEpochs: UInt64
    /// Duration after an epoch transition during which the outgoing local wire presence ID
    /// may still be accepted for in-flight packets on active links.
    public let graceWindowSeconds: TimeInterval
    /// When true, local wall-clock rollbacks never re-emit a previously superseded epoch.
    public let enforceMonotonicEpoch: Bool

    private enum CodingKeys: String, CodingKey {
        case rotationIntervalSeconds
        case originTimestampSeconds
        case boundaryToleranceEpochs
        case graceWindowSeconds
        case enforceMonotonicEpoch
    }

    /// High-privacy profile: 15-minute epochs, 45-second local drain grace window.
    public static let highPrivacy = EpochConfiguration(
        validatedRotationIntervalSeconds: 900,
        originTimestampSeconds: 0,
        boundaryToleranceEpochs: 1,
        graceWindowSeconds: 45,
        enforceMonotonicEpoch: true
    )

    /// Balanced default profile: 1-hour epochs, 60s grace window.
    public static let balanced = EpochConfiguration(
        validatedRotationIntervalSeconds: 3600,
        originTimestampSeconds: 0,
        boundaryToleranceEpochs: 1,
        graceWindowSeconds: 60,
        enforceMonotonicEpoch: true
    )

    /// Low-churn profile for sparse/unstable relays: 4-hour epochs, 90s grace window.
    public static let lowChurn = EpochConfiguration(
        validatedRotationIntervalSeconds: 14_400,
        originTimestampSeconds: 0,
        boundaryToleranceEpochs: 1,
        graceWindowSeconds: 90,
        enforceMonotonicEpoch: true
    )

    private init(
        validatedRotationIntervalSeconds: TimeInterval,
        originTimestampSeconds: TimeInterval,
        boundaryToleranceEpochs: UInt64,
        graceWindowSeconds: TimeInterval,
        enforceMonotonicEpoch: Bool
    ) {
        self.rotationIntervalSeconds = validatedRotationIntervalSeconds
        self.originTimestampSeconds = originTimestampSeconds
        self.boundaryToleranceEpochs = boundaryToleranceEpochs
        self.graceWindowSeconds = graceWindowSeconds
        self.enforceMonotonicEpoch = enforceMonotonicEpoch
    }

    public init(
        rotationIntervalSeconds: TimeInterval,
        originTimestampSeconds: TimeInterval = 0,
        boundaryToleranceEpochs: UInt64 = 1,
        graceWindowSeconds: TimeInterval = 60,
        enforceMonotonicEpoch: Bool = true
    ) throws {
        guard rotationIntervalSeconds.isFinite,
              rotationIntervalSeconds >= Self.minimumIntervalSeconds,
              rotationIntervalSeconds <= Self.maximumIntervalSeconds,
              originTimestampSeconds.isFinite else {
            throw EpochConfigurationError.invalidRotationInterval
        }
        guard graceWindowSeconds.isFinite,
              graceWindowSeconds >= 0 else {
            throw EpochConfigurationError.invalidGraceWindow
        }
        guard boundaryToleranceEpochs <= Self.maximumBoundaryToleranceEpochs else {
            throw EpochConfigurationError.invalidBoundaryTolerance
        }

        let clampedGrace = min(graceWindowSeconds, rotationIntervalSeconds / 2.0)
        self.init(
            validatedRotationIntervalSeconds: rotationIntervalSeconds,
            originTimestampSeconds: originTimestampSeconds,
            boundaryToleranceEpochs: boundaryToleranceEpochs,
            graceWindowSeconds: clampedGrace,
            enforceMonotonicEpoch: enforceMonotonicEpoch
        )
    }

    /// Validating `Decodable` conformance so tampered/corrupt persisted metadata
    /// can never bypass constructor invariants (e.g., division-by-zero or unbounded windows).
    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let rotationIntervalSeconds = try container.decode(TimeInterval.self, forKey: .rotationIntervalSeconds)
        let originTimestampSeconds = try container.decodeIfPresent(TimeInterval.self, forKey: .originTimestampSeconds) ?? 0
        let boundaryToleranceEpochs = try container.decodeIfPresent(UInt64.self, forKey: .boundaryToleranceEpochs) ?? 1
        let graceWindowSeconds = try container.decodeIfPresent(TimeInterval.self, forKey: .graceWindowSeconds) ?? 60
        let enforceMonotonicEpoch = try container.decodeIfPresent(Bool.self, forKey: .enforceMonotonicEpoch) ?? true

        do {
            try self.init(
                rotationIntervalSeconds: rotationIntervalSeconds,
                originTimestampSeconds: originTimestampSeconds,
                boundaryToleranceEpochs: boundaryToleranceEpochs,
                graceWindowSeconds: graceWindowSeconds,
                enforceMonotonicEpoch: enforceMonotonicEpoch
            )
        } catch {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(
                    codingPath: container.codingPath,
                    debugDescription: "Invalid persisted EpochConfiguration: \(error)"
                )
            )
        }
    }
}

/// Immutable snapshot describing the active epoch at a given point in time.
public struct EpochSnapshot: Equatable, Hashable, Sendable {
    public let epoch: UInt64
    /// Eight-byte big-endian encoding `E8` used directly in HMAC-SHA256 derivation.
    public let epochBytesBE: Data
    public let windowStart: Date
    public let windowEnd: Date
    public let remainingSeconds: TimeInterval
    public let isInGraceOverlap: Bool
    public let didDetectRollback: Bool

    public init(
        epoch: UInt64,
        epochBytesBE: Data,
        windowStart: Date,
        windowEnd: Date,
        remainingSeconds: TimeInterval,
        isInGraceOverlap: Bool,
        didDetectRollback: Bool = false
    ) {
        self.epoch = epoch
        self.epochBytesBE = epochBytesBE
        self.windowStart = windowStart
        self.windowEnd = windowEnd
        self.remainingSeconds = remainingSeconds
        self.isInGraceOverlap = isInGraceOverlap
        self.didDetectRollback = didDetectRollback
    }
}

/// Observation returned when advancing the local epoch state against wall-clock time.
public struct EpochClockObservation: Equatable, Sendable {
    public let wallClockEpoch: UInt64
    public let effectiveEpoch: UInt64
    public let didDetectRollback: Bool
}

/// Thread-safe manager computing synchronized epoch indices, `E8` byte encodings,
/// candidate boundary windows, and monotonic clock-rollback protection.
public final class EpochManager: Sendable {
    private struct State: Sendable {
        var configuration: EpochConfiguration
        var highestIssuedEpoch: UInt64?
    }

    private let state: Mutex<State>

    public init(
        configuration: EpochConfiguration = .balanced,
        initialHighestIssuedEpoch: UInt64? = nil
    ) {
        self.state = Mutex(State(
            configuration: configuration,
            highestIssuedEpoch: initialHighestIssuedEpoch
        ))
    }

    // MARK: - Pure Stateless Epoch Math

    /// Computes the wall-clock epoch index `e` at `date`.
    public static func epoch(at date: Date, configuration: EpochConfiguration) -> UInt64 {
        let elapsed = max(0.0, date.timeIntervalSince1970 - configuration.originTimestampSeconds)
        guard elapsed.isFinite else { return 0 }
        let quantized = floor(elapsed / configuration.rotationIntervalSeconds)
        guard quantized >= 0 else { return 0 }
        if quantized >= Double(UInt64.max) {
            return UInt64.max
        }
        return UInt64(quantized)
    }

    /// Encodes epoch index `e` as 8-byte big-endian `E8` (matching DConn research model).
    public static func encodeEpochBigEndian(_ epoch: UInt64) -> Data {
        var bigEndian = epoch.bigEndian
        return withUnsafeBytes(of: &bigEndian) { Data($0) }
    }

    /// Decodes an exact 8-byte big-endian buffer into a `UInt64` epoch index.
    public static func decodeEpochBigEndian(_ data: Data) -> UInt64? {
        guard data.count == 8 else { return nil }
        return data.withUnsafeBytes { raw in
            let bytes = raw.bindMemory(to: UInt8.self)
            return (UInt64(bytes[0]) << 56)
                | (UInt64(bytes[1]) << 48)
                | (UInt64(bytes[2]) << 40)
                | (UInt64(bytes[3]) << 32)
                | (UInt64(bytes[4]) << 24)
                | (UInt64(bytes[5]) << 16)
                | (UInt64(bytes[6]) << 8)
                | UInt64(bytes[7])
        }
    }

    /// Returns the inclusive candidate epoch range `[max(0, e - tol) ... e + tol]`,
    /// clamping `tol` defensively to `maximumBoundaryToleranceEpochs`.
    public static func candidateEpochRange(
        around date: Date,
        configuration: EpochConfiguration
    ) -> ClosedRange<UInt64> {
        let center = epoch(at: date, configuration: configuration)
        let tol = min(configuration.boundaryToleranceEpochs, EpochConfiguration.maximumBoundaryToleranceEpochs)
        let low = center > tol ? center - tol : 0
        let high = center <= UInt64.max - tol ? center + tol : UInt64.max
        return low...high
    }

    /// Returns all candidate epochs ordered from oldest to newest.
    public static func candidateEpochs(
        around date: Date,
        configuration: EpochConfiguration
    ) -> [UInt64] {
        Array(candidateEpochRange(around: date, configuration: configuration))
    }

    /// Checks whether a peer-supplied epoch sits within the tolerated clock-skew window.
    public static func isEpoch(
        _ candidate: UInt64,
        withinWindowAt date: Date,
        configuration: EpochConfiguration
    ) -> Bool {
        candidateEpochRange(around: date, configuration: configuration).contains(candidate)
    }

    // MARK: - Stateful Lifecycle Operations

    public var configuration: EpochConfiguration {
        state.withLock { $0.configuration }
    }

    public var highestIssuedEpoch: UInt64? {
        state.withLock { $0.highestIssuedEpoch }
    }

    public func updateConfiguration(_ newConfiguration: EpochConfiguration) {
        state.withLock { state in
            state.configuration = newConfiguration
        }
    }

    public func restoreHighestIssuedEpoch(_ epoch: UInt64?) {
        state.withLock { state in
            if let epoch {
                if let current = state.highestIssuedEpoch {
                    state.highestIssuedEpoch = max(current, epoch)
                } else {
                    state.highestIssuedEpoch = epoch
                }
            } else {
                state.highestIssuedEpoch = nil
            }
        }
    }

    /// Computes the active epoch at `date`, applying monotonic floor protection if enabled.
    public func observeClockEpoch(at date: Date = Date()) -> EpochClockObservation {
        state.withLock { state in
            let wallClock = Self.epoch(at: date, configuration: state.configuration)
            let previous = state.highestIssuedEpoch
            let rollback = previous.map { wallClock < $0 } ?? false
            let effective: UInt64
            if state.configuration.enforceMonotonicEpoch, let previous {
                effective = max(wallClock, previous)
            } else {
                effective = wallClock
            }
            if let previous {
                state.highestIssuedEpoch = max(previous, effective)
            } else {
                state.highestIssuedEpoch = effective
            }
            return EpochClockObservation(
                wallClockEpoch: wallClock,
                effectiveEpoch: effective,
                didDetectRollback: rollback
            )
        }
    }

    /// Returns the effective epoch index at `date` without modifying monotonic history.
    public func peekEffectiveEpoch(at date: Date = Date()) -> UInt64 {
        state.withLock { state in
            let wallClock = Self.epoch(at: date, configuration: state.configuration)
            if state.configuration.enforceMonotonicEpoch, let previous = state.highestIssuedEpoch {
                return max(wallClock, previous)
            }
            return wallClock
        }
    }

    /// Returns a complete epoch snapshot (index, E8 bytes, window bounds, grace overlap).
    public func snapshot(at date: Date = Date()) -> EpochSnapshot {
        let (config, observation): (EpochConfiguration, EpochClockObservation) = state.withLock { state in
            let cfg = state.configuration
            let wallClock = Self.epoch(at: date, configuration: cfg)
            let previous = state.highestIssuedEpoch
            let rollback = previous.map { wallClock < $0 } ?? false
            let effective: UInt64
            if cfg.enforceMonotonicEpoch, let previous {
                effective = max(wallClock, previous)
            } else {
                effective = wallClock
            }
            state.highestIssuedEpoch = previous.map { max($0, effective) } ?? effective
            return (cfg, EpochClockObservation(
                wallClockEpoch: wallClock,
                effectiveEpoch: effective,
                didDetectRollback: rollback
            ))
        }
        let activeEpoch = observation.effectiveEpoch
        let startSeconds = config.originTimestampSeconds + Double(activeEpoch) * config.rotationIntervalSeconds
        let endSeconds = startSeconds + config.rotationIntervalSeconds
        let windowStart = Date(timeIntervalSince1970: startSeconds)
        let windowEnd = Date(timeIntervalSince1970: endSeconds)
        let elapsedInWindow = max(0.0, date.timeIntervalSince(windowStart))
        let remaining = max(0.0, windowEnd.timeIntervalSince(date))
        let inGrace = activeEpoch > 0
            && !observation.didDetectRollback
            && config.graceWindowSeconds > 0
            && elapsedInWindow < config.graceWindowSeconds

        return EpochSnapshot(
            epoch: activeEpoch,
            epochBytesBE: Self.encodeEpochBigEndian(activeEpoch),
            windowStart: windowStart,
            windowEnd: windowEnd,
            remainingSeconds: remaining,
            isInGraceOverlap: inGrace,
            didDetectRollback: observation.didDetectRollback
        )
    }

    public func candidateEpochs(around date: Date = Date()) -> [UInt64] {
        let config = state.withLock { $0.configuration }
        return Self.candidateEpochs(around: date, configuration: config)
    }

    public func isEpochWithinWindow(_ candidate: UInt64, at date: Date = Date()) -> Bool {
        let config = state.withLock { $0.configuration }
        return Self.isEpoch(candidate, withinWindowAt: date, configuration: config)
    }
}
