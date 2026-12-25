import Foundation
import Testing
@testable import DConnIdentity

@Suite("EpochManager tests")
struct EpochManagerTests {
    @Test("epoch quantization follows floor((unixTime - origin) / interval)")
    func epochQuantizationAtBoundaries() throws {
        let config = try EpochConfiguration(rotationIntervalSeconds: 3600)
        #expect(EpochManager.epoch(at: Date(timeIntervalSince1970: 0), configuration: config) == 0)
        #expect(EpochManager.epoch(at: Date(timeIntervalSince1970: 3599.9), configuration: config) == 0)
        #expect(EpochManager.epoch(at: Date(timeIntervalSince1970: 3600), configuration: config) == 1)
        #expect(EpochManager.epoch(at: Date(timeIntervalSince1970: 3600 * 100 + 42), configuration: config) == 100)

        let shortConfig = try EpochConfiguration(rotationIntervalSeconds: 60, graceWindowSeconds: 15)
        #expect(EpochManager.epoch(at: Date(timeIntervalSince1970: 119), configuration: shortConfig) == 1)
        #expect(EpochManager.epoch(at: Date(timeIntervalSince1970: 120), configuration: shortConfig) == 2)
        #expect(shortConfig.graceWindowSeconds == 15)
    }

    @Test("E8 encoding produces exact 8-byte big-endian representation")
    func epochBigEndianRoundTrip() {
        let encodedZero = EpochManager.encodeEpochBigEndian(0)
        #expect(encodedZero.count == 8)
        #expect(encodedZero.dconnHexString() == "0000000000000000")

        let encoded100 = EpochManager.encodeEpochBigEndian(100)
        #expect(encoded100.count == 8)
        #expect(encoded100.dconnHexString() == "0000000000000064")
        #expect(EpochManager.decodeEpochBigEndian(encoded100) == 100)

        let highValue: UInt64 = 0x0102_0304_0506_0708
        let encodedHigh = EpochManager.encodeEpochBigEndian(highValue)
        #expect(encodedHigh.dconnHexString() == "0102030405060708")
        #expect(EpochManager.decodeEpochBigEndian(encodedHigh) == highValue)

        #expect(EpochManager.decodeEpochBigEndian(Data([0x01, 0x02])) == nil)
    }

    @Test("candidate epochs cover ±1 boundary skew without underflowing epoch 0")
    func candidateEpochWindows() {
        let atZero = Date(timeIntervalSince1970: 10)
        #expect(EpochManager.candidateEpochs(around: atZero, configuration: .balanced) == [0, 1])

        let at100 = Date(timeIntervalSince1970: 3600 * 100 + 5)
        #expect(EpochManager.candidateEpochs(around: at100, configuration: .balanced) == [99, 100, 101])
        #expect(EpochManager.isEpoch(99, withinWindowAt: at100, configuration: .balanced))
        #expect(EpochManager.isEpoch(101, withinWindowAt: at100, configuration: .balanced))
        #expect(!EpochManager.isEpoch(98, withinWindowAt: at100, configuration: .balanced))
        #expect(!EpochManager.isEpoch(102, withinWindowAt: at100, configuration: .balanced))
    }

    @Test("configuration validates bounds and clamps excessive grace windows")
    func configurationValidation() throws {
        #expect(throws: EpochConfigurationError.invalidRotationInterval) {
            _ = try EpochConfiguration(rotationIntervalSeconds: 0)
        }
        #expect(throws: EpochConfigurationError.invalidRotationInterval) {
            _ = try EpochConfiguration(rotationIntervalSeconds: -10)
        }
        #expect(throws: EpochConfigurationError.invalidRotationInterval) {
            _ = try EpochConfiguration(rotationIntervalSeconds: 90_000)
        }
        #expect(throws: EpochConfigurationError.invalidGraceWindow) {
            _ = try EpochConfiguration(rotationIntervalSeconds: 60, graceWindowSeconds: -1)
        }

        let clamped = try EpochConfiguration(rotationIntervalSeconds: 30, graceWindowSeconds: 100)
        #expect(clamped.graceWindowSeconds == 15)
    }

    @Test("monotonic rollback protection prevents regressing to superseded epochs")
    func rollbackDetectionAndMonotonicFloor() throws {
        let manager = EpochManager(configuration: .balanced)
        let t10 = Date(timeIntervalSince1970: 3600 * 10)
        let first = manager.observeClockEpoch(at: t10)
        #expect(first.effectiveEpoch == 10)
        #expect(!first.didDetectRollback)

        // Simulate backward clock jump to epoch 8.
        let t8 = Date(timeIntervalSince1970: 3600 * 8)
        let rolledBack = manager.observeClockEpoch(at: t8)
        #expect(rolledBack.wallClockEpoch == 8)
        #expect(rolledBack.didDetectRollback)
        #expect(rolledBack.effectiveEpoch == 10)
    }

    @Test("epoch snapshot reports exact window bounds and grace overlap")
    func epochSnapshotDetails() throws {
        let config = try EpochConfiguration(rotationIntervalSeconds: 1000, graceWindowSeconds: 50)
        let manager = EpochManager(configuration: config)

        let justAfterBoundary = Date(timeIntervalSince1970: 2020)
        let snap1 = manager.snapshot(at: justAfterBoundary)
        #expect(snap1.epoch == 2)
        #expect(snap1.isInGraceOverlap)
        #expect(snap1.windowStart == Date(timeIntervalSince1970: 2000))
        #expect(snap1.windowEnd == Date(timeIntervalSince1970: 3000))
        #expect(snap1.remainingSeconds == 980)

        let pastGrace = Date(timeIntervalSince1970: 2100)
        let snap2 = manager.snapshot(at: pastGrace)
        #expect(snap2.epoch == 2)
        #expect(!snap2.isInGraceOverlap)
    }

    @Test("origin timestamps clamp pre-origin dates safely to epoch 0")
    func originTimestampAndPreOriginClamp() throws {
        let config = try EpochConfiguration(
            rotationIntervalSeconds: 60,
            originTimestampSeconds: 10_000,
            graceWindowSeconds: 10
        )
        #expect(EpochManager.epoch(at: Date(timeIntervalSince1970: 0), configuration: config) == 0)
        #expect(EpochManager.epoch(at: Date(timeIntervalSince1970: 9_999.9), configuration: config) == 0)
        #expect(EpochManager.epoch(at: Date(timeIntervalSince1970: 10_000), configuration: config) == 0)
        #expect(EpochManager.epoch(at: Date(timeIntervalSince1970: 10_059.9), configuration: config) == 0)
        #expect(EpochManager.epoch(at: Date(timeIntervalSince1970: 10_060), configuration: config) == 1)
    }

    @Test("boundary tolerance bounds and Codable validation reject tampered persisted configs")
    func boundaryToleranceValidationAndCodableHardening() throws {
        #expect(throws: EpochConfigurationError.invalidBoundaryTolerance) {
            _ = try EpochConfiguration(
                rotationIntervalSeconds: 3600,
                boundaryToleranceEpochs: EpochConfiguration.maximumBoundaryToleranceEpochs + 1
            )
        }
        #expect(throws: EpochConfigurationError.invalidRotationInterval) {
            _ = try EpochConfiguration(rotationIntervalSeconds: .infinity)
        }
        #expect(throws: EpochConfigurationError.invalidRotationInterval) {
            _ = try EpochConfiguration(rotationIntervalSeconds: .nan)
        }
        #expect(throws: EpochConfigurationError.invalidGraceWindow) {
            _ = try EpochConfiguration(rotationIntervalSeconds: 60, graceWindowSeconds: .infinity)
        }

        let zeroTolerance = try EpochConfiguration(rotationIntervalSeconds: 60, boundaryToleranceEpochs: 0)
        #expect(EpochManager.candidateEpochs(around: Date(timeIntervalSince1970: 600), configuration: zeroTolerance) == [10])

        let maxTolerance = try EpochConfiguration(
            rotationIntervalSeconds: 60,
            boundaryToleranceEpochs: EpochConfiguration.maximumBoundaryToleranceEpochs
        )
        #expect(
            EpochManager.candidateEpochs(around: Date(timeIntervalSince1970: 6000), configuration: maxTolerance).count
                == Int(EpochConfiguration.maximumBoundaryToleranceEpochs * 2 + 1)
        )

        let invalidJSONPayloads = [
            Data(#"{"rotationIntervalSeconds":0}"#.utf8),
            Data(#"{"rotationIntervalSeconds":-5,"graceWindowSeconds":10}"#.utf8),
            Data(#"{"rotationIntervalSeconds":90000}"#.utf8),
            Data(#"{"rotationIntervalSeconds":60,"boundaryToleranceEpochs":50}"#.utf8),
            Data(#"{"rotationIntervalSeconds":60,"graceWindowSeconds":-1}"#.utf8)
        ]
        let decoder = JSONDecoder()
        for payload in invalidJSONPayloads {
            var threwDataCorrupted = false
            do {
                _ = try decoder.decode(EpochConfiguration.self, from: payload)
            } catch DecodingError.dataCorrupted {
                threwDataCorrupted = true
            } catch {
                threwDataCorrupted = false
            }
            #expect(threwDataCorrupted)
        }
    }

    @Test("extreme future dates clamp to UInt64.max without candidate range overflow")
    func extremeFutureDateClampsToUInt64Max() throws {
        let config = try EpochConfiguration(rotationIntervalSeconds: 1.0, boundaryToleranceEpochs: 2, graceWindowSeconds: 0.5)
        let farFuture = Date(timeIntervalSince1970: 1e20)
        #expect(EpochManager.epoch(at: farFuture, configuration: config) == UInt64.max)
        let range = EpochManager.candidateEpochRange(around: farFuture, configuration: config)
        #expect(range == (UInt64.max - 2)...UInt64.max)

        let manager = EpochManager(configuration: config)
        let snap = manager.snapshot(at: farFuture)
        #expect(snap.epoch == UInt64.max)
        #expect(snap.epochBytesBE.dconnHexString() == "ffffffffffffffff")
    }

    @Test("forward jumps, non-monotonic rollback reporting, and floor restoration behave safely")
    func forwardJumpNonMonotonicAndRestoreFloor() throws {
        let strictManager = EpochManager(configuration: .balanced)
        _ = strictManager.observeClockEpoch(at: Date(timeIntervalSince1970: 3600 * 2))
        let jumped = strictManager.observeClockEpoch(at: Date(timeIntervalSince1970: 3600 * 500))
        #expect(jumped.effectiveEpoch == 500)
        #expect(!jumped.didDetectRollback)
        #expect(strictManager.highestIssuedEpoch == 500)

        strictManager.restoreHighestIssuedEpoch(100)
        #expect(strictManager.highestIssuedEpoch == 500)
        strictManager.restoreHighestIssuedEpoch(600)
        #expect(strictManager.highestIssuedEpoch == 600)
        strictManager.restoreHighestIssuedEpoch(nil)
        #expect(strictManager.highestIssuedEpoch == nil)

        let relaxedConfig = try EpochConfiguration(rotationIntervalSeconds: 100, enforceMonotonicEpoch: false)
        let relaxedManager = EpochManager(configuration: relaxedConfig)
        _ = relaxedManager.observeClockEpoch(at: Date(timeIntervalSince1970: 5000)) // epoch 50
        let rollbackObs = relaxedManager.observeClockEpoch(at: Date(timeIntervalSince1970: 4800))
        #expect(rollbackObs.wallClockEpoch == 48)
        #expect(rollbackObs.effectiveEpoch == 48)
        #expect(rollbackObs.didDetectRollback)

        let rollbackSnap = relaxedManager.snapshot(at: Date(timeIntervalSince1970: 4700))
        #expect(rollbackSnap.epoch == 47)
        #expect(rollbackSnap.didDetectRollback)
    }

    @Test("concurrent epoch observations remain thread-safe and monotonically consistent")
    func concurrentObservationAndSnapshotSafety() async throws {
        let config = try EpochConfiguration(rotationIntervalSeconds: 10)
        let manager = EpochManager(configuration: config)

        let maxObserved = try await withThrowingTaskGroup(of: UInt64.self) { group in
            for taskIdx in 0..<8 {
                group.addTask {
                    var localMax: UInt64 = 0
                    for step in 0..<50 {
                        let epochTarget = Double((step + taskIdx) * 10)
                        let obs = manager.observeClockEpoch(at: Date(timeIntervalSince1970: epochTarget))
                        let snap = manager.snapshot(at: Date(timeIntervalSince1970: epochTarget))
                        let peek = manager.peekEffectiveEpoch(at: Date(timeIntervalSince1970: epochTarget))
                        #expect(snap.epoch >= obs.effectiveEpoch)
                        #expect(peek >= obs.effectiveEpoch)
                        localMax = max(localMax, snap.epoch)
                    }
                    return localMax
                }
            }
            var globalMax: UInt64 = 0
            for try await value in group {
                globalMax = max(globalMax, value)
            }
            return globalMax
        }
        #expect(manager.highestIssuedEpoch == maxObserved)
        #expect(maxObserved == 56)
    }
}
