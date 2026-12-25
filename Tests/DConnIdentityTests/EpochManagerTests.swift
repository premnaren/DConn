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
}
