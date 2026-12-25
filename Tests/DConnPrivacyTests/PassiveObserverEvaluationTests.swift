//
// PassiveObserverEvaluationTests.swift
// DConnPrivacyTests
//

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import DConnIdentity
import DConnPrivacy
import Foundation
import Testing

@Suite("Passive observer resistance evaluation (B0 baseline vs DConn v3)")
struct PassiveObserverEvaluationTests {
    @Test("DConn v3 defeats cross-epoch direct ID correlation, neighbor graph disclosure, fixed origin TTL, and length correlation compared to B0")
    func passiveObserverB0VersusDConnV3Comparison() throws {
        // Provision 2 device identities across 4 consecutive epochs.
        var deviceSecrets: [(node: String, ki: Data, noisePub: Data, staticWireID: NetworkPresenceID)] = []
        for idx in 1...2 {
            let ki = IdentityDerivationService.secureRandomBytes(32)
            let noisePub = Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation
            let fp = try IdentityDerivationService.deriveFingerprint(noiseStaticPublicKey: noisePub)
            let staticID = NetworkPresenceID(rawData: Data(fp.rawData.prefix(8)))!
            deviceSecrets.append((node: "Node-\(idx)", ki: ki, noisePub: noisePub, staticWireID: staticID))
        }
        let forbidden = deviceSecrets.flatMap { [$0.ki, $0.noisePub] }
        let metadata = MetadataPrivacyManager(policy: .dconnDefault)

        // Baseline B0 captures: static wireID, permanent pubkey inside announce, 5 neighbor IDs, fixed TTL=7, variable frame sizes.
        var baselineCaptures: [DConnObserverCapture] = []
        // DConn v3 captures: rotating wireID(i, e), restricted identity-free payloads, 0 neighbor lists, randomized TTL in [4, 7], 256B bucket padding.
        var dconnCaptures: [DConnObserverCapture] = []

        for epoch in UInt64(100)..<UInt64(104) {
            for (idx, dev) in deviceSecrets.enumerated() {
                let samplePayloadSizes = [12, 64, 140, 199]
                let payloadSize = samplePayloadSizes[(Int(epoch) + idx) % samplePayloadSizes.count]
                let sampleBody = Data(repeating: 0x42, count: payloadSize)

                var b0Frame = Data()
                b0Frame.append(dev.noisePub)
                b0Frame.append(sampleBody)
                baselineCaptures.append(DConnObserverCapture(
                    logicalNodeID: dev.node,
                    epoch: epoch,
                    packetTypeByte: 0x01,
                    ttl: 7,
                    senderWireID: dev.staticWireID,
                    recipientWireID: nil,
                    wireFrameBytes: b0Frame,
                    declaredNeighborListCount: 3
                ))

                let appID = try IdentityDerivationService.deriveApplicationPseudonym(deviceSecret: dev.ki, epoch: epoch)
                let rotatingWire = IdentityDerivationService.deriveNetworkPresenceID(from: appID)
                let originTTL = metadata.selectOriginTTL(randomByteGenerator: { UInt8((Int(epoch) * 3 + idx) & 0xFF) })
                let dconnFrame = metadata.applyFramePaddingIfEnabled(sampleBody, isNoiseFrame: false)

                dconnCaptures.append(DConnObserverCapture(
                    logicalNodeID: dev.node,
                    epoch: epoch,
                    packetTypeByte: 0x02,
                    ttl: originTTL,
                    senderWireID: rotatingWire,
                    recipientWireID: nil,
                    wireFrameBytes: dconnFrame,
                    declaredNeighborListCount: 0
                ))
            }
        }

        let b0Report = PassiveObserverEvaluator.evaluate(captures: baselineCaptures, forbiddenSecrets: forbidden)
        let dconnReport = PassiveObserverEvaluator.evaluate(captures: dconnCaptures, forbiddenSecrets: forbidden)

        // Baseline B0 fails passive privacy across every vector:
        #expect(b0Report.crossEpochDirectIDMatchRate == 1.0)
        #expect(b0Report.distinctSenderWireIDs == 2)
        #expect(b0Report.permanentSecretLeakCount == 8)
        #expect(b0Report.exposedNeighborEdges == 24)
        #expect(b0Report.observedOriginTTLs == Set([7]))
        #expect(b0Report.distinctFrameByteLengths.count > 1)

        // DConn v3 passes all passive-observer metrics:
        #expect(dconnReport.crossEpochDirectIDMatchRate == 0.0)
        #expect(dconnReport.distinctSenderWireIDs == 8) // 2 devices x 4 epochs -> 8 unlinkable wireIDs
        #expect(dconnReport.permanentSecretLeakCount == 0)
        #expect(dconnReport.exposedNeighborEdges == 0)
        #expect(dconnReport.observedOriginTTLs.isSubset(of: Set([4, 5, 6, 7])))
        #expect(dconnReport.observedOriginTTLs.count >= 2)
        #expect(dconnReport.distinctFrameByteLengths == Set([256]))
    }
}
