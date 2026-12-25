# Security Audit: Dynamic Identity & Key Management (`DConnIdentity`)

**Scope:** `DConn/Identity/EpochManager.swift`, `IdentityDerivationService.swift`, `IdentitySecretStore.swift`, `DynamicIdentityManager.swift`  
**Audit Date:** December 25, 2026  
**Baseline Audited:** `main` (`9b84cd9`) → **Remediated in current working tree**

---

## Executive Summary

A line-by-line security and concurrency audit of `DConnIdentity` confirmed that the core cryptographic formulas (`ID(i,e) = Trunc16(HMAC-SHA256(Ki, C_app || E8))`, `wireID(i,e) = Trunc8(SHA-256(C_net || ID(i,e)))`, and directional X25519/HKDF recognition tags) match DConn's specifications and cross-verified Python reference vectors. However, **two HIGH-severity defects**, **two MEDIUM-severity issues**, and **one LOW-severity issue** were identified in configuration deserialization, root-secret re-keying atomicity, metadata sync tracking, Keychain multi-item wipe handling, and ephemeral secret zeroization. All code-level defects in `DConnIdentity` have been remediated with regression tests written; Apple Keychain and SwiftPM runtime execution remain blocked on Windows until run on macOS/Xcode.

---

## Detailed Findings & Remediation Matrix

| ID | Severity | File(s) | Finding | Remediation Applied | Regression Test |
|---|---|---|---|---|---|
| **C-01** | **HIGH** | `EpochManager.swift` | (1) `EpochConfiguration.init` did not bound `boundaryToleranceEpochs` (huge values cause `Array` OOM crash and unbounded historical replay acceptance). (2) Synthesized `Codable` `init(from:)` bypassed `init` validation completely, allowing corrupted/tampered JSON (`rotationIntervalSeconds <= 0`, `NaN`, unbounded `graceWindowSeconds`) to cause division-by-zero (`UInt64.max`) or unlimited grace periods. | Added `maximumBoundaryToleranceEpochs = 12`, enforced validation in `init`, clamped `candidateEpochRange`, and implemented a custom validating `init(from decoder:)` throwing `DecodingError.dataCorrupted` on invalid values. | `EpochManagerTests`: `boundaryToleranceValidationAndCodableHardening`, `extremeFutureDateClampsToUInt64Max` |
| **C-02** | **HIGH** | `DynamicIdentityManager.swift` | (1) `rotateDeviceRootSecret` persisted `freshSecret` to `secretStore` *before* acquiring `state.withLock`, allowing concurrent `currentIdentity`/rotations to desynchronize RAM vs. Keychain `Ki`, and allowing post-wipe calls to resurrect `devicePseudonymSecret`. (2) `currentIdentity` ignored `saveSecret` failures (`_ =`) when updating `lastIssuedEpoch`, creating silent RAM/disk divergence. (3) `IdentityEpochTransitionEvent.didDetectClockRollback` was hardcoded `false`. (4) Multi-epoch offline jumps placed stale `>1`-epoch-old wire IDs into the grace window. | Moved `secretStore` rotation persistence atomically inside `state.withLock` with rollback on metadata write failure; added `persistedLastIssuedEpoch` tracking so failed saves retry on subsequent calls; propagated `snapshot.didDetectRollback` to transition events; restricted retiring grace window strictly to adjacent (`previous.epoch + 1`) transitions. | `DynamicIdentityManagerTests`: `concurrentReadsProofsAndRekeysPreserveStoreConsistency`, `failedRekeyPreservesSecretAndWipedManagerBlocksEverything`, `transientMetadataFailureRetriesAndDidDetectRollbackEvent`, `multiEpochJumpClearsStaleRetiringPresence` |
| **C-03** | **MEDIUM** | `IdentitySecretStore.swift`, `DynamicIdentityManager.swift` | (1) `KeychainIdentitySecretStore.deleteAllSecrets` issued a single `SecItemDelete(baseQuery(nil))` without enumerating items (`kSecMatchLimitAll`), which can miss items on macOS Keychain; `saveSecret` used `Add`-then-`Update` instead of `Update`-then-`Add`; `errSecNotAvailable` was mapped to generic `.platformError`. (2) `DynamicIdentityManager.wipeAllIdentityMaterial()` relied solely on `deleteAllSecrets()` and did not clear `transitionObservers`. (3) `StorageKeys` was `public`, allowing external targets to inspect raw Keychain slot keys. | Updated `KeychainIdentitySecretStore` to enumerate-and-delete plus bulk-sweep, upsert via `SecItemUpdate`→`SecItemAdd`, and map `errSecNotAvailable` → `.accessDenied`; updated `wipeAllIdentityMaterial()` to delete every known key in `StorageKeys.allKeys` + `deleteAllSecrets()`, clear observers, and return `false` if any deletion fails; made `StorageKeys` `internal`. | `DynamicIdentityManagerTests`: `failedRekeyPreservesSecretAndWipedManagerBlocksEverything` (via `InMemoryIdentitySecretStore`); macOS/iOS Keychain hardware behavior queued for Apple host verification |
| **C-04** | **MEDIUM** | `IdentityDerivationService.swift`, `DynamicIdentityManager.swift`, `PeerAuthenticationManager.swift` | Temporary `Data` copies of raw X25519 DH `sharedBytes`, local private keys (`signTransitionProof`, `derivePairwiseRecognitionKey`), and deleted `pairwiseRecognitionKey` credentials were not zeroed before release. | Added shared `IdentityDerivationService.zeroBytes(_:)` and `defer` zeroing across all temporary private-key and DH secret buffers, as well as `InMemoryIdentitySecretStore` deletion paths. | Verified by source inspection (Swift ARC CoW semantics noted as residual heap consideration below) |
| **C-05** | **LOW** | `DynamicIdentityManager.swift` (`init`) | On initialization, `metadata` was persisted immediately upon `.notFound` *before* reading/provisioning `devicePseudonymSecret`, `noiseStaticPrivateKey`, and `signingPrivateKey`, creating partial state if a later key save failed. | Deferred initial `metadata` write until after all three secret loads/provisions succeed. | `DynamicIdentityManagerTests`: `corruptedPersistedSecretsAndInvalidMetadataRejected` |

---

## Cryptographic Verification Checklist

| Requirement | Verification Result | Evidence |
|---|---|---|
| `ID(i,e) = Trunc16(HMAC-SHA256(Ki, C_app || E8))` | **Verified** | Byte-for-byte match against independent Python `hmac`/`hashlib` implementation across epochs `0`, `1`, `100`, `101`, `495555`, and `4294967303` (`2^32 + 7`) for independent 32-byte secrets, plus challenge context and 124-byte transition preimage SHA-256 vectors. |
| `wireID(i,e) = Trunc8(SHA-256(C_net || ID(i,e)))` | **Verified** | Byte-for-byte match against Python `hashlib`; non-invertible on wire, verifiable inside authenticated session. |
| X25519 low-order & zero-DH checks | **Verified (Source)** | Constant-time rejection of all 15 RFC 7748 Curve25519 low-order / non-canonical points plus `constantTimeIsZero(sharedBytes)` post-DH check (`CryptoKit` also rejects weak keys). |
| `Ki` independence & non-UserDefaults storage | **Verified (Source)** | `Ki` generated via 256-bit `SymmetricKey` CSPRNG; stored solely via `IdentitySecretStoring`; zero `UserDefaults` usage in `DConnIdentity`. |
| Locked-Keychain fail-closed posture | **Verified (Source)** | `.temporarilyUnavailable` / `.accessDenied` during init throws `DynamicIdentityError.secretStoreUnavailable` without overwriting stored secrets. |

---

## Residual Security Considerations (Non-Remediable in Software Alone)

1. **Swift `Data` Copy-on-Write Semantics:** `Data.resetBytes` zeroes the unique buffer owned by that `Data` instance, while Swift/Foundation internals or Keychain XPC bridges may temporarily retain earlier copies on heap until freed. Use of `SymmetricKey` / `Curve25519` handles minimizes long-lived raw copies.
2. **Physical Device Compromise While Unlocked:** `AfterFirstUnlockThisDeviceOnly` allows background BLE mesh operation while locked after initial device unlock, meaning an attacker who coerces unlock or exploits a running unlocked device can access Keychain secrets until panic wipe executes.
3. **macOS Keychain & CryptoKit Runtime:** Actual Apple `SecItem*` and `CryptoKit` execution requires macOS/iOS validation (`BLOCKED BY ENVIRONMENT` on Windows).
