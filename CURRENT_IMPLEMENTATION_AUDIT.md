# Current Implementation Audit (Baseline Commit `9b84cd9`)

**Audit Date:** December 25, 2026  
**Audited Revision:** `main` (`9b84cd9`) vs. `bitchat-reference` (`7886b55`, upstream `18cfe41e06418dd5aec1818c29a17c765a8dd5de`)  
**Host Environment:** Windows 11 (`swift`: NOT FOUND, `xcodebuild`: NOT FOUND, `python`: `C:\Python314\python.exe`)

---

## Classification Definitions

- **VERIFIED**: Inspected and verified against independent checks in the current environment.
- **IMPLEMENTED BUT UNVERIFIED**: Implemented in Swift source with corresponding Swift tests, but Swift compilation/execution is blocked on Windows until run on macOS/Xcode.
- **PARTIALLY IMPLEMENTED**: Module boundary or scaffolding exists, with full implementation intentionally deferred to a later phase, OR has minor gaps/defects identified during audit.
- **INCORRECT**: Contains verified logic, concurrency, validation, or architectural defects requiring remediation.
- **MISSING**: Required component or verification artifact does not yet exist.
- **BLOCKED BY ENVIRONMENT**: Execution requires macOS / Xcode 16+ / Swift 6 toolchain or physical iOS BLE devices.

---

## 1. Build, Repository & Documentation Inventory

| Component | Classification | Intended Purpose | Implementation & Correctness | Tests / Verification | Remaining / Risk |
|---|---|---|---|---|---|
| `bitchat-reference` branch | **VERIFIED** (Git intact) / **BLOCKED BY ENVIRONMENT** (build/test) | Untouched upstream BitChat preservation (`18cfe41e`) | Clean orphan branch `7886b55` matching upstream clone | `git log`/`status` verified; `swift test` blocked on Windows | Run upstream baseline tests on macOS |
| `Package.swift` | **INCORRECT** (Boundary tightening needed) | Enforce layered Swift 6 module isolation | Declares 7 production targets + 1 test target; **Defect:** `DConnUI` directly depends on `DConnNetworking`, violating strict UI/BLE isolation | Structural directory validation via Python | Remove `DConnNetworking` from `DConnUI` dependencies; `swift build` pending macOS |
| `ARCHITECTURE.md` | **INCORRECT** (Doc mismatch) | Document layer architecture & target DAG | Claims "Six-Layer Target Architecture" while Mermaid shows 7 numbered nodes and `Package.swift` declares 7 production targets | Manual inspection | Reconcile layer-to-target mapping accurately |
| `BITCHAT_REUSE_MAP.md` | **VERIFIED** | Classify BitChat components into Reuse/Modify/Replace/Exclude | Accurately maps inspected BitChat files and static-ID couplings | Cross-checked against `bitchat-reference` files | None |
| `DYNAMIC_IDENTITY_SPEC.md`, `DCONN_PROTOCOL.md`, `PRIVACY_THREAT_MODEL.md`, `SECURITY.md`, `DECISIONS.md`, `TESTING.md`, `IMPLEMENTATION_PROGRESS.md` | **PARTIALLY IMPLEMENTED** | Phase 0 specification, security, threat model, and progress docs | Accurate initial baseline, but must reflect audit findings (`SECURITY_AUDIT_IDENTITY.md`, `IDENTITY_TRANSITION_AUDIT.md`, pairwise rotation analysis, Noise `handshakeHash` integration gap) | Python cross-check passed on reference vectors | Update specs alongside Stage B–F remediations |

---

## 2. `DConnIdentity` Implementation Inventory (`DConn/Identity/`)

| Component | Classification | Intended Purpose | Implementation & Correctness Findings | Current Test Coverage | Remaining & Security Risk |
|---|---|---|---|---|---|
| `EpochManager.swift` | **INCORRECT** (Validation bypass & OOM risk) | Epoch quantization, `E8` encoding, `±1` skew tolerance, grace overlap, monotonic floor | `E8` & floor division are sound. **Defects:** (1) `boundaryToleranceEpochs` is never bounded in `init` (large/max values cause `Array` OOM crash and unbounded replay window); (2) `EpochConfiguration` uses auto-synthesized `Codable`, bypassing `init` validation on corrupt persisted data | `EpochManagerTests.swift` (unexecuted on Windows; covers basic boundaries & rollback) | **HIGH RISK**: Add `maximumBoundaryToleranceEpochs` bound and custom validating `Codable` decoder; add fuzz/corrupt-JSON tests |
| `IdentityDerivationService.swift` | **IMPLEMENTED BUT UNVERIFIED** (Minor memory hygiene hardening needed) | Pure `HMAC-SHA256` `ID(i,e)`, `SHA-256` `wireID`, X25519 low-order checks, `HKDF` recognition keys & tags | Core formulas cross-verified byte-for-byte in Python (`ID`, `wire`, `K_AB`, `tag_AB`, `tag_BA`). **Gap:** Temporary raw DH `sharedBytes` buffer in `derivePairwiseRecognitionKey` is not explicitly zeroed before return | `IdentityDerivationTests.swift` + Python vector cross-check (passed) | **LOW RISK**: Zero temporary DH `sharedBytes` via `defer`; expand edge-case & malformed key tests |
| `IdentitySecretStore.swift` | **PARTIALLY IMPLEMENTED** (Keychain delete/update hardening needed) | Secure `Ki` & key persistence via Apple Keychain (`AfterFirstUnlockThisDeviceOnly`, no iCloud sync) | `InMemoryIdentitySecretStore` works cleanly for tests. `KeychainIdentitySecretStore` sets `AfterFirstUnlockThisDeviceOnly` and `kSecAttrSynchronizable = false`. **Gaps:** (1) `SecItemAdd`-then-`SecItemUpdate` order does 2 XPC calls on updates; (2) `deleteAllSecrets` does not handle macOS multi-item or `-34018` access-group fallback; (3) `StorageKeys` on `DynamicIdentityManager` is `public`, allowing external modules to query raw keys directly | Indirectly exercised in `DynamicIdentityManagerTests` via `InMemoryIdentitySecretStore` (not executed on Windows); Keychain paths untestable on Windows | **MEDIUM RISK**: Harden Keychain upsert/delete behavior; restrict `StorageKeys` visibility; Keychain integration tests require macOS/iOS |
| `DynamicIdentityManager.swift` | **INCORRECT** (Concurrency race & metadata sync defects) | Coordinate 5-layer identity lifecycle, secret provisioning, rotation, grace expiry, panic wipe | **Defects:** (1) `rotateDeviceRootSecret` persists `freshSecret` *outside* `Mutex`, racing concurrent `currentIdentity`/rotations and allowing wiped instances to resurrect keys in Keychain; (2) `currentIdentity` ignores `saveSecret` errors when advancing `lastIssuedEpoch`, risking RAM/disk divergence; (3) `didDetectClockRollback` is hardcoded `false` in `IdentityEpochTransitionEvent`; (4) Multi-epoch offline jump retains stale retiring ID in grace window; (5) Temporary private key copies in `signTransitionProof` / `derivePairwiseRecognitionKey` lack `defer` zeroization | `DynamicIdentityManagerTests.swift` (unexecuted on Windows) | **HIGH RISK**: Fix lock scope, metadata persistence consistency, rollback event flag, adjacent-only grace, and memory zeroing; add concurrency & save-failure tests |
| `IdentityTransitionManager.swift` | **INCORRECT** (Grace-alias leak, pin overwrite, missing collision guard) | Verify Noise-bound 193B Ed25519 transition proofs, block replay/impersonation, resolve aliases | 124B fixed preimage & 193B codec layout are sound, and `bindingContext`/`noiseStaticPublicKey` checks block cross-session & third-party replay. **Defects:** (1) Rapid transitions leave older `previousWirePresenceID` aliases lingering in `retiringAliasesByPresenceID`; (2) Grace alias created even on non-adjacent multi-epoch jump; (3) `pinSigningKey` silently overwrites an existing different key; (4) Missing `removePeer` and missing collision check if another fingerprint owns `activeFingerprintByPresenceID[wireID]`. **Integration Gap:** Upstream BitChat `NoiseSession.swift` discards `handshakeHash` | `IdentityTransitionManagerTests.swift` (unexecuted on Windows) | **HIGH RISK**: Fix alias eviction, `pinSigningKey` protection, collision guard, and `removePeer`; verify same-epoch multi-session reconnect tests |
| `PeerAuthenticationManager.swift` | **INCORRECT** (Restart bias, frequency skew, key zeroing, hint/auth state separation) | Mutual X25519 recognition keys, directional tags, 8-slot rotation, `.recognizedHint` cap | Directionality & `.recognizedHint` cap are sound. **Defects:** (1) `cycleIndex` over static sorted hex biases low fingerprints after restart and `8`-step over non-multiple rosters gives `2:1` frequency skew; (2) Does not reject self-registration (`peerPub == localPub`); (3) Does not validate `localNoiseStaticPublicKey` upfront in `matchRestrictedTagBlock`; (4) Shares `lastObservedWirePresenceID` naming without distinguishing unverified hint vs. authenticated ID; (5) `removePeer`/`purgeAll` does not zero `pairwiseRecognitionKey` | `PeerAuthenticationManagerTests.swift` (unexecuted on Windows) | **MEDIUM RISK**: Fix epoch-seeded slot ordering, self-peer rejection, key zeroing, and hint field naming; add >8 peer fairness & concurrency tests |

---

## 3. Other DConn Modules & App Shell (`DConn/Security`, `Privacy`, `Networking`, `Messaging`, `UI`, `App`)

| Component | Classification | Intended Purpose | Implementation & Correctness | Remaining / Risk |
|---|---|---|---|---|
| `DConnSecurity` (`SecurityLayer.swift`) | **PARTIALLY IMPLEMENTED** (Phase 0 boundary) | Noise `XX`/`X` and Keychain orchestration layer | Enum/invariant stubs only; no `NoiseProtocol` yet (scheduled Phase 1/3) | **INFORMATIONAL**: Must retain `NoiseSession.handshakeHash` when porting BitChat Noise stack |
| `DConnPrivacy` (`PrivacyLayer.swift`) | **PARTIALLY IMPLEMENTED** (Phase 0 boundary) | Announcement privacy & metadata protection policies | `AnnouncementPrivacyMode` & `PrivacyPolicySnapshot` stubs only (scheduled Phase 5) | **LOW RISK**: Keep isolated until Phase 4/5 |
| `DConnNetworking` (`NetworkingLayer.swift`) | **PARTIALLY IMPLEMENTED** (Phase 0 boundary) | BLE GATT transport & multi-hop mesh engine | Defines distinct DConn GATT UUIDs (`D8C0AA01-...`) and protocol versions `1/2/3`; no CoreBluetooth code yet (Phase 1) | **INFORMATIONAL**: Phase 1 gated on Phase 0 closure |
| `DConnMessaging` (`MessagingLayer.swift`) | **PARTIALLY IMPLEMENTED** (Phase 0 boundary) | Public Mesh (Mode A) & Private P2P (Mode B) coordinators | `DConnCommunicationMode` enum only (Phase 3) | **INFORMATIONAL** |
| `DConnUI` (`DConnRootView.swift`) | **PARTIALLY IMPLEMENTED** (Unnecessary `DConnNetworking` import) | SwiftUI presentation views | Minimal Phase 0 placeholder view with zero BitChat branding; imports unused `DConnNetworking` | **LOW RISK**: Remove `DConnNetworking` dependency |
| `DConnApp` (`DConnApp.swift`, `DConnBrand.swift`, `Info.plist`, `DConn.entitlements`) | **PARTIALLY IMPLEMENTED** | App entry, BLE permissions, minimal entitlements | Pure DConn branding, minimal BLE background modes & keychain access group, zero push/APNs/internet dependencies | **INFORMATIONAL**: Full lifecycle wiring in Phase 1/7 |

---

## 4. Test Suite & Execution Inventory (`Tests/DConnIdentityTests/`)

| Test Suite | Classification | Notes |
|---|---|---|
| `EpochManagerTests.swift` | **IMPLEMENTED BUT UNVERIFIED** / **BLOCKED BY ENVIRONMENT** | 6 test cases; needs negative `Codable`/corrupt-metadata & concurrency tests |
| `IdentityDerivationTests.swift` | **IMPLEMENTED BUT UNVERIFIED** / **BLOCKED BY ENVIRONMENT** | 5 test cases; 4 pseudonym/wire vectors + pairwise tag vectors cross-checked in Python, but Swift test runner unavailable on Windows |
| `DynamicIdentityManagerTests.swift` | **IMPLEMENTED BUT UNVERIFIED** / **BLOCKED BY ENVIRONMENT** | 5 test cases; needs concurrent rotation, failed-save recovery, corrupted-store, and multi-epoch jump regression tests |
| `IdentityTransitionManagerTests.swift` | **IMPLEMENTED BUT UNVERIFIED** / **BLOCKED BY ENVIRONMENT** | 4 test cases; needs same-epoch new-session reconnect, multi-epoch alias eviction, pin overwrite, and collision regression tests |
| `PeerAuthenticationManagerTests.swift` | **IMPLEMENTED BUT UNVERIFIED** / **BLOCKED BY ENVIRONMENT** | 2 test cases; needs 16+/20-peer fairness, self-registration rejection, deleted/stale credential, and concurrency tests |

---

## 5. Post-Baseline Remediations Applied (Stages B–F, Current Working Tree)

The sections above preserve the audit classification of baseline commit `9b84cd9`. Following Stages B–F, all identified code, architecture, and test-gap findings in `DConnIdentity`, `Package.swift`, and `DConnUI` have been addressed in the current working tree:

| Component | Updated Status | Summary of Remediations & Stage F Expansion |
|---|---|---|
| `Package.swift` & `DConnUI` | **IMPLEMENTED BUT UNVERIFIED** / **BLOCKED BY ENVIRONMENT** | Removed `DConnNetworking` dependency from `DConnUI` and removed unused `import DConnNetworking` in `DConnRootView.swift` (`ARCHITECTURE.md`, `DECISIONS.md` ADR-008). |
| `EpochManager.swift` | **IMPLEMENTED BUT UNVERIFIED** | Added `maximumBoundaryToleranceEpochs = 12`, validating `Codable` decoder (`DecodingError.dataCorrupted`), and `EpochSnapshot.didDetectRollback` (`SECURITY_AUDIT_IDENTITY.md` C-01). |
| `IdentityDerivationService.swift` | **IMPLEMENTED BUT UNVERIFIED** | Added `defer` zeroing for raw X25519 DH `sharedBytes` via shared `zeroBytes(_:)` (`C-04`). Cross-verified expanded vectors in Python. |
| `IdentitySecretStore.swift` | **IMPLEMENTED BUT UNVERIFIED** | Hardened Keychain upsert (`SecItemUpdate`→`SecItemAdd`), `errSecNotAvailable` → `.accessDenied`, multi-item macOS Keychain enumeration + deletion sweep, and expanded `InMemoryIdentitySecretStore` fault injection (`C-03`). |
| `DynamicIdentityManager.swift` | **IMPLEMENTED BUT UNVERIFIED** | Made `StorageKeys` `internal`, deferred initial `metadata` write, moved `rotateDeviceRootSecret` store updates atomically inside `Mutex` with rollback on metadata failure, tracked `persistedLastIssuedEpoch` retries, restricted grace window to adjacent epochs, and cleared observers on wipe (`C-02`, `C-03`, `C-05`). |
| `IdentityTransitionManager.swift` | **IMPLEMENTED BUT UNVERIFIED** | Evicted prior retiring alias on rapid transitions, gated retiring grace aliases on adjacent epochs, blocked differing `pinSigningKey` overwrites, added `removePeer`, and enforced active `wirePresenceID` collision rejection (`IDENTITY_TRANSITION_AUDIT.md` D-01..D-04). |
| `PeerAuthenticationManager.swift` | **IMPLEMENTED BUT UNVERIFIED** | Prevented self-registration, separated `lastHintedWirePresenceID` vs. `lastAuthenticatedWirePresenceID`, switched to epoch-seeded SHA-256 permutation + modular stride rotation across `>8` mutual peers, validated upfront in `matchRestrictedTagBlock`, and zeroed keys on deletion. |
| `Tests/DConnIdentityTests/` | **IMPLEMENTED BUT UNVERIFIED** / **BLOCKED BY ENVIRONMENT** | Expanded all 5 test suites with regression, boundary, negative, corrupt-JSON, key-validation, replay/collision, fair >8-peer rotation, and Swift 6 `withThrowingTaskGroup` concurrency tests (`TESTING.md`). Requires macOS/Xcode for compilation and test execution. |

---

## 6. Post-Stage-F Verification & `DConnCore` Completion Update

Following the baseline audit and Stage F remediation:
- **`DConnCore` vs `DConnApple` Split Complete:** [`KeychainIdentitySecretStore`](DConn/Apple/KeychainIdentitySecretStore.swift) is isolated in [`DConnApple`](DConn/Apple/DConnApplePlatform.swift), `InMemoryIdentitySecretStore` is isolated in [`Tests/DConnTestSupport/`](Tests/DConnTestSupport/InMemoryIdentitySecretStore.swift), and `apple/swift-crypto 3.15.1` is conditionally linked on `[.windows, .linux]`.
- **`DConnSecurity`, `DConnPrivacy`, `DConnNetworking`, `DConnMessaging` Core Engines Implemented:** Added `DConnNoiseEngine` (`Noise_XX`/`X` retaining 32B `handshakeHash`), `DConnNoisePayloadCodec`, `DConnMessagePadding`, `RestrictedAnnouncementPolicy`, `MetadataPrivacyManager`, `PassiveObserverEvaluator`, `DConnPacketCodec`, `DConnFragmentation`, `DConnRelayPolicy`, `DConnMessageDeduplicator`, and `DConnMeshNode`.
- **WSL 2 Runtime Execution (**`Swift 6.4.4`, `x86_64-unknown-linux-gnu`**):** All **75 tests across 13 suites in 5 targets** (`DConnIdentityTests`: `47`, `DConnSecurityTests`: `10`, `DConnNetworkingTests`: `8`, `DConnPrivacyTests`: `5`, `DConnMessagingTests`: `5`), interactive/demo `DConnApp` walkthrough, and Python vector verification (`scripts/verify_vectors.py`) **PASSED**.
- **Remaining `BLOCKED BY ENVIRONMENT` Scope:** Apple `CryptoKit`, hardware `KeychainIdentitySecretStore`, `SwiftUI` `DConnRootView`, `bitchat-reference` baseline tests, and Phase 1 physical-iPhone `CoreBluetooth` integration remain queued for macOS/Xcode + iOS hardware (`IMPLEMENTATION_PROGRESS.md`).
