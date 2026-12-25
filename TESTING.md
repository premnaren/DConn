# DConn Testing & Verification Strategy

**Current Environment Note:** Development is currently running on Windows (`c:\Users\premn\DConn`), where `swift` and `xcodebuild` are not installed. Cryptographic test vectors were cross-verified via Python (`C:\Python314\python.exe`), while Swift compilation and `Swift Testing` / `XCTest` execution are queued as an environment blocker for macOS/Xcode.

---

## 1. Test Pyramid & Phase Coverage

| Category | Test Suite / Target | Status | Scope |
|---|---|---|---|
| **Original BitChat Baseline** | `bitchat-reference` branch (`swift test` + `xcodebuild`) | Pending macOS execution | Verify upstream baseline tests pass unmodified on macOS/Xcode |
| **Dynamic Identity Unit Tests** | `Tests/DConnIdentityTests/` (`Swift Testing`) | **Written & Vector-Verified via Python** (Swift execution pending macOS) | `EpochManager`, `IdentityDerivationService`, `DynamicIdentityManager`, `IdentityTransitionManager`, `PeerAuthenticationManager` |
| **BLE Link & Mesh Forwarding** | Planned (`Tests/DConnNetworkingTests/` + 2–3 physical iPhones) | Planned (Phases 1–2) | Discovery, packet exchange, 3-hop chain `A -> B -> C`, TTL clamp, dedup, fragmentation |
| **Public & Private Messaging** | Planned (`Tests/DConnMessagingTests/`) | Planned (Phase 3) | Public broadcast + gossip sync; Private Noise `XX` E2E encryption & receipts |
| **Privacy & Passive Observer** | Planned (`Tests/DConnPrivacyTests/` + Python simulation) | Planned (Phases 5–6) | Persistent ID leakage, neighbor omission, packet-size/timing correlation, topology reconstruction |

---

## 2. Implemented Isolated Identity Test Matrix (`Tests/DConnIdentityTests/` — 47 `@Test` Functions)

### `EpochManagerTests.swift` (11 `@Test` functions)
- Quantization at Unix epoch boundaries (`3599.9s -> 0`, `3600s -> 1`, `60s` interval) and non-zero `originTimestampSeconds` pre-origin clamp to `0`.
- Exact 8-byte big-endian `E8` encoding/decoding (`0000000000000064` for epoch `100`, `0x0102030405060708`).
- Boundary `±1` window calculation (`[99, 100, 101]` and non-underflow `[0, 1]` at epoch `0`) and `UInt64.max` clamp without candidate range overflow.
- Configuration bounds validation (`<1s`, `>86400s`, `NaN`/`Infinity`, negative grace, `boundaryToleranceEpochs > 12` rejected; excessive grace clamped to `interval / 2`) and custom `Codable` `DecodingError.dataCorrupted` rejection of tampered JSON configs.
- Monotonic rollback floor detection, non-monotonic rollback reporting (`didDetectRollback == true`), forward-jump recovery, floor restoration, and 8-worker `withThrowingTaskGroup` concurrency safety.

### `IdentityDerivationTests.swift` (9 `@Test` functions)
- **Python Reference Vectors Verified Byte-for-Byte:**
  - `Ki = 01..20`, `epoch = 0`: `ID = 97f2744899ac647352bd44f14bfdef26`, `wire = a61dc2dcf366b869`.
  - `Ki = 01..20`, `epoch = 1`: `ID = ea122fe2d25d32b34e832364ee8a5b85`, `wire = 257d823cf862380b`.
  - `Ki = 01..20`, `epoch = 100`: `ID = d4f754516c1f52483e76fc54620dfdc1`, `wire = 936b4ca8fea137db`.
  - `Ki = 01..20`, `epoch = 101`: `ID = 18afb324d296af000756ee245edefec0`, `wire = f44191f70ab031e2`.
  - `Ki = 01..20`, `epoch = 495555`: `ID = 5c4bf15299d395150e471bd9e34ce429`, `wire = 672efd0a85c7f5b0`.
  - `Ki = 01..20`, `epoch = 4294967303` (`2^32 + 7`): `ID = 66d978d460cc1812c9591ded97978871`, `wire = c1b201e9b1eb1c6f`.
  - `Ki = A0..BF`, `epoch = 100`: `ID = c33bcd8c455ae5d969ee07c8adc131ae`, `wire = 2dfdb8da3423add8`.
  - `challengeBindingContext` (`verifierPub = 0x12*32`, `nonce = 0x34*16`): `f94774386f5ca4a68e77b9c59654599064f2c2bd3cd0ba0a11c8748d15bbafba`.
  - `canonicalTransitionBindingMessage` SHA-256 (124 B, `epoch = 100`, `pubA = 0x0A*32`): `ddfde5fafdbdeddc1d09c99ae6b0d8861b1ca9569d9da346651b09b11a3f7dea`.
  - `shared = 0x42*32`: `K_AB = 5835f9af5f3124f56735f85b50a05607f8a9f2f7aafbea569d7699ea6db4eaf1`, `tag_AB = 2acb0a12c53facc4`, `tag_BA = 3f02d74cf5ad586e`.
- Determinism within epoch; distinctness across epochs, devices, and domain labels; negative validation of lengths/nonces/domain constants/hex parsing.
- Complete 15-point RFC 7748 Curve25519 low-order rejection (plus Ed25519 zero/length rejection), 25-pair randomized X25519 key symmetry & 8-tag block checks, and constant-time comparison primitives.

### `DynamicIdentityManagerTests.swift` (10 `@Test` functions)
- Independent provisioning of `Ki`, Curve25519 static key, Ed25519 signing key, and minimal metadata (only 4 stored keys; zero pseudonym history persisted).
- Restart recovery within an epoch, cross-epoch relaunch, grace-window expiry, and multi-epoch jump clearing stale retiring IDs.
- Fail-closed rejection on `.temporarilyUnavailable`, `.accessDenied`, `.platformError`, corrupted key lengths, corrupt JSON, tampered `EpochConfiguration`, and initial metadata write failure.
- Transient metadata write failure retry preserving rollback floor on restart; accurate `didDetectClockRollback` event propagation.
- Atomic re-key rollback when metadata persistence fails, partial wipe failure reporting (`false`) without post-wipe secret resurrection, and 6-worker `withThrowingTaskGroup` RAM/Keychain `Ki` consistency.

### `IdentityTransitionManagerTests.swift` (10 `@Test` functions)
- Cross-epoch active session continuity (`epoch 1 -> epoch 2`), grace alias expiry, rapid 3-epoch transition evicting older `e=1` retiring alias, and multi-epoch jump omitting retiring alias.
- Same-epoch reconnect on a fresh Noise session context (`ctx2 != ctx1`), conflicting same-epoch identity rejection, exact replay (`replayedProof`), and backward epoch replay (`replayedOrStaleEpoch`).
- Forged signature, static-key transplant, wrong session context, out-of-window epoch, pre-pinned `signingPublicKey` overwrite rejection, `wirePresenceID` collision rejection, malformed wire/weak key rejection, `removePeer`, 193-byte binary codec + version check, and 8-peer `withThrowingTaskGroup` concurrent verification.

### `PeerAuthenticationManagerTests.swift` (7 `@Test` functions)
- Two-device mutual recognition across epoch rotations via 64-byte shuffled tag blocks containing zero permanent public keys.
- Strict `.recognizedHint` trust ceiling and isolation from `lastAuthenticatedWirePresenceID` / `lastAuthenticatedEpoch`.
- Self-registration rejection (`cannotRegisterSelf`) and invalid key denials.
- Suppression of one-directional peers, epoch-seeded fair permutation across `N = 10, 12, 17, 20` mutual peers (verifying `ceil(N/8)` coverage, exact uniform selection frequency over `N` cycles, and cross-epoch reordering), malformed/stale/removed-peer checks, and 10-peer concurrent matching & promotion.

---

## 3. Platform Verification Matrix

### A. Windows 11 (`DConnCore` + Headless CLI + Python Checks)
Runs via **WSL 2 Ubuntu (`x86_64-unknown-linux-gnu`)** on Windows 11 using [`scripts/run-windows-core.ps1`](scripts/run-windows-core.ps1), or natively on Windows MSVC where Smart App Control & Windows SDK permit ([`.github/workflows/windows.yml`](.github/workflows/windows.yml)):
```powershell
.\scripts\run-windows-core.ps1
```
*(Or manually inside WSL / MSVC developer shell: `swift build --product DConnCore`, `swift test --filter DConnIdentityTests`, `swift run DConnApp`, `python scripts/verify_vectors.py`.)*

- **Verified Execution on Windows 11 via WSL 2 Ubuntu (`26.04`, Swift `6.4.4`, `apple/swift-crypto 3.15.1`):**
  - `swift build --product DConnCore` (`1.98s` incremental): **PASS (`0` errors, `0` warnings)**
  - `swift test --filter DConnIdentityTests`: **PASS — `47` tests in `5` suites passed in `0.165s` (`0` skipped, `0` failures)**
  - `swift run DConnApp` (`DConnHeadlessEntry`): **PASS** (verified live epoch & `wireID` derivation printout)
  - `python scripts/verify_vectors.py`: **PASS** (`19` unique vectors, fairness `N=[10,12,17,20]`, core boundaries & storage guards)
  - Native Windows `x86_64-pc-windows-msvc` `.exe` execution remains blocked on this PC due to Smart App Control blocking unsigned `SwiftDriver.dll` (`0xc0e90002`) and missing `Windows Kits\10\Include`; covered by CI [`windows.yml`](.github/workflows/windows.yml).

### B. macOS 15+ & Xcode 16+ (Native Apple + `CryptoKit` + iOS SDK Build)
Uses native Apple `CryptoKit`, `KeychainIdentitySecretStore` (`DConnApple`), `SwiftUI` (`DConnUI`), and validates `bitchat-reference` (`DEVELOPMENT_SETUP_MACOS.md`, automated in [`.github/workflows/macos.yml`](.github/workflows/macos.yml)):
```sh
swift build
swift test --filter DConnIdentityTests
swift run DConnApp
xcodebuild build -scheme DConnApple -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO
xcodebuild build -scheme DConnUI -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO
python3 scripts/verify_vectors.py

# Untouched BitChat baseline verification
git worktree add reference/bitchat bitchat-reference
(cd reference/bitchat && swift test --parallel --package-path localPackages/BitFoundation)
(cd reference/bitchat && swift test --parallel --skip PerformanceBaselineTests)
```

### C. Manual Physical Hardware Only (Phases 1–3 BLE)
- Real two- and three-iPhone CoreBluetooth discovery, connection recovery, multi-hop relay, background modes, and real Apple Keychain hardware lock transitions cannot run on Windows or GitHub Actions CI and require physical iOS 18+ iPhones.
