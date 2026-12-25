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

## 2. Implemented Isolated Identity Test Matrix (`Tests/DConnIdentityTests/`)

### `EpochManagerTests.swift`
- Quantization at Unix epoch boundaries (`3599.9s -> 0`, `3600s -> 1`, `60s` interval).
- Exact 8-byte big-endian `E8` encoding/decoding (`0000000000000064` for epoch `100`).
- Boundary `±1` window calculation (`[99, 100, 101]` and non-underflow `[0, 1]` at epoch `0`).
- Configuration bounds validation (`<1s`, `>86400s`, negative grace rejected; excessive grace clamped to `interval / 2`).
- Monotonic clock rollback detection (`wallClock < highestIssuedEpoch` clamps effective epoch).

### `IdentityDerivationTests.swift`
- **Python Reference Vectors Verified Byte-for-Byte:**
  - `Ki = 01..20`, `epoch = 0`: `ID = 97f2744899ac647352bd44f14bfdef26`, `wire = a61dc2dcf366b869`.
  - `Ki = 01..20`, `epoch = 100`: `ID = d4f754516c1f52483e76fc54620dfdc1`, `wire = 936b4ca8fea137db`.
  - `Ki = 01..20`, `epoch = 101`: `ID = 18afb324d296af000756ee245edefec0`, `wire = f44191f70ab031e2`.
  - `Ki = A0..BF`, `epoch = 100`: `ID = c33bcd8c455ae5d969ee07c8adc131ae`, `wire = 2dfdb8da3423add8`.
  - `shared = 0x42*32`: `K_AB = 5835f9af5f3124f56735f85b50a05607f8a9f2f7aafbea569d7699ea6db4eaf1`, `tag_AB = 2acb0a12c53facc4`, `tag_BA = 3f02d74cf5ad586e`.
- Determinism within epoch; distinctness across epochs, devices, and domain labels.
- X25519 low-order RFC 7748 point rejection and symmetry verification.
- Directional recognition tag verification, wire-ID binding against tag transplantation, and fixed 64-byte block sizing.

### `DynamicIdentityManagerTests.swift`
- Independent provisioning of `Ki`, Curve25519 static key, Ed25519 signing key, and minimal metadata (only 4 stored keys; zero pseudonym history persisted).
- Restart recovery within an epoch (identical `ID(i, e)` and `wireID`) and across an epoch boundary (fresh `ID(i, e+1)` while preserving long-term fingerprint).
- Grace-window retention and automatic post-grace eviction (`acceptedLocalPresenceIDs`).
- Fail-closed behavior on `.temporarilyUnavailable` secret store (never overwrites existing secrets).
- Persisted `lastIssuedEpoch` rollback floor across restarts.
- `rotateDeviceRootSecret()` and `wipeAllIdentityMaterial()` full scrub checks.

### `IdentityTransitionManagerTests.swift`
- Cross-epoch active session continuity (`epoch 1 -> epoch 2`) preserving peer fingerprint and grace alias resolution.
- Exact replay rejection (`replayedProof`) and backward epoch replay rejection (`replayedOrStaleEpoch`).
- Forged signature (`invalidSignature`), static-key transplant (`staticKeyMismatch`), wrong session context (`bindingContextMismatch`), out-of-window epoch (`epochOutOfWindow`), and signing-key swap (`signingKeyMismatch`) rejections.
- 193-byte binary codec roundtrip and truncation rejection.

### `PeerAuthenticationManagerTests.swift`
- Two-device mutual recognition across epoch rotations via 64-byte shuffled tag blocks containing zero permanent public keys.
- Strict `.recognizedHint` trust ceiling on tag match alone.
- Suppression of one-directional peers and deterministic slot rotation when `> 8` mutual peers exist.

---

## 3. Commands to Run on macOS + Xcode 16+ / Swift 6

```sh
# 1. Verify untouched BitChat reference baseline
git worktree add reference/bitchat bitchat-reference
(cd reference/bitchat && swift test --parallel --package-path localPackages/BitFoundation)
(cd reference/bitchat && swift test --parallel --skip PerformanceBaselineTests)

# 2. Build and test DConn foundation + Dynamic Identity unit suite
swift build
swift test --filter DConnIdentityTests
```
