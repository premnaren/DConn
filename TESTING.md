# DConn Testing & Verification Strategy

DConn verifies correctness, cryptographic parity, privacy invariants, and platform integration across **Kotlin Multiplatform (`kmp/`)**, an **independent Python oracle**, and the **preserved Swift 6 reference package (`Tests/`)**.

---

## 1. KMP Automated Test Matrix (`kmp/`)

| Suite | Target(s) | Coverage |
|---|---|---|
| `PhaseAFoundationTest` | `:shared:desktopTest`, `:shared:testAndroidHostTest` | Isolated GATT UUIDs (`D8C0AA01-...` / `D8C0AA02-...`), domain constants, repository deduplication |
| `PhaseBIdentityTests` | `:shared:desktopTest`, `:shared:testAndroidHostTest` | Canonical reference vectors (`dconn_vectors_v1.json`), 15 RFC 7748 Curve25519 low-order checks, `EpochManager` rollback & `ULong.MAX_VALUE`, `DynamicIdentityManager` fail-closed & rollback, 193B `IdentityTransitionProof`, `PeerAuthenticationManager` fairness (`N = 10, 12, 17, 20`) |
| `PhaseBSecurityTests` | `:shared:desktopTest`, `:shared:testAndroidHostTest` | `Noise_XX` 3-flight handshake + 32B `handshakeHash` proof binding, `Noise_X` wrong-responder rejection, 1024-nonce replay bitmap, 24h expiry, `DConnNoisePayloadCodec` (`0x01..0x26`) |
| `PhaseCPrivacyTests` | `:shared:desktopTest`, `:shared:testAndroidHostTest` | 256B bucket padding, `[4, 7]` origin TTL randomization, `announceV2` TLV rejection `< 0x40`, `PassiveObserverEvaluator` |
| `PhaseCNetworkingTests` | `:shared:desktopTest`, `:shared:testAndroidHostTest` | v1/v2/v3 codecs, skew window, compressed/routed v3 rejections, sparse fragmentation & anti-smuggling, `DConnRelayPolicy`, `BLEConnectionScheduler` (5+1 slots), `BLEWriteBuffers` |
| `PhaseCMessagingTests` | `:shared:desktopTest`, `:shared:testAndroidHostTest` | Deterministic public IDs, `DConnMessageDeduplicator`, full 3-node `Alice <-> BobRelay <-> Charlie` Mode A/Mode B/OOB/rotation mesh |
| `PhaseDBleRuntimeTests` | `:shared:desktopTest`, `:shared:testAndroidHostTest` | Full `DConnMeshRuntime <-> BleTransport` lifecycle across two linked nodes |
| `PhaseFAndGMeshInteropTests` | `:shared:desktopTest`, `:shared:testAndroidHostTest` | 4-node mixed-MTU (`20B`/`247B`) chunked GATT multi-hop forwarding, blind relaying, >650B fragmented DM, epoch rotation, live `PassiveObserverEvaluator` (`0` leaks / `0` edges / `0.0` reuse), and `panicWipe()` |
| `PhaseHStorageAndPackagingTests` | `:shared:desktopTest`, `:shared:testAndroidHostTest` | `EncryptedMessageRepository` round-trip persistence, deduplication, 500-entry cap, fail-closed lock handling, `clearAll()` wipe |
| `WindowsDpapiStorageTest` | `:shared:desktopTest` | External `test-vectors/dconn_vectors_v1.json` oracle parity + real Windows DPAPI round-trip, tamper rejection, & wipe (fails closed off-Windows) |
| `WindowsBleTransportTests` | `:shared:desktopTest` | Version `v=1` IPC codec + split-chunk GATT reassembly + real `WindowsBleCapabilityProbe` / `windows-ble-host.dll` WinRT lifecycle |
| `AndroidBleCapabilityTest` | `:shared:testAndroidHostTest` | Android API 26–30 vs API 31+ (`neverForLocation`) vs API 33+ runtime permission matrix & UUID isolation |
| `AndroidAppConfigTest` | `:androidApp:testDebugUnitTest` | Application bundle constants & GATT UUID alignment |
| `WindowsAppShellTest` | `:windowsApp:desktopTest` | Desktop app linking, IPC mapping, & host probe parity |

---

## 1B. Canonical Reference Vectors (Verified Across Python, Swift & KMP)

- `Ki = 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20`:
  - `epoch = 0`: `ID = 97f2744899ac647352bd44f14bfdef26`, `wire = a61dc2dcf366b869`
  - `epoch = 1`: `ID = ea122fe2d25d32b34e832364ee8a5b85`, `wire = 257d823cf862380b`
  - `epoch = 100`: `ID = d4f754516c1f52483e76fc54620dfdc1`, `wire = 936b4ca8fea137db`
  - `epoch = 101`: `ID = 18afb324d296af000756ee245edefec0`, `wire = f44191f70ab031e2`
  - `epoch = 495555`: `ID = 5c4bf15299d395150e471bd9e34ce429`, `wire = 672efd0a85c7f5b0`
  - `epoch = 4294967303` (`2^32 + 7`): `ID = 66d978d460cc1812c9591ded97978871`, `wire = c1b201e9b1eb1c6f`
- `Ki = a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf`, `epoch = 100`:
  - `ID = c33bcd8c455ae5d969ee07c8adc131ae`, `wire = 2dfdb8da3423add8`
- Transition & Pairwise Vectors (`test-vectors/dconn_vectors_v1.json`):
  - `challengeBindingContext` (`verifierPub = 0x12*32`, `nonce = 0x34*16`): `f94774386f5ca4a68e77b9c59654599064f2c2bd3cd0ba0a11c8748d15bbafba`
  - `canonicalTransitionBindingMessage` SHA-256 (124 B, `epoch = 100`, `pubA = 0x0A*32`): `ddfde5fafdbdeddc1d09c99ae6b0d8861b1ca9569d9da346651b09b11a3f7dea`
  - `shared = 0x42*32`: `K_AB = 5835f9af5f3124f56735f85b50a05607f8a9f2f7aafbea569d7699ea6db4eaf1`, `tag_AB = 2acb0a12c53facc4`, `tag_BA = 3f02d74cf5ad586e`

---

## 2. Independent Oracle & CI Commands

### Local Windows 11 Verification
```powershell
cd kmp
$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
.\gradlew.bat :shared:desktopTest :shared:testAndroidHostTest :windowsApp:desktopTest :androidApp:testDebugUnitTest :androidApp:assembleDebug :windowsApp:createDistributable --no-daemon

cd ..
python scripts\verify_vectors.py
```

### Preserved Swift 6 Suite (75 `@Test` functions across 5 targets)
Run natively on macOS (`swift test`) or via WSL 2 on Windows 11 (`.\scripts\run-windows-core.ps1`), continuously verified by [`.github/workflows/macos.yml`](.github/workflows/macos.yml) and [`.github/workflows/windows.yml`](.github/workflows/windows.yml).

### Manual Physical Hardware Verification (Phases D–F)
Two-device live over-the-air Android <-> Windows 11 BLE discovery, GATT server/client exchange, Noise `XX`, encrypted DMs, and Smart App Control code-signing checks are documented in [`PHYSICAL_BLE_INTEROP_TEST_GUIDE.md`](PHYSICAL_BLE_INTEROP_TEST_GUIDE.md).
