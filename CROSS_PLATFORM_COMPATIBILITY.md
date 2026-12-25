# DConn Cross-Platform Compatibility Audit & Separation Proposal

**Audit Date:** December 25, 2026  
**Audited & Verified Revision:** `main` (`DConnCore` + `swift-crypto 3.15.1` pinned in `Package.resolved`) | **Upstream Reference:** `bitchat-reference` (`7886b55`, untouched)  
**Host Environment Checked:** Windows 11 (`x86_64-pc-windows-msvc` native blocked by Windows 11 Smart App Control `0xc0e90002` + missing `Windows Kits\10\Include` headers; **WSL 2 Ubuntu 26.04 on the same Windows 11 PC verified Swift `6.4.4` end-to-end via [`scripts/run-windows-core.ps1`](scripts/run-windows-core.ps1)**)

> **Compliance & Precision Notice:** Per engineering rules, **no module is claimed `CROSS-PLATFORM` for native Win32 MSVC without Windows execution.** Below is the exact observed truth: all `DConnCore` modules and all **75 tests across 13 suites (5 test targets)** compiled (`0` errors, `0` warnings) and passed on **Swift `6.4.4` (`x86_64-unknown-linux-gnu` via WSL 2 on Windows 11)** using `apple/swift-crypto 3.15.1`, while native Win32 `.exe` execution remains gated on Smart App Control / Windows SDK (`windows.yml` CI) and Apple-only targets remain gated on macOS (`macos.yml` CI).

---

## 1. Executive Classification Summary (Post-Separation & WSL Verification)

### 1.1 Current DConn Targets (`Package.swift`)

| Target / Product | Current Path | Classification | Current Implementation & Verification State |
|---|---|---|---|
| **`DConnCore`** (umbrella product) | `DConn/{Identity,Security,Privacy,Networking,Messaging}` | **`VERIFIED ON LINUX/WSL2` / `NATIVE WINDOWS MSVC PENDING CI`** | Compiles cleanly via `swift build --product DConnCore` (`0` errors/warnings) on WSL 2 Ubuntu (`Swift 6.4.4` + `apple/swift-crypto 3.15.1`); zero `Security`/`SwiftUI`/`CoreBluetooth`/`InMemoryIdentitySecretStore`. Native MSVC CI runs in [`.github/workflows/windows.yml`](.github/workflows/windows.yml). |
| **`DConnIdentity`** | [`DConn/Identity/`](DConn/Identity/) | **`VERIFIED ON LINUX/WSL2` / `NATIVE WINDOWS MSVC PENDING CI`** | Uses `#if canImport(CryptoKit) import CryptoKit #else import Crypto #endif` (`swift-crypto 3.15.1` on `[.windows, .linux]`); `KeychainIdentitySecretStore` isolated in `DConnApple`; `InMemoryIdentitySecretStore` isolated in `Tests/DConnTestSupport/`. Passed 47/47 unit tests on WSL 2 Swift `6.4.4`. |
| **`DConnSecurity`** | [`DConn/Security/`](DConn/Security/) | **`VERIFIED ON LINUX/WSL2` / `NATIVE WINDOWS MSVC PENDING CI`** | [`SecurityLayer.swift`](DConn/Security/SecurityLayer.swift), [`DConnNoisePayload.swift`](DConn/Security/DConnNoisePayload.swift), [`DConnNoiseEngine.swift`](DConn/Security/DConnNoiseEngine.swift) (`Noise_XX_25519_ChaChaPoly_SHA256` + `Noise_X` with retained 32B `handshakeHash`, 1024-nonce replay window, low-order guards); Apple Keychain persists separately in `DConnApple`. Passed 10/10 tests in `DConnSecurityTests`. |
| **`DConnPrivacy`** | [`DConn/Privacy/`](DConn/Privacy/) | **`VERIFIED ON LINUX/WSL2` / `NATIVE WINDOWS MSVC PENDING CI`** | [`DConnMessagePadding.swift`](DConn/Privacy/DConnMessagePadding.swift) (256B bucket padding), [`RestrictedAnnouncementPolicy.swift`](DConn/Privacy/RestrictedAnnouncementPolicy.swift), [`MetadataPrivacyManager.swift`](DConn/Privacy/MetadataPrivacyManager.swift) (`TTL` bounds `[4,7]`, leak guard), [`PassiveObserverEvaluator.swift`](DConn/Privacy/PassiveObserverEvaluator.swift); zero Apple dependencies. Passed 5/5 tests in `DConnPrivacyTests`. |
| **`DConnNetworking`** | [`DConn/Networking/`](DConn/Networking/) | **`VERIFIED ON LINUX/WSL2` / `NATIVE WINDOWS MSVC PENDING CI`** | [`NetworkingLayer.swift`](DConn/Networking/NetworkingLayer.swift), [`DConnWireCoding.swift`](DConn/Networking/DConnWireCoding.swift), [`DConnPacket.swift`](DConn/Networking/DConnPacket.swift), [`DConnPacketCodec.swift`](DConn/Networking/DConnPacketCodec.swift), [`DConnFragmentation.swift`](DConn/Networking/DConnFragmentation.swift), [`DConnRelayPolicy.swift`](DConn/Networking/DConnRelayPolicy.swift); zero `CoreBluetooth` (BLE adapters deferred to `DConnApple` Phase 1). Passed 8/8 tests in `DConnNetworkingTests`. |
| **`DConnMessaging`** | [`DConn/Messaging/`](DConn/Messaging/) | **`VERIFIED ON LINUX/WSL2` / `NATIVE WINDOWS MSVC PENDING CI`** | [`MessagingLayer.swift`](DConn/Messaging/MessagingLayer.swift), [`DConnMessages.swift`](DConn/Messaging/DConnMessages.swift), [`DConnMeshNode.swift`](DConn/Messaging/DConnMeshNode.swift) (`DConnPublicMessage`, `DConnPrivateMessage`, lock-safe `DConnMessageDeduplicator` using `Foundation.Date`, multi-hop router with Noise-bound cross-epoch proofs). Passed 5/5 tests in `DConnMessagingTests`. |
| **`DConnApple`** | [`DConn/Apple/`](DConn/Apple/) | **`APPLE-ONLY`** | Owns `KeychainIdentitySecretStore` (`#if canImport(Security)`) and `DConnApplePlatform` (`#if os(iOS) || os(macOS)`). Compiles cleanly as an empty platform guard in full `swift build` on non-Apple hosts; iOS/macOS execution queued for Apple CI/Xcode. |
| **`DConnUI`** | [`DConn/UI/DConnRootView.swift`](DConn/UI/DConnRootView.swift) | **`APPLE-ONLY`** | Presentation layer built with `SwiftUI` and `#Preview` (`#if canImport(SwiftUI)`). Compiles cleanly as an empty guard off-Apple. |
| **`DConnApp`** | [`DConn/App/`](DConn/App/) | **`APPLE-ONLY`** *(headless CLI & `--interactive` / `--demo` mesh console verified off-Apple)* | Native iOS 18+ / macOS 15+ `@main SwiftUI.App`; `Package.swift` gates `DConnApple` & `DConnUI` dependencies with `.when(platforms: [.iOS, .macOS])`; `#else DConnHeadlessEntry` runs both CI self-check and an interactive 3-node mesh simulation on WSL 2 / Linux / Windows. |
| **`DConnCore` Test Suites (`5` targets + `DConnTestSupport`)** | `Tests/` | **`VERIFIED ON LINUX/WSL2 (75/75 PASSED)` / `NATIVE WINDOWS MSVC PENDING CI`** | `DConnIdentityTests` (`47`), `DConnSecurityTests` (`10`), `DConnNetworkingTests` (`8`), `DConnPrivacyTests` (`5`), `DConnMessagingTests` (`5`) = **75 tests in 13 suites passing** on Swift `6.4.4` (`x86_64-unknown-linux-gnu`). |

### 1.2 Upstream `bitchat-reference` Dependencies (`18cfe41e`, Inspected for Future Phases)

| Component / Package (`bitchat-reference`) | Classification | Reason |
|---|---|---|
| `localPackages/BitFoundation` (`BitchatPacket`, `BinaryProtocol`, `CompressionUtil`, `TLVCoding`, `PeerID`, `MessagePadding`) | **`NEEDS ABSTRACTION`** / **`APPLE-ONLY`** (partial) | Wire codecs use `Foundation`, except `CompressionUtil` (`import Compression` Apple-only) and crypto helpers importing `CryptoKit`/`CommonCrypto`. Must abstract/prune before any cross-platform use in Phases 2–5. |
| `localPackages/BitLogger` | **`NEEDS ABSTRACTION`** | Uses Apple `os.log` / `OSLog` (`os` framework); unavailable on Windows without conditional `#if canImport(os)` / stderr logger fallback. |
| `bitchat/Services/BLE/*` (`BLELinkLayer`, `BLERadioController`, `BLEMeshEngine`, `BLEService`) | **`APPLE-ONLY`** (`CoreBluetooth`) | Heavy `@preconcurrency import CoreBluetooth`, `UIKit`/`AppKit`, `DispatchQueue` GATT peripheral/central APIs. Remains strictly inside `DConnApple` (Phase 1+). |
| `bitchat/Noise/*` (`NoiseProtocol`, `NoiseSession`, `NoiseSessionManager`) | **`NEEDS ABSTRACTION`** | Uses `CryptoKit` (`ChaChaPoly`, `Curve25519`, `SHA256`, `HMAC`, `HKDF`); portable via `apple/swift-crypto` `Crypto` abstraction in Phase 3–4. |
| `localPackages/Arti` (`arti.xcframework`), `BitSecp256k1`, `BitNostrCore`, `bitchat/Services/Push/*`, `Cashu/`, `Blossom*`, `Views/Globe/` | **`WINDOWS INCOMPATIBLE`** (also **EXCLUDED** from DConn) | Prebuilt Apple `.xcframework` binaries (`Tor`), Nostr C/Rust bridges, APNs push, Apple frameworks; excluded from offline DConn core by design (`BITCHAT_REUSE_MAP.md`). |

---

## 2. File-by-File Platform Dependency Inventory

Inspecting all 19 `.swift` files and supporting manifests in `c:\Users\premn\DConn`:

### 2.1 Direct `CryptoKit` Usage

| File | Imported / Used Symbols | Notes |
|---|---|---|
| [`DConn/Identity/IdentityDerivationService.swift`](DConn/Identity/IdentityDerivationService.swift#L14) | `HMAC<SHA256>`, `SHA256`, `HKDF<SHA256>`, `SymmetricKey`, `Curve25519.KeyAgreement.{PublicKey, PrivateKey}`, `Curve25519.Signing.PublicKey` | Primary crypto engine for `ID(i,e)`, `wireID`, X25519 DH + HKDF, recognition tags, Ed25519 validation. |
| [`DConn/Identity/DynamicIdentityManager.swift`](DConn/Identity/DynamicIdentityManager.swift#L13) | `Curve25519.KeyAgreement.PrivateKey`, `Curve25519.Signing.PrivateKey` | Generates/restores X25519 & Ed25519 keys, signs transition proofs. |
| [`DConn/Identity/IdentityTransitionManager.swift`](DConn/Identity/IdentityTransitionManager.swift#L12) | `SHA256`, `Curve25519.Signing.PublicKey` | Computes replay proof digests, verifies Ed25519 signatures. |
| [`DConn/Identity/PeerAuthenticationManager.swift`](DConn/Identity/PeerAuthenticationManager.swift#L10) | `SHA256`, `Curve25519.KeyAgreement.PrivateKey` | Epoch-seeded SHA-256 peer ordering, key registration. |
| [`Tests/DConnIdentityTests/IdentityDerivationTests.swift`](Tests/DConnIdentityTests/IdentityDerivationTests.swift#L1) | `Curve25519.*`, `HKDF<SHA256>`, `SymmetricKey`, `SHA256` | Reference vectors, low-order checks, 25-pair randomized symmetry. |
| [`Tests/DConnIdentityTests/DynamicIdentityManagerTests.swift`](Tests/DConnIdentityTests/DynamicIdentityManagerTests.swift#L1) | `Curve25519.KeyAgreement.PrivateKey` | Peer public key generation in wiped-manager test. |
| [`Tests/DConnIdentityTests/IdentityTransitionManagerTests.swift`](Tests/DConnIdentityTests/IdentityTransitionManagerTests.swift#L1) | `Curve25519.Signing.PrivateKey` | Alternate key forgery & collision proof signing tests. |
| [`Tests/DConnIdentityTests/PeerAuthenticationManagerTests.swift`](Tests/DConnIdentityTests/PeerAuthenticationManagerTests.swift#L1) | `Curve25519.KeyAgreement.PrivateKey` | Multi-peer keypair generation. |

### 2.2 `Security.framework` / Apple Keychain Usage

| File | Guarded Lines & Symbols | Notes |
|---|---|---|
| [`DConn/Identity/IdentitySecretStore.swift`](DConn/Identity/IdentitySecretStore.swift#L12-L264) | `#if canImport(Security)` wrapping `KeychainIdentitySecretStore` (`SecItemCopyMatching`, `SecItemUpdate`, `SecItemAdd`, `SecItemDelete`, `kSec*`, `errSec*`, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`) | `InMemoryIdentitySecretStore` sits right above it in the same production file without `#if DEBUG`, allowing accidental non-test linkage if unguarded. |

### 2.3 `SwiftUI` & Apple App Manifest Usage

| File | Symbols / Configuration | Notes |
|---|---|---|
| [`DConn/UI/DConnRootView.swift`](DConn/UI/DConnRootView.swift#L13-L55) | `#if canImport(SwiftUI)`, `import SwiftUI`, `View`, `NavigationStack`, `#Preview` | Apple-only UI. Compiles as empty file off-Apple. |
| [`DConn/App/DConnApp.swift`](DConn/App/DConnApp.swift#L15-L33) | `#if canImport(SwiftUI)`, `@main struct DConnApp: App`, `WindowGroup` | Has `#else @main enum DConnHeadlessEntry` fallback off-Apple. |
| [`DConn/App/Supporting/Info.plist`](DConn/App/Supporting/Info.plist) | `NSBluetoothAlwaysUsageDescription`, `NSBluetoothPeripheralUsageDescription`, `UIBackgroundModes` (`bluetooth-central`, `bluetooth-peripheral`) | Apple bundle configuration (excluded in `Package.swift`). |
| [`DConn/App/Supporting/DConn.entitlements`](DConn/App/Supporting/DConn.entitlements) | `keychain-access-groups` | Apple Keychain entitlement. |

### 2.4 `CoreBluetooth` Usage

- Currently **zero files** in `DConn/` or `Tests/` directly `import CoreBluetooth` (Phase 1 BLE transport is still at the [`PHASE_1_BLE_PLAN.md`](PHASE_1_BLE_PLAN.md) blueprint stage). Keeping CoreBluetooth isolated to `DConnApple` from day one prevents BLE contamination into `DConnCore`.

### 2.5 Standard Library, Concurrency & Testing Frameworks

| API / Framework | Usage Sites | Windows Compatibility Notes |
|---|---|---|
| `Synchronization` (`Mutex<State>`) | `EpochManager`, `IdentitySecretStore`, `DynamicIdentityManager`, `IdentityTransitionManager`, `PeerAuthenticationManager` | Standard in Swift 6 (`SE-0433`, backed by Win32 `SRWLOCK` on Windows, `os_unfair_lock` on Apple). Requires empirical verification via `swift test` on Windows 6.4.4. |
| `Foundation` (`Data`, `Date`, `UUID`, `JSONEncoder`/`JSONDecoder`, `NSLock`) | All core files + `TransitionEventRecorder` (`NSLock` in `DynamicIdentityManagerTests.swift`) | Core types supported on Windows (`swift-foundation` / `swift-corelibs-foundation`). Note: `Foundation.NSLock` works on Windows, or can be unified on `Synchronization.Mutex` inside `TransitionEventRecorder`. |
| `Testing` (`@Suite`, `@Test`, `#expect`, `#require`) | All 5 test files in `Tests/DConnIdentityTests/` | Bundled natively with Swift 6 toolchains on macOS and Windows (`swift test`). |
| `Package.swift` `platforms` & `swiftLanguageModes: [.v6]` | [`Package.swift`](Package.swift#L8-L114) | `platforms: [.iOS(.v18), .macOS(.v15)]` imposes no restriction on Windows builds (SwiftPM applies `.platforms` only to Apple OS deployment targets). |

---

## 3. Proposed Architecture & Refactoring Plan (For Review Before Any `Package.swift` / File Edits)

Per the assignment instructions, **no changes have been made to `Package.swift` or `.swift` source files yet.** Below is the minimal, non-disruptive plan to execute Tasks 2–8 cleanly:

### 3.1 Clean `DConnCore` vs `DConnApple` Separation (Task 2 — Minimal File Movement)

Preserve existing modular folders (`DConn/Identity`, `DConn/Security`, `DConn/Privacy`, `DConn/Networking`, `DConn/Messaging`) and separate responsibilities cleanly at the SwiftPM target & product boundaries:

1. **`DConnCore` (Platform-Independent Modules & Library Product)**
   - Keep `DConnIdentity`, `DConnSecurity` (pure cipher/session state interfaces & protocols), `DConnPrivacy`, `DConnNetworking` (pure packet codecs, `DConnProtocolVersion`, `DConnBLEConstants`, scheduling/routing policies — zero `CoreBluetooth` imports), and `DConnMessaging` as clean targets.
   - Add an umbrella SwiftPM library product **`DConnCore`** (exposing `DConnIdentity`, `DConnSecurity`, `DConnPrivacy`, `DConnNetworking`, `DConnMessaging`) — and optionally a tiny internal `DConnCrypto` / direct `#if canImport(CryptoKit)` shim inside core targets.
2. **`DConnApple` (Apple-Only Adapters, Hardware & UI)**
   - Move `KeychainIdentitySecretStore` **out of `DConn/Identity/IdentitySecretStore.swift`** into **`DConn/Apple/KeychainIdentitySecretStore.swift`** (part of a new `.target(name: "DConnApple", dependencies: ["DConnIdentity", "DConnSecurity", "DConnPrivacy", "DConnNetworking", "DConnMessaging"])` guarded for Apple platforms!).
   - Place future Phase 1+ Apple adapters (`CoreBluetooth` central/peripheral transport host, Apple lifecycle/background observers, Keychain & CryptoKit hardware wrappers, plus UI glue) inside `DConnApple` + existing `DConnUI` (`SwiftUI`) + `DConnApp` (`@main`).
   - Condition Apple-only target dependencies in `Package.swift` using SwiftPM `.when(platforms: [.iOS, .macOS])` (and/or `#if os(iOS) || os(macOS)` inside `DConnApple`/`DConnUI`/`DConnApp`) so a Windows `swift build` / `swift test` never compiles UIKit/SwiftUI/CoreBluetooth/Security code, while Apple builds (`swift build` on macOS, Xcode iOS target) build the complete native product cleanly.

### 3.2 Cryptographic Portability Strategy (Task 3)

- Add **`apple/swift-crypto`** (e.g. `3.x` supporting Swift 6 & Windows `CCryptoBoringSSL`) cleanly in `Package.swift`:
  - **On Apple platforms (`iOS` / `macOS`):** `swift-crypto`'s `Crypto` module automatically wraps Apple’s native hardware-backed **`CryptoKit`**; alternatively, condition the package dependency `.when(platforms: [.windows, .linux])` alongside `#if canImport(CryptoKit) import CryptoKit #else import Crypto #endif` so **Apple builds have zero third-party dependency delta and zero BoringSSL linkage**, while Windows compiles `Crypto` (`CCryptoBoringSSL`) cleanly with **identical API signatures** (`HMAC<SHA256>`, `SHA256`, `HKDF<SHA256>`, `SymmetricKey`, `Curve25519.KeyAgreement`, `Curve25519.Signing`).
- Preserve **100%** of domain separation constants (`dconn-app-identity-v1`, `dconn-wire-presence-v1`, etc.), big-endian `E8` encoding, truncations, low-order X25519 rejection, 124B preimages, 193B proof codecs, and reference vectors.
- **Validation Gate Before Adoption:** Actually compile and run all `DConnIdentityTests` on Windows (`Swift 6.4.4`) against `swift-crypto` to verify `CCryptoBoringSSL` builds cleanly with MSVC / Windows SDK and passes every Python-verified vector bit-for-bit before marking `DConnIdentity` / `DConnCore` as `CROSS-PLATFORM`.

### 3.3 Storage Portability & Release Safety (Task 4)

- Remove `InMemoryIdentitySecretStore` from production module `DConnIdentity` and relocate it strictly into **`Tests/DConnIdentityTests/Support/InMemoryIdentitySecretStore.swift`** (or a dedicated test-only `DConnTestSupport` target NEVER linked by any production library or `DConnApp`).
- Result:
  - Production iOS/macOS binaries **physically cannot compile or accidentally select** `InMemoryIdentitySecretStore` in either Debug or Release builds (`KeychainIdentitySecretStore` is the sole production implementation).
  - Windows unit tests seamlessly run `DynamicIdentityManager` against `InMemoryIdentitySecretStore` via `IdentitySecretStoring` with full fault-injection coverage.
  - Zero plaintext secret files will ever be introduced as a Keychain substitute.

### 3.4 Windows Toolchain, Verification, CI, and Docs Plan (Tasks 5–8)

- **Task 5 (Windows Build & Test Verification):**
  - Check / install `Swift.Toolchain` (e.g., `winget install Swift.Toolchain`) and verify MSVC Build Tools + Windows SDK components + Swift Windows `ucrt`/`visualc`/`winsdk` module maps if needed for C targets (`CCryptoBoringSSL`).
  - Verify `swift build` on core library targets (`DConnIdentity`, `DConnSecurity`, `DConnPrivacy`, `DConnNetworking`, `DConnMessaging`) and `swift test --filter DConnIdentityTests` execute and pass cleanly on Windows 11 with zero Xcode/CoreBluetooth/SwiftUI/Keychain dependencies.
- **Task 6 (macOS & iOS Compatibility Check):**
  - Ensure all Apple targets (`DConnApple`, `DConnUI`, `DConnApp`), `#Preview`, Keychain (`SecItem*`), and Phase 1 `Info.plist`/entitlements remain intact and build cleanly on macOS CI (`macos-15` + Xcode 16+).
- **Task 7 (GitHub Actions Workflows):**
  - `.github/workflows/windows.yml` (`windows-latest`): installs Swift 6.x (`swift-actions/setup-swift` / Visual Studio Developer environment), builds cross-platform core targets, runs cross-platform Swift tests (`DConnIdentityTests`), and runs the independent Python vector cross-verification check.
  - `.github/workflows/macos.yml` (`macos-15`): selects Xcode 16+, verifies untouched `bitchat-reference` baseline (optional separate job/step), builds all native Apple SwiftPM targets + verifies SwiftUI / Keychain / CoreBluetooth availability (`xcodebuild` iOS simulator generic platform build check), runs `swift test`, keeping **physical BLE device testing explicitly manual**.
- **Task 8 (Documentation):**
  - Create [`DEVELOPMENT_SETUP_WINDOWS.md`](DEVELOPMENT_SETUP_WINDOWS.md) and [`DEVELOPMENT_SETUP_MACOS.md`](DEVELOPMENT_SETUP_MACOS.md), and update `CROSS_PLATFORM_COMPATIBILITY.md` (with actual post-build observed statuses!) + [`TESTING.md`](TESTING.md).
