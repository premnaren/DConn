# DConn Cross-Platform Compatibility Audit & Separation Proposal

**Audit Date:** December 25, 2026  
**Audited Revision:** `main` (`9f59aa8`) | **Upstream Reference:** `bitchat-reference` (`7886b55`, untouched)  
**Host Environment Checked:** Windows 11 (`swift`: not installed; `winget` shows `Swift.Toolchain 6.4.4`; Visual Studio directory `C:\Program Files (x86)\Microsoft Visual Studio\18` present without `Windows Kits\10\Include` headers verified yet)

> **Compliance Notice:** Per engineering rules, **no module is classified as `CROSS-PLATFORM` until it actually compiles and passes its tests on Windows.** Source abstractions (`DConnCore` vs `DConnApple`, conditional `apple/swift-crypto`, test-only secret store isolation, and CI workflows) have now been implemented; however, **local Windows 11 Swift compilation remains `BLOCKED BY ENVIRONMENT`** because this non-admin Windows machine lacks `Windows Kits\10\Include` (`ucrt`/Win32 SDK headers) and `Swift 6.4.4` is not yet installed. Targets therefore remain classified below pending Windows execution locally or in GitHub Actions [`windows.yml`](.github/workflows/windows.yml).

---

## 1. Executive Classification Summary (Post-Separation Source State)

### 1.1 Current DConn Targets (`Package.swift`)

| Target / Product | Current Path | Classification | Current Implementation & Verification State |
|---|---|---|---|
| **`DConnCore`** (umbrella product) | `DConn/{Identity,Security,Privacy,Networking,Messaging}` | **`NEEDS ABSTRACTION` *(Source Portable — Windows Build Pending)*** | Bundles all 5 platform-independent targets (`Zero Security / SwiftUI / CoreBluetooth / InMemoryIdentitySecretStore`). Pending Windows `swift build` execution. |
| **`DConnIdentity`** | [`DConn/Identity/`](DConn/Identity/) | **`NEEDS ABSTRACTION` *(Source Portable — Windows Build Pending)*** | Now uses `#if canImport(CryptoKit) import CryptoKit #else import Crypto #endif` (`apple/swift-crypto` conditioned on `[.windows, .linux]`); `KeychainIdentitySecretStore` moved to `DConnApple`; `InMemoryIdentitySecretStore` moved strictly into `Tests/DConnIdentityTests/Support/`. Pending Windows `swift build && swift test`. |
| **`DConnSecurity`** | [`DConn/Security/SecurityLayer.swift`](DConn/Security/SecurityLayer.swift) | **`NEEDS ABSTRACTION` *(Source Portable — Windows Build Pending)*** | `Foundation` + `DConnIdentity`; Keychain concrete implementation separated into `DConnApple`. Pending Windows build check. |
| **`DConnPrivacy`** | [`DConn/Privacy/PrivacyLayer.swift`](DConn/Privacy/PrivacyLayer.swift) | **`NEEDS ABSTRACTION` *(Source Portable — Windows Build Pending)*** | `Foundation` + `DConnIdentity`; zero Apple dependencies. Pending Windows build check. |
| **`DConnNetworking`** | [`DConn/Networking/NetworkingLayer.swift`](DConn/Networking/NetworkingLayer.swift) | **`NEEDS ABSTRACTION` *(Source Portable — Windows Build Pending)*** | Protocol versions & DConn UUID constants only (`Foundation` + Core modules); zero `CoreBluetooth`. Pending Windows build check. |
| **`DConnMessaging`** | [`DConn/Messaging/MessagingLayer.swift`](DConn/Messaging/MessagingLayer.swift) | **`NEEDS ABSTRACTION` *(Source Portable — Windows Build Pending)*** | `Foundation` + Core modules only. Pending Windows build check. |
| **`DConnApple`** | [`DConn/Apple/`](DConn/Apple/) | **`APPLE-ONLY`** | Owns `KeychainIdentitySecretStore` (`#if canImport(Security)`) and `DConnApplePlatform` (`#if os(iOS) || os(macOS)`). Compiles safely as an empty guard off-Apple; future CoreBluetooth transport host lands here. |
| **`DConnUI`** | [`DConn/UI/DConnRootView.swift`](DConn/UI/DConnRootView.swift) | **`APPLE-ONLY`** | Presentation layer built with `SwiftUI` and `#Preview` (`#if canImport(SwiftUI)`). |
| **`DConnApp`** | [`DConn/App/`](DConn/App/) | **`APPLE-ONLY`** *(headless core demo off-Apple)* | Native iOS 18+ / macOS 15+ `@main SwiftUI.App`; `Package.swift` gates `DConnApple` & `DConnUI` dependencies with `.when(platforms: [.iOS, .macOS])`; `#else DConnHeadlessEntry` runs a stateless `EpochManager` / `IdentityDerivationService` verification printout on Windows without any insecure store. |
| **`DConnIdentityTests`** | [`Tests/DConnIdentityTests/`](Tests/DConnIdentityTests/) | **`NEEDS ABSTRACTION` *(Source Portable — Windows Test Run Pending)*** | Uses `import Testing`, `Synchronization.Mutex`, `#if canImport(CryptoKit) ... #else import Crypto`, and local `Support/InMemoryIdentitySecretStore.swift` (isolated from production builds). Pending Windows `swift test` pass. |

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
