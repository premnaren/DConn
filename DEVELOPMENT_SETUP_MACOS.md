# DConn — macOS & iOS Development Setup Guide

This guide covers building, previewing, testing, and deploying DConn as a native **Swift 6 / SwiftUI / CoreBluetooth / Keychain** application on **macOS 15+ and iOS 18+**.

---

## 1. Prerequisites

- **Apple Silicon or Intel Mac** running **macOS 15 (Sequoia)+**
- **Xcode 16+** (includes Swift 6.0+, `CryptoKit`, `SwiftUI`, `CoreBluetooth`, `Security`, and `Swift Testing`)
- **Git** (`xcode-select --install`)
- **Two physical iPhones running iOS 18+** (required only for Phase 1–3 real Bluetooth Low Energy testing; the iOS Simulator cannot emulate multi-device BLE advertising and GATT connections)

---

## 2. Clone & Verify Branch Integrity

```sh
git clone <your-dconn-repo-url> DConn
cd DConn
git branch -a
```

Confirm both branches remain intact:
- `main`: Active DConn codebase (`DConnCore`, `DConnApple`, `DConnUI`, `DConnApp`, tests, specs).
- `bitchat-reference`: Untouched upstream BitChat reference (`18cfe41e06418dd5aec1818c29a17c765a8dd5de`). Never modify this branch.

---

## 3. Build & Run Cross-Platform + Apple SwiftPM Tests

On macOS, `DConnIdentity` and `DConnIdentityTests` link **Apple `CryptoKit` directly** (no BoringSSL runtime linkage) and [`DConnApple`](DConn/Apple/DConnApplePlatform.swift) compiles **`KeychainIdentitySecretStore`** against `Security.framework`.

```sh
# 1. Build all SwiftPM products (DConnCore, DConnApple, DConnUI, DConnApp)
swift build

# 2. Run the full Dynamic Identity unit test suite (47 @Test functions)
swift test --filter DConnIdentityTests

# 3. Run the independent Python reference-vector and storage-boundary verification
python3 scripts/verify_vectors.py
```

---

## 4. Previewing the UI & Launching the macOS App

### Option A — Xcode SwiftUI Live Canvas Preview
1. Open the package in Xcode:
   ```sh
   xed .
   ```
   *(Or open Xcode → `File` → `Open...` → select `Package.swift`.)*
2. Open [`DConn/UI/DConnRootView.swift`](DConn/UI/DConnRootView.swift).
3. Show the Canvas (`Option + Command + Return`) to inspect `#Preview { DConnRootView() }`.

### Option B — Run the Native macOS Window
```sh
swift run DConnApp
```
*(Or select scheme **`DConnApp`** with destination **My Mac** in Xcode and press `Cmd + R`.)*

---

## 5. Validating iOS 18+ SDK Compilation (Terminal / CI)

Verify Apple-only targets compile against the iOS SDK cleanly (without physical device signing):

```sh
xcodebuild -list
xcodebuild build -scheme DConnApple -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO
xcodebuild build -scheme DConnUI -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO
```

---

## 6. Deploying to Physical iPhones (Phase 1+ BLE Validation)

`Package.swift` exposes modular libraries (`DConnCore`, `DConnApple`, `DConnUI`). To install and run on two physical iPhones with `CoreBluetooth` permissions:
1. Create an Xcode **iOS App** project wrapping this local Swift package (`DConnCore`, `DConnApple`, `DConnUI`).
2. Set the app entry point to [`DConn/App/DConnApp.swift`](DConn/App/DConnApp.swift) (plus [`DConnBrand.swift`](DConn/App/DConnBrand.swift)).
3. Attach [`DConn/App/Supporting/Info.plist`](DConn/App/Supporting/Info.plist) (`NSBluetoothAlwaysUsageDescription`, `NSBluetoothPeripheralUsageDescription`, background modes `bluetooth-central` & `bluetooth-peripheral`) and [`DConn/App/Supporting/DConn.entitlements`](DConn/App/Supporting/DConn.entitlements) (`keychain-access-groups`).
4. Select your Apple Development Team, deploy to **two physical iOS 18+ iPhones** (Airplane Mode / Wi-Fi & Cellular off for offline verification), and follow [`TESTING.md`](TESTING.md) and [`PHASE_1_BLE_PLAN.md`](PHASE_1_BLE_PLAN.md).

---

## 7. Optional: Verify Untouched BitChat Reference Baseline

```sh
git worktree add reference/bitchat bitchat-reference
(cd reference/bitchat && swift test --parallel --package-path localPackages/BitFoundation)
(cd reference/bitchat && swift test --parallel --skip PerformanceBaselineTests)
git worktree remove --force reference/bitchat
```
