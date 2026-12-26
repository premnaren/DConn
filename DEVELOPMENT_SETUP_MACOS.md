# DConn — macOS Development Setup Guide

This guide covers building and testing both:
1. **DConn Kotlin Multiplatform (`kmp/`):** Cross-platform core (`:shared`), Android host tests + APK build (`:androidApp`), and JVM Desktop UI compilation (`:windowsApp`) on macOS.
2. **Preserved Swift 6 / Apple Reference Package (`DConn/`):** Native `CryptoKit`, `KeychainIdentitySecretStore`, `SwiftUI` Canvas preview, and iOS 18+ SDK validation (`DConnApple`, `DConnUI`, `DConnApp`).

---

## 1. Prerequisites

- **Apple Silicon or Intel Mac** running **macOS 15+**
- **JDK 21** + **Android SDK** (for KMP Android/Desktop builds)
- **Xcode 16+** (for preserved Swift 6 / `CryptoKit` / iOS SDK targets)
- **Git** & **Python 3.10+**

---

## 2. KMP Android & Cross-Platform Verification on macOS

```sh
cd kmp
./gradlew :shared:desktopTest :shared:testAndroidHostTest :windowsApp:desktopTest :androidApp:testDebugUnitTest :androidApp:assembleDebug --no-daemon
cd ..
python3 scripts/verify_vectors.py
```

*(Note: `WindowsDpapiSecretStore` and `WindowsBleTransport` fail closed cleanly with `TemporarilyUnavailable` / `UNSUPPORTED` when executed on macOS/Linux hosts.)*

---

## 3. Preserved Swift 6 / Apple Targets (Xcode + Apple CI)

```sh
# Build all SwiftPM targets (DConnCore, DConnApple, DConnUI, DConnApp)
swift build

# Run all 75 @Test functions across 5 Swift test targets using Apple CryptoKit
swift test

# Run DConnApp window / SwiftUI canvas preview
xed .
swift run DConnApp

# Verify iOS 18+ SDK compilation without physical device signing
xcodebuild build -scheme DConnApple -destination 'generic/platform=iOS' CODE_SIGN_ALLOWED=NO
xcodebuild build -scheme DConnUI -destination 'generic/platform=iOS' CODE_SIGN_ALLOWED=NO
```

### Untouched Upstream BitChat Baseline Verification
```sh
git worktree add reference/bitchat bitchat-reference
(cd reference/bitchat && swift test --parallel --package-path localPackages/BitFoundation)
git worktree remove --force reference/bitchat
```
