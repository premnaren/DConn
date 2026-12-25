# DConn — Windows 11 Development & Verification Guide

This guide covers building, running, testing, and inspecting **DConn's platform-independent core (`DConnCore`)** natively on **Windows 11**.

> **Important Platform Boundary:** DConn is a native Apple application (`iOS 18+` SwiftUI + CoreBluetooth + Keychain). Windows 11 supports compiling and running all pure-Swift identity, protocol, privacy, routing, and cryptographic logic (`DConnCore` + `DConnIdentityTests` + `DConnApp` headless CLI), as well as Python research/vector verification. **SwiftUI visual UI rendering, Xcode Canvas previews, iOS Simulator, Apple Keychain, and CoreBluetooth BLE require macOS + Xcode 16+.**

---

## 1. Windows 11 Toolchain Prerequisites

Building `DConnCore` with `apple/swift-crypto` (`CCryptoBoringSSL`) on Windows 11 requires:
1. **Git for Windows** (`Git.Git`)
2. **Visual Studio Build Tools** (`MSVC C++ x64/x86 build tools`) **+ Windows 10/11 SDK** (providing Universal CRT `ucrt` and Win32 `um` headers)
3. **Swift 6 Toolchain for Windows** (`Swift.Toolchain` 6.0+ / `6.4.4`)
4. **Python 3.10+** (for `scripts/verify_vectors.py` independent vector & boundary verification)
5. Optional: **VS Code** + **Swift extension** (SourceKit-LSP code navigation & Test Explorer) + **Markdown Preview Mermaid Support**

### Verified Local Note (Dec 25, 2026)
If `C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Tools\MSVC` is present **without** `C:\Program Files (x86)\Windows Kits\10\Include` headers or `swift.exe`, run an **Administrator PowerShell** once:

```powershell
# 1. Install MSVC x64 tools + Windows 11 SDK (skip if already complete in Visual Studio Installer)
winget install --id Microsoft.WindowsSDK.10.0.26100 -e --source winget --accept-package-agreements --accept-source-agreements

# 2. Install Swift 6 Toolchain for Windows
winget install --id Swift.Toolchain -e --source winget --accept-package-agreements --accept-source-agreements
```

Open a **new** Developer Command Prompt / PowerShell initialized for MSVC x64 (`VsDevCmd.bat -arch=x64` or **x64 Native Tools Command Prompt**). If Swift reports `missing required module 'ucrt'` when building C targets (`CCryptoBoringSSL`), copy the SDK module maps from your Swift Windows SDK into MSVC and Windows Kits once (from an **Administrator x64 Native Tools Command Prompt**):

```cmd
copy "%SDKROOT%\usr\share\ucrt.modulemap" "%UniversalCRTSdkDir%\Include\%UCRTVersion%\ucrt\module.modulemap"
copy "%SDKROOT%\usr\share\visualc.modulemap" "%VCToolsInstallDir%\include\module.modulemap"
copy "%SDKROOT%\usr\share\visualc.apinotes" "%VCToolsInstallDir%\include\visualc.apinotes"
copy "%SDKROOT%\usr\share\winsdk.modulemap" "%UniversalCRTSdkDir%\Include\%UCRTVersion%\um\module.modulemap"
```

Verify installation:
```powershell
swift --version
python --version
```

### Troubleshooting: `swift.exe - Bad Image` / `SwiftDriver.dll` Error `0xc0e90002`
If running `swift --version` opens a dialog saying `SwiftDriver.dll is either not designed to run on Windows or it contains an error. Error status 0xc0e90002`, the DLL is **not corrupted** — **Windows 11 Smart App Control (SAC)** (`VerifiedAndReputablePolicyState = 1`, Windows Code Integrity Event IDs `3118`/`3077`/`3033`) is blocking unsigned binaries from the official `Swift 6.4.4` Windows toolchain.

Choose one of these three clean options depending on whether you want to modify your PC's security posture:
1. **Recommended if you want to keep Windows 11 Smart App Control enabled (safest):**
   - Run the cross-platform build & tests inside **GitHub Actions CI** ([`.github/workflows/windows.yml`](.github/workflows/windows.yml) / [`.github/workflows/macos.yml`](.github/workflows/macos.yml)), **OR**
   - Install **WSL 2 Ubuntu** (`wsl --install -d Ubuntu` in Administrator PowerShell), install Swift's Linux runtime/C packages (`sudo apt-get update && sudo apt-get install -y binutils libc6-dev g++ libcurl4-openssl-dev libncurses6 libpython3-dev libxml2-dev pkg-config zlib1g-dev tzdata`), install Swift 6 inside Ubuntu, and run `.\scripts\run-windows-core.ps1` cleanly without weakening Windows host Smart App Control. *(Note: Ubuntu `26.04` requires `libncurses6` explicitly for `swift`.)*
2. **Or run Swift natively on Windows 11 (irreversible Windows setting warning):**
   - Open **Windows Security → App & browser control → Smart App Control settings**.
   - Setting Smart App Control to **Off** allows unsigned toolchain DLLs (`SwiftDriver.dll`) to load, **but Microsoft warns Smart App Control cannot be turned back on without resetting/reinstalling Windows**.
   - If you choose Option 2, also make sure the **Windows 11 SDK** is installed (`winget install --id Microsoft.WindowsSDK.10.0.26100 -e --source winget`) so `C:\Program Files (x86)\Windows Kits\10\Include` headers exist before running `swift build`.

---

## 2. Build, Test, and Run on Windows 11

From `c:\Users\premn\DConn` (verified end-to-end on Windows 11 via WSL 2 Ubuntu `26.04` + `Swift 6.4.4`, passing all **47/47 tests** in `0.165s` with zero warnings):

```powershell
# Automated helper (detects WSL 2 Swift first; builds DConnCore + full non-Apple package,
# runs all 47 tests, runs headless DConnApp, and verifies Python vectors):
.\scripts\run-windows-core.ps1
```

Manual equivalent commands:

```powershell
# 1. Build only cross-platform core modules (no SwiftUI / CoreBluetooth / Keychain / Xcode)
swift build --product DConnCore

# 2. Build all targets with Windows non-Apple platform guards active
swift build

# 3. Run all 47 cross-platform Dynamic Identity tests (uses swift-crypto + test-only InMemoryIdentitySecretStore)
swift test --filter DConnIdentityTests

# 4. Run the headless DConnApp diagnostic check (live epoch & wireID derivation in terminal)
swift run DConnApp

# 5. Run independent Python cryptographic vector, fairness & boundary hygiene verification
python scripts/verify_vectors.py
```

### What Runs on Windows vs macOS
- **Runs on Windows 11 (without Xcode/iOS SDK):**
  - `DConnCore` targets (`DConnIdentity`, `DConnSecurity`, `DConnPrivacy`, `DConnNetworking`, `DConnMessaging`)
  - `DConnIdentityTests` (`EpochManagerTests`, `IdentityDerivationTests`, `DynamicIdentityManagerTests`, `IdentityTransitionManagerTests`, `PeerAuthenticationManagerTests` — 47 tests)
  - `DConnApp` headless verification CLI (`DConnHeadlessEntry` under `#else` in `DConnApp.swift`)
  - `scripts/verify_vectors.py`
- **Excluded / Empty Stubs on Windows (Apple-Only):**
  - `DConnApple` (`KeychainIdentitySecretStore`, future `CoreBluetooth` transport)
  - `DConnUI` (`DConnRootView` + SwiftUI `#Preview`)
  - Physical iPhone BLE discovery & packet exchange

---

## 3. How to Preview & View Project Outputs on Windows 11

Since Windows 11 cannot run Apple's `SwiftUI` Canvas or `iOS Simulator`:

1. **Terminal Live Outputs (`swift test` & `swift run DConnApp`):**
   - Shows live pass/fail verification of all 47 cryptographic identity, transition-proof replay, and >8-peer fair rotation tests, plus a real-time epoch/wireID derivation printout from `DConnHeadlessEntry`.
2. **VS Code Integration on Windows:**
   - Install the official **Swift** extension (`sswg.swift-lang`) to get autocomplete, compiler diagnostics, and **Testing Sidebar** play buttons for every `@Suite` and `@Test` in `Tests/DConnIdentityTests/`.
3. **Architecture & Protocol Visual Diagrams on Windows:**
   - Open [`ARCHITECTURE.md`](ARCHITECTURE.md) and [`IDENTITY_TRANSITION_AUDIT.md`](IDENTITY_TRANSITION_AUDIT.md) in VS Code with a Mermaid preview extension (`bierner.markdown-mermaid`) or on GitHub to inspect the layered diagram and Noise `XX` handshake sequence diagram.
4. **Automated Apple + Windows CI Feedback (`.github/workflows/`):**
   - Push commits to GitHub to trigger [`windows.yml`](.github/workflows/windows.yml) (`windows-latest` MSVC + Swift build/test) and [`macos.yml`](.github/workflows/macos.yml) (`macos-15` + Xcode 16+ compiling `DConnApple`, `DConnUI`, iOS SDK targets, and Apple CryptoKit tests automatically).
5. **Interactive Mobile UI Preview (macOS Required):**
   - Follow [`DEVELOPMENT_SETUP_MACOS.md`](DEVELOPMENT_SETUP_MACOS.md) on a Mac to view `#Preview { DConnRootView() }` in Xcode Canvas, launch the macOS `DConnApp` window, or deploy to physical iOS 18+ iPhones.
