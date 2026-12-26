# DConn — Windows 11 Development & Verification Guide

This guide covers building, running, testing, and packaging **DConn** on **Windows 11**:
1. **Production KMP Application (`kmp/`):** Native **Windows Desktop (`:windowsApp`)** + **Android APK (`:androidApp`)** + **C# .NET 8 WinRT BLE host (`windows-ble-host`)** + **Windows DPAPI** encrypted key/message storage.
2. **Preserved Swift 6 Reference Simulator (`DConn/`):** Interactive 3-node offline mesh console & 75 Swift tests running via WSL 2 Ubuntu.

---

## 1. Prerequisites for KMP Windows & Android Development

- **JDK 21** (required for AGP `9.0.1` / Kotlin `2.3.20`)
- **Android SDK** (`$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"`, Platform 36 / Build-Tools)
- **.NET 8 SDK** (`Microsoft.DotNet.SDK.8`) for building `kmp/windows-ble-host` (`net8.0-windows10.0.19041.0`)
- **Python 3.10+** (for `scripts/verify_vectors.py`)

---

## 2. Quick Start: Run the Native Windows 11 Desktop App & Build Android APK

### Launch the Kotlin Compose Desktop App (`.windowsApp`)
```powershell
cd c:\Users\premn\DConn
.\scripts\run-kmp-desktop.ps1
```
Or manually:
```powershell
cd c:\Users\premn\DConn\kmp
.\gradlew.bat :windowsApp:run --no-daemon
```

### Build & Install the Android Debug APK (`.androidApp`)
```powershell
cd c:\Users\premn\DConn\kmp
$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
.\gradlew.bat :androidApp:assembleDebug --no-daemon

# With a physical Android phone connected (USB Debugging ON):
& "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe" install -r androidApp\build\outputs\apk\debug\androidApp-debug.apk
```

### Run All KMP Automated Tests & Package Windows Distributable
```powershell
cd c:\Users\premn\DConn\kmp
$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
.\gradlew.bat :shared:desktopTest :shared:testAndroidHostTest :windowsApp:desktopTest :androidApp:testDebugUnitTest :windowsApp:createDistributable --no-daemon

cd c:\Users\premn\DConn
python scripts\verify_vectors.py
```

### Note on Windows 11 Smart App Control
If **Windows 11 Smart App Control** is enabled (`VerifiedAndReputablePolicyState = 1`), locally compiled unsigned `.dll`/`.exe` assemblies (such as newly rebuilt `windows-ble-host.dll` or `SwiftDriver.dll`) can be blocked with `0x800711C7` / `0xc0e90002`:
- `WindowsBleCapabilityProbe` detects `0x800711C7` cleanly and fails closed (`bridgeAvailable = false`, `BleRadioState.UNSUPPORTED`, reporting an Authenticode-signing diagnostic without crashing the Desktop app).
- For release Windows distribution with Smart App Control ON, Authenticode-sign `windows-ble-host.dll` and the desktop executable.
- For running the preserved **Swift 6 reference** without disabling Smart App Control, use **WSL 2 Ubuntu** (`.\scripts\run-windows-core.ps1`, `.\scripts\run-dconn-app.ps1 -Demo`) or **GitHub Actions CI** ([`.github/workflows/kmp.yml`](.github/workflows/kmp.yml), [`.github/workflows/windows.yml`](.github/workflows/windows.yml)).

---

## 3. Preserved Swift 6 3-Node Reference Console (Optional, via WSL 2 Ubuntu)

If you want to run the standalone 3-node (`Alice <-> BobRelay <-> Charlie`) Swift simulation inside WSL 2 Ubuntu:

```powershell
# Guided walkthrough (Mode A, Noise XX, blind relay, epoch rotation, zero-leak audit)
.\scripts\run-dconn-app.ps1 -Demo

# Interactive CLI prompt
.\scripts\run-dconn-app.ps1

# Full Swift 6 build + 75 tests + Python vector check in WSL 2
.\scripts\run-windows-core.ps1
```

Manual Swift commands inside WSL 2 / macOS:
- `swift build --product DConnCore`
- `swift test`
- `swift run DConnApp --demo` / `--interactive`
- `python scripts/verify_vectors.py`

For two-device Android <-> Windows 11 BLE hardware testing procedures, see [`PHYSICAL_BLE_INTEROP_TEST_GUIDE.md`](PHYSICAL_BLE_INTEROP_TEST_GUIDE.md).
