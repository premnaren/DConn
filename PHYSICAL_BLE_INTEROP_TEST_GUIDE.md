# DConn Physical Hardware BLE Interop & Release Packaging Guide (Phases F–H)

## 1. Prerequisites
- **Android 8.0+ (API 26+) physical phone** with Bluetooth LE enabled (`androidApp-debug.apk`).
- **Windows 10/11 PC** with Bluetooth LE Central & Peripheral roles supported (verified locally on Intel Wireless Bluetooth: `LE=True`, `Central=True`, `Peripheral=True`, `ExtAdv=True`) and `.NET 8 SDK` + `windows-ble-host.dll`.

---

## 2. Build & Package Artifacts

### Android APK (`:androidApp`)
```powershell
cd c:\Users\premn\DConn\kmp
$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
.\gradlew.bat :androidApp:assembleDebug --no-daemon
# Output: kmp\androidApp\build\outputs\apk\debug\androidApp-debug.apk
& "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe" install -r androidApp\build\outputs\apk\debug\androidApp-debug.apk
```

### Windows WinRT Bridge + Desktop App (`windows-ble-host` & `:windowsApp`)
```powershell
cd c:\Users\premn\DConn\kmp\windows-ble-host
dotnet build -c Release
dotnet bin\Release\net8.0-windows10.0.19041.0\windows-ble-host.dll --probe

cd c:\Users\premn\DConn\kmp
.\gradlew.bat :windowsApp:run --no-daemon
# Optional MSI / distributable bundle (requires WiX Toolset on Windows for MSI):
.\gradlew.bat :windowsApp:createDistributable --no-daemon
```

---

## 3. Manual Physical Device Interop Checklist (Phase F Gate)

1. Turn **Bluetooth ON** on both Windows 11 Settings and the Android phone.
2. Launch DConn Desktop on Windows and click **Start BLE**. Confirm `Radio: POWERED_ON` and `WinRT: available=true`.
3. Launch DConn on Android, grant `BLUETOOTH_SCAN` / `BLUETOOTH_ADVERTISE` / `BLUETOOTH_CONNECT`, and confirm `Radio: POWERED_ON` + active `wireID`.
4. **Discovery & Mode A Broadcast:** Wait for `Connected` peer count >= 1 on both devices. Send a message on **Mode A: Public Mesh** from Windows and confirm it appears on Android (and vice versa).
5. **Mode B Pairing (`Noise_XX`):** Open **Private P2P**, click **Pair (Noise XX)** beside the peer's rotating `wireID`, verify peer transitions to `SESSION_AUTHENTICATED`, click **Verify OOB** -> confirm `OUT_OF_BAND_VERIFIED`, and send encrypted DMs both ways (including >600-character fragmented DMs).
6. **Epoch Rotation Continuity:** Click **Rotate Epoch**, verify `wireID` changes while the authenticated peer thread continues delivering encrypted DMs without re-handshaking.
7. **Privacy Verification:** Open **Privacy & Diagnostics** and confirm `Exposed Neighbor Edges: 0`, `Permanent Secret Leaks: 0`, and `Cross-Epoch Direct ID Reuse Rate: 0.0`.
8. **Panic Wipe:** Click **Panic Wipe** (`Wipe`) and verify keys and encrypted chat history are cleared cleanly.
