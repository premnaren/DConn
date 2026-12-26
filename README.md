# DConn — Decentralized Privacy-Preserving BLE Mesh Messenger

DConn is an offline-first, decentralized Bluetooth Low Energy (BLE) mesh messaging application grounded in DConn's cybersecurity research on **Dynamic Application Identities**, **Restricted Neighbor Announcements**, and **Metadata Privacy**.

Following the Kotlin Multiplatform migration (**Phases A–H complete**), DConn now targets **Android** (native Jetpack Compose + Android BLE GATT + Android Keystore) and **Windows 10/11** (native Compose Multiplatform Desktop + isolated C# .NET 8 WinRT BLE host + Windows DPAPI), while preserving the original **Swift 6 reference engine** and **BitChat upstream reference** (`bitchat-reference`).

---

## Repository Structure

```text
DConn/
├── kmp/                               # Production Kotlin Multiplatform Android & Windows apps (Phases A–H)
│   ├── shared/
│   │   ├── commonMain/kotlin/org/dconn/mesh/
│   │   │   ├── identity/              # EpochManager, IdentityDerivationService, DynamicIdentityManager,
│   │   │   │                          #   IdentityTransitionManager, PeerAuthenticationManager
│   │   │   ├── security/              # CryptoProvider, DConnNoiseEngine (Noise XX/X), DConnNoisePayload
│   │   │   ├── privacy/               # DConnMessagePadding, MetadataPrivacyManager, RestrictedAnnouncementPolicy, PassiveObserverEvaluator
│   │   │   ├── networking/            # DConnPacket, DConnPacketCodec (v1/v2/v3), DConnFragmentation, DConnRelayPolicy, linklayer/*
│   │   │   ├── messaging/             # DConnMessages, DConnMeshNode, DConnMeshRuntime
│   │   │   └── storage/               # EncryptedMessageRepository, InMemoryMessageRepository
│   │   ├── androidMain/               # AndroidBleTransport, AndroidBleCapabilityChecker, AndroidKeystoreSecretStore
│   │   └── desktopMain/               # WindowsBleTransport, WindowsBleCapabilityProbe, WindowsDpapiSecretStore
│   ├── androidApp/                    # Jetpack Compose UI (3 tabs) + DConnBleForegroundService + Manifest
│   ├── windowsApp/                    # Compose Multiplatform Desktop UI (3 tabs) + MSI/App distributable
│   └── windows-ble-host/              # Isolated C# .NET 8 WinRT BLE bridge (`v=1` NDJSON IPC; zero crypto/routing)
├── test-vectors/dconn_vectors_v1.json # Cross-verified canonical vectors (19 vectors)
├── scripts/
│   ├── run-kmp-desktop.ps1            # Build WinRT bridge + launch native KMP Windows Desktop app
│   ├── run-dconn-gui.ps1 / .ps1       # Legacy Swift 6 3-node simulator via WSL 2 Ubuntu
│   └── verify_vectors.py              # Independent Python cryptographic & boundary oracle
├── DConn/ & Tests/                    # Preserved Swift 6 / Apple CryptoKit reference package (`75` @Test functions)
└── .github/workflows/                 # Automated KMP (Windows + Android), Apple (macOS + iOS SDK), & Swift CI
```

The untouched upstream BitChat repository (`18cfe41e06418dd5aec1818c29a17c765a8dd5de`) is preserved separately on the `bitchat-reference` branch.

---

## Quick Start (Android & Windows 11)

### Launch Native Windows 11 Desktop App
```powershell
.\scripts\run-kmp-desktop.ps1
```

### Build Android APK & Run All KMP Tests
```powershell
cd kmp
$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
.\gradlew.bat :shared:desktopTest :shared:testAndroidHostTest :windowsApp:desktopTest :androidApp:testDebugUnitTest :androidApp:assembleDebug --no-daemon
```
Output APK: `kmp\androidApp\build\outputs\apk\debug\androidApp-debug.apk`

---

## Documentation Index

- [KMP_MIGRATION_PROGRESS.md](KMP_MIGRATION_PROGRESS.md) — Phase A–H roadmap and verified CI/local results.
- [KMP_AUDIT_REPORT.md](KMP_AUDIT_REPORT.md) — Audit matrix and resolved defects (`AUD-01`–`AUD-06`).
- [WINDOWS_BLE_IPC.md](WINDOWS_BLE_IPC.md) — Versioned NDJSON IPC protocol for `windows-ble-host` & Smart App Control policy notes.
- [PHYSICAL_BLE_INTEROP_TEST_GUIDE.md](PHYSICAL_BLE_INTEROP_TEST_GUIDE.md) — Physical Android + Windows 11 over-the-air BLE checklist & packaging guide.
- [DEVELOPMENT_SETUP_WINDOWS.md](DEVELOPMENT_SETUP_WINDOWS.md) — Windows 11 setup for KMP Desktop, Android APK, and optional WSL 2 Swift core.
- [DEVELOPMENT_SETUP_MACOS.md](DEVELOPMENT_SETUP_MACOS.md) — macOS / Xcode setup for KMP Android/Desktop and preserved Swift 6 targets.
- [TESTING.md](TESTING.md) — Unified KMP, Swift, Python oracle, and physical BLE verification matrix.
- [ARCHITECTURE.md](ARCHITECTURE.md) / [DYNAMIC_IDENTITY_SPEC.md](DYNAMIC_IDENTITY_SPEC.md) / [DCONN_PROTOCOL.md](DCONN_PROTOCOL.md) / [PRIVACY_THREAT_MODEL.md](PRIVACY_THREAT_MODEL.md) / [SECURITY.md](SECURITY.md) / [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
