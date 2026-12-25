# DConn Kotlin Multiplatform (KMP) Migration Progress

**Current Phase:** `Phase C — Networking & Messaging (Complete — awaiting review before Phase D)`  
**Preserved Reference Trees:**
- Swift 6 package (`DConn/`, `Tests/`, `Package.swift`) — retained untouched.
- Upstream BitChat (`bitchat-reference` branch, commit `18cfe41e`) — retained untouched (The Unlicense).
- Independent Python vector oracle (`scripts/verify_vectors.py`) — retained untouched.

---

## Phase Roadmap & Verification Status

| Phase | Scope | Status | Verification Notes |
|---|---|---|---|
| **Pre-Phase A Audit** | Repository audit, Swift-to-Kotlin mapping, KMP module graph, crypto & Windows BLE evaluation | **Complete** | Documented in deliverable & `KMP_MIGRATION_PROGRESS.md` |
| **Phase A — KMP Foundation** | `kmp/` Gradle project (`AGP 9.0.1`, `Kotlin 2.3.20`, `Compose Multiplatform 1.10.3`), `:shared` abstractions (`BleTransport`, `SecureKeyStore`, `Clock`, `PlatformLogger`, `MessageRepository`), `:androidApp` Compose shell, `:windowsApp` Compose Desktop shell, `test-vectors/dconn_vectors_v1.json`, `.github/workflows/kmp.yml` | **COMPLETE (Local & CI Verified)** | `:shared:desktopTest`, `:shared:testAndroidHostTest`, `:windowsApp:desktopTest`, `:windowsApp:compileKotlinDesktop`, `:androidApp:assembleDebug`, `verify_vectors.py`, and GitHub Actions `DConn KMP CI` (`51812086023` on `36193a7`) + `DConn Apple CI` (`51812086015`) all passed with 0 failures. |
| **Phase B — Identity & Security** | Port `DConnIdentity` (`EpochManager`, `IdentityDerivationService`, `DynamicIdentityManager`, `IdentityTransitionManager`, `PeerAuthenticationManager`), `DConnSecurity` (`Noise_XX` / `Noise_X` + `BouncyCastleCryptoProvider`), `AndroidKeystoreSecretStore`, `WindowsDpapiSecretStore`, reproduce all 19 reference vectors byte-for-byte | **COMPLETE (Local & CI Verified)** | `:shared:desktopTest` (15/15 passed, incl. live Windows DPAPI tests + JSON oracle check), `:shared:testAndroidHostTest` (13/13 passed), `:windowsApp:desktopTest` (1/1 passed), `:windowsApp:compileKotlinDesktop`, `:androidApp:assembleDebug`, `verify_vectors.py` (`unique_vectors=19`), and `DConn KMP CI (Android & Windows Desktop)` (`51815541997` on `9ebd467`) passed on `windows-latest` + `ubuntu-latest`. `AndroidKeystoreSecretStore` compiled against Android SDK 36 (`minSdk 26`); live Android Keystore daemon test requires emulator/physical device (Phase D). |
| **Phase C — Networking & Messaging** | Port `DConnPacketCodec`, `DConnWireCoding`, `DConnFragmentation`, `DConnRelayPolicy`, `BLEConnectionScheduler`, `BLEWriteBuffers`, `DConnMeshNode`, `DConnMessages`, `RestrictedAnnouncementPolicy`, `DConnMessagePadding`, `MetadataPrivacyManager`, `PassiveObserverEvaluator`, 3-node software simulation | **COMPLETE (Local & CI Verified)** | `:shared:desktopTest` (25/25 passed, incl. `PhaseCPrivacyTests`, `PhaseCNetworkingTests`, `PhaseCMessagingTests` 3-node Alice-BobRelay-Charlie offline mesh + rotation), `:shared:testAndroidHostTest` (23/23 passed), `:windowsApp:desktopTest` (1/1 passed), `:windowsApp:compileKotlinDesktop`, `:androidApp:assembleDebug`, `verify_vectors.py` (`unique_vectors=19`), and `DConn KMP CI (Android & Windows Desktop)` (`51820018900` on `7a18e4e`) + `DConn Apple CI` (`51820018814`) passed with `success`. |
| **Phase D — Android BLE** | Full Android BLE GATT dual-role transport (`BleTransport`), Foreground Service, MTU queues, physical Android testing | **Not Started** | Follows Phase C; physical radio tests separate from CI |
| **Phase E — Windows BLE** | `windows-ble-host` C# .NET 8 WinRT BLE bridge + narrow IPC + Windows adapter capability probing & hardware tests | **Not Started** | Follows Phase D |
| **Phase F — Android/Windows Interop** | Bidirectional BLE discovery, Noise `XX`, encrypted DMs, epoch rotation & reconnect tests on physical Android + Windows hardware | **Not Started** | Manual physical hardware gate |
| **Phase G — Multi-Hop Mesh & Privacy** | Real mixed-device forwarding, TTL/dedup, passive observer evaluation vs Python simulation | **Not Started** | Follows Phase F |
| **Phase H — Productization** | Full Compose Android & Desktop UX, local encrypted persistence, diagnostics, accessibility, MSI/EXE & APK release packaging | **Not Started** | Follows Phase G |
