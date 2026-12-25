# DConn Kotlin Multiplatform (KMP) Migration Progress

**Current Phase:** `Phase A — KMP Foundation`  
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
| **Phase B — Identity & Security** | Port `DConnIdentity` (`EpochManager`, `IdentityDerivationService`, `DynamicIdentityManager`, `IdentityTransitionManager`, `PeerAuthenticationManager`), `DConnSecurity` (`Noise_XX` / `Noise_X` + `BouncyCastle`), `AndroidKeystoreSecretStore`, `WindowsDpapiSecretStore`, reproduce all 19 vectors byte-for-byte | **Not Started** | Blocked until Phase A review & approval |
| **Phase C — Networking & Messaging** | Port `DConnPacketCodec`, `DConnFragmentation`, `DConnRelayPolicy`, `BLEConnectionScheduler`, `BLEWriteBuffers`, `DConnMeshNode`, `RestrictedAnnouncementPolicy`, `PassiveObserverEvaluator`, 3-node software simulation | **Not Started** | Follows Phase B |
| **Phase D — Android BLE** | Full Android BLE GATT dual-role transport (`BleTransport`), Foreground Service, MTU queues, physical Android testing | **Not Started** | Follows Phase C; physical radio tests separate from CI |
| **Phase E — Windows BLE** | `windows-ble-host` C# .NET 8 WinRT BLE bridge + narrow IPC + Windows adapter capability probing & hardware tests | **Not Started** | Follows Phase D |
| **Phase F — Android/Windows Interop** | Bidirectional BLE discovery, Noise `XX`, encrypted DMs, epoch rotation & reconnect tests on physical Android + Windows hardware | **Not Started** | Manual physical hardware gate |
| **Phase G — Multi-Hop Mesh & Privacy** | Real mixed-device forwarding, TTL/dedup, passive observer evaluation vs Python simulation | **Not Started** | Follows Phase F |
| **Phase H — Productization** | Full Compose Android & Desktop UX, local encrypted persistence, diagnostics, accessibility, MSI/EXE & APK release packaging | **Not Started** | Follows Phase G |
