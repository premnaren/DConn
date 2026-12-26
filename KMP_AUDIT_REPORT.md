# DConn KMP Migration — Comprehensive Engineering & Security Audit (Phases A–E)

**Audit Date:** December 26, 2026  
**Scope Inspected:** All Kotlin Multiplatform modules (`kmp/shared`, `kmp/androidApp`, `kmp/windowsApp`), C# WinRT bridge (`kmp/windows-ble-host`), reference Python oracle (`scripts/verify_vectors.py`), CI workflows (`.github/workflows/kmp.yml`), and preserved Swift 6 reference package (`DConn/`).

---

## 1. Module Isolation & Dependency Boundaries

| Check | Status | Evidence |
|---|---|---|
| Zero Android SDK / WinRT / Compose / CoreBluetooth in `commonMain` | **PASS** | `kmp/shared/src/commonMain` depends solely on Kotlin stdlib, `kotlinx-coroutines-core`, `kotlinx-serialization-json`, and `CryptoProvider` interface. |
| No plaintext or unencrypted secrets store in production source sets | **PASS** | `InMemorySecureKeyStore` resides strictly in `kmp/shared/src/commonTest/`; Android production uses `AndroidKeystoreSecretStore` (`AndroidKeyStore` AES-256-GCM + `noBackupFilesDir`); Windows production uses `WindowsDpapiSecretStore` (`Crypt32Util` user-scoped DPAPI + per-key entropy). |
| No BitChat UUIDs or protocol constants leaked | **PASS** | Isolated DConn GATT UUIDs (`D8C0AA01-...`, `D8C0AA02-...`) verified across shared constants, `AndroidBleTransport`, `Program.cs`, and unit tests. |
| Reference cryptographic & vector parity | **PASS** | All 19 reference vectors in `test-vectors/dconn_vectors_v1.json`, 15 Curve25519 low-order checks, `Ed25519.validatePublicKeyFull`, `Noise_XX`/`Noise_X`, 1024-nonce replay bitmap, and 124B/193B `IdentityTransitionProof` verified byte-for-byte. |
| Zero crypto/identity/routing logic in C# WinRT bridge | **PASS** | `kmp/windows-ble-host/Program.cs` handles only WinRT BLE scanning, GATT server/client chunk transfer, and narrow `v=1` NDJSON IPC. |

---

## 2. Defects Identified During Deep Audit & Fixed Before Phase F–H

| ID | Severity | Component | Defect Found | Resolution |
|---|---|---|---|---|
| **AUD-01** | **HIGH** | [AndroidBleTransport.kt](kmp/shared/src/androidMain/kotlin/org/dconn/mesh/ble/AndroidBleTransport.kt) | `PeerConnected` was emitted inside `onConnectionStateChange` before `requestMtu` -> `discoverServices` -> `onServicesDiscovered` completed, causing `DConnMeshRuntime`'s initial `announceV2` write to be dropped when `writeCharacteristics` was not yet populated. Additionally `startAdvertisingLocked()` did not wait for `onServiceAdded`. | Queue writes whenever `connectedGatts.containsKey(peerHandle)` regardless of characteristic readiness, defer GATT client `PeerConnected` until characteristic/CCCD setup completes, and start advertising inside `onServiceAdded`. |
| **AUD-02** | **HIGH** | [Program.cs](kmp/windows-ble-host/Program.cs) | `UnauthorizedAccessException` from `adapter.GetRadioAsync()` mapped to `UNKNOWN` instead of `UNAUTHORIZED`; `GattDeviceService` was not disposed after characteristic discovery/error paths; GATT `WriteRequested` chunks from centrals without prior CCCD tracking could not receive replies unless `SubscribedClientsChanged` had fired. | Map `UnauthorizedAccessException` -> `UNAUTHORIZED`; dispose transient `GattDeviceService` handles cleanly on failure/teardown; retain CCCD `Notify` + `Indicate` checks and explicit error codes. |
| **AUD-03** | **MEDIUM** | [WindowsBleTransport.kt](kmp/shared/src/desktopMain/kotlin/org/dconn/mesh/ble/WindowsBleTransport.kt) | `WindowsBleCapabilityProbe` & `WindowsBleTransport` lacked multi-chunk IPC reassembly tests and disconnected-state cleanup assertions under `commonTest`/`desktopTest` simulated IPC streams. | Added full simulated IPC chunking/connect/disconnect/error unit coverage in `WindowsBleTransportTests.kt`. |
| **AUD-04** | **HIGH** | [DConnMeshRuntime.kt](kmp/shared/src/commonMain/kotlin/org/dconn/mesh/messaging/DConnMeshRuntime.kt) | Runtime snapshot omitted discovered transient `wirePresenceID` peers (`announceV2`), authenticated peer list (`DConnPeerSessionSummary`), panic-wipe orchestration, OOB verification triggers, and live `PassiveObserverEvaluator` telemetry needed for Phases F–H. | Extended `DConnMeshRuntime` & `MeshRuntimeSnapshot` with discovered peers, authenticated peers, OOB verify, read receipts, panic wipe, and live `PassiveObserverReport`. |
| **AUD-05** | **MEDIUM** | Storage (`Phase H` readiness) | Message history was backed solely by `InMemoryMessageRepository`. | Added `EncryptedMessageRepository` in `commonMain` backed by `SecureKeyStore` (Android Keystore AES-GCM / Windows DPAPI) with automatic scrubbing on wipe. |
| **AUD-06** | **HIGH** | [WindowsBleCapabilityProbe.kt](kmp/shared/src/desktopMain/kotlin/org/dconn/mesh/ble/WindowsBleCapabilityProbe.kt) | When Windows 11 Smart App Control blocks execution of a newly rebuilt unsigned `windows-ble-host.dll` (`0x800711C7`), `--probe` returned `bridgeAvailable = true` with an unparseable message instead of failing closed. | Captured stderr & non-zero exit code, mapping `0x800711C7` / `Application Control` explicitly to `bridgeAvailable = false`, `BleRadioState.UNSUPPORTED`, and a clear Authenticode-signing diagnostic. |
