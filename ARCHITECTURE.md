# DConn System Architecture

**Status:** `PHASE 0 — COMPLETE` (`DConnCore` Noise/Mesh Engine & Apple/Windows CI Verified; Ready for Phase 1 `CoreBluetooth`)  
**Target Platform:** iOS 18+ Native Application (Swift 6, SwiftUI, CoreBluetooth, CryptoKit, Apple Keychain); Cross-Platform `DConnCore` portability targeting Windows 11 & macOS 15+  
**Upstream Reference:** BitChat (`permissionlesstech/bitchat`, commit `18cfe41e06418dd5aec1818c29a17c765a8dd5de` on branch `bitchat-reference`)

---

## 1. Architectural Principles

DConn is an offline-first, decentralized Bluetooth Low Energy (BLE) mesh messenger designed to deliver reliable **Public Mesh** and **Private P2P Mesh** communication while defending against passive identity correlation, announcement-based topology disclosure, and metadata leakage.

1. **Zero Mandatory Infrastructure:** All identity derivation, discovery, key exchange, routing, and message persistence execute locally on-device with no centralized server, phone-number registry, or internet requirement.
2. **Compile-Time Layered Separation:** `Package.swift` enforces a strict directed acyclic graph across the six architectural layers (realized across seven SwiftPM targets) so lower layers cannot depend on UI or BLE side effects, `DConnUI` cannot import `DConnNetworking`, and `DConnIdentity` remains completely isolated and testable without CoreBluetooth.
3. **Strict Concurrency Safety (Swift 6):** All shared state uses `Sendable` value types, `Synchronization.Mutex` leaf locks, or deterministic serial queues (`bleQueue` and `mesh.message` from BitChat's V3 BLE contract) with zero unsynchronized mutable state.
4. **Proven Cryptography & Transport Reuse:** Interactive E2E encryption reuses BitChat's Noise `XX` (`Curve25519` / `ChaCha20-Poly1305` / `SHA-256`) engine and CoreBluetooth link layer, while DConn introduces independent dynamic identity, restricted announcements, and metadata protections.
5. **Research Simulation Isolation:** The Python discrete-event simulation and React/TypeScript research workbench remain independent experimental/forensic evaluation tools and are never mixed into mobile runtime code.

---

## 2. Six-Layer Logical Architecture Mapped Across `DConnCore`, `DConnApple`, & SwiftPM Targets

DConn separates **six logical architectural layers**, organized cleanly in [Package.swift](Package.swift) into cross-platform core modules (exported via **`DConnCore`**) and Apple-only platform/presentation modules (**`DConnApple`**, **`DConnUI`**, **`DConnApp`**):

```mermaid
flowchart TD
    APP["Layer 1a: Application Entry (DConnApp)\nSwiftUI App on Apple | Interactive & Demo 3-Node Console off-Apple"]
    UI["Layer 1b: Presentation UI (DConnUI — Apple-Only)\nSwiftUI Screens + #Preview (Zero BLE/Secret Storage Imports)"]
    APPLE["Apple Platform Adapters (DConnApple — Apple-Only)\nKeychainIdentitySecretStore | Future CoreBluetooth & Lifecycle Host"]
    MSG["Layer 1c: Messaging Coordinator (DConnMessaging — DConnCore)\nMode A/B Models, Deduplicator & DConnMeshNode Router"]
    NET["Layers 5 & 6: Mesh Networking & Core Protocol (DConnNetworking — DConnCore)\nWire Codecs, Fragmentation & Relay Policy (Zero CoreBluetooth Import)"]
    PRIV["Layer 3: Privacy Layer (DConnPrivacy — DConnCore)\nPadding, RestrictedAnnouncementPolicy, MetadataPrivacy & PassiveObserverEvaluator"]
    SEC["Layer 4: Cryptographic Layer (DConnSecurity — DConnCore)\nNoise XX/X Engine (Retained handshakeHash) & Noise Payload Codecs"]
    ID["Layer 2: Identity Layer (DConnIdentity — DConnCore)\nDynamicIdentityManager, EpochManager, Transition & Peer Auth"]

    APP --> UI
    APP --> APPLE
    APP --> MSG
    APP --> NET
    APP --> PRIV
    APP --> SEC
    APP --> ID
    UI --> MSG
    UI --> PRIV
    UI --> ID
    APPLE --> MSG
    APPLE --> NET
    APPLE --> PRIV
    APPLE --> SEC
    APPLE --> ID
    MSG --> NET
    MSG --> PRIV
    MSG --> SEC
    MSG --> ID
    NET --> PRIV
    NET --> SEC
    NET --> ID
```

### Target Dependency & Isolation Invariants

| Logical Layer / Group | SwiftPM Target(s) | Directory | Direct Dependencies | Enforced Boundary Invariant |
|---|---|---|---|---|
| **1. Application & UI** | `DConnApp`, `DConnUI` | `DConn/App/`, `DConn/UI/` | `DConnUI` → `{DConnMessaging, DConnPrivacy, DConnIdentity}`; `DConnApp` → `DConnCore` + conditional `{DConnApple, DConnUI}` on `[.iOS, .macOS]` | `DConnUI` has **no** dependency on `DConnNetworking`/`CoreBluetooth`/`StorageKeys`. Off-Apple builds compile `DConnHeadlessEntry` without `SwiftUI`. |
| **Apple Platform Adapters** | `DConnApple` | `DConn/Apple/` | `DConnIdentity`, `DConnSecurity`, `DConnPrivacy`, `DConnNetworking`, `DConnMessaging` | Owns `KeychainIdentitySecretStore` (`Security.framework`) and future `CoreBluetooth` / iOS lifecycle integration (`#if os(iOS) || os(macOS)`). |
| **2. Identity (`DConnCore`)** | `DConnIdentity` | `DConn/Identity/` | `Crypto` (`swift-crypto`, `[.windows, .linux]` only); native `CryptoKit` on Apple | Zero `Security`, `CoreBluetooth`, `SwiftUI`, or `InMemoryIdentitySecretStore` in production builds (`InMemoryIdentitySecretStore` lives strictly under `Tests/`). |
| **3. Privacy (`DConnCore`)** | `DConnPrivacy` | `DConn/Privacy/` | `DConnIdentity` | Pure Swift privacy policy & metadata engine separated from BLE transport handles. |
| **4. Cryptographic Core (`DConnCore`)** | `DConnSecurity` | `DConn/Security/` | `DConnIdentity` | Pure cryptographic specs & Noise session boundaries; Apple Keychain persists separately in `DConnApple`. |
| **5–6. Core Networking & Messaging (`DConnCore`)** | `DConnNetworking`, `DConnMessaging` | `DConn/Networking/`, `DConn/Messaging/` | `DConnIdentity`, `DConnPrivacy`, `DConnSecurity` (+ `DConnNetworking` in `DConnMessaging`) | Packet codecs, version definitions (`DConnProtocolVersion`), `DConnBLEConstants`, and messaging modes; CoreBluetooth bindings stay inside `DConnApple`. |

---

## 3. Five-Layer Identity Separation (`DConnIdentity`)

DConn avoids BitChat's static `PeerID == Trunc8(SHA-256(noiseStaticPublicKey))` coupling by separating five distinct identity layers:

1. **Long-Term Cryptographic Identity (`LongTermPublicIdentity` + private keys in Keychain):**
   - Curve25519 static key pair (for Noise `XX` / X25519 pairwise DH).
   - Ed25519 signing key pair (for authenticated session proofs and public broadcasts).
   - `IdentityFingerprint = SHA-256(noiseStaticPublicKey)` (32 bytes / 64 hex chars).
   - *Invariant:* Never placed in ordinary BLE announcements or unencrypted packet headers.
2. **Device Pseudonym Root Secret ($K_i$):**
   - Independent 32-byte CSPRNG secret stored in Apple Keychain (`AfterFirstUnlockThisDeviceOnly`, non-synchronizable).
   - Decoupled from `noiseStaticPrivateKey` so long-term key compromise or device backup does not retroactively compute past pseudonyms without $K_i$, and $K_i$ can be independently rotated.
3. **Temporary Application Identity (`ApplicationPseudonym`, $ID(i, e)$):**
   - 16-byte epoch-scoped pseudonym derived via $ID(i, e) = \text{Trunc}_{16}(\text{HMAC-SHA256}(K_i, C_{\text{app}} \parallel E_8))$.
4. **Current Network Presence Identity (`NetworkPresenceID`, $\text{wireID}(i, e)$):**
   - 8-byte wire routing identifier derived via $\text{Trunc}_8(\text{SHA-256}(C_{\text{net}} \parallel ID(i, e)))$, fitting compact BLE packet headers without disclosing $ID(i, e)$ or long-term keys.
5. **Pairwise Authenticated Peer Relationship (`PeerAuthenticationManager` & `IdentityTransitionManager`):**
   - Pre-handshake discovery via directional X25519+HKDF recognition tags inside fixed 64-byte shuffled blocks (`PeerAuthenticationManager`).
   - Post-handshake/in-session continuity via Noise-bound Ed25519 `IdentityTransitionProof` (`IdentityTransitionManager`).

---

## 4. Concurrency & Queue Isolation Contract

When BitChat's BLE stack is integrated in Phases 1–2, DConn retains BitChat's deadlock-free V3 queue hierarchy (`docs/BLE-ARCHITECTURE-V3.md` in `bitchat-reference`) and adds `DConnIdentity`'s non-blocking `Mutex`-backed leaf stores:

```
MainActor (DConnUI / ViewModels)
   └──▶ DConnMessaging
           └──▶ BLEMeshEngine (serial queue: mesh.message)
                   ├──▶ BLELinkLayer (serial queue: bleQueue) ──▶ CoreBluetooth
                   ├──▶ NoiseSessionManager (serial queue + Mutex)
                   └──▶ DConnIdentity leaf stores (Mutex<State>, never block on BLE/UI)
```

**Strict Lock Ordering Invariant:** `DConnIdentity` managers (`EpochManager`, `DynamicIdentityManager`, `IdentityTransitionManager`, `PeerAuthenticationManager`) are leaf synchronization domains (`Mutex<State>`). They NEVER call synchronously outward into `BLEMeshEngine`, `BLELinkLayer`, or `@MainActor`. Observer callbacks in `DynamicIdentityManager` are invoked *after* releasing `Mutex` locks so observers cannot deadlock on re-entry.

---

## 5. Application Boundaries (`DConnApp`)

Verified configuration in [Info.plist](DConn/App/Supporting/Info.plist) and [DConn.entitlements](DConn/App/Supporting/DConn.entitlements):
- **Branding:** Pure DConn identifiers (`org.dconn.mesh`, display name `DConn`, URL scheme `dconn`), zero BitChat strings.
- **Offline Posture:** No push notifications (`aps-environment` absent), no internet relay entitlements, no analytics or telemetry SDKs.
- **Permissions:** Only `NSBluetoothAlwaysUsageDescription`, `NSBluetoothPeripheralUsageDescription`, and background modes `bluetooth-central` / `bluetooth-peripheral`.
- **Keychain Group:** Minimal single app group `$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER)`.
- **Single Identity Ownership:** `DConnApp` delegates all identity provisioning to one runtime-owned `DynamicIdentityManager` instance rather than ad-hoc creation in views.

---

## 6. Separation from Research Simulation

| System | Technology | Responsibility | Boundary |
|---|---|---|---|
| **DConn Mobile App** | Swift 6, SwiftUI, CoreBluetooth, CryptoKit, Keychain | Real-device BLE mesh discovery, Noise encryption, epoch rotation, real-world user UX | Never imports or runs Python simulation code |
| **DConn Research Framework** | Python (SimPy, NetworkX, Pandas, pytest), FastAPI, React/TS | Controlled discrete-event modeling (B0–B3), passive observer attack evaluation, graph forensics | Consumes sanitized/reproducible traces & parameters; never replaces CoreBluetooth networking |
