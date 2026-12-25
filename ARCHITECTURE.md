# DConn System Architecture

**Status:** Phase 0 Audit & Hardening In Progress (macOS/Xcode validation pending)  
**Target Platform:** iOS 18+ (Swift 6, SwiftUI, CoreBluetooth, CryptoKit, Apple Keychain), macOS 15+ SwiftPM testability  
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

## 2. Six-Layer Logical Architecture Mapped to Seven SwiftPM Targets

DConn separates **six logical architectural layers**, mapped cleanly onto **seven SwiftPM production targets** (plus isolated test targets) in [Package.swift](Package.swift) so that presentation (`DConnUI`), app lifecycle (`DConnApp`), and messaging orchestration (`DConnMessaging`) maintain strict compile-time boundaries:

```mermaid
flowchart TD
    APP["Layer 1a: Application Entry (DConnApp)\nLifecycle, Single Identity Runtime Owner, Permissions"]
    UI["Layer 1b: Presentation UI (DConnUI)\nSwiftUI Screens (Zero BLE/Secret Storage Imports)"]
    MSG["Layer 1c: Messaging Coordinator (DConnMessaging)\nMode A: Public Mesh | Mode B: Private P2P"]
    NET["Layers 5 & 6: Mesh Networking & BLE Hardware (DConnNetworking)\nBLEMeshEngine (mesh.message) + BLELinkLayer (bleQueue)"]
    PRIV["Layer 3: Privacy Layer (DConnPrivacy)\nRestrictedAnnouncementPolicy, MetadataPrivacyManager"]
    SEC["Layer 4: Cryptographic Layer (DConnSecurity)\nNoise XX / X Sessions, Ed25519, Keychain Bridging"]
    ID["Layer 2: Identity Layer (DConnIdentity)\nDynamicIdentityManager, EpochManager, Transition & Peer Auth"]

    APP --> UI
    APP --> MSG
    APP --> NET
    APP --> PRIV
    APP --> SEC
    APP --> ID
    UI --> MSG
    UI --> PRIV
    UI --> ID
    MSG --> NET
    MSG --> PRIV
    MSG --> SEC
    MSG --> ID
    NET --> PRIV
    NET --> SEC
    NET --> ID
```

### Target Dependency & Isolation Invariants

| Logical Layer | SwiftPM Target(s) | Directory | Direct Dependencies | Enforced Boundary Invariant |
|---|---|---|---|---|
| **1. Application** | `DConnApp`, `DConnUI`, `DConnMessaging` | `DConn/App/`, `DConn/UI/`, `DConn/Messaging/` | `DConnUI` → `{DConnMessaging, DConnPrivacy, DConnIdentity}`; `DConnMessaging` → `{DConnNetworking, DConnPrivacy, DConnSecurity, DConnIdentity}` | `DConnUI` has **no** dependency on `DConnNetworking` or `CoreBluetooth`, and cannot read raw `DynamicIdentityManager.StorageKeys` secrets (`internal`). `DConnApp` owns one singleton/runtime `DynamicIdentityManager` instance. |
| **2. Identity** | `DConnIdentity` | `DConn/Identity/` | *(None — pure `Foundation`, `CryptoKit`, `Synchronization`, optional `Security`)* | Zero `CoreBluetooth`, zero `SwiftUI`, zero networking or disk-chat dependencies. |
| **3. Privacy** | `DConnPrivacy` | `DConn/Privacy/` | `DConnIdentity` | Owns announcement & metadata privacy policies cleanly separated from BLE link mechanics. |
| **4. Cryptographic** | `DConnSecurity` | `DConn/Security/` | `DConnIdentity` | Owns Noise `XX`/`X` session state & Keychain management (scheduled Phase 1/3). |
| **5. Mesh Networking & 6. BLE Hardware** | `DConnNetworking` | `DConn/Networking/` | `DConnIdentity`, `DConnPrivacy`, `DConnSecurity` | Adapts BitChat's V3 separation (`BLEMeshEngine` on `mesh.message` vs. `BLELinkLayer` on `bleQueue`); never independently generates or persists identity secrets. |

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
