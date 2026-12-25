# DConn System Architecture

**Status:** Phase 0 Complete (Foundation + Isolated Dynamic Identity Layer Implemented)  
**Target Platform:** iOS 18+ (Swift 6, SwiftUI, CoreBluetooth, CryptoKit, Apple Keychain), macOS 15+ SwiftPM testability  
**Upstream Reference:** BitChat (`permissionlesstech/bitchat`, commit `18cfe41e06418dd5aec1818c29a17c765a8dd5de` on branch `bitchat-reference`)

---

## 1. Architectural Principles

DConn is an offline-first, decentralized Bluetooth Low Energy (BLE) mesh messenger designed to deliver reliable **Public Mesh** and **Private P2P Mesh** communication while defending against passive identity correlation, announcement-based topology disclosure, and metadata leakage.

1. **Zero Mandatory Infrastructure:** All identity derivation, discovery, key exchange, routing, and message persistence execute locally on-device with no centralized server, phone-number registry, or internet requirement.
2. **Compile-Time Layered Separation:** `Package.swift` enforces a strict directed acyclic graph across six architectural layers so lower layers cannot depend on UI or BLE side effects, and `DConnIdentity` remains completely isolated and testable without CoreBluetooth.
3. **Strict Concurrency Safety (Swift 6):** All shared state uses `Sendable` value types, `Synchronization.Mutex` leaf locks, or deterministic serial queues (`bleQueue` and `mesh.message` from BitChat's V3 BLE contract) with zero unsynchronized mutable state.
4. **Proven Cryptography & Transport Reuse:** Interactive E2E encryption reuses BitChat's Noise `XX` (`Curve25519` / `ChaCha20-Poly1305` / `SHA-256`) engine and CoreBluetooth link layer, while DConn introduces independent dynamic identity, restricted announcements, and metadata protections.
5. **Research Simulation Isolation:** The Python discrete-event simulation and React/TypeScript research workbench remain independent experimental/forensic evaluation tools and are never mixed into mobile runtime code.

---

## 2. Six-Layer Target Architecture

```mermaid
flowchart TD
    UI["1. Application Layer (DConnApp / DConnUI)\nSwiftUI Views, Onboarding, Settings, Chat Coordinators"]
    MSG["2. Messaging Layer (DConnMessaging)\nMode A: Public Mesh | Mode B: Private P2P"]
    NET["3. Mesh Networking Layer (DConnNetworking)\nMulti-hop Flooding, TTL, Dedup, Fragmentation, Packet Codec"]
    PRIV["4. Privacy Layer (DConnPrivacy)\nRestrictedAnnouncementPolicy, MetadataPrivacyManager, Padding/Timing"]
    ID["5. Identity Layer (DConnIdentity)\nDynamicIdentityManager, EpochManager, IdentityTransitionManager, PeerAuthenticationManager"]
    SEC["6. Cryptographic Layer (DConnSecurity)\nNoise XX / X Sessions, Ed25519, Keychain Store"]
    BLE["7. BLE Hardware Integration (DConnNetworking/BLE)\nCoreBluetooth Central & Peripheral, BLERadioController"]

    UI --> MSG
    MSG --> NET
    MSG --> PRIV
    MSG --> SEC
    NET --> PRIV
    NET --> ID
    NET --> SEC
    NET --> BLE
    PRIV --> ID
    SEC --> ID
```

*(Logical mapping in `Package.swift`: `DConnApp` → `DConnUI` → `DConnMessaging` → `DConnNetworking` → {`DConnPrivacy`, `DConnSecurity`} → `DConnIdentity`.)*

### Module Inventory & Phase Status

| SwiftPM Target | Directory | Responsibility | Current Phase Status |
|---|---|---|---|
| `DConnIdentity` | `DConn/Identity/` | 5-layer identity separation, `EpochManager`, `HMAC-SHA256` pseudonyms, `IdentitySecretStoring`, `IdentityTransitionManager`, `PeerAuthenticationManager` | **Implemented (Isolated Unit Tests Written)** |
| `DConnSecurity` | `DConn/Security/` | Crypto suite contracts (`Noise XX/X`, `Ed25519`, Keychain invariants) | Phase 0 boundary defined; Noise integration in Phase 1/3 |
| `DConnPrivacy` | `DConn/Privacy/` | `AnnouncementPrivacyMode` (`ordinary` vs `restricted`), policy engine boundaries | Phase 0 boundary defined; full policy enforcement in Phase 5 |
| `DConnNetworking` | `DConn/Networking/` | BLE service UUIDs, protocol versioning (`v3`), adapted BitChat `BLELinkLayer` + `BLEMeshEngine` | Phase 0 boundary defined; BLE bring-up in Phase 1–2 |
| `DConnMessaging` | `DConn/Messaging/` | `CommunicationMode` (`publicMesh` / `privateP2P`), `MessageCoordinator` | Phase 0 boundary defined; modes built in Phase 3 |
| `DConnUI` / `DConnApp` | `DConn/UI/`, `DConn/App/` | Pure DConn-branded SwiftUI shell, `Info.plist`, minimal BLE entitlements | Phase 0 shell established; full UX in Phase 7 |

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
MainActor (UI / ViewModels)
   └──▶ BLEMeshEngine (serial queue: mesh.message)
           ├──▶ BLELinkLayer (serial queue: bleQueue) ──▶ CoreBluetooth
           ├──▶ NoiseSessionManager (serial queue + Mutex)
           └──▶ DConnIdentity leaf stores (Mutex<State>, never block on BLE/UI)
```

**Strict Lock Ordering Invariant:** `DConnIdentity` managers (`EpochManager`, `DynamicIdentityManager`, `IdentityTransitionManager`, `PeerAuthenticationManager`) are leaf synchronization domains (`Mutex<State>`). They NEVER call synchronously outward into `BLEMeshEngine`, `BLELinkLayer`, or `@MainActor`. Observer callbacks in `DynamicIdentityManager` are invoked *after* releasing `Mutex` locks so observers cannot deadlock on re-entry.

---

## 5. Dual Communication Modes over Unified Mesh (Target Design)

### Mode A: Public Mesh (Phase 3)
- **Purpose:** Open local/disaster/community broadcast across all reachable mesh nodes.
- **Pipeline:** Public payload → optional epoch-consistent attribution → controlled TTL flooding (`RelayController`) → duplicate suppression (`MessageDeduplicator`) → GCS history sync (`GossipSyncManager`) → local ephemeral/bounded history.

### Mode B: Private P2P Mesh (Phase 3–4)
- **Purpose:** End-to-end encrypted, mutually authenticated messaging between two participants across untrusted intermediate relays.
- **Pipeline:** Peer selected by `IdentityFingerprint` → resolve active `NetworkPresenceID` (or initiate discovery via recognition tag / Noise `XX` handshake) → verify `IdentityTransitionProof` bound to Noise `XX` handshake hash `h` → encrypt `PrivateMessagePacket` inside `NoiseSession` (`ChaCha20-Poly1305`) → forward padded packet through relays (`TTL - 1`) → recipient decrypts, verifies, and emits encrypted delivery/read receipt.

---

## 6. Separation from Research Simulation

| System | Technology | Responsibility | Boundary |
|---|---|---|---|
| **DConn Mobile App** | Swift 6, SwiftUI, CoreBluetooth, CryptoKit, Keychain | Real-device BLE mesh discovery, Noise encryption, epoch rotation, real-world user UX | Never imports or runs Python simulation code |
| **DConn Research Framework** | Python (SimPy, NetworkX, Pandas, pytest), FastAPI, React/TS | Controlled discrete-event modeling (B0–B3), passive observer attack evaluation, graph forensics | Consumes sanitized/reproducible traces & parameters; never replaces CoreBluetooth networking |
