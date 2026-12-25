# Architecture & Engineering Decision Records (DECISIONS.md)

---

## ADR-001: Preserve Upstream BitChat on `bitchat-reference` Branch
- **Context:** Phase 0 requires preserving the original BitChat source cleanly while building DConn without blindly copying 1,000+ files (including Nostr/Tor/Cashu/Push Gateway).
- **Decision:** Committed the untouched upstream BitChat snapshot (`18cfe41e06418dd5aec1818c29a17c765a8dd5de`) to an isolated orphan Git branch `bitchat-reference`, while establishing DConn on `main`.
- **Consequence:** Upstream source remains 100% recoverable (`git checkout bitchat-reference` or `git worktree add reference/bitchat bitchat-reference`), unmodified, and directly testable on macOS without cluttering `main`.

## ADR-002: Enforce 6-Layer Architecture via SwiftPM Target DAG
- **Context:** BitChat couples `PeerID`, `BLEService`, and app services inside a single target (`bitchat`), making it easy for identity logic to accidentally depend on CoreBluetooth or UI state.
- **Decision:** `Package.swift` splits DConn into compile-time targets (`DConnIdentity`, `DConnSecurity`, `DConnPrivacy`, `DConnNetworking`, `DConnMessaging`, `DConnUI`, `DConnApp`). `DConnIdentity` has zero internal dependencies and zero CoreBluetooth/SwiftUI imports.
- **Consequence:** Isolated unit testing of `DynamicIdentityManager` and `EpochManager` runs without Bluetooth or UI dependencies, enforcing clean separation by compiler check.

## ADR-003: Decouple Device Pseudonym Root Secret $K_i$ from Noise Static Private Key
- **Context:** BitChat's draft `PeerIDRotation.swift` derives `K_rot = HKDF(noiseStaticPrivateKey)` (flagged in `docs/PEER-ID-ROTATION.md` Open Question O9 as allowing retroactive tracking of every historical epoch if the Noise static key is compromised/extracted). Meanwhile, DConn's research model assigns each device an independent 32-byte secret $K_i$.
- **Decision:** Generate and persist $K_i$ (`dconn.identity.pseudonymRootSecret.v1`) independently from `noiseStaticPrivateKey` (`dconn.identity.noiseStaticPrivateKey.v1`), and derive `ID(i, e) = Trunc16(HMAC-SHA256(Ki, "dconn-app-identity-v1" || E8))`.
- **Consequence:** Preserves exact alignment with DConn simulation equations, enables independent root-secret rotation (`rotateDeviceRootSecret`) without breaking long-term peer fingerprints, and isolates historical pseudonyms from Noise static key material.

## ADR-004: Derive 8-Byte `wirePresenceID` via One-Way Projection of `ID(i, e)`
- **Context:** BitChat's binary packet headers use 8-byte `senderID`/`recipientID` fields, whereas DConn's `ID(i, e)` is 16 bytes (128 bits).
- **Decision:** Compute `wireID(i, e) = Trunc8(SHA-256("dconn-wire-presence-v1" || ID(i, e)))`. Keep `ID(i, e)` off the air in ordinary broadcasts; transmit only `wireID(i, e)` in packet headers and bind both `wireID` and `ID(i, e)` inside encrypted Noise `IdentityTransitionProof` payloads.
- **Consequence:** Passive observers see only unlinkable 8-byte wire IDs and cannot invert `SHA-256` to recover `ID(i, e)`, while authenticated Noise peers can structurally verify `wireID` derives from `ID(i, e)` without learning $K_i$.

## ADR-005: Bind `IdentityTransitionProof` to Session `bindingContext32` + Monotonic Epoch
- **Context:** BitChat's draft binding message (`docs/PEER-ID-ROTATION.md` §4.5) signs `(epoch, peerID_e, noiseStaticPublicKey)` without binding to the specific session transcript, requiring careful caller checks against cross-session replay.
- **Decision:** Include a mandatory 32-byte `bindingContext` (the Noise `XX` handshake hash `h` or `SHA-256("dconn-challenge-v1" || verifierNoisePub || nonce)`) inside the fixed-width 124-byte signed preimage, plus track `seenProofDigests` and enforce monotonic `lastVerifiedEpoch` per peer in `IdentityTransitionManager`.
- **Consequence:** Replaying or transplanting a captured proof across sessions, peers, or backward across epochs fails deterministically.

## ADR-006: Exclude Nostr, Arti/Tor, Push Gateway, and Cashu from DConn Core
- **Context:** DConn's product vision is an offline-first, decentralized BLE mesh messenger with zero mandatory servers or internet dependencies.
- **Decision:** Exclude `Arti`, `BitNostrCore`, `BitSecp256k1`, `push-gateway`, `Cashu`, and extensions from DConn's baseline target.
- **Consequence:** Smaller attack surface, no C/Rust xcframework maintenance overhead for BLE core, and strict compliance with offline-first requirements.

## ADR-007: Separate DConn BLE GATT UUIDs and Bundle Identifiers
- **Context:** Reusing BitChat's GATT Service UUID (`F47B5E2D-...`) with DConn's privacy-preserving packets would cause BitChat v1 clients to treat DConn nodes as broken peers or downgrade communication to cleartext v1 announces.
- **Decision:** Assign DConn dedicated identifiers (`org.dconn.mesh`, service UUID `D8C0AA01-7B2E-4F19-9A3C-5E7D2B8F1001`, characteristic UUID `D8C0AA02-7B2E-4F19-9A3C-5E7D2B8F1002`).
- **Consequence:** Prevents accidental protocol downgrade or cross-app cleartext identity exposure.

## ADR-008: Reconcile 6 Logical Layers onto 7 SwiftPM Targets & Restrict UI/Secret Boundaries
- **Context:** Stage B audit identified that `ARCHITECTURE.md` called the design a 6-layer architecture while `Package.swift` defined 7 production targets, and `DConnUI` directly depended on `DConnNetworking` while `DynamicIdentityManager.StorageKeys` was `public`.
- **Decision:** Explicitly map Layer 1 (Application) across `DConnApp`, `DConnUI`, and `DConnMessaging`, and Layers 5 & 6 (Mesh Networking + BLE Hardware) inside `DConnNetworking` (`BLEMeshEngine` + `BLELinkLayer`); remove `DConnNetworking` from `DConnUI` dependencies; make `DynamicIdentityManager.StorageKeys` `internal`.
- **Consequence:** `DConnUI` cannot import networking/BLE internals or query raw Keychain secret keys directly, matching strict layered isolation without artificial wrappers.

## ADR-009: Isolate `DConnCore` vs. `DConnApple`, Portable `swift-crypto`, and Test-Only Secret Store
- **Context:** Enable compilation, unit testing, and vector verification on Windows 11 alongside native macOS/iOS development without turning DConn into a web app, altering cryptography, weakening Keychain security, or allowing production builds to select `InMemoryIdentitySecretStore`.
- **Decision:**
  1. Export umbrella product `DConnCore` covering platform-independent targets (`DConnIdentity`, `DConnSecurity`, `DConnPrivacy`, `DConnNetworking`, `DConnMessaging`).
  2. Introduce `DConnApple` (`DConn/Apple/`) owning Apple-specific adapters (`KeychainIdentitySecretStore`, future CoreBluetooth transport & iOS lifecycle) and condition `DConnApple`/`DConnUI` dependencies in `DConnApp` on `[.iOS, .macOS]`.
  3. Condition `apple/swift-crypto` (`Crypto`) in `Package.swift` on `[.windows, .linux]` paired with `#if canImport(CryptoKit) import CryptoKit #else import Crypto #endif`, preserving direct native `CryptoKit` linkage on Apple OSes.
  4. Relocate `InMemoryIdentitySecretStore` strictly into `Tests/DConnTestSupport/InMemoryIdentitySecretStore.swift` (linked only by test targets) so no production build can accidentally reference it.
- **Consequence:** Production Apple targets require `KeychainIdentitySecretStore` exclusively, core logic shares identical cryptographic primitives on Apple (`CryptoKit`) and Windows (`CCryptoBoringSSL`), and non-Apple CI validates core logic continuously via `.github/workflows/windows.yml`.

