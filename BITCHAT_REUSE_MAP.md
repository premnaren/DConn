# BitChat Reuse, Modification, Replacement, and Exclusion Map

**Upstream Reference Repository:** `https://github.com/permissionlesstech/bitchat`  
**Pinned Reference Commit:** `18cfe41e06418dd5aec1818c29a17c765a8dd5de` (preserved untouched on Git branch `bitchat-reference`)  
**Upstream License:** The Unlicense (Public Domain), plus `libsecp256k1` MIT notice in `localPackages/BitSecp256k1/Sources/CLibSecp256k1/COPYING`  
**Audit Scope:** Complete inspection of `Package.swift`, `localPackages/`, `bitchat/`, `bitchatTests/`, `docs/`, and `.github/workflows/swift-tests.yml`.

---

## Classification Legend

- **REUSE**: Retain upstream architecture/code with minimal or no functional change (namespace/module wiring only).
- **MODIFY**: Retain core networking/crypto mechanics, but adapt identifiers, policies, headers, caches, or trust logic for DConn's privacy architecture.
- **REPLACE**: Existing BitChat design directly conflicts with DConn's privacy requirements (static identity assumptions, cleartext key announcements, neighbor disclosure).
- **NEW**: Independent DConn capability built from DConn research and privacy requirements.
- **EXCLUDE**: Internet-dependent or out-of-scope BitChat subsystem omitted from DConn's offline-first BLE mesh core.

---

## 1. BLE Networking (`bitchat/Services/BLE/`)

| BitChat Component | Classification | Technical Assessment & DConn Action | Target Phase |
|---|---|---|---|
| `BLEService.swift` / `BLEService+TransportConformance.swift` | **MODIFY** | Reuse thin `Transport` + lifecycle facade separating `BLELinkLayer` (`bleQueue`) and `BLEMeshEngine` (`messageQueue`). Replace `chat.bitchat.ble.*` restoration IDs and BitChat service/characteristic UUIDs (`F47B5E2D-...`) with DConn UUIDs (`D8C0AA01-...`). Remove `announceV2` ignore stub in later phase. | Phase 1 |
| `BLELinkLayer.swift` (+ `CentralRole`, `PeripheralRole`) | **REUSE** | Retain dual-role CoreBluetooth `CBCentralManager` + `CBPeripheralManager`, background state restoration, write/notification backpressure queues, and `BLELinkEffect`/`BLELinkEvent` separation. Update advertised service UUIDs. | Phase 1 |
| `BLERadioController.swift`, `BLEConnectionScheduler.swift`, `BLELinkStateStore.swift` | **REUSE** | Retain 5+1 central slot budget (`bleReservedFringeLinks`), RSSI-gated discovery, redundant-link cooldown, duty-cycle scanning, and battery-aware scheduling. | Phase 1 |
| `BLEMeshEngine.swift` (+ `OutboundTransport`, `TransportOperations`, `Maintenance`) | **MODIFY** | Reuse `messageQueue` serial isolation, `onEngine`, `BLELinkAuthState`, and `BLELinkBindings`. Modify `myPeerID` / `localIdentityState` coupling so engine handles rotating `NetworkPresenceID` (`wireID(i, e)`), epoch rebinds, and session-safe alias continuity. | Phase 1–4 |
| `BLEMeshEngine+AnnounceAndRebind.swift` | **REPLACE** (policy) / **MODIFY** (rebind mechanics) | Retain link-binding containment (`permitRebind`, `cancelBoundPeripheralLinks`, `retireRedundantPeripheralLinks`) to heal links without ghost duplicates. Replace `rebindLinkAfterVerifiedDirectAnnounce` reliance on cleartext signed v1 announces with restricted DConn presence hints + Noise-authenticated `IdentityTransitionProof`. | Phase 4–5 |
| `BLEReceivePipeline.swift` | **MODIFY** | Retain duplicate cancellation logic (`connectedPeerCount > 2`), relay priority classification, and `BLEPacketFreshnessPolicy`. Modify `BLEReceivePipeline.context` and `relayDecision` to support DConn v3 headers, `announceV2` / DConn restricted announces, and TTL privacy policies. | Phase 2, 5 |
| `BLEPeerRegistry.swift` | **MODIFY** | Retain lock-backed peer registry (`BLEPeerRegistryStore`) and connectivity transitions. Modify keying: replace static `peerID.toShort()` assumptions and `fingerprint.hasPrefix(peerID)` with `IdentityFingerprint`-keyed lookup + rotating `NetworkPresenceID` alias table. | Phase 1, 4 |
| `BLEFragmentHandler.swift` & `BLEFragmentAssemblyBuffer.swift` | **MODIFY** | Retain MTU fragmentation (~469 B chunks), 128-assembly cap, 30s timeout, 1 MiB limit, and inner-RSR anti-smuggling validation. Modify reassembly keying (`BLEFragmentKey`) or defer/alias across epoch boundary so in-flight transfers do not strand when `wireID` rotates. | Phase 2, 4 |
| `BLEAnnounceHandler.swift` & `BLEAnnounceHandlingPolicy.swift` | **REPLACE** | BitChat's `BLEAnnouncePreflightPolicy` enforces `PeerID(publicKey: announcement.noisePublicKey) == peerID`, and `AnnouncementPacket` requires cleartext nickname + Noise static key + Ed25519 key + up to 10 direct neighbors. Directly violates DConn §4.1–4.2; replace with `RestrictedAnnouncementPolicy` + `PeerAuthenticationManager` tag matching. | Phase 4–5 |
| `BLEOutboundPacketPolicy.swift` | **MODIFY** | Retain priority queueing and fragment chunk calculation. Modify `padsBLEFrame(for:)` to expand padding beyond `noiseEncrypted`/`noiseHandshake` (fixing unpadded gap frames and public/announce metadata length leakage). | Phase 5 |
| `BLELocalIdentityStateStore.swift` | **MODIFY** | Retain lock-backed atomic snapshot pattern (`Mutex`), but bind `peerID`/`peerIDData` to `DynamicIdentityManager`'s active `NetworkPresenceID` rather than static `PeerID(publicKey:)`. | Phase 4 |
| `BLEMeshEngine+Courier.swift`, `BLESourceRouting.swift`, `BLEDirectedRelaySpool.swift` | **MODIFY** | Retain directed spooling and flooding fallback. Remove dependency on cleartext neighbor lists for source routing (`MeshTopologyTracker` must not rely on public neighbor broadcasts in restricted mode). Fix `CourierEnvelope.recipientTag` public-key leak if courier mode is enabled. | Phase 2, 5 |

---

## 2. Packet Protocol & Messaging (`localPackages/BitFoundation/` & `bitchat/Protocols/`, `bitchat/Sync/`)

| BitChat Component | Classification | Technical Assessment & DConn Action | Target Phase |
|---|---|---|---|
| `BitchatPacket.swift`, `BinaryProtocol.swift`, `TLVCoding.swift` | **MODIFY** | Reuse compact big-endian binary encoding/decoding, `WirePayloadEncoding` preservation across relays, bounds checks, and `PacketPayloadLimits`. Add explicit protocol version `v3` (`DConnProtocolVersion`) and privacy-preserving packet normalization/padding hooks. | Phase 2, 5 |
| `MessageType.swift` & `BitchatProtocol.swift` | **MODIFY** | Reuse core packet/payload enum dispatch. Deprecate v1 cleartext `announce` (`0x01`) in DConn restricted mode in favor of identity-free `announceV2` (`0x2C`) / DConn restricted announce, and add `NoisePayloadType` case for `IdentityTransitionProof` inside Noise ciphertext. | Phase 3–5 |
| `MessagePadding.swift` | **MODIFY** | Reuse 256-byte bucket PKCS#7-style padding (`256...2048`), but extend coverage beyond Noise-only frames to mitigate packet-length fingerprinting (`MetadataPrivacyManager`). | Phase 5 |
| `PeerID.swift` | **REPLACE** / **MODIFY** | BitChat's `PeerID(publicKey:)` and `routingData` conflate permanent static-key hashes with routing IDs. DConn replaces this with explicit typed separation: `IdentityFingerprint` (long-term), `ApplicationPseudonym` (`ID(i, e)` 16B), and `NetworkPresenceID` (`wireID(i, e)` 8B). | Phase 0, 4 |
| `PeerIDRotation.swift` & `AnnounceV2Packet.swift` (BitChat Draft) | **REPLACE** (derivation) / **MODIFY** (wire format) | Inspected in `localPackages/BitFoundation`: unused draft in BitChat (`docs/PEER-ID-ROTATION.md`). **Critical differences for DConn**: BitChat derives `K_rot` from `noiseStaticPrivateKey` (creating Open Question O9 retroactive tracking risk upon key seizure) and uses 4-byte `UInt32` epoch without an explicit 16-byte `ID(i, e)`. DConn replaces derivation with `ID(i, e) = Trunc16(HMAC-SHA256(Ki, C_app || E8))` using an isolated 32-byte `Ki` + 8-byte `E8` + session-bound `bindingContext32` proof (`IdentityTransitionProof`), while reusing the fixed 64-byte `tagBlock` concept from `AnnounceV2Packet`. | Phase 0, 4–5 |
| `Packets.swift` (`AnnouncementPacket`, `AuthenticatedPeerStatePacket`, `PrivateMessagePacket`) | **MODIFY** / **REPLACE** | Replace `AnnouncementPacket` for standard DConn discovery (`RestrictedAnnouncementPolicy`). Extend `AuthenticatedPeerStatePacket` (or pair with `IdentityTransitionProof`) inside Noise `XX` sessions. Reuse `PrivateMessagePacket` TLV layout (`0x00`/`0x01`). | Phase 3–5 |
| `MeshMessageIdentity.swift` | **MODIFY** | Reuse deterministic public-message ID hashing (`SHA256(senderID | timestampMs | content)`), adapting sender attribution when rotating `wireID` is used in Public Mesh. | Phase 3 |
| `MessageDeduplicationService.swift` & `MessageDeduplicator.swift` | **MODIFY** | Reuse `BoundedCache` / LRU dedup for BLE public/private messages; drop `NostrProcessedEventStore` disk persistence from BLE core. Monitor epoch-boundary dedup interaction. | Phase 2–3 |
| `RelayController.swift` | **MODIFY** | Reuse degree-aware TTL clamping and jittered flood control. Modify origin TTL handling (randomized/bounded origin TTL in Phase 5) to resist TTL-based originator inference (`PRIVACY_THREAT_MODEL.md`). | Phase 2, 5 |
| `MessageRoutes.swift` & `MessageRouter.swift` | **MODIFY** | Reuse `MessageRouter` outbox retry/timeout logic for Private P2P. Strip `NostrTransport` and internet bridge routes; **fix `MessageOutboxStore` keying** (key by `IdentityFingerprint`, never transient `PeerID`). | Phase 3–4 |
| `GossipSyncManager.swift`, `RequestSyncManager.swift`, `SyncTypeFlags.swift`, `GCSFilter.swift` | **MODIFY** | Reuse GCS filter sync and `RequestSyncManager` RSR validation for Public Mesh history sync (`SyncTypeFlags` excludes presence announces `announceV2` so local beacons never sync network-wide). Rekey packet attribution safely across rotation. | Phase 3–4 |

---

## 3. Cryptographic Infrastructure (`bitchat/Noise/`, `bitchat/Identity/`, `bitchat/Services/`)

| BitChat Component | Classification | Technical Assessment & DConn Action | Target Phase |
|---|---|---|---|
| `NoiseProtocol.swift` | **REUSE** | Retain `Noise_XX_25519_ChaChaPoly_SHA256` and `Noise_X_25519_ChaChaPoly_SHA256`, Curve25519 low-order RFC 7748 validation, 32-word sliding-window replay bitmap (`1024` nonces), and `getTransportCiphers` `handshakeHash` output (`h` used directly as DConn's `bindingContext32`!). | Phase 3–4 |
| `NoiseSession.swift` & `NoiseRateLimiter.swift` & `NoiseSecurityConstants.swift` | **REUSE** | Retain `Mutex`-backed `NoiseSession`, 24h / 1B message rekey limits, and `ContinuousClock` DoS sliding-window rate limiter (`10` handshakes/min/peer, `30`/min global). | Phase 3 |
| `NoiseSessionManager.swift` | **MODIFY** | Reuse crossed-initiator collision handling, `QuarantinedTransport` rollback, and generation leasing. **Must replace** `authenticatedRemoteKey` (`PeerID(publicKey: rawKey) == claimedPeerID`) with `IdentityTransitionManager` proof verification and `IdentityFingerprint` initiator tie-break! Also support session continuity across epoch rotation without tearing down active ciphers. | Phase 3–4 |
| `NoiseEncryptionService.swift` | **MODIFY** | Retain high-level Noise encryption/signing facade. Delegate local secret & dynamic identity lifecycle to `DynamicIdentityManager`, and remove production-dead `bitchat-announce-v1` helpers (`docs/PEER-ID-ROTATION.md`). | Phase 3–4 |
| `KeychainManager.swift` & `KeychainManagerProtocol.swift` | **MODIFY** | Reuse Apple Keychain `AfterFirstUnlockThisDeviceOnly`, install-lifecycle cleanup, and error-classified read/save (`KeychainReadResult`). Adapt service prefix (`org.dconn.mesh.*`), drop Nostr/extension services, and support `IdentitySecretStoring`. | Phase 1, 4 |
| `SecureIdentityStateManager.swift` & `IdentityModels.swift` | **MODIFY** | Retain `IdentityCache` ChaChaPoly Keychain sealing, `TrustLevel` ladder, and `getCryptoIdentitiesByPeerIDPrefix` deprecation fix (**replace** prefix matching with `IdentityFingerprint` + `IdentityTransitionManager` resolution!). | Phase 3–4 |
| `LocalPrekeyStore.swift` & `PrekeyBundleStore.swift` | **REUSE** (optional offline sealing) | Reuse for forward-secret store-and-forward offline envelopes if courier mode is enabled in Phase 5+, ensuring prekey bundle gossip does not link rotating presence IDs without authorization. | Phase 5+ |
| `VerificationService.swift` | **MODIFY** | Reuse Ed25519 QR out-of-band verification & Noise `verifyChallenge`/`verifyResponse` structure, replacing `bitchat://verify` and `bitchat-verify-resp-v1` domain strings with `dconn://verify` and `dconn-verify-resp-v1` and stripping optional `npub`. | Phase 3, 7 |

---

## 4. Application Infrastructure & UI (`bitchat/App/`, `bitchat/ViewModels/`, `bitchat/Views/`)

| BitChat Component | Classification | Technical Assessment & DConn Action | Target Phase |
|---|---|---|---|
| `AppRuntime.swift`, `ConversationStore.swift`, `AppArchitecture.swift` | **MODIFY** | Reuse `@Observable` `@MainActor` single-writer `ConversationStore` architecture and `PeerHandle` (`IdentityFingerprint` canonical ID + current routing `NetworkPresenceID`) separation. Strip Nostr, Tor, Cashu, Places/Geohash, Push, and Tri-Band wiring. | Phase 3, 7 |
| `ChatViewModel.swift` & Feature Coordinators | **MODIFY** | Reuse coordinator decomposition pattern (`ChatPublicConversationCoordinator`, `ChatPrivateConversationCoordinator`, `ChatTransportEventCoordinator`, `ChatVerificationCoordinator`). Remove Nostr/Tor/Group/Bridge/Wallet coordinators from core or keep modular. | Phase 3, 7 |
| `BitchatApp.swift`, `Views/*`, `Assets.xcassets`, `Info.plist`, `.entitlements` | **REPLACE** | **Zero BitChat branding allowed.** Build fresh DConn SwiftUI UX (Onboarding, Local Identity Setup, Home, Nearby Peers, Public Mesh, Private Conversations, Peer Verification, Privacy Settings, Identity Rotation Settings, Network Status). | Phase 0, 7 |

---

## 5. Excluded Upstream Subsystems (Non-Goals / Out-of-Scope for Offline-First DConn Core)

| Upstream Path | Reason for Exclusion |
|---|---|
| `localPackages/Arti/` (`TorManager`, `arti.xcframework`) | Internet/Tor overlay not needed for offline-first BLE mesh; avoids shipping prebuilt Rust static libraries. |
| `localPackages/BitNostrCore/`, `localPackages/BitSecp256k1/`, `bitchat/Nostr/` | Internet Nostr relay transport conflicts with offline-first, zero-server BLE mesh focus. |
| `push-gateway/`, `bitchatNotificationServiceExtension/`, `bitchat/Services/Push/` | Centralized APNs gateway violates decentralized zero-server design. |
| `bitchat/Services/Cashu/`, `BlossomMediaService*`, `bitchatShareExtension/` | Out-of-scope payment and internet media services. |
| `bitchat/Services/Radio/` (UWB, Wi-Fi AWDL, LoRa), `bitchat/Views/Globe/` | Out-of-scope secondary radio / geohash features beyond DConn BLE mesh scope. |

---

## 6. Critical Static-Identity Coupling Points Identified in BitChat

From direct source audit (aligned with `bitchat-reference` `docs/PEER-ID-ROTATION.md` §6.1), these specific assumptions **must** be updated before BLE identity rotation is connected in Phase 4:
1. `BLEAnnounceHandlingPolicy.swift:32-35` — rejects any announce where `PeerID(publicKey: noiseKey) != senderID`.
2. `NoiseSessionManager.swift:1106-1122` (`authenticatedRemoteKey`) — throws `peerIdentityMismatch` if `PeerID(publicKey: remoteKey) != claimedPeerID`.
3. `NoiseSessionManager.swift` initiator tie-break (`localPeerID < peerID`) — must use rotation-stable `IdentityFingerprint` comparison instead of ephemeral wire IDs.
4. `MessageOutboxStore.swift` — persists queued DMs keyed by `PeerID`; must key by `IdentityFingerprint`.
5. `BitchatFilePacket.swift` / `BLEPrivateMediaReceiptStore.swift` — durable IDs hash short peer IDs; must use stable `IdentityFingerprint`.
6. `SecureIdentityStateManager.swift` (`getCryptoIdentitiesByPeerIDPrefix`) & `FavoritesPersistenceService.swift` — prefix matches against fingerprint hex; must use explicit `IdentityTransitionManager` alias resolution.
7. `CourierEnvelope.swift:153-162` — computes `recipientTag` via `HMAC(recipientStaticPublicKey, day)`, which allows passive correlation whenever static keys were seen; DConn uses private-derived pairwise shared secrets (`X25519` + `HKDF`).
