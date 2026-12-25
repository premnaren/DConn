# DConn Wire & Mesh Protocol Specification

**Status:** Phase 0 Baseline Specification (Wire codec integration scheduled for Phase 1–5)  
**Versioning Policy:** Explicit packet version byte (`DConnProtocolVersion`), backward-aware framing, untrusted input bounds.

---

## 1. Protocol Versioning Strategy

| Version Byte | Name | Origin / Semantics |
|---|---|---|
| `1` | `legacyV1` | Reference 14-byte header (`UInt16` payload length, no source route). Not emitted by DConn v3 privacy mode. |
| `2` | `sourceRoutedV2` | Reference 16-byte header (`UInt32` payload length, optional source route). Used during Phase 1–3 baseline bring-up before privacy rotation activates. |
| `3` | `dconnPrivacyV3` | DConn privacy-preserving protocol: rotating 8-byte `wirePresenceID`, restricted identity-free announcements, extended padding, randomized origin TTL, and Noise-bound `IdentityTransitionProof`. |

Compatibility rule: DConn separates its BLE GATT Service UUID (`D8C0AA01-7B2E-4F19-9A3C-5E7D2B8F1001`) and Characteristic UUID (`D8C0AA02-7B2E-4F19-9A3C-5E7D2B8F1002`) from BitChat (`F47B5E2D-...`) so DConn nodes never accidentally leak plaintext v1 BitChat announcements onto an incompatible mesh.

---

## 2. Packet Header Structure (Adapted from `BinaryProtocol.swift`)

```
+---------+------+-----+-----------+-------+----------------+
| Version | Type | TTL | Timestamp | Flags | PayloadLength  |
| 1 byte  | 1 B  | 1 B | 8 bytes   | 1 B   | 4 bytes (v2/v3)|
+---------+------+-----+-----------+-------+----------------+
| Sender WirePresenceID (8 B) | [Recipient WirePresenceID (8 B)] | [Payload] | [Ed25519 Sig (64 B)] |
+---------------------------------------------------------------------------------------------------+
```

### Key DConn Modifications Planned for Phase 4–5
1. **Sender & Recipient Fields:** Carry ephemeral epoch-derived `NetworkPresenceID` (`wireID(i, e)`, 8 bytes), never a static key fingerprint hash.
2. **Origin TTL Policy (Phase 5):** Instead of always originating at constant `TTL = 7` (which directly reveals the originator hop), DConn v3 evaluates bounded origin TTL randomization (`PRIVACY_THREAT_MODEL.md`).
3. **Padding Coverage (Phase 5):** Extends `MessagePadding` beyond `noiseEncrypted`/`noiseHandshake` frames to normalize public message and control frame lengths within BLE MTU constraints.

---

## 3. Message Types & Restricted Announcements

| Type Byte | Name | Mode / Privacy Rule |
|---|---|---|
| `0x02` | `message` | Mode A: Public Mesh broadcast (signed under ephemeral/session context or verified public identity policy; Phase 3/5). |
| `0x10` | `noiseHandshake` | Mode B: `Noise_XX_25519_ChaChaPoly_SHA256` handshake frames (`-> e`, `<- e, ee, s, es`, `-> s, se`). Static keys encrypted inside XX. |
| `0x11` | `noiseEncrypted` | Mode B: All encrypted private payloads (`privateMessage`, `delivered`, `readReceipt`, `identityTransitionProof`, `authenticatedPeerState`). |
| `0x20` | `fragment` | MTU fragmentation (~469 B chunks, 1 MiB cap, 30 s assembly timeout). |
| `0x21` | `requestSync` | Link-local (`TTL = 0`, never relayed) GCS filter sync request for Public Mesh history. |
| `0x2C` | `announceV2` / `dconnRestrictedAnnounce` | **Restricted Announcement**: carries `epoch` (`E8` or `UInt64` TLV), fixed 64-byte shuffled `tagBlock`, capabilities, and zero permanent public keys / zero nickname / zero neighbor list. |

---

## 4. Noise Encrypted Inner Payloads (`NoisePayloadType`)

Inside `noiseEncrypted` (`0x11`) ciphertext, all payloads share one authenticated, length-padded outer frame:

- `0x01`: `privateMessage` (`messageID` + `content` TLV)
- `0x02`: `readReceipt`
- `0x03`: `delivered` (delivery acknowledgement)
- `0x10` / `0x11`: `verifyChallenge` / `verifyResponse` (out-of-band verification)
- `0x21`: `authenticatedPeerState` (capabilities + Ed25519 signing public key inside Noise)
- `0x26` *(DConn Assignment)*: `identityTransitionProof` (193-byte `IdentityTransitionProof` binding `E8`, `wireID`, `ID(i, e)`, `noiseStaticPublicKey`, `signingPublicKey`, Noise handshake hash `bindingContext`, and Ed25519 signature)

*Note:* Every received BLE frame and TLV payload is treated as untrusted input with explicit byte-length ceilings, canonical TLV checks, timestamp skew validation (`±120s`), and per-peer/global rate limits (`NoiseRateLimiter`, `BLEAnnounceThrottle`).

---

## 5. Phase 1 BLE Bring-Up Readiness & Handshake Binding Constraint

1. **Minimal Phase 1 Scope (Two-Device Discovery & Packet Exchange):** Phase 1 connects two physical iOS devices directly over DConn's isolated GATT service (`D8C0AA01-...`) and characteristic (`D8C0AA02-...`) without importing BitChat branding, Nostr, Tor/Arti, Cashu, Push Gateway, or multi-hop gossip routing.
2. **Zero Static-Identity Exposure at Application Layer:** Phase 1 transport test packets must never serialize permanent Ed25519/X25519 keys or SHA-256 fingerprints into unencrypted BLE advertisements or headers.
3. **Phase 4 Noise `handshakeHash` Retention Requirement:** When integrating upstream `NoiseSession.swift` into `DConnSecurity` (Phase 3–4), DConn must preserve the 32-byte `handshakeHash` returned by `NoiseHandshakeState.getTransportCiphers` (currently discarded via `_` at line 127 of `bitchat-reference`) and supply it as `expectedBindingContext` to `IdentityTransitionManager.verifyAndApplyTransitionProof` (`IDENTITY_TRANSITION_AUDIT.md`).
