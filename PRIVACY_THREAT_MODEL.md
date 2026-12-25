# DConn Privacy Threat Model

**Status:** Phase 0 Baseline Threat Model (Aligned with DConn Research Simulation & BitChat Audit)

---

## 1. Threat Actors & Capabilities

### 1.1 Passive Global/Local BLE Observer
- **Capabilities:** Places one or more passive BLE sniffers in physical radio range (concerts, protests, campuses, emergency shelters) across multiple epochs. Captures all advertising frames, GATT traffic, headers, packet lengths, TTLs, and arrival timestamps without injecting packets or compromising device Keychains.
- **Goals (from DConn Simulation & Prompt §4.4):**
  1. *Direct Identity Matching:* Track a device by reusing a persistent application ID across time.
  2. *Cross-Epoch Identity Correlation:* Link `wireID(i, e)` to `wireID(i, e+1)` using leaked keys, symmetric tags, or behavioral signatures.
  3. *Announcement-Based Topology Reconstruction:* Extract neighbor graphs directly from periodic peer announcements.
  4. *TTL-Based Forwarding Inference:* Identify message originators and hop distances from deterministic `TTL = maxTTL` emissions and monotonic TTL decrements.
  5. *Multi-Epoch Graph Reconstruction & Timing/Length Correlation:* Pool observations across epochs to recover persistent adjacency edges or correlate bursts by packet size and inter-packet delay.

### 1.2 Active Mesh Participant / Malicious Relay
- **Capabilities:** Runs a modified DConn node; relays, drops, delays, replays, or tampers with forwarded packets; initiates Noise `XX` handshakes as a stranger.
- **Security Invariant:** Must NOT decrypt Mode B private payloads, forge `IdentityTransitionProof` messages, hijack pinned peer identities, or amplify flooding indefinitely.

### 1.3 Physical Device Seizure / Locked Device
- **Capabilities:** Captures an unattended locked iPhone or extracts app container files.
- **Protection:** Private keys and $K_i$ reside exclusively in Apple Keychain (`AfterFirstUnlockThisDeviceOnly`, non-synchronizable), never in `UserDefaults`, and panic wipe scrubs all local state. Decoupling $K_i$ from `noiseStaticPrivateKey` prevents deriving historical pseudonyms solely from Noise static key material.

---

## 2. Baseline Vulnerabilities Found in Upstream BitChat

Inspection of `bitchat-reference` confirmed four severe metadata exposures:
1. **Static `PeerID` (`PeerID.swift`):** First 8 bytes of `SHA-256(noiseStaticPublicKey)`, unchanging across restarts and locations.
2. **Cleartext Identity Announcements (`AnnouncementPacket`):** Broadcasts nickname, Noise static key, and Ed25519 signing key in plaintext every 4–30s.
3. **Explicit Neighbor Disclosure (`AnnouncementPacket` TLV `0x04`):** Broadcasts up to 10 direct neighbor IDs, handing passive sniffers the local social/adjacency graph.
4. **Selective Padding & Deterministic Origin TTL:** Only `noiseEncrypted`/`noiseHandshake` frames are padded (and frames needing >255 pad bytes skip padding); packets originate at fixed `TTL = 7`.

---

## 3. DConn Defense Matrix (B0–B3 Evolution)

| Threat Vector | Baseline BitChat (B0) | DConn Dynamic Identity (Phase 4) | DConn Restricted + Metadata (Phase 5) | Residual Leakage (Explicitly Documented) |
|---|---|---|---|---|
| **Direct Identity Matching** | Vulnerable (static `PeerID` + public keys) | Mitigated across epochs (`ID(i, e)` + `wireID(i, e)` from $K_i$) | Mitigated across epochs | Same `wireID` shared within a single epoch $e$ |
| **Cross-Epoch Correlation** | Vulnerable | Mitigated via unlinkable $K_i$ HMAC + directional X25519 tags | Further reduced via header minimization & jitter | Long active sessions or repeated behavioral timing across epochs |
| **Announcement Topology Graph** | Vulnerable (10-neighbor TLV `0x04`) | Keys removed from announcements | **Neighbor list removed** (`RestrictedAnnouncementPolicy`) | Co-presence in radio range of the same sniffer remains observable |
| **TTL Forwarding Inference** | Vulnerable (fixed `TTL = 7`) | Unchanged in Phase 4 | Mitigated via origin TTL randomization & relay policy evaluation (Phase 5) | Multi-epoch TTL pooling can still statistically bias proximity estimation |
| **Packet-Size Fingerprinting** | Partial (Noise frames only) | Noise frames padded | Extended padding policy across message/control frames (Phase 5) | Extreme-size media bursts / fragment counts remain distinguishable |
| **Proof Replay / Impersonation** | N/A | **Blocked** via Noise-bound `bindingContext32`, monotonic epoch floor, constant-time static key check | Enforced in BLE engine | Within-epoch announcement replay can trigger `.recognizedHint` presence display only (never DM auth) |

---

## 4. Non-Anonymity Disclaimer

DConn **does not claim complete anonymity or complete prevention of topology inference**. Radio-frequency physics (RSSI, physical proximity, BLE advertising cadence) and active handshake participation inherently expose local co-presence. Phase 6 will experimentally measure precision, recall, F1, and Jaccard attack scores comparing baseline vs. DConn-protected traffic using the independent Python simulation framework.
