# DConn Dynamic Identity & Cross-Epoch Transition Specification

**Module:** `DConnIdentity` (`DConn/Identity/`)  
**Status:** Phase 0/4A–4B Isolated Core Implemented & Ready for Security Review (NOT yet wired into BLE)  
**Target Review Gate:** Must be reviewed and approved before Phase 4 BLE integration begins.

---

## 1. Purpose & Motivation

In baseline BitChat, every packet header carries an 8-byte `PeerID` equal to `SHA-256(noiseStaticPublicKey)[0..8]`, and every periodic BLE announcement broadcasts the device's Curve25519 static public key, Ed25519 signing key, nickname, and up to 10 direct neighbors in cleartext. A single passive BLE sniffer can track any device indefinitely across locations and rebuild the local social graph.

DConn's Dynamic Identity subsystem brings DConn's cybersecurity research model into production iOS cryptography while closing the peer-recognition and anti-impersonation gaps identified in simulation and in BitChat's draft `PEER-ID-ROTATION.md`.

---

## 2. Threat Model

### Adversaries Considered
1. **Passive Radio Observer:** Captures all cleartext BLE advertising packets, GATT writes/notifications, packet headers, sizes, TTLs, and timing within radio range across multiple epochs and locations, without active key compromise.
2. **Active Replay / Impersonation Attacker:** Records announcements, wire presence IDs, recognition tags, or transition proofs from victim `A` and replays them under `A`'s ID, a chosen attacker ID, or inside a separate Noise session with victim `B`.
3. **Malicious Mesh Relay / Stranger Peer:** Participates legitimately in Noise `XX` handshakes with `A` (thereby learning `A`'s static public key and `A`'s proof in that session) and attempts to transplant `A`'s proof to impersonate `A` when talking to third party `B`.
4. **Device Theft / Backup Extraction (Bounded Mitigation):** Obtains a backup or later compromises long-term `noiseStaticPrivateKey`; isolating `Ki` prevents computing past `ID(i, e)` from Noise keys alone (though a full live device compromise of Keychain exposes current `Ki` until wiped/ratcheted).

### Explicit Non-Goals
- Does **not** conceal BLE radio presence from an observer physically within RF range.
- Does **not** prevent an active peer with whom you complete a Noise `XX` handshake from learning your static public key during that session (mutual authentication requires revealing static keys inside Noise `XX`).
- Does **not** alone defeat timing correlation, packet-size fingerprinting, or TTL causality attacks (handled incrementally in Phase 5 via `DConnPrivacy`).

---

## 3. Cryptographic Design & Mathematical Specification

### 3.1 Parameters & Domain Separation Constants

| Constant | Value / Size | Purpose |
|---|---|---|
| `deviceSecretByteCount` ($|K_i|$) | `32` bytes (256-bit CSPRNG) | Independent root secret $K_i$ stored in Apple Keychain |
| `applicationPseudonymByteCount` | `16` bytes (128-bit) | Output length of $ID(i, e)$ (`Trunc16`) |
| `networkPresenceIDByteCount` | `8` bytes (64-bit) | On-air BLE packet header `senderID`/`recipientID` width (`wireID`) |
| `C_app` (`applicationIdentityContext`) | `"dconn-app-identity-v1"` (21 bytes) | Domain separation for `ID(i, e)` |
| `C_net` (`wirePresenceContext`) | `"dconn-wire-presence-v1"` (22 bytes) | Domain separation for `wireID(i, e)` |
| `C_rec` (`recognitionKeyInfo`) | `"dconn-pairwise-recognition-v1"` | HKDF info string for pairwise recognition key $K_{AB}$ |
| `C_bind` (`identityTransitionContext`) | `"dconn-identity-transition-v1"` (28 bytes) | Domain separation for Ed25519 transition proof |
| `C_chal` (`challengeContext`) | `"dconn-challenge-v1"` | Domain separation for interactive challenge binding |
| `tagSlotCount` | `8` slots (`64` bytes fixed) | Fixed-size recognition block hiding peer count |

### 3.2 Epoch Quantization (`EpochManager`)

Devices synchronize epochs over UTC Unix time without server coordination:

$$e(t) = \left\lfloor \frac{\max(0, t_{\text{unix}} - t_{\text{origin}})}{\Delta} \right\rfloor \in [0, 2^{64}-1]$$

- Default $\Delta = 3600\text{ s}$ (`.balanced`), $t_{\text{origin}} = 0$. Configurable presets: `.highPrivacy` ($900\text{ s}$), `.balanced` ($3600\text{ s}$), `.lowChurn` ($14400\text{ s}$), or validated custom intervals ($[1\text{ s}, 86400\text{ s}]$, recommended $\ge 60\text{ s}$ on physical BLE).
- Encoded as exact 8-byte big-endian `E8 = uint64_be(e)`.
- **Boundary Skew Window:** Receivers accept $e' \in [\max(0, e - 1), e + 1]$ (`boundaryToleranceEpochs = 1`) to absorb clock skew across epoch boundaries.
- **Clock Rollback Protection:** `EpochManager` persists `lastIssuedEpoch` in minimal Keychain metadata (`PersistedIdentityMetadata`) and clamps `effectiveEpoch = max(wallClockEpoch, lastIssuedEpoch)` when `enforceMonotonicEpoch == true`, preventing backward clock jumps from re-exposing an already-retired pseudonym.

### 3.3 Five-Layer Identity Derivations (`IdentityDerivationService`)

1. **Long-Term Cryptographic Identity:**
   - X25519 static keypair $(sk_i^{\text{noise}}, pk_i^{\text{noise}})$, Ed25519 signing keypair $(sk_i^{\text{sign}}, pk_i^{\text{sign}})$, and $\text{fingerprint}_i = \text{SHA-256}(pk_i^{\text{noise}})$.
   - Validated against all-zero and RFC 7748 Curve25519 low-order points in constant time.
2. **Temporary Application Pseudonym ($ID(i, e)$):**
   $$ID(i, e) = \text{Trunc}_{16}\big(\text{HMAC-SHA256}(K_i,\; C_{\text{app}} \parallel E_8)\big)$$
   - Matches DConn's simulation equation directly.
   - Uses an **independent 32-byte Keychain secret $K_i$** rather than `noiseStaticPrivateKey` (resolving BitChat's Open Question O9 retroactive linkability upon Noise key backup/extraction).
3. **Current Network Presence Identity ($\text{wireID}(i, e)$):**
   $$\text{wireID}(i, e) = \text{Trunc}_8\big(\text{SHA-256}(C_{\text{net}} \parallel ID(i, e))\big)$$
   - One-way projection into the 8-byte BLE packet header space.
   - Passive observers see only `wireID(i, e)` and cannot recover $ID(i, e)$ or link across epochs.
   - Authenticated session peers receiving $ID(i, e)$ inside an encrypted transition proof can verify $\text{wireID}(i, e)$ consistency without knowing $K_i$.

### 3.4 Pairwise Pre-Handshake Recognition (`PeerAuthenticationManager`)

Mutual trusted peers $A$ and $B$ who already exchanged static public keys in a prior authenticated Noise session compute:

$$S_{AB} = \text{X25519}(sk_A^{\text{noise}}, pk_B^{\text{noise}}) = \text{X25519}(sk_B^{\text{noise}}, pk_A^{\text{noise}})$$
$$K_{AB} = \text{HKDF-SHA256}(\text{ikm}: S_{AB},\; \text{salt}: \emptyset,\; \text{info}: \text{"dconn-pairwise-recognition-v1"},\; \text{len}: 32)$$
$$\text{tag}_{A \to B}(e) = \text{Trunc}_8\big(\text{HMAC-SHA256}(K_{AB},\; E_8 \parallel pk_A^{\text{noise}} \parallel pk_B^{\text{noise}} \parallel \text{wireID}_A(e))\big)$$

Security properties enforced by construction:
- **Directional key ordering ($pk_A \parallel pk_B$):** $\text{tag}_{A \to B} \ne \text{tag}_{B \to A}$, preventing passive observers from correlating two peers broadcasting identical tags.
- **Wire-ID binding:** Including $\text{wireID}_A(e)$ inside the MAC prevents lifting a tag and attaching it to a forged `senderID`.
- **Constant-width shuffled `tagBlock` (64 bytes):** Shuffles real tags and pads remaining slots with CSPRNG bytes so mutual-peer count never leaks.
- **Epoch-seeded fair rotation (`> 8` mutual peers):** When $N > 8$ mutual peers exist, `PeerAuthenticationManager` orders the mutual roster per epoch using `SHA-256(E8 || fingerprint)` (eliminating static restart fingerprint-prefix bias and cross-epoch ordering correlation) and slides an `8`-slot modular window by `maxSlots` per `cycleIndex`. Every peer is covered within $\lceil N / 8 \rceil$ announcements, and over each period $N / \gcd(N, 8)$ every peer appears with exact uniform frequency without starvation.
- **Self-registration rejection & memory hygiene:** `registerTrustedPeer` rejects registering the local public key (`PeerAuthenticationError.cannotRegisterSelf`), and `removePeer`/`purgeAll` zero `pairwiseRecognitionKey` buffers.
- **Unilateral suppression:** Never emits tags for one-way peers.
- **Hint-only trust ceiling:** A tag match updates `lastHintedWirePresenceID` only and promotes a discovered peer strictly to `.recognizedHint`, never modifying `lastAuthenticatedWirePresenceID` or elevating to `.sessionAuthenticated` (blocking presence-replay impersonation).

### 3.5 Cross-Epoch Authenticated Identity Transition (`IdentityTransitionManager`)

To rotate identities without tearing down active Noise sessions or breaking peer authentication, `DynamicIdentityManager` signs a fixed-width **124-byte preimage** with $sk_A^{\text{sign}}$:

$$M_{\text{proof}} = C_{\text{bind}}(28) \parallel E_8(8) \parallel \text{wireID}(8) \parallel ID(i,e)(16) \parallel pk_A^{\text{noise}}(32) \parallel \text{bindingContext}_{32}(32)$$

$$\sigma = \text{Ed25519-Sign}(sk_A^{\text{sign}},\; M_{\text{proof}})$$

The resulting `IdentityTransitionProof` (`193` bytes encoded) is transmitted **strictly inside an encrypted Noise session** (never in plaintext announcements).

```mermaid
sequenceDiagram
    participant A as Device A (Epoch e -> e+1)
    participant B as Device B (Peer Verifier)

    Note over A,B: Active Noise XX Session Established (handshake hash h, remoteStaticKey = pk_A)
    A->>A: EpochManager ticks e -> e+1
    A->>A: Derive ID(A, e+1), wireID(A, e+1)
    A->>A: Place wireID(A, e) in bounded grace window (<= 60s)
    A->>A: Sign IdentityTransitionProof bound to (E8(e+1), wireID(A,e+1), ID(A,e+1), pk_A, h)
    A->>B: [Noise Encrypted] IdentityTransitionProof
    B->>B: Verify pk_A == session.remoteStaticKey
    B->>B: Verify bindingContext == session.handshakeHash h
    B->>B: Verify wireID == Trunc8(SHA256(C_net || ID))
    B->>B: Verify Epoch in [e_B - 1, e_B + 1] AND > lastVerifiedEpoch
    B->>B: Verify Ed25519 signature against pinned signing key & check replay digest set
    B->>B: Atomically rebind wireID(A, e) -> wireID(A, e+1) keeping active Noise session alive!
```

#### Ten-Step Verification Invariants in `verifyAndApplyTransitionProof`:
1. Exact field byte widths (`32`, `32`, `32`, `64`).
2. `proof.noiseStaticPublicKey == expectedSessionNoisePublicKey` (constant-time; blocks third-party proof transplantation).
3. `proof.bindingContext == expectedBindingContext` (constant-time; blocks cross-session proof replay).
4. `deriveNetworkPresenceID(proof.applicationPseudonym) == proof.wirePresenceID` (structural check).
5. RFC 7748 Curve25519 & Ed25519 key validation.
6. Ed25519 signature verification over canonical 124-byte `M_proof`.
7. Epoch $e$ lies inside receiver's `±1` boundary tolerance window.
8. Ed25519 `signingPublicKey` matches existing pinned key for `fingerprint` (blocks TOFU downgrade).
9. Exact `proofDigest` not in per-peer seen replay set.
10. Monotonic per-peer epoch progression (`epoch > lastVerifiedEpoch`, or rejects conflicting IDs within the same epoch).

---

## 4. Persistence, Restart Safety, and Panic Wipe

- **What persists (in `IdentitySecretStoring` / Apple Keychain `AfterFirstUnlockThisDeviceOnly`):**
  1. `dconn.identity.pseudonymRootSecret.v1` ($K_i$, 32 bytes)
  2. `dconn.identity.noiseStaticPrivateKey.v1` (32 bytes)
  3. `dconn.identity.signingPrivateKey.v1` (32 bytes)
  4. `dconn.identity.metadata.v1` (`lastIssuedEpoch`, `secretGeneration`, `EpochConfiguration`)
- **What NEVER persists on disk:** Historical `ID(i, e)` or `wireID(i, e)` tables, pairwise raw shared secrets $S_{AB}$, or plaintext private keys in `UserDefaults`.
- **Fail-Closed Locked Device Handling:** If Keychain reads return `.temporarilyUnavailable` or `.accessDenied`, `DynamicIdentityManager.init` throws `.secretStoreUnavailable` rather than minting ephemeral keys that would overwrite real user keys.
- **Grace-Window Cleanup:** Retiring `wireID(i, e)` is retained in RAM strictly up to `graceWindowSeconds` (default `60s`, clamped to $\le \Delta / 2$) and pruned automatically.
- **Panic Wipe:** `wipeAllIdentityMaterial()` zeroes $K_i$ and private key buffers in memory, deletes all Keychain entries, clears `EpochManager` state, and marks the manager wiped.

---

## 5. Cross-Verified Cryptographic Test Vectors

Independently computed in Python (`hmac` / `hashlib`) and asserted byte-for-byte in `Tests/DConnIdentityTests/IdentityDerivationTests.swift`:

- Inputs: `Ki = 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20`
  - `epoch = 0` (`E8 = 0000000000000000`):
    - `ID(A, 0) = 97f2744899ac647352bd44f14bfdef26`
    - `wire(A, 0) = a61dc2dcf366b869`
  - `epoch = 1` (`E8 = 0000000000000001`):
    - `ID(A, 1) = ea122fe2d25d32b34e832364ee8a5b85`
    - `wire(A, 1) = 257d823cf862380b`
  - `epoch = 100` (`E8 = 0000000000000064`):
    - `ID(A, 100) = d4f754516c1f52483e76fc54620dfdc1`
    - `wire(A, 100) = 936b4ca8fea137db`
  - `epoch = 101` (`E8 = 0000000000000065`):
    - `ID(A, 101) = 18afb324d296af000756ee245edefec0`
    - `wire(A, 101) = f44191f70ab031e2`
  - `epoch = 495555` (`E8 = 0000000000078fc3`):
    - `ID(A, 495555) = 5c4bf15299d395150e471bd9e34ce429`
    - `wire(A, 495555) = 672efd0a85c7f5b0`
  - `epoch = 4294967303` (`2^32 + 7`, `E8 = 0000000100000007`):
    - `ID(A, 4294967303) = 66d978d460cc1812c9591ded97978871`
    - `wire(A, 4294967303) = c1b201e9b1eb1c6f`
- Inputs (Device B): `Ki = a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf`
  - `epoch = 100` (`E8 = 0000000000000064`):
    - `ID(B, 100) = c33bcd8c455ae5d969ee07c8adc131ae`
    - `wire(B, 100) = 2dfdb8da3423add8`
- Transition Binding Vector (`verifierPub = 0x12 * 32`, `nonce = 0x34 * 16`, `noiseStaticPub = 0x0A * 32`, `epoch = 100`):
  - `challengeBindingContext = f94774386f5ca4a68e77b9c59654599064f2c2bd3cd0ba0a11c8748d15bbafba`
  - `SHA-256(preimage 124B) = ddfde5fafdbdeddc1d09c99ae6b0d8861b1ca9569d9da346651b09b11a3f7dea`
- Pairwise Recognition Inputs: `sharedSecret = 0x42 * 32`, `pubA = 0x0A * 32`, `pubB = 0x0B * 32`, `wireA = 0xA1 * 8`, `epoch = 100`:
  - `K_AB = 5835f9af5f3124f56735f85b50a05607f8a9f2f7aafbea569d7699ea6db4eaf1`
  - `tag_A->B(100) = 2acb0a12c53facc4`
  - `tag_B->A(100) = 3f02d74cf5ad586e`

---

## 6. Known Limitations & Test Coverage

### Limitations
1. **Within-Epoch Linkability:** All transmissions by a node during epoch $e$ share $\text{wireID}(i, e)$ (except across physical link boundaries where BLE RPA rotates independently). Shorter epochs reduce intra-epoch linkability at the expense of transition traffic.
2. **Presence Replay Within Window:** Because restricted announcements do not carry Ed25519 keys, an attacker can replay a verbatim restricted announcement within the same epoch; DConn mitigates impact by limiting tag matches to `.recognizedHint` only.
3. **Co-Presence & Traffic Side-Channels:** Radio RSSI, transmission timing, burst cadence, and packet lengths remain observable until Phase 5 metadata mitigations (`DConnPrivacy`) are integrated and evaluated in Phase 6.

### Unit Test Coverage (`Tests/DConnIdentityTests/` — 47 `@Test` Functions)
- `EpochManagerTests.swift` (11 tests): Boundary quantization, origin offsets, `E8` encoding/decoding, `±1` non-underflowing windows, tolerance bound & validating `Codable` decoder hardening, `UInt64.max` clamp, monotonic/non-monotonic rollback & forward-jump behavior, and concurrent observation safety.
- `IdentityDerivationTests.swift` (9 tests): Python reference vectors (`ep=0, 1, 100, 101, 495555, 2^32+7`, challenge context, 124B preimage SHA-256), determinism, cross-epoch/cross-device independence, negative input validation & hex parsing, all 15 RFC 7748 Curve25519 low-order checks, 25-pair randomized X25519 symmetry & 8-tag block checks, and constant-time comparison primitives.
- `DynamicIdentityManagerTests.swift` (10 tests): Provisioning, restart survival, cross-epoch relaunch, grace-window cleanup, multi-epoch jump grace exclusion, corrupted secrets/JSON handling, locked/denied Keychain fail-closed check, transient metadata write retry + rollback floor, accurate `didDetectClockRollback` event flag, atomic re-key rollback, partial wipe reporting + post-wipe lockout, and concurrent RAM/store `Ki` consistency.
- `IdentityTransitionManagerTests.swift` (10 tests): Cross-epoch active-session rebinding, grace alias expiry, rapid transition single-retiring-alias eviction, multi-epoch jump omission, same-epoch new-session reconnect, exact/stale replay rejection, forged/transplanted/wrong-context/swapped-key/weak-key/mismatch rejections, pre-pinned signing key protection & peer removal, `wireID` collision protection, 193-byte binary codec + version check, and concurrent multi-peer verification.
- `PeerAuthenticationManagerTests.swift` (7 tests): End-to-end mutual recognition across epochs, `.recognizedHint` trust ceiling & separation from `lastAuthenticatedWirePresenceID`, self-registration & invalid key rejection, unilateral tag suppression, epoch-seeded fair permutation across `N = 10, 12, 17, 20` mutual peers, malformed tag/stale epoch/peer removal checks, and concurrent matching/promotion.
