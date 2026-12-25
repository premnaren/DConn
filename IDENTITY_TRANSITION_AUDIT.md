# Identity Transition & Session-Binding Protocol Audit

**Scope:** `DConn/Identity/IdentityTransitionManager.swift`, `DynamicIdentityManager.swift`, and integration path with `bitchat-reference` `NoiseProtocol.swift` / `NoiseSession.swift` / `NoiseSessionManager.swift`  
**Audit Date:** December 25, 2026

---

## 1. Binary Codec & Canonical Preimage Verification

### 1.1 Canonical Signing Preimage (`124` bytes fixed-width)
Built by `IdentityDerivationService.canonicalTransitionBindingMessage(...)`:

| Offset | Length | Field | Security Role |
|---|---|---|---|
| `0..28` | `28 B` | `C_bind = "dconn-identity-transition-v1"` | Domain separation preventing cross-protocol Ed25519 signature confusion |
| `28..36` | `8 B` | `E8 = uint64_be(epoch)` | Binds proof to exact rotation epoch `e` |
| `36..44` | `8 B` | `wirePresenceID` | Binds proof to active BLE packet routing ID `wireID(i, e)` |
| `44..60` | `16 B` | `applicationPseudonym` | Binds proof to 16-byte research pseudonym `ID(i, e)` |
| `60..92` | `32 B` | `noiseStaticPublicKey` | Prevents proof transplantation onto another Noise keypair |
| `92..124` | `32 B` | `bindingContext` | Binds proof to this exact authenticated Noise `XX` handshake transcript `h` (or challenge digest) |

Because every field is fixed-width, no length-prefix ambiguity or field-boundary shifting is possible.

### 1.2 Wire Encoding (`193` bytes fixed-width)
Encoded by `IdentityTransitionProof.encode()` / `decode(from:)`:

`[version = 0x01 (1B)] || [E8 (8B)] || [wireID (8B)] || [ID(i,e) (16B)] || [noiseStaticPub (32B)] || [signingPub (32B)] || [bindingContext (32B)] || [Ed25519 signature (64B)] = 193 bytes`

- Fits comfortably inside a single `NoiseSession` encrypted frame (`noiseEncrypted`) without fragmentation (even after adding `NoisePayloadType` `1B` + ChaChaPoly `4B nonce + 16B tag` = `214 B`, which fits inside `MessagePadding`'s smallest `256 B` bucket!).
- `decode(from:)` enforces exact `193`-byte length and `wireVersion == 0x01` before `verifyAndApplyTransitionProof` executes full cryptographic validation.

---

## 2. Explicit Protocol Flow (Phase 4 Integration Blueprint)

```mermaid
sequenceDiagram
    autonumber
    participant A as Peer A (Initiator)
    participant B as Peer B (Responder)

    Note over A,B: Phase A — Discovery (Restricted Announcement)
    A->>B: Restricted Announce (wireID_A(e), E8, 64B shuffled tagBlock, capabilities)
    Note right of B: Tag match -> .recognizedHint ONLY (no DM routing / no identity trust yet)

    Note over A,B: Phase B — Noise XX Handshake (Static keys encrypted inside XX)
    A->>B: [noiseHandshake] -> e
    B->>A: [noiseHandshake] <- e, ee, s_B, es
    A->>B: [noiseHandshake] -> s_A, se
    Note over A,B: Both sides complete Noise XX -> identical 32B handshakeHash (h) + remoteStaticKey

    Note over A,B: Phase C — Session-Bound Identity Transition Proof (Inside NoiseSession)
    A->>A: proof_A = signTransitionProof(bindingContext: h)
    A->>B: [noiseEncrypted 0x26] proof_A (193B, padded to 256B bucket)
    B->>B: verifyAndApplyTransitionProof(proof_A, expectedStaticKey: s_A, expectedBindingContext: h)
    B->>B: Pin signingPub_A (TOFU) & bind wireID_A(e) -> fingerprint_A
    B->>B: proof_B = signTransitionProof(bindingContext: h)
    B->>A: [noiseEncrypted 0x26] proof_B (193B)
    A->>A: verifyAndApplyTransitionProof(proof_B, expectedStaticKey: s_B, expectedBindingContext: h)

    Note over A,B: Phase D — Epoch Transition e -> e+1 Without Disconnecting NoiseSession
    A->>A: Epoch ticks e -> e+1; derive ID_A(e+1), wireID_A(e+1); wireID_A(e) enters 60s grace window
    A->>B: [noiseEncrypted 0x26] proof_A(e+1, wireID_A(e+1), ID_A(e+1), bindingContext: h)
    B->>B: Verify e+1 in [e_B-1, e_B+1] & e+1 > lastVerifiedEpoch (e)
    B->>B: Rebind wireID_A(e) -> wireID_A(e+1); keep active NoiseSession ciphers intact!
```

---

## 3. Critical Integration Audit: Upstream Noise Session Binding

**Important Finding (D-03):** Inspecting `bitchat-reference` revealed:
1. `NoiseProtocol.swift:756` (`NoiseHandshakeState.getTransportCiphers`) computes and returns `finalHandshakeHash` (`32` bytes, the Noise `XX` transcript hash `h` authenticated over both parties' ephemeral and static keys).
2. **HOWEVER**, `NoiseSession.swift:127` currently writes:
   ```swift
   let (send, receive, _) = try handshake.getTransportCiphers(useExtractedNonce: true)
   ```
   discarding `handshakeHash`, and `NoiseSessionManager.swift:1106-1122` enforces `authenticatedRemoteKey` (`PeerID(publicKey: rawKey) == claimedPeerID`).

**Mandatory Phase 4 Prerequisite:** When bringing `NoiseSession` and `NoiseSessionManager` into `DConnSecurity`:
- Retain `private(set) var handshakeHash: Data?` inside `NoiseSession` upon `completeHandshake`.
- Replace `authenticatedRemoteKey` static-hash check with a two-step binding state:
  1. Noise `XX` establishes `session` + `(remoteStaticPublicKey, handshakeHash)` in a **pending-identity-binding** state (no DMs/receipts admitted yet).
  2. Receiving and verifying `IdentityTransitionProof` via `IdentityTransitionManager.verifyAndApplyTransitionProof(..., expectedSessionNoisePublicKey: remoteStaticKey, expectedBindingContext: handshakeHash)` promotes the session and binds `claimedWirePresenceID` → `IdentityFingerprint`.

Because `handshakeHash` (`h`) is derived after all `e`, `ee`, `s`, `es`, `se` operations inside Noise `XX`, **no unauthenticated intermediary can substitute `h`**, both peers derive the exact identical 32-byte `h`, and a proof captured from session $S_1$ ($h_1$) fails verification on session $S_2$ ($h_2 \ne h_1$).

---

## 4. Stage D Defect Findings & Remediations (`IdentityTransitionManager.swift`)

| ID | Severity | Finding | Remediation Applied |
|---|---|---|---|
| **D-01** | **HIGH** | Rapid transitions (`e=1 -> e=2 -> e=3`) within `graceWindowSeconds` left `wireID(e=1)` alive in `retiringAliasesByPresenceID` alongside `wireID(e=2)`, violating the single-retiring-identity invariant; multi-epoch offline jumps also created unnecessary grace aliases. | Evicts `existing.previousWirePresenceID` from `retiringAliasesByPresenceID` whenever rotating, and restricts retiring grace aliases strictly to adjacent (`epoch == lastVerifiedEpoch + 1`) transitions. |
| **D-02** | **MEDIUM** | `pinSigningKey` silently overwrote an existing differing Ed25519 signing key pin for the same `IdentityFingerprint`; no single-peer removal API existed. | `pinSigningKey` now throws `IdentityTransitionError.signingKeyMismatch` if a differing pin already exists; added `removePeer(forFingerprint:)` for controlled peer revocation/reset. |
| **D-03** | **MEDIUM** | `activeFingerprintByPresenceID[proof.wirePresenceID] = fingerprint` could overwrite another authenticated peer's slot on an 8-byte collision. | Added collision guard rejecting `.presenceIDCollision` if a different peer currently owns that active `wirePresenceID`. |
| **D-04** | **INFO** | TOFU & lifecycle edge cases: (a) Reinstall / lost local state generates a new Curve25519 key (new `IdentityFingerprint`), avoiding silent hijack of the old fingerprint; (b) Same-epoch reconnect on a new Noise session (`h2 != h1`) succeeds because `h2` produces a fresh valid signature matching the same `activeWirePresenceID`; (c) Exact replay fails `.replayedProof`, cross-session fails `.bindingContextMismatch`, third-party transplant fails `.staticKeyMismatch`, stale epoch fails `.replayedOrStaleEpoch`, and key swap fails `.signingKeyMismatch`. | Verified via expanded negative, reconnect, and collision test cases in `IdentityTransitionManagerTests.swift`. |
