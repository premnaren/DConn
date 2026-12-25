# DConn Security Policy & Cryptographic Assumptions

**Status:** Phase 0 Baseline + Isolated Dynamic Identity Security Review  

---

## 1. Cryptographic Assumptions & Primitives

DConn prohibits custom cryptographic algorithms and uses Apple `CryptoKit` (and `apple/swift-crypto` on Windows/Linux) paired with BitChat's audited Noise protocol implementation:

| Function | Algorithm / Construction | Module |
|---|---|---|
| Key Agreement & Interactive E2E Sessions | `Noise_XX_25519_ChaChaPoly_SHA256` (X25519 + ChaCha20-Poly1305 + SHA-256 + retained `handshakeHash`) | `DConnSecurity/DConnNoiseEngine.swift` |
| Offline Sealed Envelopes | `Noise_X_25519_ChaChaPoly_SHA256` with domain-separated prologues | `DConnSecurity/DConnNoiseEngine.swift` |
| Dynamic Application Pseudonyms | `HMAC-SHA256(Ki, "dconn-app-identity-v1" \|\| E8)[0..<16]` | `DConnIdentity/IdentityDerivationService.swift` |
| Wire Presence Projection | `SHA-256("dconn-wire-presence-v1" \|\| ID(i, e))[0..<8]` | `DConnIdentity/IdentityDerivationService.swift` |
| Pairwise Recognition Key | `HKDF-SHA256(X25519(privA, pubB), info: "dconn-pairwise-recognition-v1")` | `DConnIdentity/IdentityDerivationService.swift` |
| Directional Recognition Tags | `HMAC-SHA256(K_AB, E8 \|\| pubA \|\| pubB \|\| wireID_A)[0..<8]` | `DConnIdentity/IdentityDerivationService.swift` |
| Transition Proof & Out-of-Band / Broadcast Signatures | Ed25519 over fixed-width domain-separated canonical bytes (`dconn-identity-transition-v1` and `dconn-verify-resp-v1`) | `DConnIdentity/DynamicIdentityManager.swift` |

---

## 2. Key Management & Storage Security

- **Apple Keychain Only (`KeychainIdentitySecretStore`):** Device secret $K_i$, X25519 static private key, Ed25519 signing private key, and minimal lifecycle metadata persist strictly under `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` with `kSecAttrSynchronizable = false` (never backed up to iCloud Keychain or transferred across devices).
- **No Secrets in Application Preferences:** `UserDefaults` may store non-sensitive UI/interval preferences only; storing $K_i$ or private keys in `UserDefaults` is prohibited.
- **Fail-Closed Locked Device Posture:** When Keychain returns `.temporarilyUnavailable` (locked before first unlock) or `.accessDenied`, `DynamicIdentityManager` refuses to overwrite existing secrets with throwaway keys (`DynamicIdentityError.secretStoreUnavailable`).
- **Panic Wipe:** `DynamicIdentityManager.wipeAllIdentityMaterial()`, `IdentityTransitionManager.purgeAll()`, and `PeerAuthenticationManager.purgeAll()` scrub in-memory key buffers (`Data.resetBytes`) and delete Keychain entries.

---

## 3. Untrusted Input & Replay Defenses

1. **Curve25519 Low-Order Point Rejection:** `IdentityDerivationService.validateX25519PublicKey` rejects all-zero keys and all 15 RFC 7748 low-order / non-canonical Curve25519 points in constant time (`constantTimeEquals`), plus rejects all-zero DH outputs.
2. **Constant-Time Tag Verification:** `IdentityDerivationService.blockMatches` scans every slot of the 64-byte block and every candidate epoch (`±1`) without early exit to eliminate timing side-channels.
3. **Transition Proof Replay & Transplant Prevention:**
   - Bound to 32-byte `bindingContext` (Noise `XX` handshake hash `h` or challenge digest), stopping cross-session replay.
   - Bound to `noiseStaticPublicKey == expectedSessionNoisePublicKey`, stopping third-party proof transplantation.
   - Enforces per-peer monotonic `epoch` floor (`replayedOrStaleEpoch`), exact `proofDigest` replay rejection (`replayedProof`), same-epoch conflict rejection (`conflictingSameEpochIdentity`), and pinned Ed25519 key continuity (`signingKeyMismatch`).
4. **Packet Ingress & Fragment Anti-Smuggling Hardening:** Enforces per-type payload caps (`DConnPacketPayloadLimits`), strict TLV bounds (`DConnWireCoding`, `DConnNoisePayloadCodec`), `±120s` timestamp skew bounds (`DConnPacketCodec`), domain-locked challenge signing (`dconn-verify-resp-v1`), sparse fragment type/RSR verification (`DConnFragmentAssembler`), and deferred BLE rate limiters (`NoiseRateLimiter`, `BLESubscriptionAnnounceLimiter` in Phase 1+).
