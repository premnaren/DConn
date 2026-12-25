# DConn — Decentralized Privacy-Preserving BLE Mesh Messenger

DConn is an offline-first, decentralized Bluetooth Low Energy (BLE) mesh messaging application for iOS 18+ (Swift 6 / SwiftUI), inspired by Permissionless Tech's [BitChat](https://github.com/permissionlesstech/bitchat) and grounded in DConn's cybersecurity research on dynamic application identities and metadata privacy.

---

## Repository Structure

```text
DConn/
├── Package.swift                  # Swift 6 Package enforcing 6-layer target isolation
├── DConn/
│   ├── Identity/                  # DConnIdentity: DynamicIdentityManager, EpochManager,
│   │                              #   IdentityDerivationService, IdentityTransitionManager,
│   │                              #   PeerAuthenticationManager, IdentitySecretStore
│   ├── Security/                  # DConnSecurity: Cryptographic & Noise/Keychain boundaries
│   ├── Privacy/                   # DConnPrivacy: Restricted announcement & metadata policy boundaries
│   ├── Networking/                # DConnNetworking: BLE & mesh transport boundaries
│   ├── Messaging/                 # DConnMessaging: Mode A (Public Mesh) & Mode B (Private P2P) boundaries
│   ├── Apple/                     # DConnApple: KeychainIdentitySecretStore & Apple-only adapters
│   ├── UI/                        # DConnUI: SwiftUI presentation shell (`#Preview` ready)
│   └── App/                       # DConnApp: Entry point, Info.plist, DConn.entitlements
└── Tests/
    └── DConnIdentityTests/        # Isolated Swift Testing suite (47 tests) + test-only InMemoryIdentitySecretStore
```

The untouched upstream BitChat repository (pinned at commit `18cfe41e06418dd5aec1818c29a17c765a8dd5de`) is preserved separately on the `bitchat-reference` Git branch.

---

## Documentation Index

- [ARCHITECTURE.md](ARCHITECTURE.md) — Layered system design, queue/concurrency contract, and simulation boundary.
- [BITCHAT_REUSE_MAP.md](BITCHAT_REUSE_MAP.md) — File-by-file Reuse / Modify / Replace / Exclude matrix from BitChat.
- [DYNAMIC_IDENTITY_SPEC.md](DYNAMIC_IDENTITY_SPEC.md) — Cryptographic design, transition proofs, threat model, and reference vectors.
- [DCONN_PROTOCOL.md](DCONN_PROTOCOL.md) — Protocol versioning (`v1`/`v2`/`v3`), packet layout, and restricted announces.
- [PRIVACY_THREAT_MODEL.md](PRIVACY_THREAT_MODEL.md) — Passive observer attacks, B0–B3 controls, and residual leakage analysis.
- [SECURITY.md](SECURITY.md) — Cryptographic primitives, Keychain policy, and untrusted input defenses.
- [DECISIONS.md](DECISIONS.md) — Architecture Decision Records (ADR-001 through ADR-007).
- [CROSS_PLATFORM_COMPATIBILITY.md](CROSS_PLATFORM_COMPATIBILITY.md) — Target portability classification, `DConnCore`/`DConnApple` split, and crypto/storage boundary audit.
- [DEVELOPMENT_SETUP_WINDOWS.md](DEVELOPMENT_SETUP_WINDOWS.md) — Windows 11 Swift 6 toolchain setup, core build/test commands, and output preview options.
- [DEVELOPMENT_SETUP_MACOS.md](DEVELOPMENT_SETUP_MACOS.md) — macOS 15+ / Xcode 16+ build, SwiftUI Canvas preview, iOS SDK check, and iPhone deployment guide.
- [PHASE_1_BLE_PLAN.md](PHASE_1_BLE_PLAN.md) — Stage H1 source-verified BitChat link-layer reuse blueprint for Phase 1.
- [TESTING.md](TESTING.md) — Test matrix across Windows 11, macOS/Xcode, Python reference checks, and manual iPhone BLE tests.
- [IMPLEMENTATION_PROGRESS.md](IMPLEMENTATION_PROGRESS.md) — Current phase status and environment blockers.
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) — Preserved Unlicense and third-party notices.

---

## Building & Running Tests (macOS + Xcode 16+ / Swift 6)

```sh
# Build DConn targets
swift build

# Run isolated Dynamic Identity unit tests
swift test --filter DConnIdentityTests

# Optional: inspect or run the original BitChat baseline in an isolated worktree
git worktree add reference/bitchat bitchat-reference
(cd reference/bitchat && swift test --parallel --package-path localPackages/BitFoundation)
```
