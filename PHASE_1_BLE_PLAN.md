# Stage H1 — Phase 1 Real BLE Integration Blueprint

**Status:** Stage H1 Source Reuse Mapping Complete (Implementation gated until macOS runs Phase 0 Closure Gate: `swift build && swift test --filter DConnIdentityTests`)  
**Upstream Reference:** `https://github.com/permissionlesstech/bitchat` (`bitchat-reference` branch, commit `18cfe41e06418dd5aec1818c29a17c765a8dd5de`, License: The Unlicense)  
**Target Module:** `DConnNetworking` ([`DConn/Networking/`](file:///c:/Users/premn/DConn/DConn/Networking/NetworkingLayer.swift))

---

## 1. Objective & Phase 1 Guardrails

Phase 1 delivers minimal direct two-device BLE communication between **two physical iPhones** without internet connectivity:
1. Device A advertises DConn's isolated BLE GATT service (`DConnBLEConstants.serviceUUIDString`).
2. Device B discovers Device A, establishes a BLE GATT connection, and subscribes to DConn's characteristic (`DConnBLEConstants.characteristicUUIDString`).
3. Device A and Device B exchange a valid minimal DConn packet and validate framing/versioning.
4. Disconnection and reconnection recover cleanly.

### Non-Negotiable Phase 1 Constraints
- **Do not import** BitChat Nostr (`BitNostrCore`, `BitSecp256k1`, `bitchat/Nostr/`), Tor (`localPackages/Arti`), Push (`push-gateway/`), Cashu, Blossom, Geohash/Globe, `BLEMeshEngine+Courier`, or `GossipSyncManager` in Phase 1.
- **Do not wire** `DynamicIdentityManager` / `IdentityTransitionManager` into BLE headers until Phase 0 passes macOS validation (`PHASE 0 — AWAITING MACOS VALIDATION`).
- **Do not emit** permanent Ed25519 keys, Curve25519 static keys, nicknames, neighbor lists, or permanent `IdentityFingerprint` hashes in Phase 1 test packets or advertisements; Phase 1 test packets must use disposable per-session random 8-byte identifiers or a minimal unsigned `DConnProtocolVersion.dconnPrivacyV3` / Phase 1 ping payload.
- **Preserve** `THIRD_PARTY_NOTICES.md` Unlicense notice and document upstream origin in each adapted file header.
- **Never modify** branch `bitchat-reference`.

---

## 2. Exact Upstream Reuse & Adaptation Map (`bitchat-reference` Commit `18cfe41e`)

Direct inspection of `bitchat-reference` verified the minimal CoreBluetooth link-layer dependency slice (excluding `BLEMeshEngine`, `NoiseSessionManager`, and `NostrIdentityBridge`):

| Upstream File (`bitchat-reference`) | License | DConn Destination & Action | Required Modifications |
|---|---|---|---|
| `localPackages/BitLogger/Sources/{OSLog+Categories.swift, SecureLogger.swift, String+Sanitization.swift}` | Unlicense | Adapt minimal logger or wrap in `DConnNetworking/Internal/DConnLogger.swift` | Change OSLog subsystem from `chat.bitchat` to `org.dconn.mesh`; remove Nostr/Wallet log categories; preserve public-domain notice. |
| `bitchat/Utils/BoundedCache.swift` | Unlicense | Import into `DConn/Networking/LinkLayer/BoundedCache.swift` | Keep verbatim or `internal`; used by `BLELogRateLimiter`. |
| `bitchat/Services/TransportConfig.swift` | Unlicense | Import **BLE link subset only** into `DConn/Networking/LinkLayer/DConnTransportConfig.swift` | Retain central link budgets (`bleMaxCentralLinks`, `bleReservedFringeLinks`), RSSI thresholds, duty-cycle timings, buffer caps, connect timeouts; omit Nostr/Media/Voice/Cashu knobs. |
| `bitchat/Services/BLE/BLELogRateLimiter.swift` | Unlicense | `DConn/Networking/LinkLayer/BLELogRateLimiter.swift` | Keep `Mutex<BoundedCache>` rate limiter cleanly. |
| `bitchat/Services/BLE/BLELinkStateStore.swift` | Unlicense | `DConn/Networking/LinkLayer/BLELinkStateStore.swift` | Verify `bleFringeLinkRSSICeiling` / `bleFringeLinkRSSIFloor` constants map cleanly to `DConnTransportConfig`. |
| `bitchat/Services/BLE/BLEInboundWriteBuffer.swift`, `BLEOutboundWriteBuffer.swift`, `BLEOutboundNotificationBuffer.swift` | Unlicense | `DConn/Networking/LinkLayer/` | Retain MTU write assembly/backpressure buffers and `BLEOutboundWritePriority`; zero Nostr/Mesh assumptions. |
| `bitchat/Services/BLE/BLEIngressLinkRegistry.swift` | Unlicense | `DConn/Networking/LinkLayer/` | Extract `BLEIngressLinkID` cleanly (replace `BitchatPacket` helper methods or accept DConn Phase 1 frame type). |
| `bitchat/Services/BLE/BLEReceivePipeline.swift` (lines `108–150` only: `BLERecentTrafficMonitor`, `BLERecentTrafficTracker`) | Unlicense | `DConn/Networking/LinkLayer/BLERecentTrafficMonitor.swift` | Extract only the recent-traffic monitor used by `BLELinkLayer` and `BLERadioController`; defer relay/dedup pipeline until Phase 2. |
| `bitchat/Services/BLE/BLEConnectionScheduler.swift` | Unlicense | `DConn/Networking/LinkLayer/BLEConnectionScheduler.swift` | Point `TransportConfig` references at `DConnTransportConfig`. |
| `bitchat/Services/BLE/BLERadioController.swift` (incl. `BLERecentPeripheralCache` & `BLEFragmentScanPauseTracker`) | Unlicense | `DConn/Networking/LinkLayer/BLERadioController.swift` | Replace `BLEService.serviceUUID` with `DConnBLEConstants.serviceCBUUID`; rename `verifiedBitChatPeripheralIDs` / `nonBitChatPeripheralIDs` to `verifiedDConnPeripheralIDs` / `nonDConnPeripheralIDs`. |
| `bitchat/Services/BLE/BLELinkLayer.swift`, `BLELinkLayer+CentralRole.swift`, `BLELinkLayer+PeripheralRole.swift` | Unlicense | `DConn/Networking/LinkLayer/` | Replace `BLEService.serviceUUID`, `BLEService.characteristicUUID`, `BLEService.centralRestorationID`, `BLEService.peripheralRestorationID` with `DConnBLEConstants`; replace `BinaryProtocol.decode` / `BitchatPacket` with `DConnPhase1FrameCodec` until Phase 2/5 full framing. |
| `bitchat/Services/BLE/BLELinkEffect.swift`, `BLELinkEvent.swift` | Unlicense | `DConn/Networking/LinkLayer/` | Update `.frameDecoded(...)` payload type from `BitchatPacket` to `DConnLinkFrame` (decoupling `BitFoundation`). |
| `localPackages/BitFoundation/Sources/BitFoundation/{BinaryProtocol.swift, BitchatPacket.swift, MessagePadding.swift, PacketPayloadLimits.swift, MessageType.swift}` | Unlicense | Reference only in Phase 1; selective v3 adaptation in Phase 2/5 | Instead of coupling Phase 1 to `BitFoundation`'s `PeerID` / `BitchatPacket`, Phase 1 defines a clean minimal `DConnPhase1Packet` (`version = DConnProtocolVersion.sourceRoutedV2` or `.dconnPrivacyV3`, 8-byte disposable link nonce/ID, bounded payload <= `PacketPayloadLimits`, explicit bounds checks). |

---

## 3. Minimal Phase 1 Architecture (`DConnNetworking`)

```text
BLESessionHost / DConnBLETransport (Phase 1 facade; replaces BLEService + BLEMeshEngine for 1-hop)
 ├── owns serial messageQueue (decodes / validates DConnPhase1Packet, emits UI/test callbacks)
 └── drives BLELinkLayer (bleQueue-confined)
       ├── CBCentralManager + CBPeripheralManager (CoreBluetooth)
       ├── BLERadioController (advertising + duty-cycled scan + RSSI admission)
       ├── BLEConnectionScheduler (5+1 slot budget + cooldown/backoff)
       └── BLEInboundWriteBuffer / BLEOutboundWriteBuffer / BLEOutboundNotificationBuffer
```

### Dedicated DConn BLE Identifiers (Verified from `DConn/Networking/NetworkingLayer.swift`)
- Service UUID: `D8C0AA01-7B2E-4F19-9A3C-5E7D2B8F1001`
- Characteristic UUID: `D8C0AA02-7B2E-4F19-9A3C-5E7D2B8F1002`
- Central Restoration ID: `org.dconn.mesh.ble.central`
- Peripheral Restoration ID: `org.dconn.mesh.ble.peripheral`

*(Distinct from BitChat `F47B5E2D-4A9E-4C5A-9B3F-8E1D2C3A4B5A` / `...4B5C` and `A1B2C3D4-E5F6-4A5B-8C9D-0E1F2A3B4C5D`.)*

---

## 4. Phase 1 Physical iOS Deployment & Xcode Target Note

`Package.swift` defines the modular Swift 6 library graph and a macOS/SwiftPM `DConnApp` executable target. However, **deploying to two physical iPhones with `CoreBluetooth` permissions (`NSBluetoothAlwaysUsageDescription`)** on macOS requires an Xcode iOS Application target (just as `bitchat-reference` separates `bitchat.xcodeproj` from `Package.swift`) that:
1. Adds the local `DConn` Swift package as a dependency (`DConnIdentity`, `DConnSecurity`, `DConnPrivacy`, `DConnNetworking`, `DConnMessaging`, `DConnUI`).
2. Points its entry source at `DConn/App/DConnApp.swift` (`DConn/App/DConnBrand.swift`) and embeds `DConn/App/Supporting/Info.plist` + `DConn/App/Supporting/DConn.entitlements`.
3. Builds with Apple signing teams for two iOS 18+ physical iPhones (`Simulator` does not emulate two-phone BLE discovery/GATT exchange).

---

## 5. Verification Checklist Before Advancing Past Phase 1

1. **Precondition:** Phase 0 `swift build` and `swift test --filter DConnIdentityTests` pass cleanly on macOS.
2. **Unit Tests (New `Tests/DConnNetworkingTests/`):**
   - `DConnPhase1Packet` codec roundtrip, version validation, oversized/truncated rejection.
   - `BLEConnectionScheduler`, `BLEInboundWriteBuffer`, `BLEOutboundWriteBuffer`, `BLELinkStateStore` unit tests (adapted from `bitchatTests/Services/`).
3. **Physical Hardware Gate (2 iPhones, Airplane Mode / Wi-Fi & Cellular Off):**
   - Device A & B discover each other over `D8C0AA01-...`.
   - Connect, write/notify a valid packet, verify receipt without errors.
   - Disconnect (Bluetooth toggle / out-of-range), reconnect, and verify resumed packet exchange.
   - Inspect captured packet bytes to verify zero static Ed25519/X25519 keys or fingerprints are transmitted.
