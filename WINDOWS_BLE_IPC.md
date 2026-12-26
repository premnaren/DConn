# Windows BLE Bridge IPC & Lifecycle Specification (`windows-ble-host`)

## 1. JVM-to-WinRT Interop Evaluation & Decision

- **Direct JVM-to-WinRT interop** (manually mapping WinRT COM vtables, `IInspectable`, `IAsyncOperation`, and `TypedEventHandler` callbacks over JNA/JNI) was evaluated and rejected for maintainability and stability: COM apartment lifecycle bugs inside a Compose Desktop JVM process are difficult to audit and crash the whole UI VM on driver faults.
- **Selected Architecture:** Isolated **C# / .NET 8 WinRT BLE Host** ([`kmp/windows-ble-host/`](kmp/windows-ble-host/)) targeting `net8.0-windows10.0.19041.0` with `<UseAppHost>false</UseAppHost>` (launched cleanly via Microsoft-signed `dotnet windows-ble-host.dll`, avoiding unsigned AppHost Smart App Control blocks).
- **Strict Boundary Rule:** Zero DConn cryptography, dynamic identity derivation, packet parsing, relay policy, or Noise session state live in C#. All DConn protocol logic remains in Kotlin (`kmp/shared`).

---

## 2. Versioned NDJSON Stdin/Stdout IPC Protocol (`v = 1`)

All messages are UTF-8 JSON objects terminated by `\n` over standard input (Kotlin -> C#) and standard output (C# -> Kotlin).

### Commands (`Kotlin -> windows-ble-host`)

| `op` | Fields | Behavior |
|---|---|---|
| `probe` | `v: 1` | Queries `BluetoothAdapter.GetDefaultAsync()` and `Radio` state; emits `capabilities` event. |
| `start` | `v: 1, serviceUuid, characteristicUuid` | Monitors `Radio.StateChanged`, starts GATT server (`Read/Write/WriteWithoutResponse/Notify`) + discoverable/connectable advertising, and starts `BluetoothLEAdvertisementWatcher` filtered on `serviceUuid` (`D8C0AA01-7B2E-4F19-9A3C-5E7D2B8F1001`). |
| `connect` | `v: 1, peerHandle` | Opens `BluetoothLEDevice` by 12-hex MAC, subscribes to characteristic `Notify` (`CCCD`), tracks `GattSession.MaxPduSize`. |
| `disconnect` | `v: 1, peerHandle` | Disposes client `BluetoothLEDevice` & `GattSession` and emits `peer_disconnected`. |
| `send` | `v: 1, peerHandle?, frameBase64` | Writes `frameBase64` bytes in MTU-bounded chunks via GATT client `WriteValueWithResultAsync` or GATT server `NotifyValueAsync`. |
| `stop` | `v: 1` | Stops advertising, scanning, closes links, and exits with code `0`. |

### Events (`windows-ble-host -> Kotlin`)

| `event` | Fields | Meaning |
|---|---|---|
| `capabilities` | `v: 1, hasAdapter, hasLe, hasCentral, hasPeripheral, hasExtendedAdv, maxAdvLen, radioName, radioState` | Hardware/driver capability probe report. |
| `radio_state` | `v: 1, state` (`POWERED_ON`, `POWERED_OFF`, `UNSUPPORTED`, `UNAUTHORIZED`, `UNKNOWN`) | Live radio availability update. |
| `peer_discovered` | `v: 1, peerHandle, rssi` | Filtered DConn GATT advertisement sighting passed to Kotlin `BLEConnectionScheduler`. |
| `peer_connected` | `v: 1, peerHandle` | Client GATT link ready or peripheral central subscribed. |
| `peer_disconnected` | `v: 1, peerHandle` | Link closed or central unsubscribed. |
| `chunk_received` | `v: 1, peerHandle, chunkBase64` | Raw GATT chunk passed to Kotlin `BLEInboundWriteBuffer`. |
| `error` | `v: 1, code, message` | Structured failure without terminating IPC loop unless fatal. |

---

## 3. Lifecycle & Failure Handling

1. **One-Shot Capability Probe:** `WindowsBleCapabilityProbe` runs `dotnet <dll> --probe` with a bounded 5-second timeout before starting BLE, handling missing `dotnet`, missing bridge build, missing Bluetooth hardware, or non-Windows hosts gracefully without throwing.
2. **Process Crash / EOF Recovery:** If `windows-ble-host` stdout reaches EOF unexpectedly while `WindowsBleTransport` is active, Kotlin resets radio state to `UNKNOWN` / `UNSUPPORTED`, clears `BLEConnectionScheduler` & `BLEInboundWriteBuffer`, and cancels cleanly.
3. **Graceful Teardown:** `WindowsBleTransport.stop()` sends `{"v":1,"op":"stop"}`, awaits exit up to 2 seconds, and calls `destroyForcibly()` if hung.
4. **Windows 11 Smart App Control:** Locally compiled unsigned `.dll`/`.exe` assemblies can be blocked by Windows Application Control (`0x800711C7`) when Smart App Control is enforced. `WindowsBleCapabilityProbe` detects non-zero exits and `0x800711C7` cleanly and fails closed (`bridgeAvailable = false`, `BleRadioState.UNSUPPORTED`). Release Windows distributions must Authenticode-sign `windows-ble-host.dll` and the desktop executable.
