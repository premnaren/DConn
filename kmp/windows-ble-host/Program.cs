using System.Globalization;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Text.Json;
using System.Text.Json.Serialization;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Devices.Bluetooth.GenericAttributeProfile;
using Windows.Devices.Radios;
using Windows.Storage.Streams;

namespace DConn.WindowsBleHost;

internal sealed class IpcCommand
{
    [JsonPropertyName("v")]
    public int Version { get; set; }

    [JsonPropertyName("op")]
    public string? Op { get; set; }

    [JsonPropertyName("serviceUuid")]
    public string? ServiceUuid { get; set; }

    [JsonPropertyName("characteristicUuid")]
    public string? CharacteristicUuid { get; set; }

    [JsonPropertyName("peerHandle")]
    public string? PeerHandle { get; set; }

    [JsonPropertyName("frameBase64")]
    public string? FrameBase64 { get; set; }
}

internal static class IpcOut
{
    private static readonly object StdoutLock = new();

    public static void Emit(object payload)
    {
        var line = JsonSerializer.Serialize(payload);
        lock (StdoutLock)
        {
            Console.Out.WriteLine(line);
            Console.Out.Flush();
        }
    }

    public static void EmitError(string code, string message) =>
        Emit(new { v = 1, @event = "error", code, message });
}

internal sealed class WinRtBleBridge : IAsyncDisposable
{
    private readonly object _stateLock = new();
    private Guid _serviceUuid;
    private Guid _characteristicUuid;
    private bool _started;

    private BluetoothAdapter? _adapter;
    private Radio? _radio;
    private BluetoothLEAdvertisementWatcher? _watcher;
    private GattServiceProvider? _serviceProvider;
    private GattLocalCharacteristic? _localCharacteristic;

    private readonly Dictionary<string, ClientLink> _clientLinks = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, GattSubscribedClient> _subscribedClients = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _peerMtu = new(StringComparer.OrdinalIgnoreCase);

    private sealed class ClientLink
    {
        public required BluetoothLEDevice Device { get; init; }
        public required GattDeviceService Service { get; init; }
        public required GattCharacteristic Characteristic { get; init; }
        public GattSession? Session { get; init; }
    }

    public async Task<object> ProbeCapabilitiesAsync()
    {
        try
        {
            var adapter = await BluetoothAdapter.GetDefaultAsync();
            if (adapter == null)
            {
                return new
                {
                    v = 1,
                    @event = "capabilities",
                    hasAdapter = false,
                    hasLe = false,
                    hasCentral = false,
                    hasPeripheral = false,
                    hasExtendedAdv = false,
                    maxAdvLen = 0,
                    radioName = "",
                    radioState = "UNSUPPORTED",
                };
            }

            Radio? radio = null;
            var radioDenied = false;
            try
            {
                radio = await adapter.GetRadioAsync();
            }
            catch (UnauthorizedAccessException)
            {
                radioDenied = true;
            }
            catch
            {
                // Other driver-specific GetRadioAsync errors fall back to UNKNOWN.
            }

            return new
            {
                v = 1,
                @event = "capabilities",
                hasAdapter = true,
                hasLe = adapter.IsLowEnergySupported,
                hasCentral = adapter.IsCentralRoleSupported,
                hasPeripheral = adapter.IsPeripheralRoleSupported,
                hasExtendedAdv = adapter.IsExtendedAdvertisingSupported,
                maxAdvLen = (int)adapter.MaxAdvertisementDataLength,
                radioName = radio?.Name ?? "Bluetooth",
                radioState = MapRadioState(adapter, radio, radioDenied),
            };
        }
        catch (Exception ex)
        {
            return new
            {
                v = 1,
                @event = "capabilities",
                hasAdapter = false,
                hasLe = false,
                hasCentral = false,
                hasPeripheral = false,
                hasExtendedAdv = false,
                maxAdvLen = 0,
                radioName = "",
                radioState = "UNKNOWN",
                error = ex.Message,
            };
        }
    }

    public async Task StartAsync(Guid serviceUuid, Guid characteristicUuid)
    {
        _serviceUuid = serviceUuid;
        _characteristicUuid = characteristicUuid;

        var adapter = await BluetoothAdapter.GetDefaultAsync();
        _adapter = adapter;
        if (adapter == null || !adapter.IsLowEnergySupported)
        {
            IpcOut.Emit(new { v = 1, @event = "radio_state", state = "UNSUPPORTED" });
            return;
        }

        try
        {
            _radio = await adapter.GetRadioAsync();
            if (_radio != null)
            {
                _radio.StateChanged += OnRadioStateChanged;
            }
        }
        catch
        {
            _radio = null;
        }

        var mappedState = MapRadioState(adapter, _radio);
        IpcOut.Emit(new { v = 1, @event = "radio_state", state = mappedState });
        _started = true;

        if (mappedState == "POWERED_ON")
        {
            await StartBleRolesAsync();
        }
    }

    private async Task StartBleRolesAsync()
    {
        if (!_started || _adapter == null) return;

        if (_adapter.IsPeripheralRoleSupported && _serviceProvider == null)
        {
            try
            {
                var providerResult = await GattServiceProvider.CreateAsync(_serviceUuid);
                if (providerResult.Error == BluetoothError.Success)
                {
                    _serviceProvider = providerResult.ServiceProvider;
                    var parameters = new GattLocalCharacteristicParameters
                    {
                        CharacteristicProperties = GattCharacteristicProperties.Read
                            | GattCharacteristicProperties.Write
                            | GattCharacteristicProperties.WriteWithoutResponse
                            | GattCharacteristicProperties.Notify,
                        ReadProtectionLevel = GattProtectionLevel.Plain,
                        WriteProtectionLevel = GattProtectionLevel.Plain,
                    };
                    var charResult = await _serviceProvider.Service.CreateCharacteristicAsync(_characteristicUuid, parameters);
                    if (charResult.Error == BluetoothError.Success)
                    {
                        _localCharacteristic = charResult.Characteristic;
                        _localCharacteristic.WriteRequested += OnLocalCharacteristicWriteRequested;
                        _localCharacteristic.ReadRequested += OnLocalCharacteristicReadRequested;
                        _localCharacteristic.SubscribedClientsChanged += OnSubscribedClientsChanged;

                        _serviceProvider.AdvertisementStatusChanged += (_, args) =>
                        {
                            if (args.Status == GattServiceProviderAdvertisementStatus.Aborted)
                            {
                                IpcOut.EmitError("ADVERTISE_ABORTED", $"GATT advertisement aborted: {args.Error}");
                            }
                        };

                        var advParams = new GattServiceProviderAdvertisingParameters
                        {
                            IsDiscoverable = true,
                            IsConnectable = true,
                        };
                        _serviceProvider.StartAdvertising(advParams);
                    }
                    else
                    {
                        IpcOut.EmitError("GATT_CHAR_FAILED", $"CreateCharacteristicAsync error: {charResult.Error}");
                    }
                }
                else
                {
                    IpcOut.EmitError("GATT_PROVIDER_FAILED", $"GattServiceProvider.CreateAsync error: {providerResult.Error}");
                }
            }
            catch (Exception ex)
            {
                IpcOut.EmitError("GATT_SERVER_EXCEPTION", ex.Message);
            }
        }

        if (_adapter.IsCentralRoleSupported && _watcher == null)
        {
            try
            {
                var watcher = new BluetoothLEAdvertisementWatcher
                {
                    ScanningMode = BluetoothLEScanningMode.Active,
                };
                watcher.AdvertisementFilter.Advertisement.ServiceUuids.Add(_serviceUuid);
                watcher.Received += OnAdvertisementReceived;
                watcher.Stopped += (_, args) =>
                {
                    if (_started && args.Error != BluetoothError.Success)
                    {
                        IpcOut.EmitError("SCAN_STOPPED", $"BLE watcher stopped: {args.Error}");
                    }
                };
                _watcher = watcher;
                watcher.Start();
            }
            catch (Exception ex)
            {
                IpcOut.EmitError("SCAN_START_FAILED", ex.Message);
            }
        }
    }

    public async Task ConnectPeerAsync(string peerHandle)
    {
        if (!ulong.TryParse(peerHandle, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var address))
        {
            IpcOut.EmitError("INVALID_PEER_HANDLE", $"Invalid hex BLE address: {peerHandle}");
            return;
        }

        try
        {
            var device = await BluetoothLEDevice.FromBluetoothAddressAsync(address);
            if (device == null)
            {
                IpcOut.EmitError("CONNECT_FAILED", $"Device not found for {peerHandle}");
                return;
            }

            device.ConnectionStatusChanged += (sender, _) =>
            {
                if (sender.ConnectionStatus == BluetoothConnectionStatus.Disconnected)
                {
                    CleanupClientPeer(peerHandle);
                    IpcOut.Emit(new { v = 1, @event = "peer_disconnected", peerHandle });
                }
            };

            GattSession? session = null;
            try
            {
                session = await GattSession.FromDeviceIdAsync(device.BluetoothDeviceId);
                if (session != null)
                {
                    lock (_stateLock)
                    {
                        _peerMtu[peerHandle] = Math.Clamp(session.MaxPduSize - 3, 20, 512);
                    }
                    session.MaxPduSizeChanged += (s, _) =>
                    {
                        lock (_stateLock)
                        {
                            _peerMtu[peerHandle] = Math.Clamp(s.MaxPduSize - 3, 20, 512);
                        }
                    };
                }
            }
            catch
            {
                session = null;
            }

            var servicesResult = await device.GetGattServicesForUuidAsync(_serviceUuid, BluetoothCacheMode.Uncached);
            if (servicesResult.Status != GattCommunicationStatus.Success || servicesResult.Services.Count == 0)
            {
                device.Dispose();
                IpcOut.EmitError("SERVICE_NOT_FOUND", $"Service {_serviceUuid} missing on {peerHandle}: {servicesResult.Status}");
                return;
            }

            var service = servicesResult.Services[0];
            var charsResult = await service.GetCharacteristicsForUuidAsync(_characteristicUuid, BluetoothCacheMode.Uncached);
            if (charsResult.Status != GattCommunicationStatus.Success || charsResult.Characteristics.Count == 0)
            {
                service.Dispose();
                device.Dispose();
                IpcOut.EmitError("CHAR_NOT_FOUND", $"Characteristic {_characteristicUuid} missing on {peerHandle}");
                return;
            }

            var ch = charsResult.Characteristics[0];
            ch.ValueChanged += (_, args) =>
            {
                var reader = DataReader.FromBuffer(args.CharacteristicValue);
                var bytes = new byte[reader.UnconsumedBufferLength];
                reader.ReadBytes(bytes);
                if (bytes.Length > 0)
                {
                    IpcOut.Emit(new
                    {
                        v = 1,
                        @event = "chunk_received",
                        peerHandle,
                        chunkBase64 = Convert.ToBase64String(bytes),
                    });
                }
            };

            var cccdStatus = await ch.WriteClientCharacteristicConfigurationDescriptorAsync(
                GattClientCharacteristicConfigurationDescriptorValue.Notify);
            if (cccdStatus != GattCommunicationStatus.Success)
            {
                IpcOut.EmitError("CCCD_WARN", $"CCCD notify setup returned {cccdStatus} on {peerHandle}");
            }

            lock (_stateLock)
            {
                _clientLinks[peerHandle] = new ClientLink
                {
                    Device = device,
                    Service = service,
                    Characteristic = ch,
                    Session = session,
                };
            }

            IpcOut.Emit(new { v = 1, @event = "peer_connected", peerHandle });
        }
        catch (Exception ex)
        {
            IpcOut.EmitError("CONNECT_EXCEPTION", ex.Message);
        }
    }

    public Task DisconnectPeerAsync(string peerHandle)
    {
        CleanupClientPeer(peerHandle);
        IpcOut.Emit(new { v = 1, @event = "peer_disconnected", peerHandle });
        return Task.CompletedTask;
    }

    public async Task SendAsync(string? peerHandle, byte[] payload)
    {
        if (payload.Length == 0) return;

        List<(string handle, ClientLink link)> clientTargets = [];
        List<(string handle, GattSubscribedClient client)> serverTargets = [];
        GattLocalCharacteristic? localChar;

        lock (_stateLock)
        {
            localChar = _localCharacteristic;
            if (!string.IsNullOrEmpty(peerHandle))
            {
                if (_clientLinks.TryGetValue(peerHandle, out var cl))
                {
                    clientTargets.Add((peerHandle, cl));
                }
                else if (_subscribedClients.TryGetValue(peerHandle, out var sc))
                {
                    serverTargets.Add((peerHandle, sc));
                }
            }
            else
            {
                foreach (var kv in _clientLinks)
                {
                    clientTargets.Add((kv.Key, kv.Value));
                }
                foreach (var kv in _subscribedClients)
                {
                    if (!_clientLinks.ContainsKey(kv.Key))
                    {
                        serverTargets.Add((kv.Key, kv.Value));
                    }
                }
            }
        }

        foreach (var (handle, link) in clientTargets)
        {
            int mtu;
            lock (_stateLock)
            {
                mtu = _peerMtu.TryGetValue(handle, out var m) ? m : 20;
            }
            for (var offset = 0; offset < payload.Length; offset += mtu)
            {
                var len = Math.Min(mtu, payload.Length - offset);
                var slice = payload.AsSpan(offset, len).ToArray();
                var res = await link.Characteristic.WriteValueWithResultAsync(slice.AsBuffer());
                if (res.Status != GattCommunicationStatus.Success)
                {
                    IpcOut.EmitError("GATT_WRITE_FAILED", $"Write to {handle} failed: {res.Status}");
                    break;
                }
            }
        }

        if (localChar != null)
        {
            foreach (var (handle, client) in serverTargets)
            {
                int mtu;
                lock (_stateLock)
                {
                    mtu = _peerMtu.TryGetValue(handle, out var m) ? m : 20;
                }
                for (var offset = 0; offset < payload.Length; offset += mtu)
                {
                    var len = Math.Min(mtu, payload.Length - offset);
                    var slice = payload.AsSpan(offset, len).ToArray();
                    await localChar.NotifyValueAsync(slice.AsBuffer(), client);
                }
            }
        }
    }

    private async void OnRadioStateChanged(Radio sender, object args)
    {
        if (_adapter == null) return;
        var mapped = MapRadioState(_adapter, sender);
        IpcOut.Emit(new { v = 1, @event = "radio_state", state = mapped });
        if (_started && mapped == "POWERED_ON")
        {
            await StartBleRolesAsync();
        }
        else if (mapped != "POWERED_ON")
        {
            StopBleRoles();
        }
    }

    private void OnAdvertisementReceived(BluetoothLEAdvertisementWatcher sender, BluetoothLEAdvertisementReceivedEventArgs args)
    {
        if (!_started) return;
        var handle = args.BluetoothAddress.ToString("X12", CultureInfo.InvariantCulture);
        IpcOut.Emit(new
        {
            v = 1,
            @event = "peer_discovered",
            peerHandle = handle,
            rssi = (int)args.RawSignalStrengthInDBm,
        });
    }

    private void OnSubscribedClientsChanged(GattLocalCharacteristic sender, object args)
    {
        var current = sender.SubscribedClients.ToDictionary(
            c => c.Session.DeviceId.Id,
            c => c,
            StringComparer.OrdinalIgnoreCase);

        List<string> added = [];
        List<string> removed = [];

        lock (_stateLock)
        {
            foreach (var existing in _subscribedClients.Keys.ToList())
            {
                if (!current.ContainsKey(existing))
                {
                    _subscribedClients.Remove(existing);
                    removed.Add(existing);
                }
            }
            foreach (var kv in current)
            {
                if (!_subscribedClients.ContainsKey(kv.Key))
                {
                    _subscribedClients[kv.Key] = kv.Value;
                    _peerMtu[kv.Key] = Math.Clamp((int)kv.Value.Session.MaxPduSize - 3, 20, 512);
                    added.Add(kv.Key);
                }
            }
        }

        foreach (var h in added) IpcOut.Emit(new { v = 1, @event = "peer_connected", peerHandle = h });
        foreach (var h in removed) IpcOut.Emit(new { v = 1, @event = "peer_disconnected", peerHandle = h });
    }

    private async void OnLocalCharacteristicWriteRequested(GattLocalCharacteristic sender, GattWriteRequestedEventArgs args)
    {
        using var deferral = args.GetDeferral();
        try
        {
            var request = await args.GetRequestAsync();
            if (request == null) return;

            var handle = args.Session.DeviceId.Id;
            var reader = DataReader.FromBuffer(request.Value);
            var bytes = new byte[reader.UnconsumedBufferLength];
            reader.ReadBytes(bytes);

            if (bytes.Length > 0)
            {
                IpcOut.Emit(new
                {
                    v = 1,
                    @event = "chunk_received",
                    peerHandle = handle,
                    chunkBase64 = Convert.ToBase64String(bytes),
                });
            }
            if (request.Option == GattWriteOption.WriteWithResponse)
            {
                request.Respond();
            }
        }
        catch (Exception ex)
        {
            IpcOut.EmitError("GATT_WRITE_REQ_ERROR", ex.Message);
        }
        finally
        {
            deferral.Complete();
        }
    }

    private async void OnLocalCharacteristicReadRequested(GattLocalCharacteristic sender, GattReadRequestedEventArgs args)
    {
        using var deferral = args.GetDeferral();
        var request = await args.GetRequestAsync();
        request?.RespondWithValue(Array.Empty<byte>().AsBuffer());
        deferral.Complete();
    }

    private void CleanupClientPeer(string peerHandle)
    {
        lock (_stateLock)
        {
            if (_clientLinks.Remove(peerHandle, out var link))
            {
                link.Session?.Dispose();
                link.Service.Dispose();
                link.Device.Dispose();
            }
            _peerMtu.Remove(peerHandle);
        }
    }

    private void StopBleRoles()
    {
        try { _watcher?.Stop(); } catch { }
        _watcher = null;

        try { _serviceProvider?.StopAdvertising(); } catch { }
        _localCharacteristic = null;
        _serviceProvider = null;

        lock (_stateLock)
        {
            foreach (var link in _clientLinks.Values)
            {
                link.Session?.Dispose();
                link.Service.Dispose();
                link.Device.Dispose();
            }
            _clientLinks.Clear();
            _subscribedClients.Clear();
            _peerMtu.Clear();
        }
    }

    public ValueTask DisposeAsync()
    {
        _started = false;
        if (_radio != null)
        {
            _radio.StateChanged -= OnRadioStateChanged;
            _radio = null;
        }
        StopBleRoles();
        return ValueTask.CompletedTask;
    }

    private static string MapRadioState(BluetoothAdapter adapter, Radio? radio, bool radioDenied = false)
    {
        if (!adapter.IsLowEnergySupported) return "UNSUPPORTED";
        if (radioDenied) return "UNAUTHORIZED";
        if (radio == null) return "UNKNOWN";
        return radio.State switch
        {
            RadioState.On => "POWERED_ON",
            RadioState.Off => "POWERED_OFF",
            RadioState.Disabled => "POWERED_OFF",
            _ => "UNKNOWN",
        };
    }
}

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        await using var bridge = new WinRtBleBridge();
        if (args.Contains("--probe", StringComparer.OrdinalIgnoreCase))
        {
            var caps = await bridge.ProbeCapabilitiesAsync();
            IpcOut.Emit(caps);
            return 0;
        }

        while (true)
        {
            var line = await Console.In.ReadLineAsync();
            if (line == null) break;
            if (string.IsNullOrWhiteSpace(line)) continue;

            IpcCommand? cmd;
            try
            {
                cmd = JsonSerializer.Deserialize<IpcCommand>(line);
            }
            catch (Exception ex)
            {
                IpcOut.EmitError("BAD_JSON", ex.Message);
                continue;
            }

            if (cmd == null || cmd.Version != 1 || string.IsNullOrWhiteSpace(cmd.Op))
            {
                IpcOut.EmitError("INVALID_COMMAND", "Expected v=1 and non-empty op");
                continue;
            }

            switch (cmd.Op)
            {
                case "probe":
                    IpcOut.Emit(await bridge.ProbeCapabilitiesAsync());
                    break;
                case "start":
                    if (!Guid.TryParse(cmd.ServiceUuid, out var svc) ||
                        !Guid.TryParse(cmd.CharacteristicUuid, out var chr))
                    {
                        IpcOut.EmitError("INVALID_UUID", "Valid serviceUuid and characteristicUuid required");
                        break;
                    }
                    await bridge.StartAsync(svc, chr);
                    break;
                case "connect":
                    if (!string.IsNullOrWhiteSpace(cmd.PeerHandle))
                    {
                        await bridge.ConnectPeerAsync(cmd.PeerHandle);
                    }
                    break;
                case "disconnect":
                    if (!string.IsNullOrWhiteSpace(cmd.PeerHandle))
                    {
                        await bridge.DisconnectPeerAsync(cmd.PeerHandle);
                    }
                    break;
                case "send":
                    if (!string.IsNullOrWhiteSpace(cmd.FrameBase64))
                    {
                        var bytes = Convert.FromBase64String(cmd.FrameBase64);
                        await bridge.SendAsync(cmd.PeerHandle, bytes);
                    }
                    break;
                case "stop":
                    return 0;
                default:
                    IpcOut.EmitError("UNKNOWN_OP", $"Unsupported op: {cmd.Op}");
                    break;
            }
        }

        return 0;
    }
}
