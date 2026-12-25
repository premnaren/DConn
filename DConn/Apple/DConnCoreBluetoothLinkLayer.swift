//
// DConnCoreBluetoothLinkLayer.swift
// DConnApple
//
// Phase 1 CoreBluetooth central + peripheral link layer for DConn.
// Adapted from BitChat `BLELinkLayer.swift`, `BLELinkLayer+CentralRole.swift`,
// `BLELinkLayer+PeripheralRole.swift`, and `BLERadioController.swift`
// (Public Domain / The Unlicense), strictly scoped to DConn's isolated GATT UUIDs
// with zero BitChat identifiers or plaintext identity advertisements.
//

#if canImport(CoreBluetooth) && (os(iOS) || os(macOS))
import CoreBluetooth
import DConnIdentity
import DConnNetworking
import DConnPrivacy
import Foundation
import Synchronization

/// Real CoreBluetooth central + peripheral link driver confined to a dedicated serial `bleQueue`.
public final class DConnCoreBluetoothLinkLayer: NSObject, DConnBLELinkTransport, @unchecked Sendable {
    private let bleQueue = DispatchQueue(label: "org.dconn.mesh.ble.queue", qos: .userInitiated)
    private let serviceUUID = CBUUID(string: DConnBLEConstants.serviceUUIDString)
    private let characteristicUUID = CBUUID(string: DConnBLEConstants.characteristicUUIDString)

    private let scheduler = BLEConnectionScheduler()
    private let inboundBuffer = BLEInboundWriteBuffer()
    private let outboundWrites = BLEOutboundWriteBuffer()
    private let outboundNotifications = BLEOutboundNotificationBuffer()

    private let eventHandlerLock = Mutex<(@Sendable (DConnLinkEvent) -> Void)?>(nil)

    // Strictly confined to `bleQueue`:
    private var centralManager: CBCentralManager?
    private var peripheralManager: CBPeripheralManager?
    private var discoveredPeripherals: [UUID: CBPeripheral] = [:]
    private var connectedPeripherals: [UUID: CBPeripheral] = [:]
    private var writeCharacteristics: [UUID: CBCharacteristic] = [:]
    private var subscribedCentrals: [UUID: CBCentral] = [:]
    private var localCharacteristic: CBMutableCharacteristic?
    private var isStarted = false
    private var isWritingToPeripheral: Set<UUID> = []

    public override init() {
        super.init()
    }

    public func setEventHandler(_ handler: @escaping @Sendable (DConnLinkEvent) -> Void) {
        eventHandlerLock.withLock { $0 = handler }
    }

    public func start() {
        bleQueue.async { [weak self] in
            guard let self, !self.isStarted else { return }
            self.isStarted = true

            #if os(iOS)
            let centralOptions: [String: Any] = [
                CBCentralManagerOptionRestoreIdentifierKey: DConnBLEConstants.centralRestorationID,
                CBCentralManagerOptionShowPowerAlertKey: true
            ]
            let peripheralOptions: [String: Any] = [
                CBPeripheralManagerOptionRestoreIdentifierKey: DConnBLEConstants.peripheralRestorationID,
                CBPeripheralManagerOptionShowPowerAlertKey: true
            ]
            #else
            let centralOptions: [String: Any] = [:]
            let peripheralOptions: [String: Any] = [:]
            #endif

            self.centralManager = CBCentralManager(delegate: self, queue: self.bleQueue, options: centralOptions)
            self.peripheralManager = CBPeripheralManager(delegate: self, queue: self.bleQueue, options: peripheralOptions)
        }
    }

    public func stop() {
        bleQueue.async { [weak self] in
            guard let self, self.isStarted else { return }
            self.isStarted = false

            self.centralManager?.stopScan()
            for peripheral in self.connectedPeripherals.values {
                self.centralManager?.cancelPeripheralConnection(peripheral)
            }
            self.peripheralManager?.stopAdvertising()
            self.peripheralManager?.removeAllServices()

            self.discoveredPeripherals.removeAll()
            self.connectedPeripherals.removeAll()
            self.writeCharacteristics.removeAll()
            self.subscribedCentrals.removeAll()
            self.isWritingToPeripheral.removeAll()
            self.localCharacteristic = nil
            self.centralManager = nil
            self.peripheralManager = nil
        }
    }

    @discardableResult
    public func sendPacket(
        _ packet: DConnPacket,
        to peerUUID: UUID? = nil,
        priority: BLEOutboundWritePriority = .normal
    ) -> Bool {
        guard let framed = DConnPhase1PacketBuilder.encodeForGATT(packet) else {
            return false
        }
        enqueueFramedPayload(framed, to: peerUUID, priority: priority)
        return true
    }

    @discardableResult
    public func sendWireFrame(
        _ wireBytes: Data,
        to peerUUID: UUID? = nil,
        priority: BLEOutboundWritePriority = .normal
    ) -> Bool {
        guard !wireBytes.isEmpty else { return false }
        let framed = BLEInboundWriteBuffer.frameForGATTWrite(wireBytes)
        enqueueFramedPayload(framed, to: peerUUID, priority: priority)
        return true
    }

    private func enqueueFramedPayload(
        _ framed: Data,
        to peerUUID: UUID?,
        priority: BLEOutboundWritePriority
    ) {
        bleQueue.async { [weak self] in
            guard let self, self.isStarted else { return }
            if let target = peerUUID {
                self.enqueueSend(framed, to: target, priority: priority)
            } else {
                for pid in self.connectedPeripherals.keys {
                    self.enqueueSend(framed, to: pid, priority: priority)
                }
                for cid in self.subscribedCentrals.keys {
                    _ = self.outboundNotifications.enqueue(framed, for: cid)
                }
                self.drainNotifications()
            }
        }
    }

    // MARK: - bleQueue Helpers

    private func emit(_ event: DConnLinkEvent) {
        let handler = eventHandlerLock.withLock { $0 }
        handler?(event)
    }

    private func enqueueSend(_ framed: Data, to peerUUID: UUID, priority: BLEOutboundWritePriority) {
        if connectedPeripherals[peerUUID] != nil {
            _ = outboundWrites.enqueue(framed, for: peerUUID, priority: priority)
            drainWrites(for: peerUUID)
        } else if subscribedCentrals[peerUUID] != nil {
            _ = outboundNotifications.enqueue(framed, for: peerUUID)
            drainNotifications()
        }
    }

    private func drainWrites(for peerUUID: UUID) {
        guard let peripheral = connectedPeripherals[peerUUID],
              let characteristic = writeCharacteristics[peerUUID],
              !isWritingToPeripheral.contains(peerUUID) else {
            return
        }
        guard let fullFrame = outboundWrites.dequeueNext(for: peerUUID) else {
            return
        }

        let mtu = max(20, peripheral.maximumWriteValueLength(for: .withResponse))
        var offset = 0
        isWritingToPeripheral.insert(peerUUID)

        while offset < fullFrame.count {
            let end = min(offset + mtu, fullFrame.count)
            let chunk = fullFrame.subdata(in: offset..<end)
            peripheral.writeValue(chunk, for: characteristic, type: .withResponse)
            offset = end
        }
    }

    private func drainNotifications() {
        guard let peripheralManager, let characteristic = localCharacteristic else { return }
        while let head = outboundNotifications.peek() {
            guard let central = subscribedCentrals[head.centralUUID] else {
                outboundNotifications.popFront()
                continue
            }
            let mtu = max(20, central.maximumUpdateValueLength)
            if head.data.count <= mtu {
                let sent = peripheralManager.updateValue(head.data, for: characteristic, onSubscribedCentrals: [central])
                if sent {
                    outboundNotifications.popFront()
                } else {
                    _ = outboundNotifications.recordRetryOrDropFront()
                    break
                }
            } else {
                // Chunk oversized notification into MTU pieces.
                var offset = 0
                var allSent = true
                while offset < head.data.count {
                    let end = min(offset + mtu, head.data.count)
                    let chunk = head.data.subdata(in: offset..<end)
                    if !peripheralManager.updateValue(chunk, for: characteristic, onSubscribedCentrals: [central]) {
                        allSent = false
                        break
                    }
                    offset = end
                }
                if allSent {
                    outboundNotifications.popFront()
                } else {
                    _ = outboundNotifications.recordRetryOrDropFront()
                    break
                }
            }
        }
    }

    private func startScanningIfReady() {
        guard isStarted, let centralManager, centralManager.state == .poweredOn else { return }
        centralManager.scanForPeripherals(
            withServices: [serviceUUID],
            options: [CBCentralManagerScanOptionAllowDuplicatesKey: false]
        )
    }

    private func setupPeripheralServiceAndAdvertiseIfReady() {
        guard isStarted, let peripheralManager, peripheralManager.state == .poweredOn else { return }
        if localCharacteristic == nil {
            let characteristic = CBMutableCharacteristic(
                type: characteristicUUID,
                properties: [.read, .write, .writeWithoutResponse, .notify],
                value: nil,
                permissions: [.readable, .writeable]
            )
            let service = CBMutableService(type: serviceUUID, primary: true)
            service.characteristics = [characteristic]
            localCharacteristic = characteristic
            peripheralManager.add(service)
        }
        // Restricted advertisement: ONLY service UUID, never permanent keys or local device names.
        if !peripheralManager.isAdvertising {
            peripheralManager.startAdvertising([
                CBAdvertisementDataServiceUUIDsKey: [serviceUUID]
            ])
        }
    }

    private func mapState(_ state: CBManagerState) -> DConnBLERadioState {
        switch state {
        case .unknown: return .unknown
        case .resetting: return .resetting
        case .unsupported: return .unsupported
        case .unauthorized: return .unauthorized
        case .poweredOff: return .poweredOff
        case .poweredOn: return .poweredOn
        @unknown default: return .unknown
        }
    }
}

// MARK: - CBCentralManagerDelegate

extension DConnCoreBluetoothLinkLayer: CBCentralManagerDelegate {
    public func centralManagerDidUpdateState(_ central: CBCentralManager) {
        emit(.radioStateChanged(mapState(central.state)))
        if central.state == .poweredOn {
            startScanningIfReady()
        }
    }

    #if os(iOS)
    public func centralManager(_ central: CBCentralManager, willRestoreState dict: [String: Any]) {
        if let restored = dict[CBCentralManagerRestoredStatePeripheralsKey] as? [CBPeripheral] {
            for peripheral in restored {
                discoveredPeripherals[peripheral.identifier] = peripheral
                peripheral.delegate = self
                if peripheral.state == .connected {
                    connectedPeripherals[peripheral.identifier] = peripheral
                    scheduler.markConnected(peerUUID: peripheral.identifier, rssi: -70)
                    peripheral.discoverServices([serviceUUID])
                }
            }
        }
    }
    #endif

    public func centralManager(
        _ central: CBCentralManager,
        didDiscover peripheral: CBPeripheral,
        advertisementData: [String: Any],
        rssi RSSI: NSNumber
    ) {
        let rssiValue = RSSI.intValue
        guard rssiValue != 127 else { return }

        discoveredPeripherals[peripheral.identifier] = peripheral
        emit(.peerDiscovered(peerUUID: peripheral.identifier, rssi: rssiValue))

        switch scheduler.evaluateDiscovery(peerUUID: peripheral.identifier, rssi: rssiValue) {
        case .connect(_, let evictPeer):
            if let evicted = evictPeer, let evictedPeripheral = connectedPeripherals[evicted] {
                central.cancelPeripheralConnection(evictedPeripheral)
            }
            peripheral.delegate = self
            central.connect(peripheral, options: nil)
        case .deferCooldown, .rejectBelowRSSI, .rejectBudgetFull, .alreadyConnectedOrPending:
            break
        }
    }

    public func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        connectedPeripherals[peripheral.identifier] = peripheral
        scheduler.markConnected(peerUUID: peripheral.identifier, rssi: -70)
        peripheral.delegate = self
        peripheral.discoverServices([serviceUUID])
        emit(.peerConnected(peerUUID: peripheral.identifier))
    }

    public func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
        scheduler.markConnectFailed(peerUUID: peripheral.identifier)
    }

    public func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        let pid = peripheral.identifier
        connectedPeripherals.removeValue(forKey: pid)
        writeCharacteristics.removeValue(forKey: pid)
        isWritingToPeripheral.remove(pid)
        outboundWrites.clear(peerUUID: pid)
        inboundBuffer.clear(peerUUID: pid)
        scheduler.markDisconnected(peerUUID: pid)
        emit(.peerDisconnected(peerUUID: pid))
    }
}

// MARK: - CBPeripheralDelegate

extension DConnCoreBluetoothLinkLayer: CBPeripheralDelegate {
    public func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        guard error == nil, let services = peripheral.services else { return }
        for service in services where service.uuid == serviceUUID {
            peripheral.discoverCharacteristics([characteristicUUID], for: service)
        }
    }

    public func peripheral(
        _ peripheral: CBPeripheral,
        didDiscoverCharacteristicsFor service: CBService,
        error: Error?
    ) {
        guard error == nil, let characteristics = service.characteristics else { return }
        for characteristic in characteristics where characteristic.uuid == characteristicUUID {
            writeCharacteristics[peripheral.identifier] = characteristic
            peripheral.setNotifyValue(true, for: characteristic)
            drainWrites(for: peripheral.identifier)
        }
    }

    public func peripheral(
        _ peripheral: CBPeripheral,
        didWriteValueFor characteristic: CBCharacteristic,
        error: Error?
    ) {
        isWritingToPeripheral.remove(peripheral.identifier)
        if error == nil {
            drainWrites(for: peripheral.identifier)
        }
    }

    public func peripheral(
        _ peripheral: CBPeripheral,
        didUpdateValueFor characteristic: CBCharacteristic,
        error: Error?
    ) {
        guard error == nil, let data = characteristic.value else { return }
        handleInboundChunk(data, from: peripheral.identifier)
    }
}

// MARK: - CBPeripheralManagerDelegate

extension DConnCoreBluetoothLinkLayer: CBPeripheralManagerDelegate {
    public func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
        if peripheral.state == .poweredOn {
            setupPeripheralServiceAndAdvertiseIfReady()
        }
    }

    #if os(iOS)
    public func peripheralManager(_ peripheral: CBPeripheralManager, willRestoreState dict: [String: Any]) {
        // Services and advertising are re-validated in peripheralManagerDidUpdateState.
    }
    #endif

    public func peripheralManager(
        _ peripheral: CBPeripheralManager,
        central: CBCentral,
        didSubscribeTo characteristic: CBCharacteristic
    ) {
        subscribedCentrals[central.identifier] = central
        emit(.peerConnected(peerUUID: central.identifier))
        drainNotifications()
    }

    public func peripheralManager(
        _ peripheral: CBPeripheralManager,
        central: CBCentral,
        didUnsubscribeFrom characteristic: CBCharacteristic
    ) {
        subscribedCentrals.removeValue(forKey: central.identifier)
        outboundNotifications.clear(centralUUID: central.identifier)
        inboundBuffer.clear(peerUUID: central.identifier)
        emit(.peerDisconnected(peerUUID: central.identifier))
    }

    public func peripheralManagerIsReady(toUpdateSubscribers peripheral: CBPeripheralManager) {
        drainNotifications()
    }

    public func peripheralManager(_ peripheral: CBPeripheralManager, didReceiveWrite requests: [CBATTRequest]) {
        for request in requests {
            if let data = request.value {
                handleInboundChunk(data, from: request.central.identifier)
            }
            peripheral.respond(to: request, withResult: .success)
        }
    }

    private func handleInboundChunk(_ chunk: Data, from peerUUID: UUID) {
        guard let frames = inboundBuffer.appendChunk(chunk, from: peerUUID) else {
            emit(.invalidFrameDropped(fromPeer: peerUUID, reason: "inbound_write_buffer_overflow_or_corrupt_length"))
            return
        }
        for frame in frames {
            guard let packet = try? DConnPacketCodec.decode(frame),
                  DConnPhase1PacketBuilder.validatePhase1Packet(packet) else {
                emit(.invalidFrameDropped(fromPeer: peerUUID, reason: "invalid_dconn_packet_frame"))
                continue
            }
            emit(.packetReceived(fromPeer: peerUUID, packet: packet))
        }
    }
}
#endif
