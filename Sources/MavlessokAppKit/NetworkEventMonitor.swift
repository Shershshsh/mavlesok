import AppKit
import Foundation
import MavlessokCore
import Network
import os

/// Snapshot of physical network path properties excluding `utun*` interfaces,
/// so bringing our own VPN tunnel up or down does not look like a physical route transition.
public struct NetworkPathSnapshot: Equatable, Hashable, Sendable {
    public var status: NWPath.Status
    public var nonUtunInterfaces: [String]
    public var nonUtunGateways: [String]
    public var supportsIPv4: Bool
    public var supportsIPv6: Bool

    public init(
        status: NWPath.Status,
        nonUtunInterfaces: [String] = [],
        nonUtunGateways: [String] = [],
        supportsIPv4: Bool = true,
        supportsIPv6: Bool = false
    ) {
        self.status = status
        self.nonUtunInterfaces = nonUtunInterfaces
        self.nonUtunGateways = nonUtunGateways
        self.supportsIPv4 = supportsIPv4
        self.supportsIPv6 = supportsIPv6
    }

    public init(path: NWPath) {
        var seenInterfaces = Set<String>()
        var interfaces: [String] = []
        for interface in path.availableInterfaces where !interface.name.hasPrefix("utun") {
            let label = "\(Self.interfaceTypeLabel(interface.type)):\(interface.name)"
            if seenInterfaces.insert(label).inserted {
                interfaces.append(label)
            }
        }

        var seenGateways = Set<String>()
        var gateways: [String] = []
        for gateway in path.gateways {
            if let key = Self.gatewayKey(gateway), seenGateways.insert(key).inserted {
                gateways.append(key)
            }
        }

        self.init(
            status: path.status,
            nonUtunInterfaces: interfaces.sorted(),
            nonUtunGateways: gateways.sorted(),
            supportsIPv4: path.supportsIPv4,
            supportsIPv6: path.supportsIPv6
        )
    }

    private static func interfaceTypeLabel(_ type: NWInterface.InterfaceType) -> String {
        switch type {
        case .wifi:
            return "wifi"
        case .cellular:
            return "cellular"
        case .wiredEthernet:
            return "wiredEthernet"
        case .loopback:
            return "loopback"
        case .other:
            return "other"
        @unknown default:
            return "unknown"
        }
    }

    private static func gatewayKey(_ endpoint: NWEndpoint) -> String? {
        guard case .hostPort(let host, _) = endpoint else {
            return "\(endpoint)"
        }
        switch host {
        case .ipv4(let address):
            if address.interface?.name.hasPrefix("utun") == true {
                return nil
            }
            return "v4:\(address)"
        case .ipv6(let address):
            if address.interface?.name.hasPrefix("utun") == true {
                return nil
            }
            return "v6:\(address)"
        case .name(let name, let interface):
            if interface?.name.hasPrefix("utun") == true {
                return nil
            }
            return "name:\(name)"
        @unknown default:
            return "\(endpoint)"
        }
    }
}

/// Abstraction over `NWPathMonitor` allowing deterministic path updates in unit tests.
public protocol PathMonitoring: AnyObject, Sendable {
    func start(queue: DispatchQueue, onUpdate: @escaping @Sendable (NetworkPathSnapshot) -> Void)
    func cancel()
}

/// Live `PathMonitoring` implementation backed by `Network.NWPathMonitor`.
public final class SystemNWPathMonitor: PathMonitoring, @unchecked Sendable {
    private let monitor = NWPathMonitor()

    public init() {}

    public func start(queue: DispatchQueue, onUpdate: @escaping @Sendable (NetworkPathSnapshot) -> Void) {
        monitor.pathUpdateHandler = { path in
            onUpdate(NetworkPathSnapshot(path: path))
        }
        monitor.start(queue: queue)
    }

    public func cancel() {
        monitor.pathUpdateHandler = nil
        monitor.cancel()
    }
}

/// Interface for observing macOS network transitions and system wake events.
public protocol NetworkEventMonitoring: Sendable {
    func start(onChange: @escaping @Sendable (NetworkChangeReason) -> Void)
    func stop()
}

/// Monitors `NWPathMonitor` path changes and `NSWorkspace.didWakeNotification`,
/// suppressing the initial startup snapshot and coalescing rapid bursts via debounce (`docs/03` §4.2, `docs/05` §3).
public final class NetworkEventMonitor: NetworkEventMonitoring, @unchecked Sendable {
    public static let defaultDebounceInterval: Duration = .milliseconds(350)

    private final class ObserverRegistration: @unchecked Sendable {
        let token: any NSObjectProtocol
        private weak var center: NotificationCenter?

        init(center: NotificationCenter, token: any NSObjectProtocol) {
            self.center = center
            self.token = token
        }

        func invalidate() {
            center?.removeObserver(token)
            center = nil
        }
    }

    private struct State: Sendable {
        var isRunning = false
        var activeMonitorID: UUID?
        var monitor: (any PathMonitoring)?
        var wakeObserver: ObserverRegistration?
        var defaultHandler: (@Sendable (NetworkChangeReason) -> Void)?
        var activeHandler: (@Sendable (NetworkChangeReason) -> Void)?
        var baselineRecorded = false
        var lastSnapshot: NetworkPathSnapshot?
        var pendingReason: NetworkChangeReason?
        var debounceGeneration: UInt64 = 0
        var debounceTask: Task<Void, Never>?
    }

    public let debounceInterval: Duration
    private let pathMonitorFactory: @Sendable () -> any PathMonitoring
    private let notificationCenter: NotificationCenter
    private let monitorQueue = DispatchQueue(label: "com.mavlessok.app.network-event-monitor", qos: .utility)
    private let lifecycleLock = NSLock()
    private let stateLock: OSAllocatedUnfairLock<State>

    public init(
        debounceInterval: Duration = defaultDebounceInterval,
        pathMonitorFactory: @escaping @Sendable () -> any PathMonitoring = { SystemNWPathMonitor() },
        notificationCenter: NotificationCenter = NSWorkspace.shared.notificationCenter,
        onChange: (@Sendable (NetworkChangeReason) -> Void)? = nil
    ) {
        self.debounceInterval = max(.zero, debounceInterval)
        self.pathMonitorFactory = pathMonitorFactory
        self.notificationCenter = notificationCenter
        self.stateLock = OSAllocatedUnfairLock(initialState: State(defaultHandler: onChange))
    }

    deinit {
        stop()
    }

    public func start() {
        let handler = stateLock.withLock { $0.defaultHandler }
        guard let handler else { return }
        start(onChange: handler)
    }

    public func start(onChange: @escaping @Sendable (NetworkChangeReason) -> Void) {
        lifecycleLock.withLock {
            let monitorID = UUID()
            let monitor = pathMonitorFactory()
            let token = notificationCenter.addObserver(
                forName: NSWorkspace.didWakeNotification,
                object: nil,
                queue: nil
            ) { [weak self] _ in
                self?.handleWakeNotification(from: monitorID)
            }
            let registration = ObserverRegistration(center: notificationCenter, token: token)

            let previous = stateLock.withLock { state -> (
                monitor: (any PathMonitoring)?,
                wakeObserver: ObserverRegistration?,
                debounceTask: Task<Void, Never>?
            ) in
                let oldMonitor = state.monitor
                let oldObserver = state.wakeObserver
                let oldTask = state.debounceTask

                state.isRunning = true
                state.activeMonitorID = monitorID
                state.monitor = monitor
                state.wakeObserver = registration
                state.activeHandler = onChange
                state.baselineRecorded = false
                state.lastSnapshot = nil
                state.pendingReason = nil
                state.debounceGeneration &+= 1
                state.debounceTask = nil

                return (oldMonitor, oldObserver, oldTask)
            }

            previous.debounceTask?.cancel()
            previous.monitor?.cancel()
            previous.wakeObserver?.invalidate()

            monitor.start(queue: monitorQueue) { [weak self] snapshot in
                self?.handlePathSnapshot(snapshot, from: monitorID)
            }
        }
    }

    public func stop() {
        lifecycleLock.withLock {
            let teardown = stateLock.withLock { state -> (
                monitor: (any PathMonitoring)?,
                wakeObserver: ObserverRegistration?,
                debounceTask: Task<Void, Never>?
            ) in
                state.isRunning = false
                state.activeMonitorID = nil
                state.baselineRecorded = false
                state.lastSnapshot = nil
                state.pendingReason = nil
                state.activeHandler = nil
                state.debounceGeneration &+= 1

                let monitor = state.monitor
                let wakeObserver = state.wakeObserver
                let debounceTask = state.debounceTask
                state.monitor = nil
                state.wakeObserver = nil
                state.debounceTask = nil
                return (monitor, wakeObserver, debounceTask)
            }

            teardown.debounceTask?.cancel()
            teardown.monitor?.cancel()
            teardown.wakeObserver?.invalidate()
        }
    }

    // MARK: - Event Handling

    private func handlePathSnapshot(_ snapshot: NetworkPathSnapshot, from monitorID: UUID) {
        stateLock.withLock { state in
            guard state.isRunning, state.activeMonitorID == monitorID else { return }

            if !state.baselineRecorded {
                state.baselineRecorded = true
                state.lastSnapshot = snapshot
                return
            }

            guard state.lastSnapshot != snapshot else {
                return
            }

            state.lastSnapshot = snapshot
            scheduleDebouncedLocked(.pathChanged, state: &state)
        }
    }

    private func handleWakeNotification(from monitorID: UUID) {
        stateLock.withLock { state in
            guard state.isRunning, state.activeMonitorID == monitorID else { return }
            scheduleDebouncedLocked(.wake, state: &state)
        }
    }

    private func scheduleDebouncedLocked(_ reason: NetworkChangeReason, state: inout State) {
        // Wake takes priority over concurrent path jitter within the same debounce window.
        if state.pendingReason != .wake {
            state.pendingReason = reason
        }

        state.debounceGeneration &+= 1
        let generation = state.debounceGeneration
        state.debounceTask?.cancel()

        let delay = debounceInterval
        state.debounceTask = Task<Void, Never> { [weak self] in
            if delay > .zero {
                do {
                    try await Task.sleep(for: delay)
                } catch {
                    return
                }
            }
            guard !Task.isCancelled else { return }
            self?.flushDebounced(generation: generation)
        }
    }

    private func flushDebounced(generation: UInt64) {
        let delivery = stateLock.withLock { state -> (
            handler: @Sendable (NetworkChangeReason) -> Void,
            reason: NetworkChangeReason
        )? in
            guard state.isRunning,
                  state.debounceGeneration == generation,
                  let reason = state.pendingReason,
                  let handler = state.activeHandler
            else {
                return nil
            }
            state.pendingReason = nil
            state.debounceTask = nil
            return (handler, reason)
        }

        guard let delivery else { return }
        delivery.handler(delivery.reason)
    }
}
