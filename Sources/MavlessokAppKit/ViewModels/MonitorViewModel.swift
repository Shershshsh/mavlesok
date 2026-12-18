import Foundation
import MavlessokCore
import Observation
import os

/// Route filter options in the Connection Monitor toolbar (`docs/04` §3).
public enum MonitorRouteFilter: String, CaseIterable, Identifiable, Sendable {
    case all
    case vpn
    case direct

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .all:
            return "Все маршруты"
        case .vpn:
            return "Только VPN"
        case .direct:
            return "Только Direct"
        }
    }
}

/// Secondary sort columns in the Connection Monitor (`docs/04` §3).
public enum MonitorSortKey: String, CaseIterable, Identifiable, Sendable {
    case time
    case traffic
    case process

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .time:
            return "По времени"
        case .traffic:
            return "По трафику"
        case .process:
            return "По процессу"
        }
    }
}

/// 3-phase sort cycle (`desc ↓` -> `asc ↑` -> `none`, `docs/04` §3).
public enum MonitorSortDirection: String, CaseIterable, Sendable {
    case desc
    case asc
    case none

    public var next: MonitorSortDirection {
        switch self {
        case .desc:
            return .asc
        case .asc:
            return .none
        case .none:
            return .desc
        }
    }
}

/// Deduplicated connection row displayed in `ConnectionMonitorView` (`docs/04` §3).
public struct MonitorConnectionItem: Identifiable, Equatable, Hashable, Sendable {
    /// Dedup key: `processName|host:port|routeName|rule|network`.
    public let id: String
    public let processName: String
    public let isRegularApp: Bool
    public let host: String
    public let destinationIP: String
    public let destinationPort: UInt16
    public let destinationDisplay: String
    public let network: String
    public let routeName: String
    public let isVPN: Bool
    public let rule: String
    public let upload: UInt64
    public let download: UInt64
    public let start: String
    public let startDate: Date?
    public let connectionCount: Int

    public var totalTraffic: UInt64 {
        upload &+ download
    }

    public func formattedDuration(at now: Date = Date()) -> String {
        MonitorViewModel.formatDuration(from: startDate, now: now)
    }
}

/// Observable ViewModel for the Connection Monitor window (`docs/04` §3).
///
/// Polls `helperClient.fetchConnections()` at 1 Hz, filters `:53` DNS and `"block"` traffic,
/// deduplicates by `processName|host:port|routeName|rule|network`, accumulates observed processes
/// within the current `sessionID`, and always ranks regular apps above `"Служба ОС"`.
@Observable
@MainActor
public final class MonitorViewModel {
    public static let osServiceProcessName = "Служба ОС"
    public static let defaultPollInterval: Duration = .seconds(1)

    public private(set) var isSessionActive: Bool = false
    public private(set) var isHelperReachable: Bool = true
    public private(set) var currentSessionID: UInt64 = 0
    public private(set) var observedProcesses: [String] = []
    public private(set) var isPolling: Bool = false
    public private(set) var lastUpdatedAt: Date?

    public var selectedProcessFilter: String?
    public var searchQuery: String = ""
    public var routeFilter: MonitorRouteFilter = .all
    public var sortKey: MonitorSortKey = .time
    public var sortDirection: MonitorSortDirection = .desc

    private var groupedItems: [MonitorConnectionItem] = []

    @ObservationIgnored private let helperClient: any HelperControlling
    @ObservationIgnored private let processDiscovery: (any ProcessDiscovering)?
    @ObservationIgnored private let pollInterval: Duration
    @ObservationIgnored private let now: @Sendable () -> Date
    @ObservationIgnored private var hasObservedSessionStatus = false
    @ObservationIgnored private var lastSessionPhase: SessionPhase = .disconnected
    @ObservationIgnored private var discoveredRegularProcessIDs: Set<String>?
    @ObservationIgnored private var lastProcessDiscoveryAt: Date?
    @ObservationIgnored private let pollingTaskLock = OSAllocatedUnfairLock<Task<Void, Never>?>(initialState: nil)

    public init(
        helperClient: any HelperControlling,
        processDiscovery: (any ProcessDiscovering)? = nil,
        pollInterval: Duration = defaultPollInterval,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.helperClient = helperClient
        self.processDiscovery = processDiscovery
        self.pollInterval = max(.milliseconds(10), pollInterval)
        self.now = now
    }

    deinit {
        pollingTaskLock.withLock { task in
            task?.cancel()
            task = nil
        }
    }

    // MARK: - Filtered & Sorted Output

    public var connections: [MonitorConnectionItem] {
        let filteredByTextAndProcess = textAndProcessFilteredItems()
        let filteredByRoute: [MonitorConnectionItem]
        switch routeFilter {
        case .all:
            filteredByRoute = filteredByTextAndProcess
        case .vpn:
            filteredByRoute = filteredByTextAndProcess.filter(\.isVPN)
        case .direct:
            filteredByRoute = filteredByTextAndProcess.filter { !$0.isVPN }
        }

        return sortItems(filteredByRoute)
    }

    public var vpnCount: Int {
        textAndProcessFilteredItems().reduce(into: 0) { count, item in
            if item.isVPN { count += 1 }
        }
    }

    public var directCount: Int {
        textAndProcessFilteredItems().reduce(into: 0) { count, item in
            if !item.isVPN { count += 1 }
        }
    }

    public var countsSummary: String {
        "VPN: \(vpnCount) | DIRECT: \(directCount)"
    }

    public var bannerMessage: String? {
        if !isHelperReachable {
            return "Связь с контроллером потеряна. Показаны последние полученные данные."
        }
        if !isSessionActive {
            return "Монитор ждёт активную сессию."
        }
        return nil
    }

    // MARK: - Sort Controls

    public func toggleSort(by key: MonitorSortKey) {
        if sortKey == key {
            sortDirection = sortDirection.next
        } else {
            sortKey = key
            sortDirection = .desc
        }
    }

    // MARK: - Session & Snapshot Ingestion

    public func handleSessionStatus(_ status: SessionStatus) {
        hasObservedSessionStatus = true
        let previousPhase = lastSessionPhase
        lastSessionPhase = status.phase
        isSessionActive = (status.phase == .ready || status.phase == .degraded)

        let sessionChanged = status.sessionID != currentSessionID
        let enteredTerminalInactive = (status.phase == .disconnected || status.phase == .failed)
            && previousPhase != status.phase

        if sessionChanged || enteredTerminalInactive {
            resetSessionData(sessionID: status.sessionID)
        } else if status.phase == .disconnected || status.phase == .failed {
            isHelperReachable = true
        }
    }

    public func applyConnections(
        _ snapshots: [ConnectionSnapshot],
        sessionID: UInt64,
        regularProcessIDs: Set<String>? = nil
    ) {
        if sessionID != currentSessionID {
            resetSessionData(sessionID: sessionID)
        }

        if let regularProcessIDs {
            discoveredRegularProcessIDs = regularProcessIDs
        }

        struct Bucket {
            var processName: String
            var isRegularApp: Bool
            var host: String
            var destinationIP: String
            var destinationPort: UInt16
            var destinationDisplay: String
            var network: String
            var routeName: String
            var isVPN: Bool
            var rule: String
            var upload: UInt64
            var download: UInt64
            var start: String
            var startDate: Date?
            var connectionCount: Int
        }

        var bucketsByKey: [String: Bucket] = [:]
        var orderedKeys: [String] = []
        var seenObservedSet = Set(observedProcesses)

        for snapshot in snapshots {
            let port = snapshot.metadata.destinationPort
            guard port != 53 else { continue }

            let routeName = Self.resolvedRouteName(from: snapshot.chains)
            guard !routeName.localizedCaseInsensitiveContains("block") else { continue }

            let rawProcessPath = snapshot.metadata.processPath.trimmingCharacters(in: .whitespacesAndNewlines)
            let processName = Self.resolvedProcessName(from: rawProcessPath)
            let isRegularApp = Self.isRegularProcess(
                processName: processName,
                rawProcessPath: rawProcessPath,
                knownRegularIDs: regularProcessIDs ?? discoveredRegularProcessIDs
            )

            let host = snapshot.metadata.host.trimmingCharacters(in: .whitespacesAndNewlines)
            let destinationIP = snapshot.metadata.destinationIP.trimmingCharacters(in: .whitespacesAndNewlines)
            let destinationDisplay = Self.formatDestination(host: host, destinationIP: destinationIP, port: port)
            let rawRule = snapshot.rule.trimmingCharacters(in: .whitespacesAndNewlines)
            let rule = rawRule.isEmpty ? "default" : rawRule
            let networkRaw = snapshot.metadata.network.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            let network = networkRaw.isEmpty ? "TCP" : networkRaw
            let isVPN = Self.isVPNRoute(routeName)

            let key = "\(processName)|\(destinationDisplay)|\(routeName)|\(rule)|\(network)"
            let candidateDate = snapshot.startDate

            if seenObservedSet.insert(processName).inserted {
                observedProcesses.append(processName)
            }

            if var existing = bucketsByKey[key] {
                existing.upload &+= snapshot.upload
                existing.download &+= snapshot.download
                existing.connectionCount += 1
                if Self.isEarlier(candidateDate: candidateDate, candidateRaw: snapshot.start, than: existing.startDate, existingRaw: existing.start) {
                    existing.start = snapshot.start
                    existing.startDate = candidateDate
                }
                existing.isRegularApp = existing.isRegularApp || isRegularApp
                bucketsByKey[key] = existing
            } else {
                orderedKeys.append(key)
                bucketsByKey[key] = Bucket(
                    processName: processName,
                    isRegularApp: isRegularApp,
                    host: host,
                    destinationIP: destinationIP,
                    destinationPort: port,
                    destinationDisplay: destinationDisplay,
                    network: network,
                    routeName: routeName,
                    isVPN: isVPN,
                    rule: rule,
                    upload: snapshot.upload,
                    download: snapshot.download,
                    start: snapshot.start,
                    startDate: candidateDate,
                    connectionCount: 1
                )
            }
        }

        groupedItems = orderedKeys.compactMap { key in
            guard let bucket = bucketsByKey[key] else { return nil }
            return MonitorConnectionItem(
                id: key,
                processName: bucket.processName,
                isRegularApp: bucket.isRegularApp,
                host: bucket.host,
                destinationIP: bucket.destinationIP,
                destinationPort: bucket.destinationPort,
                destinationDisplay: bucket.destinationDisplay,
                network: bucket.network,
                routeName: bucket.routeName,
                isVPN: bucket.isVPN,
                rule: bucket.rule,
                upload: bucket.upload,
                download: bucket.download,
                start: bucket.start,
                startDate: bucket.startDate,
                connectionCount: bucket.connectionCount
            )
        }
        lastUpdatedAt = now()
    }

    // MARK: - 1 Hz Polling Lifecycle

    public func startPolling() {
        guard !isPolling else { return }
        isPolling = true

        let interval = pollInterval
        let task = Task<Void, Never> { @MainActor [weak self] in
            while !Task.isCancelled {
                guard let self else { break }
                await self.pollOnce()
                guard !Task.isCancelled else { break }
                do {
                    try await Task.sleep(for: interval)
                } catch {
                    break
                }
            }
        }
        pollingTaskLock.withLock { $0 = task }
    }

    public func stopPolling() {
        isPolling = false
        let existing = pollingTaskLock.withLock { task -> Task<Void, Never>? in
            let current = task
            task = nil
            return current
        }
        existing?.cancel()
    }

    public func pollOnce() async {
        guard !Task.isCancelled else { return }
        if hasObservedSessionStatus && !isSessionActive {
            return
        }

        let pollSessionID = currentSessionID
        await refreshRegularProcessesIfNeeded()

        do {
            let snapshots = try await helperClient.fetchConnections()
            guard !Task.isCancelled, currentSessionID == pollSessionID else { return }
            if !hasObservedSessionStatus || isSessionActive {
                isHelperReachable = true
                applyConnections(snapshots, sessionID: pollSessionID, regularProcessIDs: nil)
            }
        } catch is CancellationError {
            return
        } catch {
            guard !Task.isCancelled, currentSessionID == pollSessionID else { return }
            if !hasObservedSessionStatus || isSessionActive {
                isHelperReachable = false
            }
        }
    }

    // MARK: - Formatting Helpers

    public nonisolated static func formatDuration(from startDate: Date?, now: Date = Date()) -> String {
        guard let startDate else { return "0s" }
        let elapsedSeconds = max(0, Int(now.timeIntervalSince(startDate)))
        if elapsedSeconds < 60 {
            return "\(elapsedSeconds)s"
        }
        if elapsedSeconds < 3600 {
            let minutes = elapsedSeconds / 60
            let seconds = elapsedSeconds % 60
            return String(format: "%dm %02ds", minutes, seconds)
        }
        let hours = elapsedSeconds / 3600
        let minutes = (elapsedSeconds % 3600) / 60
        return String(format: "%dh %02dm", hours, minutes)
    }

    public nonisolated static func formatBytes(_ byteCount: UInt64) -> String {
        let units = ["B", "KB", "MB", "GB", "TB"]
        var value = Double(byteCount)
        var unitIndex = 0
        while value >= 1024.0 && unitIndex + 1 < units.count {
            value /= 1024.0
            unitIndex += 1
        }
        if unitIndex == 0 {
            return "\(byteCount) B"
        }
        return String(format: "%.1f %@", value, units[unitIndex])
    }

    // MARK: - Private Helpers

    private func resetSessionData(sessionID: UInt64) {
        currentSessionID = sessionID
        groupedItems.removeAll()
        observedProcesses.removeAll()
        selectedProcessFilter = nil
        isHelperReachable = true
    }

    private func refreshRegularProcessesIfNeeded() async {
        guard let processDiscovery else { return }
        let currentNow = now()
        if let lastRefresh = lastProcessDiscoveryAt,
           currentNow.timeIntervalSince(lastRefresh) < 5.0
        {
            return
        }
        lastProcessDiscoveryAt = currentNow
        let regularIDs = await processDiscovery.listRegularAppIDs()
        if !regularIDs.isEmpty {
            discoveredRegularProcessIDs = regularIDs
        }
    }

    private func textAndProcessFilteredItems() -> [MonitorConnectionItem] {
        let query = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)

        return groupedItems.filter { item in
            if let selectedProcessFilter, item.processName != selectedProcessFilter {
                return false
            }
            if !query.isEmpty {
                let matchesHost = item.host.localizedCaseInsensitiveContains(query)
                let matchesIP = item.destinationIP.localizedCaseInsensitiveContains(query)
                let matchesDisplay = item.destinationDisplay.localizedCaseInsensitiveContains(query)
                if !matchesHost && !matchesIP && !matchesDisplay {
                    return false
                }
            }
            return true
        }
    }

    private func sortItems(_ items: [MonitorConnectionItem]) -> [MonitorConnectionItem] {
        let indexed = items.enumerated().map { (index: $0.offset, item: $0.element) }
        let key = sortKey
        let direction = sortDirection

        return indexed.sorted { lhs, rhs in
            // Primary invariant: regular apps ALWAYS rank above OS/background services across ALL 3 sort directions.
            if lhs.item.isRegularApp != rhs.item.isRegularApp {
                return lhs.item.isRegularApp
            }

            if direction != .none {
                let comparison = compareSecondary(lhs.item, rhs.item, key: key, direction: direction)
                if comparison != .orderedSame {
                    return comparison == .orderedAscending
                }
            }

            return lhs.index < rhs.index
        }.map(\.item)
    }

    private func compareSecondary(
        _ lhs: MonitorConnectionItem,
        _ rhs: MonitorConnectionItem,
        key: MonitorSortKey,
        direction: MonitorSortDirection
    ) -> ComparisonResult {
        let rawOrder: ComparisonResult
        switch key {
        case .time:
            let lhsTime = lhs.startDate?.timeIntervalSince1970 ?? -.infinity
            let rhsTime = rhs.startDate?.timeIntervalSince1970 ?? -.infinity
            if lhsTime < rhsTime {
                rawOrder = .orderedAscending
            } else if lhsTime > rhsTime {
                rawOrder = .orderedDescending
            } else if lhs.start != rhs.start {
                rawOrder = lhs.start < rhs.start ? .orderedAscending : .orderedDescending
            } else {
                rawOrder = .orderedSame
            }
        case .traffic:
            if lhs.totalTraffic < rhs.totalTraffic {
                rawOrder = .orderedAscending
            } else if lhs.totalTraffic > rhs.totalTraffic {
                rawOrder = .orderedDescending
            } else {
                rawOrder = .orderedSame
            }
        case .process:
            rawOrder = lhs.processName.localizedStandardCompare(rhs.processName)
        }

        guard rawOrder != .orderedSame else { return .orderedSame }
        switch direction {
        case .asc:
            return rawOrder
        case .desc:
            return rawOrder == .orderedAscending ? .orderedDescending : .orderedAscending
        case .none:
            return .orderedSame
        }
    }

    private static func resolvedRouteName(from chains: [String]) -> String {
        let joined = chains
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
            .joined(separator: " -> ")
        return joined.isEmpty ? "direct" : joined
    }

    private static func isVPNRoute(_ routeName: String) -> Bool {
        if routeName.localizedCaseInsensitiveContains("proxy") {
            return true
        }
        return !routeName.localizedCaseInsensitiveContains("direct")
    }

    private static func resolvedProcessName(from rawProcessPath: String) -> String {
        guard !rawProcessPath.isEmpty else {
            return osServiceProcessName
        }
        let basename = URL(fileURLWithPath: rawProcessPath).lastPathComponent
        return basename.isEmpty ? osServiceProcessName : basename
    }

    private static func isRegularProcess(
        processName: String,
        rawProcessPath: String,
        knownRegularIDs: Set<String>?
    ) -> Bool {
        guard processName != osServiceProcessName else {
            return false
        }
        if let knownRegularIDs, knownRegularIDs.contains(processName) {
            return true
        }
        if rawProcessPath.contains(".app/Contents/") {
            return true
        }
        return knownRegularIDs == nil && !rawProcessPath.contains("/")
    }

    private static func formatDestination(host: String, destinationIP: String, port: UInt16) -> String {
        let hostPart = !host.isEmpty ? host : destinationIP
        guard !hostPart.isEmpty else {
            return ":\(port)"
        }
        if hostPart.contains(":"), !hostPart.hasPrefix("[") {
            return "[\(hostPart)]:\(port)"
        }
        return "\(hostPart):\(port)"
    }

    private static func isEarlier(
        candidateDate: Date?,
        candidateRaw: String,
        than existingDate: Date?,
        existingRaw: String
    ) -> Bool {
        switch (candidateDate, existingDate) {
        case (let lhs?, let rhs?):
            return lhs < rhs
        case (.some, .none):
            return true
        case (.none, .some):
            return false
        case (.none, .none):
            return !candidateRaw.isEmpty && candidateRaw < existingRaw
        }
    }
}
