import Foundation
@testable import MavlessokAppKit
import MavlessokCore
import os
import Testing

// MARK: - Test Doubles

private final class InMemorySecretStore: SecretStore, @unchecked Sendable {
    private let lock = OSAllocatedUnfairLock<[UUID: String]>(initialState: [:])

    func saveURL(_ url: String, for id: UUID) throws {
        lock.withLock { $0[id] = url }
    }

    func loadURL(for id: UUID) throws -> String? {
        lock.withLock { $0[id] }
    }

    func deleteURL(for id: UUID) throws {
        _ = lock.withLock { $0.removeValue(forKey: id) }
    }
}

private enum MockViewModelError: Error, LocalizedError, Equatable, Sendable {
    case diskWriteFailed
    case helperUnavailable
    case diagnosticsUnavailable

    var errorDescription: String? {
        switch self {
        case .diskWriteFailed:
            return "Simulated disk write failure"
        case .helperUnavailable:
            return "Simulated helper unavailable"
        case .diagnosticsUnavailable:
            return "Simulated diagnostics unavailable"
        }
    }
}

private final class MockHelperController: HelperControlling, @unchecked Sendable {
    struct ConnectCall: Equatable, Sendable {
        let url: String
        let rules: RoutingRules
        let dataDir: String
        let replace: Bool
    }

    struct RefreshCall: Equatable, Sendable {
        let rules: RoutingRules
        let dataDir: String
    }

    private struct State: Sendable {
        var connected = false
        var helloReplies: [HelloReply] = []
        var currentStatus: SessionStatus = .initial
        var connectionsQueue: [[ConnectionSnapshot]] = []
        var latestConnections: [ConnectionSnapshot] = []
        var fetchConnectionsError: Error?
        var diagnosticsExport = DiagnosticExport(appVersion: "1.2.9", events: [])
        var diagnosticsError: Error?
        var connectCalls: [ConnectCall] = []
        var refreshCalls: [RefreshCall] = []
        var disconnectCount = 0
        var disconnectSocketCount = 0
        var eventLog: [String] = []
        var resetNetworkCount = 0
        var fetchConnectionsCount = 0
        var networkNotifications: [NetworkChangeReason] = []
        var debugLoggingCalls: [Bool] = []
        var connectHandler: (@Sendable (ConnectCall, SessionStatus) async throws -> IPCCommandResult)?
        var refreshHandler: (@Sendable (RoutingRules, String, SessionStatus) -> IPCCommandResult)?
        var pushContinuations: [UUID: AsyncStream<HelperPushEvent>.Continuation] = [:]
    }

    private let lock = OSAllocatedUnfairLock<State>(initialState: State())
    private let externalEventRecorder: OSAllocatedUnfairLock<[String]>?

    init(eventRecorder: OSAllocatedUnfairLock<[String]>? = nil) {
        self.externalEventRecorder = eventRecorder
    }

    var statusStream: AsyncStream<HelperPushEvent> {
        let id = UUID()
        return AsyncStream { continuation in
            lock.withLock { $0.pushContinuations[id] = continuation }
            continuation.onTermination = { [weak self] _ in
                _ = self?.lock.withLock { $0.pushContinuations.removeValue(forKey: id) }
            }
        }
    }

    func setHelloReplies(_ replies: [HelloReply]) {
        lock.withLock { $0.helloReplies = replies }
    }

    func setCurrentStatus(_ status: SessionStatus) {
        lock.withLock { $0.currentStatus = status }
    }

    func enqueueConnections(_ batches: [[ConnectionSnapshot]]) {
        lock.withLock { $0.connectionsQueue.append(contentsOf: batches) }
    }

    func setLatestConnections(_ snapshots: [ConnectionSnapshot]) {
        lock.withLock { $0.latestConnections = snapshots }
    }

    func setFetchConnectionsError(_ error: Error?) {
        lock.withLock { $0.fetchConnectionsError = error }
    }

    func setDiagnosticsExport(_ export: DiagnosticExport) {
        lock.withLock { $0.diagnosticsExport = export }
    }

    func setDiagnosticsError(_ error: Error?) {
        lock.withLock { $0.diagnosticsError = error }
    }

    func setRefreshHandler(_ handler: (@Sendable (RoutingRules, String, SessionStatus) -> IPCCommandResult)?) {
        lock.withLock { $0.refreshHandler = handler }
    }

    func setConnectHandler(_ handler: (@Sendable (ConnectCall, SessionStatus) async throws -> IPCCommandResult)?) {
        lock.withLock { $0.connectHandler = handler }
    }

    func emitPush(_ event: HelperPushEvent) {
        let continuations = lock.withLock { state -> [AsyncStream<HelperPushEvent>.Continuation] in
            if case .sessionStatus(let status) = event {
                state.currentStatus = status
            }
            return Array(state.pushContinuations.values)
        }
        for continuation in continuations {
            continuation.yield(event)
        }
    }

    func finishStreams() {
        let continuations = lock.withLock { state -> [AsyncStream<HelperPushEvent>.Continuation] in
            let all = Array(state.pushContinuations.values)
            state.pushContinuations.removeAll()
            return all
        }
        for continuation in continuations {
            continuation.finish()
        }
    }

    var connectCalls: [ConnectCall] { lock.withLock { $0.connectCalls } }
    var refreshCalls: [RefreshCall] { lock.withLock { $0.refreshCalls } }
    var disconnectCount: Int { lock.withLock { $0.disconnectCount } }
    var disconnectSocketCount: Int { lock.withLock { $0.disconnectSocketCount } }
    var eventLog: [String] { lock.withLock { $0.eventLog } }
    var resetNetworkCount: Int { lock.withLock { $0.resetNetworkCount } }
    var fetchConnectionsCount: Int { lock.withLock { $0.fetchConnectionsCount } }
    var networkNotifications: [NetworkChangeReason] { lock.withLock { $0.networkNotifications } }
    var debugLoggingCalls: [Bool] { lock.withLock { $0.debugLoggingCalls } }

    private func recordEvent(_ name: String) {
        lock.withLock { $0.eventLog.append(name) }
        externalEventRecorder?.withLock { $0.append(name) }
    }

    func connectSocket() async throws {
        lock.withLock { $0.connected = true }
        recordEvent("connectSocket")
    }

    func disconnectSocket() async {
        lock.withLock {
            $0.connected = false
            $0.disconnectSocketCount += 1
        }
        recordEvent("disconnectSocket")
    }

    func reconnect() async throws {
        lock.withLock { $0.connected = true }
        recordEvent("reconnect")
    }

    func hello(appVersion: String) async throws -> HelloReply {
        recordEvent("hello")
        return lock.withLock { state in
            if !state.helloReplies.isEmpty {
                return state.helloReplies.removeFirst()
            }
            return HelloReply(
                helperVersion: appVersion,
                protocolVersion: IPCProtocolConstants.protocolVersion,
                coreVersions: CoreVersions(singBox: "1.13.21", xray: "26.11.9"),
                status: state.currentStatus
            )
        }
    }

    func fetchStatus() async throws -> SessionStatus {
        lock.withLock { $0.currentStatus }
    }

    @discardableResult
    func connectSession(
        url: String,
        rules: RoutingRules,
        dataDir: String,
        replace: Bool
    ) async throws -> IPCCommandResult {
        let call = ConnectCall(url: url, rules: rules, dataDir: dataDir, replace: replace)
        let (handler, statusSnapshot) = lock.withLock { state -> ((@Sendable (ConnectCall, SessionStatus) async throws -> IPCCommandResult)?, SessionStatus) in
            state.connectCalls.append(call)
            return (state.connectHandler, state.currentStatus)
        }
        if let handler {
            let result = try await handler(call, statusSnapshot)
            lock.withLock { $0.currentStatus = result.status }
            return result
        }
        let status = lock.withLock { state -> SessionStatus in
            let nextRevision = state.currentStatus.revision + 1
            let nextSessionID = state.currentStatus.sessionID + 1
            let next = SessionStatus(
                sessionID: nextSessionID,
                revision: nextRevision,
                phase: .starting,
                stage: .configuration
            )
            state.currentStatus = next
            return next
        }
        return IPCCommandResult(ok: true, status: status, message: nil)
    }

    @discardableResult
    func refreshSession(rules: RoutingRules, dataDir: String) async throws -> IPCCommandResult {
        let outcome = lock.withLock { state -> IPCCommandResult in
            state.refreshCalls.append(RefreshCall(rules: rules, dataDir: dataDir))
            if let handler = state.refreshHandler {
                let result = handler(rules, dataDir, state.currentStatus)
                state.currentStatus = result.status
                return result
            }
            return IPCCommandResult(ok: true, status: state.currentStatus, message: nil)
        }
        return outcome
    }

    @discardableResult
    func disconnectSession() async throws -> IPCCommandResult {
        let next = lock.withLock { state -> SessionStatus in
            state.disconnectCount += 1
            let nextStatus = SessionStatus(
                sessionID: state.currentStatus.sessionID,
                revision: state.currentStatus.revision + 1,
                phase: .disconnected,
                stage: .idle
            )
            state.currentStatus = nextStatus
            return nextStatus
        }
        return IPCCommandResult(ok: true, status: next, message: nil)
    }

    @discardableResult
    func resetNetwork() async throws -> IPCCommandResult {
        let next = lock.withLock { state -> SessionStatus in
            state.resetNetworkCount += 1
            let nextStatus = SessionStatus(
                sessionID: state.currentStatus.sessionID,
                revision: state.currentStatus.revision + 1,
                phase: .disconnected,
                stage: .idle
            )
            state.currentStatus = nextStatus
            return nextStatus
        }
        return IPCCommandResult(ok: true, status: next, message: nil)
    }

    func fetchConnections() async throws -> [ConnectionSnapshot] {
        try lock.withLock { state in
            state.fetchConnectionsCount += 1
            if let error = state.fetchConnectionsError {
                throw error
            }
            if !state.connectionsQueue.isEmpty {
                let batch = state.connectionsQueue.removeFirst()
                state.latestConnections = batch
                return batch
            }
            return state.latestConnections
        }
    }

    func fetchDiagnostics(appVersion: String) async throws -> DiagnosticExport {
        try lock.withLock { state in
            if let error = state.diagnosticsError {
                throw error
            }
            return state.diagnosticsExport
        }
    }

    func notifyNetworkChange(_ reason: NetworkChangeReason) async {
        lock.withLock { $0.networkNotifications.append(reason) }
    }

    @discardableResult
    func setDebugLogging(_ enabled: Bool) async throws -> IPCCommandResult {
        let status = lock.withLock { state -> SessionStatus in
            state.debugLoggingCalls.append(enabled)
            return state.currentStatus
        }
        return IPCCommandResult(ok: true, status: status, message: "Debug updated")
    }
}

private final class MockExternalIPFetcher: ExternalIPFetching, @unchecked Sendable {
    private let lock: OSAllocatedUnfairLock<@Sendable () async -> String?>

    init(_ handler: @escaping @Sendable () async -> String?) {
        self.lock = OSAllocatedUnfairLock(initialState: handler)
    }

    func setHandler(_ handler: @escaping @Sendable () async -> String?) {
        lock.withLock { $0 = handler }
    }

    func fetchCurrentIP() async -> String? {
        let handler = lock.withLock { $0 }
        return await handler()
    }
}

private final class MockBypassPinger: BypassPinging, @unchecked Sendable {
    private let lock: OSAllocatedUnfairLock<@Sendable (String) async -> Int?>

    init(_ handler: @escaping @Sendable (String) async -> Int?) {
        self.lock = OSAllocatedUnfairLock(initialState: handler)
    }

    func setHandler(_ handler: @escaping @Sendable (String) async -> Int?) {
        lock.withLock { $0 = handler }
    }

    func measurePing(profileURL: String) async -> Int? {
        let handler = lock.withLock { $0 }
        return await handler(profileURL)
    }
}

private final class MockProcessDiscoverer: ProcessDiscovering, @unchecked Sendable {
    private let lock: OSAllocatedUnfairLock<[DiscoveredProcess]>

    init(processes: [DiscoveredProcess] = []) {
        self.lock = OSAllocatedUnfairLock(initialState: processes)
    }

    func setProcesses(_ processes: [DiscoveredProcess]) {
        lock.withLock { $0 = processes }
    }

    func listProcesses() async -> [DiscoveredProcess] {
        lock.withLock { $0 }
    }
}

private final class MockNetworkEventMonitor: NetworkEventMonitoring, @unchecked Sendable {
    private let lock = OSAllocatedUnfairLock<(@Sendable (NetworkChangeReason) -> Void)?>(initialState: nil)

    func start(onChange: @escaping @Sendable (NetworkChangeReason) -> Void) {
        lock.withLock { $0 = onChange }
    }

    func stop() {
        lock.withLock { $0 = nil }
    }

    func emit(_ reason: NetworkChangeReason) {
        let handler = lock.withLock { $0 }
        handler?(reason)
    }
}

private final class MockRussiaPackSync: RussiaPackSyncing, @unchecked Sendable {
    private struct State: Sendable {
        var ensureBaseCalls: Int = 0
        var updateCalls: Int = 0
    }

    private let lock = OSAllocatedUnfairLock<State>(initialState: State())

    var ensureBaseCalls: Int { lock.withLock { $0.ensureBaseCalls } }
    var updateCalls: Int { lock.withLock { $0.updateCalls } }

    func ensureBase(in dataDir: URL) throws {
        lock.withLock { $0.ensureBaseCalls += 1 }
    }

    func updateFromRemote(in dataDir: URL) async throws {
        lock.withLock { $0.updateCalls += 1 }
    }
}

private final class MockRuleSetSync: RuleSetSyncing, @unchecked Sendable {
    private struct State: Sendable {
        var readyTags: Set<String>
        var downloadCalls: [[String]] = []
        var downloadHandler: (@Sendable ([String], URL, String) async -> [String: Result<URL, Error>])?
    }

    private let lock: OSAllocatedUnfairLock<State>

    init(readyTags: Set<String> = [RuleSetManager.adsRuleSetTag]) {
        self.lock = OSAllocatedUnfairLock(initialState: State(readyTags: readyTags))
    }

    func setDownloadHandler(
        _ handler: @escaping @Sendable ([String], URL, String) async -> [String: Result<URL, Error>]
    ) {
        lock.withLock { $0.downloadHandler = handler }
    }

    func markReady(_ tag: String) {
        _ = lock.withLock { $0.readyTags.insert(tag) }
    }

    var downloadCalls: [[String]] {
        lock.withLock { $0.downloadCalls }
    }

    func resolveRuleSets(rules: RoutingRules, dataDir: URL, now: Date) async -> RuleSetResolution {
        let readyTags = lock.withLock { $0.readyTags }
        var tags: [String] = [RuleSetManager.adsRuleSetTag]
        var seen: Set<String> = [RuleSetManager.adsRuleSetTag]
        if rules.routingMode == .rule {
            for raw in rules.geoRules {
                if let parsed = try? GeoRuleValidator.parseEntry(raw),
                   let spec = parsed.associatedRuleSetSpec,
                   seen.insert(spec.tag).inserted
                {
                    tags.append(spec.tag)
                }
            }
        }

        let geoDir = RuleSetManager.cacheDirectory(in: dataDir)
        var readyPaths: [String: String] = [:]
        var missingRequired: [String] = []
        var missingOptional: [String] = []

        for tag in tags {
            if readyTags.contains(tag) {
                readyPaths[tag] = geoDir.appendingPathComponent("\(tag).srs").path
            } else if RuleSetClassification.isOptionalTag(tag) {
                missingOptional.append(tag)
            } else {
                missingRequired.append(tag)
            }
        }

        return RuleSetResolution(
            readyPaths: readyPaths,
            missingRequired: missingRequired,
            missingOptional: missingOptional,
            staleTags: []
        )
    }

    func downloadAndVerify(tags: [String], dataDir: URL, singBoxPath: String) async -> [String: Result<URL, Error>] {
        let handler = lock.withLock { state -> (@Sendable ([String], URL, String) async -> [String: Result<URL, Error>])? in
            state.downloadCalls.append(tags)
            return state.downloadHandler
        }
        if let handler {
            return await handler(tags, dataDir, singBoxPath)
        }
        let geoDir = RuleSetManager.cacheDirectory(in: dataDir)
        return lock.withLock { state in
            var results: [String: Result<URL, Error>] = [:]
            for tag in tags {
                state.readyTags.insert(tag)
                results[tag] = .success(geoDir.appendingPathComponent("\(tag).srs"))
            }
            return results
        }
    }
}

private final class MockHelperInstallerService: HelperInstalling, @unchecked Sendable {
    private struct State: Sendable {
        var installed: Bool
        var installCalls: Int = 0
        var uninstallCalls: Int = 0
        var installError: Error?
        var uninstallError: Error?
    }

    private let lock: OSAllocatedUnfairLock<State>
    private let externalEventRecorder: OSAllocatedUnfairLock<[String]>?

    init(installed: Bool, eventRecorder: OSAllocatedUnfairLock<[String]>? = nil) {
        self.lock = OSAllocatedUnfairLock(initialState: State(installed: installed))
        self.externalEventRecorder = eventRecorder
    }

    var installCalls: Int { lock.withLock { $0.installCalls } }
    var uninstallCalls: Int { lock.withLock { $0.uninstallCalls } }

    func setInstalled(_ installed: Bool) {
        lock.withLock { $0.installed = installed }
    }

    func isInstalled() -> Bool {
        lock.withLock { $0.installed }
    }

    func install() async throws {
        externalEventRecorder?.withLock { $0.append("install") }
        let err = lock.withLock { state -> Error? in
            state.installCalls += 1
            return state.installError
        }
        if let err { throw err }
        lock.withLock { $0.installed = true }
    }

    func uninstall() async throws {
        externalEventRecorder?.withLock { $0.append("uninstall") }
        let err = lock.withLock { state -> Error? in
            state.uninstallCalls += 1
            return state.uninstallError
        }
        if let err { throw err }
        lock.withLock { $0.installed = false }
    }
}

// MARK: - Suite

@Suite("ViewModels (RoutingViewModel, MonitorViewModel, AppViewModel)")
@MainActor
struct ViewModelsTests {
    private static let sampleVLESSURL = "vless://11111111-1111-1111-1111-111111111111@vpn-one.example.com:443?security=tls&type=ws#Node%20One"
    private static let sampleHy2URL = "hy2://s3cr3tPass@vpn-two.example.com:443,20000-30000?sni=edge.example.com#Node%20Two"

    private func makeTempDir() throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("mavlessok-vmtests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private func makeSnapshot(
        id: String = UUID().uuidString,
        start: String = "2026-12-14T10:00:00Z",
        upload: UInt64 = 0,
        download: UInt64 = 0,
        chains: [String] = ["proxy"],
        rule: String = "rule",
        network: String = "tcp",
        host: String = "example.com",
        destinationIP: String = "",
        destinationPort: UInt16 = 443,
        processPath: String = ""
    ) -> ConnectionSnapshot {
        ConnectionSnapshot(
            id: id,
            start: start,
            upload: upload,
            download: download,
            chains: chains,
            rule: rule,
            metadata: ConnectionMetadata(
                network: network,
                host: host,
                destinationIP: destinationIP,
                destinationPort: destinationPort,
                processPath: processPath
            )
        )
    }

    // MARK: - RoutingViewModel Tests

    @Test("RoutingViewModel enforces 50-step Undo/Redo cap across 55 mutations and clears redo on new edit")
    func routingUndoRedo50StepCap() throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let rulesURL = root.appendingPathComponent("routing.json")
        var callbackCount = 0
        let vm = RoutingViewModel(
            rulesFileURL: rulesURL,
            processDiscovery: MockProcessDiscoverer(),
            onRulesChanged: { _ in callbackCount += 1 }
        )

        #expect(vm.rules == .default)
        #expect(!vm.canUndo)
        #expect(!vm.canRedo)

        for i in 1...55 {
            let summary = vm.addDomain("site\(i).example.com")
            #expect(summary.added == ["site\(i).example.com"])
            #expect(summary.errors.isEmpty)
        }

        #expect(callbackCount == 55)
        #expect(vm.rules.domains.count == 55)
        #expect(vm.undoCount == 50)
        #expect(vm.redoCount == 0)

        for _ in 0..<50 {
            #expect(vm.undo())
        }

        // Oldest 5 steps were evicted from the 50-step stack, so domains 1...5 remain.
        #expect(!vm.canUndo)
        #expect(vm.undoCount == 0)
        #expect(vm.redoCount == 50)
        #expect(vm.rules.domains == (1...5).map { "site\($0).example.com" })

        // Redo 3 steps then apply a new edit -> redo stack must clear.
        #expect(vm.redo())
        #expect(vm.redo())
        #expect(vm.redo())
        #expect(vm.rules.domains.count == 8)
        #expect(vm.redoCount == 47)

        _ = vm.addDomain("fresh.example.org")
        #expect(vm.redoCount == 0)
        #expect(!vm.canRedo)
        #expect(vm.rules.domains.last == "fresh.example.org")
    }

    @Test("RoutingViewModel parses multiline domains, skips duplicates, reports errors, and persists atomically")
    func routingMultilineParsingPresetsAndCasePreservation() throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let rulesURL = root.appendingPathComponent("routing.json")
        var observedRules: [RoutingRules] = []
        let vm = RoutingViewModel(
            rulesFileURL: rulesURL,
            processDiscovery: MockProcessDiscoverer(),
            onRulesChanged: { observedRules.append($0) }
        )

        let result = vm.addDomains(fromMultilineText: "https://youtube.com/watch?v=1\nwww.github.com\ninvalid")
        #expect(result.added == ["youtube.com", "github.com"])
        #expect(result.errors.count == 1)
        #expect(vm.rules.domains == ["youtube.com", "github.com"])
        #expect(vm.lastError != nil)
        #expect(observedRules.count == 1)

        // Duplicate paste does not mutate or push undo
        let dupResult = vm.addDomains(fromMultilineText: "https://www.youtube.com/shorts/123\ngithub.com")
        #expect(dupResult.added.isEmpty)
        #expect(dupResult.skippedDuplicates == ["youtube.com", "github.com"])
        #expect(vm.undoCount == 1)

        // Exact Darwin case preservation for processes ("Python" vs "python")
        let procSummary = vm.addProcesses(fromMultilineText: "Python\npython\nSafari")
        #expect(procSummary.added == ["Python", "python", "Safari"])
        #expect(vm.rules.processes == ["Python", "python", "Safari"])

        // 4 Presets + mode switching
        #expect(vm.russiaPackEnabled)
        vm.setPreset(.telegramCombo, enabled: true)
        vm.setPreset(.discordCombo, enabled: true)
        vm.setPreset(.google, enabled: true)
        #expect(vm.rules.geoRules == ["russia_pack", "telegram_combo", "discord_combo", "geosite:google"])

        vm.russiaPackEnabled = false
        #expect(!vm.isPresetEnabled(.russiaPack))

        vm.setRoutingMode(.global)
        #expect(vm.routingMode == .global)
        #expect(!vm.isRuleModeWithoutEntries)

        // Reload from disk verifies atomic persistence
        let diskRules = RoutingRulesStore().load(from: rulesURL)
        #expect(diskRules == vm.rules)

        // Multiline Geo rules + clear helpers + empty banner state
        let geoBulk = vm.addGeoRules(fromMultilineText: "geosite:netflix\nBAD_GEO\ngeoip:ru\ngeosite:netflix")
        #expect(geoBulk.added == ["geosite:netflix", "geoip:ru"])
        #expect(geoBulk.errors.count == 1)
        #expect(geoBulk.skippedDuplicates == ["geosite:netflix"])

        vm.setRoutingMode(.rule)
        #expect(!vm.isRuleModeWithoutEntries)
        #expect(vm.clearDomains())
        #expect(vm.clearGeoRules())
        #expect(vm.clearProcesses())
        #expect(vm.isRuleModeWithoutEntries)
        #expect(vm.undo())
        #expect(!vm.isRuleModeWithoutEntries)
    }

    @Test("RoutingViewModel leaves rules and Undo/Redo stack unchanged when routing.json save fails")
    func routingAtomicSaveFailureKeepsStateUnchanged() throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let rulesURL = root.appendingPathComponent("routing.json")
        let shouldFailSave = OSAllocatedUnfairLock<Bool>(initialState: false)
        var callbackCount = 0

        let vm = RoutingViewModel(
            rulesFileURL: rulesURL,
            processDiscovery: MockProcessDiscoverer(),
            onRulesChanged: { _ in callbackCount += 1 },
            saveHandler: { rules, url in
                if shouldFailSave.withLock({ $0 }) {
                    throw MockViewModelError.diskWriteFailed
                }
                try RoutingRulesStore().save(rules, to: url)
            }
        )

        _ = vm.addDomain("initial.example.com")
        #expect(vm.rules.domains == ["initial.example.com"])
        #expect(vm.undoCount == 1)
        #expect(callbackCount == 1)

        shouldFailSave.withLock { $0 = true }

        // 1. Add mutation fails on save -> memory and undo stack unchanged
        let failedAdd = vm.addDomain("broken-save.example.com")
        #expect(failedAdd.saveFailed)
        #expect(failedAdd.added.isEmpty)
        #expect(vm.rules.domains == ["initial.example.com"])
        #expect(vm.undoCount == 1)
        #expect(vm.redoCount == 0)
        #expect(vm.lastError != nil)
        #expect(callbackCount == 1)

        // 2. Undo also fails safely when save fails
        #expect(!vm.undo())
        #expect(vm.rules.domains == ["initial.example.com"])
        #expect(vm.undoCount == 1)
        #expect(vm.redoCount == 0)
        #expect(callbackCount == 1)
    }

    @Test("RoutingViewModel refreshes discovered processes, hides already added ones, and preserves case")
    func routingProcessPickerFiltering() async throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let discoverer = MockProcessDiscoverer(processes: [
            DiscoveredProcess(id: "Safari", name: "Safari", isRegularApp: true, bundleIdentifier: "com.apple.Safari"),
            DiscoveredProcess(id: "Terminal", name: "Терминал", isRegularApp: true, bundleIdentifier: "com.apple.Terminal"),
            DiscoveredProcess(id: "Python", name: "Python", isRegularApp: false),
            DiscoveredProcess(id: "python", name: "python", isRegularApp: false)
        ])

        let vm = RoutingViewModel(
            rulesFileURL: root.appendingPathComponent("routing.json"),
            processDiscovery: discoverer
        )

        await vm.refreshProcesses()
        #expect(vm.availableRegularProcesses.map(\.id) == ["Safari", "Terminal"])
        #expect(vm.availableBackgroundProcesses.map(\.id) == ["Python", "python"])

        vm.processSearchQuery = "терм"
        #expect(vm.availableRegularProcesses.map(\.id) == ["Terminal"])

        let added = vm.addDiscoveredProcess(vm.availableRegularProcesses[0])
        #expect(added.added == ["Terminal"])
        #expect(vm.rules.processes == ["Terminal"])
        vm.processSearchQuery = ""
        #expect(vm.availableRegularProcesses.map(\.id) == ["Safari"])
    }

    // MARK: - MonitorViewModel Tests

    @Test("MonitorViewModel deduplicates by 5-part key, filters :53 and block, and computes VPN/DIRECT counts")
    func monitorDeduplicationFilteringAndCounters() {
        let helper = MockHelperController()
        let monitor = MonitorViewModel(helperClient: helper)

        let snapshots: [ConnectionSnapshot] = [
            // Duplicate pair 1 -> sums upload/download, keeps earlier start (09:59:50Z)
            makeSnapshot(
                id: "c1",
                start: "2026-12-14T10:00:05Z",
                upload: 120,
                download: 400,
                chains: ["proxy"],
                rule: "domain_suffix=youtube.com",
                network: "tcp",
                host: "youtube.com",
                destinationPort: 443,
                processPath: "/Applications/Safari.app/Contents/MacOS/Safari"
            ),
            makeSnapshot(
                id: "c2",
                start: "2026-12-14T09:59:50Z",
                upload: 80,
                download: 600,
                chains: ["proxy"],
                rule: "domain_suffix=youtube.com",
                network: "TCP",
                host: "youtube.com",
                destinationPort: 443,
                processPath: "/Applications/Safari.app/Contents/MacOS/Safari"
            ),
            // Direct flow (kept)
            makeSnapshot(
                id: "c3",
                start: "2026-12-14T10:00:01Z",
                upload: 50,
                download: 150,
                chains: ["direct"],
                rule: "default",
                network: "tcp",
                host: "ya.ru",
                destinationPort: 443,
                processPath: ""
            ),
            // Filtered out: port 53 DNS
            makeSnapshot(
                id: "c4",
                start: "2026-12-14T10:00:02Z",
                upload: 10,
                download: 20,
                chains: ["proxy"],
                rule: "hijack-dns",
                network: "udp",
                host: "1.1.1.1",
                destinationPort: 53,
                processPath: "/Applications/Safari.app/Contents/MacOS/Safari"
            ),
            // Filtered out: block route
            makeSnapshot(
                id: "c5",
                start: "2026-12-14T10:00:03Z",
                upload: 10,
                download: 20,
                chains: ["block"],
                rule: "geosite-category-ads-all",
                network: "tcp",
                host: "ads.example.com",
                destinationPort: 443,
                processPath: "/Applications/Safari.app/Contents/MacOS/Safari"
            )
        ]

        monitor.applyConnections(snapshots, sessionID: 1, regularProcessIDs: ["Safari"])

        #expect(monitor.vpnCount == 1)
        #expect(monitor.directCount == 1)
        #expect(monitor.countsSummary == "VPN: 1 | DIRECT: 1")
        #expect(monitor.connections.count == 2)

        let safariRow = monitor.connections.first { $0.processName == "Safari" }
        #expect(safariRow?.upload == 200)
        #expect(safariRow?.download == 1000)
        #expect(safariRow?.start == "2026-12-14T09:59:50Z")
        #expect(safariRow?.isVPN == true)
        #expect(safariRow?.isRegularApp == true)

        let osRow = monitor.connections.first { $0.processName == "Служба ОС" }
        #expect(osRow?.isVPN == false)
        #expect(osRow?.isRegularApp == false)

        // Route filter & search filter
        monitor.routeFilter = .direct
        #expect(monitor.connections.count == 1)
        #expect(monitor.connections.first?.host == "ya.ru")
        #expect(monitor.vpnCount == 1)
        #expect(monitor.directCount == 1)

        monitor.routeFilter = .all
        monitor.searchQuery = "youtube"
        #expect(monitor.connections.count == 1)
        #expect(monitor.connections.first?.processName == "Safari")
    }

    @Test("MonitorViewModel ranks regular apps above OS service across desc, asc, and none in all sort keys")
    func monitorSortingPrimaryGroupInvariant() {
        let helper = MockHelperController()
        let monitor = MonitorViewModel(helperClient: helper)

        // Deliberately give "Служба ОС" MORE traffic and earlier/later timestamps and alphabetical ordering
        // so only primary sort (regular > OS service) keeps Safari on top across all 3 directions.
        let snapshots = [
            makeSnapshot(
                id: "os-1",
                start: "2026-12-14T10:05:00Z",
                upload: 10_000,
                download: 50_000,
                chains: ["direct"],
                host: "a-service.example.com",
                destinationPort: 443,
                processPath: ""
            ),
            makeSnapshot(
                id: "safari-low",
                start: "2026-12-14T10:00:00Z",
                upload: 10,
                download: 20,
                chains: ["proxy"],
                host: "z-safari.example.com",
                destinationPort: 443,
                processPath: "/Applications/Safari.app/Contents/MacOS/Safari"
            ),
            makeSnapshot(
                id: "curl-mid",
                start: "2026-12-14T10:02:00Z",
                upload: 5_000,
                download: 5_000,
                chains: ["proxy"],
                host: "curl.example.com",
                destinationPort: 443,
                processPath: "/usr/bin/curl"
            )
        ]

        monitor.applyConnections(snapshots, sessionID: 1, regularProcessIDs: ["Safari"])

        for key in MonitorSortKey.allCases {
            for direction in MonitorSortDirection.allCases {
                monitor.sortKey = key
                monitor.sortDirection = direction
                let ordered = monitor.connections
                #expect(ordered.count == 3)
                #expect(ordered.first?.processName == "Safari", "Expected Safari first for \(key) \(direction)")
                let safariIndex = ordered.firstIndex { $0.processName == "Safari" }!
                let osIndex = ordered.firstIndex { $0.processName == "Служба ОС" }!
                #expect(safariIndex < osIndex, "Expected Safari above Служба ОС for \(key) \(direction)")
            }
        }
    }

    @Test("MonitorViewModel accumulates process history within a session and resets on sessionID change")
    func monitorProcessHistoryResetsOnSessionIDChange() {
        let helper = MockHelperController()
        let monitor = MonitorViewModel(helperClient: helper)

        // Tick 1 (session 1): Safari + curl
        monitor.applyConnections([
            makeSnapshot(host: "a.com", processPath: "/Applications/Safari.app/Contents/MacOS/Safari"),
            makeSnapshot(host: "b.com", processPath: "/usr/bin/curl")
        ], sessionID: 1, regularProcessIDs: ["Safari"])
        #expect(Set(monitor.observedProcesses) == Set(["Safari", "curl"]))

        // Tick 2 (session 1): Safari closes, Telegram opens -> Safari still retained in session 1 history
        monitor.applyConnections([
            makeSnapshot(host: "c.com", processPath: "/Applications/Telegram.app/Contents/MacOS/Telegram")
        ], sessionID: 1, regularProcessIDs: ["Safari", "Telegram"])
        #expect(Set(monitor.observedProcesses) == Set(["Safari", "curl", "Telegram"]))

        monitor.selectedProcessFilter = "Safari"
        #expect(monitor.connections.isEmpty)

        // Session changes to 2 -> accumulated process history and process filter reset cleanly
        monitor.applyConnections([
            makeSnapshot(host: "d.com", processPath: "/Applications/Firefox.app/Contents/MacOS/Firefox")
        ], sessionID: 2, regularProcessIDs: ["Firefox"])
        #expect(monitor.observedProcesses == ["Firefox"])
        #expect(monitor.selectedProcessFilter == nil)
        #expect(monitor.connections.count == 1)
    }

    @Test("MonitorViewModel polls at configured interval and stops cleanly on stopPolling")
    func monitorPollingLifecycleAndErrorRetention() async throws {
        let helper = MockHelperController()
        helper.enqueueConnections([
            [makeSnapshot(host: "first.example.com", processPath: "/Applications/Safari.app/Contents/MacOS/Safari")]
        ])

        let monitor = MonitorViewModel(
            helperClient: helper,
            pollInterval: .milliseconds(30)
        )
        monitor.handleSessionStatus(SessionStatus(sessionID: 1, revision: 1, phase: .ready, stage: .verifiedDNS))
        monitor.startPolling()

        for _ in 0..<30 where helper.fetchConnectionsCount < 2 {
            try await Task.sleep(for: .milliseconds(15))
        }
        #expect(helper.fetchConnectionsCount >= 2)
        #expect(monitor.isHelperReachable)
        #expect(monitor.connections.map(\.host) == ["first.example.com"])

        // Error preserves last received data and marks helper unreachable
        helper.setFetchConnectionsError(MockViewModelError.helperUnavailable)
        let prevCount = helper.fetchConnectionsCount
        for _ in 0..<30 where helper.fetchConnectionsCount == prevCount {
            try await Task.sleep(for: .milliseconds(15))
        }
        try await Task.sleep(for: .milliseconds(25))
        #expect(!monitor.isHelperReachable)
        #expect(monitor.connections.map(\.host) == ["first.example.com"])

        monitor.stopPolling()
        let countAfterStop = helper.fetchConnectionsCount
        try await Task.sleep(for: .milliseconds(100))
        #expect(helper.fetchConnectionsCount == countAfterStop)

        // Verify duration & bytes formatters (`docs/04` §3) and disconnect history reset
        let baseDate = Date(timeIntervalSince1970: 1_700_000_000)
        #expect(MonitorViewModel.formatDuration(from: baseDate, now: baseDate.addingTimeInterval(12)) == "12s")
        #expect(MonitorViewModel.formatDuration(from: baseDate, now: baseDate.addingTimeInterval(190)) == "3m 10s")
        #expect(MonitorViewModel.formatDuration(from: baseDate, now: baseDate.addingTimeInterval(3900)) == "1h 05m")
        #expect(MonitorViewModel.formatBytes(512) == "512 B")
        #expect(MonitorViewModel.formatBytes(2048) == "2.0 KB")

        monitor.handleSessionStatus(SessionStatus(sessionID: 1, revision: 2, phase: .disconnected, stage: .idle))
        #expect(monitor.observedProcesses.isEmpty)
        #expect(monitor.connections.isEmpty)
    }

    // MARK: - AppViewModel Tests

    @Test("AppViewModel drops stale status revisions and resets tracking on helper reconnect")
    func appViewModelRevisionGuardAndReconnectReset() async throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let helper = MockHelperController()
        helper.setHelloReplies([
            HelloReply(
                helperVersion: "1.2.9",
                protocolVersion: 1,
                coreVersions: CoreVersions(singBox: "1.13.21", xray: "26.11.9"),
                status: SessionStatus(sessionID: 1, revision: 3, phase: .ready, stage: .verifiedDNS)
            ),
            // After daemon restart, revision starts back at 1
            HelloReply(
                helperVersion: "1.2.9",
                protocolVersion: 1,
                coreVersions: CoreVersions(singBox: "1.13.21", xray: "26.11.9"),
                status: SessionStatus(sessionID: 1, revision: 1, phase: .disconnected, stage: .idle)
            )
        ])

        let appVM = makeAppViewModel(root: root, helper: helper)
        await appVM.start()
        defer { appVM.stop(); helper.finishStreams() }

        #expect(appVM.status == SessionStatus(sessionID: 1, revision: 3, phase: .ready, stage: .verifiedDNS))

        // Push higher revision -> accepted
        helper.emitPush(.sessionStatus(SessionStatus(sessionID: 1, revision: 5, phase: .degraded, stage: .dnsProbe)))
        try await Task.sleep(for: .milliseconds(40))
        #expect(appVM.status.revision == 5)
        #expect(appVM.phase == .degraded)

        // Push stale revision <= 5 -> dropped
        helper.emitPush(.sessionStatus(SessionStatus(sessionID: 1, revision: 5, phase: .disconnected, stage: .idle)))
        helper.emitPush(.sessionStatus(SessionStatus(sessionID: 1, revision: 4, phase: .failed, stage: .coreExit, detail: "stale")))
        try await Task.sleep(for: .milliseconds(40))
        #expect(appVM.status.revision == 5)
        #expect(appVM.phase == .degraded)

        // Reconnect after helper restart resets revision tracking and accepts revision 1
        try await appVM.reconnectHelper()
        #expect(appVM.status.revision == 1)
        #expect(appVM.phase == .disconnected)
    }

    @Test("AppViewModel ignores stale ExternalIP and BypassPing responses after sessionID or profile change")
    func appViewModelSessionBoundExternalIPAndPing() async throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let helper = MockHelperController()
        let ipFetchCall = OSAllocatedUnfairLock<Int>(initialState: 0)
        let pingCall = OSAllocatedUnfairLock<Int>(initialState: 0)
        let session1Gate = AsyncGate()

        let ipFetcher = MockExternalIPFetcher {
            let index = ipFetchCall.withLock { val -> Int in
                val += 1
                return val
            }
            if index == 1 {
                await session1Gate.wait()
                return "198.51.100.1"
            }
            return "203.0.113.2"
        }

        let pinger = MockBypassPinger { _ in
            let index = pingCall.withLock { val -> Int in
                val += 1
                return val
            }
            if index == 1 {
                await session1Gate.wait()
                return 999
            }
            return 24
        }

        let appVM = makeAppViewModel(
            root: root,
            helper: helper,
            externalIPService: ipFetcher,
            bypassPingService: pinger
        )
        _ = try appVM.addProfile(name: "Node 1", url: Self.sampleVLESSURL)
        await appVM.start()
        defer { appVM.stop(); helper.finishStreams() }

        // Enter ready for sessionID = 1 -> triggers slow ExternalIP & Ping for session 1
        helper.emitPush(.sessionStatus(SessionStatus(sessionID: 1, revision: 2, phase: .ready, stage: .verifiedDNS)))
        for _ in 0..<40 where ipFetchCall.withLock({ $0 }) < 1 || pingCall.withLock({ $0 }) < 1 {
            try await Task.sleep(for: .milliseconds(10))
        }

        // Transition to sessionID = 2 before session 1 probes return
        helper.emitPush(.sessionStatus(SessionStatus(sessionID: 2, revision: 4, phase: .ready, stage: .verifiedDNS)))
        for _ in 0..<40 where appVM.externalIP != "203.0.113.2" || appVM.pingMillis != 24 {
            try await Task.sleep(for: .milliseconds(10))
        }

        // Now release slow session 1 probes -> their stale results MUST be ignored!
        session1Gate.open()
        try await Task.sleep(for: .milliseconds(50))

        #expect(appVM.status.sessionID == 2)
        #expect(appVM.externalIP == "203.0.113.2")
        #expect(appVM.pingMillis == 24)

        // Switching profile while ready also invalidates in-flight IP/ping for old profile
        let p2 = try appVM.addProfile(name: "Node 2", url: Self.sampleHy2URL)
        let profileSwitchGate = AsyncGate()
        ipFetcher.setHandler {
            await profileSwitchGate.wait()
            return "198.51.100.222"
        }
        pinger.setHandler { _ in
            await profileSwitchGate.wait()
            return 777
        }
        appVM.refreshPing()
        await appVM.selectProfile(id: p2.id)
        profileSwitchGate.open()
        try await Task.sleep(for: .milliseconds(40))
        #expect(appVM.pingMillis != 777)
        #expect(appVM.externalIP != "198.51.100.222")
    }

    @Test("AppViewModel caps log buffer at 250 entries and sanitizes diagnostic export")
    func appViewModelLogCapAndDiagnosticPrivacy() async throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let helper = MockHelperController()
        helper.setDiagnosticsExport(
            DiagnosticExport(
                appVersion: "1.2.9",
                events: [
                    DiagnosticEvent(
                        utc: "2026-12-14T10:00:00Z",
                        sessionID: 1,
                        kind: "verified_dns",
                        dnsID: 42,
                        outbound: "remote-dns via proxy",
                        mode: .rule
                    )
                ]
            )
        )

        let appVM = makeAppViewModel(root: root, helper: helper)
        _ = try appVM.addProfile(name: "Secret Node", url: Self.sampleVLESSURL)
        _ = appVM.routingViewModel.addDomain("private-user-site.example")
        _ = appVM.routingViewModel.addProcess("SecretProcessName")

        for i in 1...300 {
            appVM.appendLog(level: .info, message: "Log line \(i)")
        }

        #expect(appVM.logs.count == 250)
        #expect(appVM.logs.first?.message == "Log line 51")
        #expect(appVM.logs.last?.message == "Log line 300")
        #expect(appVM.logs.last?.formattedLine.hasPrefix("[") == true)

        let exportedData = try await appVM.exportDiagnostics()
        let exportedJSON = try #require(String(data: exportedData, encoding: .utf8))
        #expect(exportedJSON.contains("verified_dns"))
        #expect(exportedJSON.contains("1.2.9"))
        #expect(!exportedJSON.contains("11111111-1111-1111-1111-111111111111"))
        #expect(!exportedJSON.contains("vpn-one.example.com"))
        #expect(!exportedJSON.contains("vless://"))
        #expect(!exportedJSON.contains("Secret Node"))
        #expect(!exportedJSON.contains("private-user-site.example"))
        #expect(!exportedJSON.contains("SecretProcessName"))
    }

    @Test("AppViewModel replaces active session on profile switch and refreshes pending_rules after .srs sync")
    func appViewModelProfileReplaceAndPendingRulesRefresh() async throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let helper = MockHelperController()
        let russiaPack = MockRussiaPackSync()
        let ruleSetSync = MockRuleSetSync(readyTags: [RuleSetManager.adsRuleSetTag])
        let downloadGate = AsyncGate()

        ruleSetSync.setDownloadHandler { tags, dataDir, _ in
            await downloadGate.wait()
            for tag in tags {
                ruleSetSync.markReady(tag)
            }
            let geoDir = RuleSetManager.cacheDirectory(in: dataDir)
            return Dictionary(uniqueKeysWithValues: tags.map { ($0, .success(geoDir.appendingPathComponent("\($0).srs"))) })
        }

        helper.setRefreshHandler { rules, _, current in
            if rules.geoRules.contains("geosite:netflix") && !ruleSetSync.downloadCalls.isEmpty {
                return IPCCommandResult(ok: true, status: current, message: nil)
            }
            if rules.geoRules.contains("geosite:netflix") {
                return IPCCommandResult(ok: true, status: current, message: "Новые правила ожидают списки: geosite-netflix")
            }
            return IPCCommandResult(ok: true, status: current, message: nil)
        }

        let appVM = makeAppViewModel(
            root: root,
            helper: helper,
            russiaPackSync: russiaPack,
            ruleSetSync: ruleSetSync
        )
        let p1 = try appVM.addProfile(name: "One", url: Self.sampleVLESSURL)
        let p2 = try appVM.addProfile(name: "Two", url: Self.sampleHy2URL)
        #expect(appVM.selectedProfileID == p1.id)

        await appVM.start()
        defer { appVM.stop(); helper.finishStreams() }

        for _ in 0..<40 where russiaPack.updateCalls < 1 {
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(russiaPack.ensureBaseCalls >= 1)
        #expect(russiaPack.updateCalls >= 1)

        // Move session to .ready
        helper.emitPush(.sessionStatus(SessionStatus(sessionID: 1, revision: 2, phase: .ready, stage: .verifiedDNS)))
        try await Task.sleep(for: .milliseconds(30))

        // Switch profile in .ready -> triggers replace connectSession
        await appVM.selectProfile(id: p2.id)
        #expect(helper.connectCalls.count == 1)
        #expect(helper.connectCalls.first?.url == p2.url)
        #expect(helper.connectCalls.first?.replace == true)

        // Return to .ready after replace
        helper.emitPush(.sessionStatus(SessionStatus(sessionID: 2, revision: 5, phase: .ready, stage: .verifiedDNS)))
        try await Task.sleep(for: .milliseconds(30))

        // Live edit adding required geosite:netflix -> initial refresh + background .srs download -> automatic second refresh!
        let addSummary = appVM.routingViewModel.addGeoRule("geosite:netflix")
        #expect(addSummary.added == ["geosite:netflix"])

        for _ in 0..<40 where ruleSetSync.downloadCalls.isEmpty {
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(helper.refreshCalls.count == 1)
        #expect(ruleSetSync.downloadCalls.contains { $0.contains("geosite-netflix") })

        downloadGate.open()
        for _ in 0..<40 where helper.refreshCalls.count < 2 {
            try await Task.sleep(for: .milliseconds(15))
        }
        #expect(helper.refreshCalls.count == 2)
    }

    @Test("AppViewModel detects helper version mismatch and clears it after installHelper")
    func appViewModelHelperVersionMismatchAndInstall() async throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let helper = MockHelperController()
        helper.setHelloReplies([
            HelloReply(
                helperVersion: "0.9.0",
                protocolVersion: 1,
                coreVersions: CoreVersions(singBox: "1.13.21", xray: "26.11.9"),
                status: .initial
            ),
            HelloReply(
                helperVersion: "1.2.9",
                protocolVersion: 1,
                coreVersions: CoreVersions(singBox: "1.13.21", xray: "26.11.9"),
                status: .initial
            )
        ])

        let installer = MockHelperInstallerService(installed: true)
        let appVM = makeAppViewModel(
            root: root,
            helper: helper,
            helperInstaller: installer,
            appVersion: "1.2.9"
        )

        await appVM.start()
        defer { appVM.stop(); helper.finishStreams() }

        #expect(appVM.isHelperInstalled)
        #expect(!appVM.needsHelperInstall)
        #expect(appVM.needsHelperUpdate)
        #expect(appVM.helperVersion == "0.9.0")

        await appVM.installHelper()
        #expect(installer.installCalls == 1)
        #expect(appVM.helperVersion == "1.2.9")
        #expect(!appVM.needsHelperUpdate)
    }

    @Test("AppViewModel forwards network changes, toggles debug.enabled marker, and cancels connect with disconnect")
    func appViewModelNetworkEventsDebugLoggingAndDisconnect() async throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let helper = MockHelperController()
        let networkMonitor = MockNetworkEventMonitor()
        let appVM = makeAppViewModel(
            root: root,
            helper: helper,
            networkMonitor: networkMonitor
        )
        _ = try appVM.addProfile(name: "Primary", url: Self.sampleVLESSURL)

        await appVM.start()
        defer { appVM.stop(); helper.finishStreams() }

        // 1. Connect then disconnect
        await appVM.connect()
        #expect(helper.connectCalls.count == 1)
        #expect(appVM.phase == .starting)

        // 2. Network monitor events forward to helper while operational
        networkMonitor.emit(.wake)
        networkMonitor.emit(.pathChanged)
        for _ in 0..<40 where helper.networkNotifications.count < 2 {
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(helper.networkNotifications == [.wake, .pathChanged])

        // 3. Disconnect works even during .starting
        await appVM.disconnect()
        #expect(helper.disconnectCount == 1)
        #expect(appVM.phase == .disconnected)

        // 4. Debug logging toggles local marker and helper IPC
        let markerURL = root.appendingPathComponent("logs/debug.enabled")
        await appVM.setDebugLoggingEnabled(true)
        #expect(appVM.debugLoggingEnabled)
        #expect(FileManager.default.fileExists(atPath: markerURL.path))
        #expect(helper.debugLoggingCalls == [true])
        #expect(appVM.logs.last?.message.contains("Дебаг-логи включены.") == true)

        await appVM.setDebugLoggingEnabled(false)
        #expect(!appVM.debugLoggingEnabled)
        #expect(!FileManager.default.fileExists(atPath: markerURL.path))
        #expect(helper.debugLoggingCalls == [true, false])
    }

    @Test("Round 1: Rule undo clears pendingRules, Xray skips .srs pending_rules refresh, and failed refresh does not log success")
    func round1PendingRulesCleanupAndXrayGating() async throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        // Part A: Undo after adding missing required geosite clears hasPendingRules and suppresses extra refresh even when optional tags download
        let helper = MockHelperController()
        let ruleSetSync = MockRuleSetSync(readyTags: []) // ads optional tag + netflix required tag both missing
        let netflixGate = AsyncGate()

        ruleSetSync.setDownloadHandler { tags, dataDir, _ in
            if tags.contains("geosite-netflix") {
                await netflixGate.wait()
            }
            for tag in tags {
                ruleSetSync.markReady(tag)
            }
            let geoDir = RuleSetManager.cacheDirectory(in: dataDir)
            return Dictionary(uniqueKeysWithValues: tags.map { ($0, .success(geoDir.appendingPathComponent("\($0).srs"))) })
        }

        let appVM = makeAppViewModel(
            root: root,
            helper: helper,
            ruleSetSync: ruleSetSync
        )
        _ = try appVM.addProfile(name: "SingBox", url: Self.sampleVLESSURL)
        await appVM.start()
        defer { appVM.stop(); helper.finishStreams() }

        for _ in 0..<40 where ruleSetSync.downloadCalls.isEmpty {
            try await Task.sleep(for: .milliseconds(10))
        }

        helper.emitPush(.sessionStatus(SessionStatus(sessionID: 1, revision: 2, phase: .ready, stage: .verifiedDNS)))
        try await Task.sleep(for: .milliseconds(25))

        // Force ads optional tag stale/missing again so undo still triggers optional download path
        let ruleSetSync2 = MockRuleSetSync(readyTags: [])
        let optionalGate = AsyncGate()
        ruleSetSync2.setDownloadHandler { tags, dataDir, _ in
            if tags.contains("geosite-netflix") {
                await netflixGate.wait()
            } else {
                await optionalGate.wait()
            }
            for tag in tags {
                ruleSetSync2.markReady(tag)
            }
            let geoDir = RuleSetManager.cacheDirectory(in: dataDir)
            return Dictionary(uniqueKeysWithValues: tags.map { ($0, .success(geoDir.appendingPathComponent("\($0).srs"))) })
        }
        let appVMUndo = makeAppViewModel(root: root.appendingPathComponent("undo"), helper: helper, ruleSetSync: ruleSetSync2)
        _ = try appVMUndo.addProfile(name: "SingBox", url: Self.sampleVLESSURL)
        await appVMUndo.start()
        defer { appVMUndo.stop() }
        helper.emitPush(.sessionStatus(SessionStatus(sessionID: 1, revision: 3, phase: .ready, stage: .verifiedDNS)))
        try await Task.sleep(for: .milliseconds(25))

        let baselineRefreshCount = helper.refreshCalls.count
        _ = appVMUndo.routingViewModel.addGeoRule("geosite:netflix")
        for _ in 0..<40 where !appVMUndo.hasPendingRules {
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(appVMUndo.hasPendingRules)
        #expect(helper.refreshCalls.count == baselineRefreshCount + 1)

        // Undo removes geosite:netflix before its download finishes -> hasPendingRules clears and no third refresh triggers after optional download completes
        #expect(appVMUndo.routingViewModel.undo())
        try await Task.sleep(for: .milliseconds(30))
        #expect(!appVMUndo.hasPendingRules)
        #expect(helper.refreshCalls.count == baselineRefreshCount + 2)
        optionalGate.open()
        netflixGate.open()
        try await Task.sleep(for: .milliseconds(50))
        #expect(!appVMUndo.hasPendingRules)
        #expect(helper.refreshCalls.count == baselineRefreshCount + 2)

        // Part B: Failed post-download refreshSession (ok: false) must NOT log success message
        let failHelper = MockHelperController()
        let failSync = MockRuleSetSync(readyTags: [RuleSetManager.adsRuleSetTag])
        failHelper.setRefreshHandler { rules, _, status in
            if rules.geoRules.contains("geosite:hulu") && failSync.downloadCalls.isEmpty {
                return IPCCommandResult(ok: true, status: status, message: "Новые правила ожидают списки: geosite-hulu")
            }
            return IPCCommandResult(ok: false, status: status, message: "Apply failed in helper")
        }
        let failVM = makeAppViewModel(root: root.appendingPathComponent("fail-refresh"), helper: failHelper, ruleSetSync: failSync)
        _ = try failVM.addProfile(name: "SingBox", url: Self.sampleVLESSURL)
        await failVM.start()
        defer { failVM.stop(); failHelper.finishStreams() }
        failHelper.emitPush(.sessionStatus(SessionStatus(sessionID: 1, revision: 2, phase: .ready, stage: .verifiedDNS)))
        try await Task.sleep(for: .milliseconds(25))

        _ = failVM.routingViewModel.addGeoRule("geosite:hulu")
        for _ in 0..<40 where failHelper.refreshCalls.count < 2 {
            try await Task.sleep(for: .milliseconds(15))
        }
        #expect(!failVM.logs.contains { $0.level == .success && $0.message.contains("отложенные правила применены") })
        #expect(failVM.logs.contains { $0.level == .error && $0.message == "Apply failed in helper" })

        // Part C: Active Xray Reality profile never sets hasPendingRules or fires second .srs refreshSession
        let xrayURL = "vless://11111111-1111-1111-1111-111111111111@xray.example.com:443?security=reality&pbk=testpublickey&sni=example.com#Xray"
        let xrayHelper = MockHelperController()
        let xraySync = MockRuleSetSync(readyTags: [RuleSetManager.adsRuleSetTag])
        let xrayVM = makeAppViewModel(root: root.appendingPathComponent("xray"), helper: xrayHelper, ruleSetSync: xraySync)
        _ = try xrayVM.addProfile(name: "Xray", url: xrayURL)
        await xrayVM.start()
        defer { xrayVM.stop(); xrayHelper.finishStreams() }
        xrayHelper.emitPush(.sessionStatus(SessionStatus(sessionID: 1, revision: 2, phase: .ready, stage: .verifiedDNS)))
        try await Task.sleep(for: .milliseconds(25))

        _ = xrayVM.routingViewModel.addGeoRule("geosite:netflix")
        for _ in 0..<40 where xraySync.downloadCalls.isEmpty {
            try await Task.sleep(for: .milliseconds(10))
        }
        try await Task.sleep(for: .milliseconds(50))
        #expect(!xrayVM.hasPendingRules)
        #expect(xrayHelper.refreshCalls.count == 1)
    }

    @Test("Round 1: installHelper disconnects active helper socket before running installer")
    func round1InstallHelperDisconnectsSocketFirst() async throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let timeline = OSAllocatedUnfairLock<[String]>(initialState: [])
        let helper = MockHelperController(eventRecorder: timeline)
        let installer = MockHelperInstallerService(installed: true, eventRecorder: timeline)
        helper.setHelloReplies([
            HelloReply(
                helperVersion: "0.9.0",
                protocolVersion: 1,
                coreVersions: CoreVersions(singBox: "1.13.21", xray: "26.11.9"),
                status: .initial
            ),
            HelloReply(
                helperVersion: "1.2.9",
                protocolVersion: 1,
                coreVersions: CoreVersions(singBox: "1.13.21", xray: "26.11.9"),
                status: .initial
            )
        ])

        let appVM = makeAppViewModel(
            root: root,
            helper: helper,
            helperInstaller: installer,
            appVersion: "1.2.9"
        )
        await appVM.start()
        defer { appVM.stop(); helper.finishStreams() }
        timeline.withLock { $0.removeAll() }

        await appVM.installHelper()
        let events = timeline.withLock { $0 }
        #expect(events == ["disconnectSocket", "install", "connectSocket", "hello"])
        #expect(helper.disconnectSocketCount == 1)
        #expect(appVM.helperVersion == "1.2.9")
        #expect(!appVM.needsHelperUpdate)
    }

    @Test("Round 1: replaceSession sets isActionInFlight and blocks overlapping replace while disconnect remains unblocked")
    func round1ReplaceSessionInFlightGuard() async throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let helper = MockHelperController()
        let replaceStarted = AsyncGate()
        let replaceRelease = AsyncGate()

        helper.setConnectHandler { call, current in
            if call.replace {
                replaceStarted.open()
                await replaceRelease.wait()
            }
            return IPCCommandResult(
                ok: true,
                status: SessionStatus(
                    sessionID: current.sessionID + 1,
                    revision: current.revision + 1,
                    phase: .starting,
                    stage: .configuration
                ),
                message: nil
            )
        }

        let appVM = makeAppViewModel(root: root, helper: helper)
        let p1 = try appVM.addProfile(name: "One", url: Self.sampleVLESSURL)
        let p2 = try appVM.addProfile(name: "Two", url: Self.sampleHy2URL)
        let p3 = try appVM.addProfile(name: "Three", url: Self.sampleVLESSURL)
        #expect(appVM.selectedProfileID == p1.id)

        await appVM.start()
        defer { appVM.stop(); helper.finishStreams() }
        helper.emitPush(.sessionStatus(SessionStatus(sessionID: 1, revision: 2, phase: .ready, stage: .verifiedDNS)))
        try await Task.sleep(for: .milliseconds(25))

        let switchTask = Task { @MainActor in
            await appVM.selectProfile(id: p2.id)
        }
        await replaceStarted.wait()

        #expect(appVM.isActionInFlight)
        #expect(appVM.isProfilePickerDisabled)
        #expect(appVM.selectedProfileID == p2.id)

        // Concurrent selectProfile while replace is in flight must not start a second replace call
        await appVM.selectProfile(id: p3.id)
        #expect(helper.connectCalls.count == 1)
        #expect(appVM.selectedProfileID == p2.id)

        // Disconnect remains unblocked even while replace is in flight
        await appVM.disconnect()
        #expect(helper.disconnectCount == 1)
        #expect(appVM.phase == .disconnected)

        replaceRelease.open()
        await switchTask.value
        #expect(!appVM.isActionInFlight)
        #expect(!appVM.isProfilePickerDisabled)
        #expect(helper.connectCalls.count == 1)
        #expect(appVM.phase == .disconnected)
    }

    @Test("Round 1: MonitorViewModel resets isHelperReachable on disconnect so banner shows waiting message")
    func round1MonitorHelperReachableResetsOnDisconnect() async {
        let helper = MockHelperController()
        helper.setFetchConnectionsError(MockViewModelError.helperUnavailable)

        let monitor = MonitorViewModel(helperClient: helper)
        monitor.handleSessionStatus(SessionStatus(sessionID: 1, revision: 1, phase: .ready, stage: .verifiedDNS))
        await monitor.pollOnce()

        #expect(!monitor.isHelperReachable)
        #expect(monitor.bannerMessage == "Связь с контроллером потеряна. Показаны последние полученные данные.")

        monitor.handleSessionStatus(SessionStatus(sessionID: 1, revision: 2, phase: .disconnected, stage: .idle))
        #expect(monitor.isHelperReachable)
        #expect(!monitor.isSessionActive)
        #expect(monitor.bannerMessage == "Монитор ждёт активную сессию.")
    }

    @Test("MonitorViewModel.pollOnce does not clobber isHelperReachable after disconnected arrives mid-poll")
    func monitorPollOnceDisconnectRaceDoesNotClobberReachable() async throws {
        let gate = AsyncGate()
        let pollStarted = AsyncGate()
        let helper = RaceMockHelperController(onFetchConnections: {
            pollStarted.open()
            await gate.wait()
            throw MockViewModelError.helperUnavailable
        })

        let monitor = MonitorViewModel(helperClient: helper)
        monitor.handleSessionStatus(SessionStatus(sessionID: 1, revision: 1, phase: .ready, stage: .verifiedDNS))

        let pollTask = Task { @MainActor in
            await monitor.pollOnce()
        }
        await pollStarted.wait()

        // Session disconnects while fetchConnections() is suspended in flight.
        monitor.handleSessionStatus(SessionStatus(sessionID: 1, revision: 2, phase: .disconnected, stage: .idle))
        #expect(monitor.isHelperReachable)
        #expect(!monitor.isSessionActive)

        gate.open()
        await pollTask.value

        #expect(monitor.isHelperReachable)
        #expect(!monitor.isSessionActive)
    }

    @Test("AppViewModel gates Xray sessionMessage pendingRules and drops superseded ruleSetSync refresh results")
    func appViewModelXraySessionMessageAndSupersededRuleSetRefreshGuards() async throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        // 1. Xray active profile ignores .sessionMessage containing "ожидают списки".
        let xrayURL = "vless://11111111-1111-1111-1111-111111111111@xray.example.com:443?security=reality&pbk=testpublickey&sni=example.com#Xray"
        let xrayHelper = MockHelperController()
        let xrayVM = makeAppViewModel(root: root.appendingPathComponent("xray-msg"), helper: xrayHelper)
        _ = try xrayVM.addProfile(name: "Xray", url: xrayURL)
        await xrayVM.start()
        defer { xrayVM.stop(); xrayHelper.finishStreams() }

        xrayHelper.emitPush(.sessionMessage("Новые правила ожидают списки: geosite-netflix"))
        try await Task.sleep(for: .milliseconds(30))
        #expect(!xrayVM.hasPendingRules)
        #expect(xrayVM.logs.contains { $0.message.contains("ожидают списки") })

        // 2. Superseded scheduleRuleSetSync refreshSession completion must not mutate hasPendingRules or append stale success log.
        let refreshStarted = AsyncGate()
        let refreshRelease = AsyncGate()
        let slowRefreshHelper = RaceMockHelperController(
            onRefreshSession: { rules, _, current in
                if rules.geoRules.contains("geosite:netflix") {
                    refreshStarted.open()
                    await refreshRelease.wait()
                    return IPCCommandResult(ok: true, status: current, message: "Новые правила ожидают списки: geosite-netflix")
                }
                return IPCCommandResult(ok: true, status: current, message: nil)
            }
        )
        let ruleSetSync = MockRuleSetSync(readyTags: [RuleSetManager.adsRuleSetTag])
        ruleSetSync.setDownloadHandler { tags, dataDir, _ in
            for tag in tags { ruleSetSync.markReady(tag) }
            let geoDir = RuleSetManager.cacheDirectory(in: dataDir)
            return Dictionary(uniqueKeysWithValues: tags.map { ($0, .success(geoDir.appendingPathComponent("\($0).srs"))) })
        }

        let raceVM = makeAppViewModel(
            root: root.appendingPathComponent("superseded-sync"),
            helper: slowRefreshHelper,
            ruleSetSync: ruleSetSync
        )
        _ = try raceVM.addProfile(name: "SingBox", url: Self.sampleVLESSURL)
        await raceVM.start()
        defer { raceVM.stop(); slowRefreshHelper.finishStreams() }

        slowRefreshHelper.emitPush(.sessionStatus(SessionStatus(sessionID: 1, revision: 2, phase: .ready, stage: .verifiedDNS)))
        try await Task.sleep(for: .milliseconds(25))

        // Add netflix -> initial refresh finishes quickly -> background download finishes -> post-download refreshSession pauses at refreshStarted.
        // Wait: initial handleRulesChanged calls refreshSession first, so first call pauses unless we only pause the second call!
        let syncCallCount = OSAllocatedUnfairLock<Int>(initialState: 0)
        slowRefreshHelper.setAsyncRefreshHandler { _, _, current in
            let count = syncCallCount.withLock { c -> Int in
                c += 1
                return c
            }
            if count == 1 {
                return IPCCommandResult(ok: true, status: current, message: "Новые правила ожидают списки: geosite-netflix")
            }
            if count == 2 {
                refreshStarted.open()
                await refreshRelease.wait()
                return IPCCommandResult(ok: true, status: current, message: "Новые правила ожидают списки: geosite-netflix")
            }
            return IPCCommandResult(ok: true, status: current, message: nil)
        }

        _ = raceVM.routingViewModel.addGeoRule("geosite:netflix")
        await refreshStarted.wait()

        // Supersede ruleSetSyncGeneration by disconnecting / editing rules while post-download refreshSession is in flight.
        _ = raceVM.routingViewModel.removeGeoRule("geosite:netflix")
        try await Task.sleep(for: .milliseconds(25))
        #expect(!raceVM.hasPendingRules)

        refreshRelease.open()
        try await Task.sleep(for: .milliseconds(40))
        #expect(!raceVM.hasPendingRules)
    }

    @Test("Round 2: updateProfile and deleteProfile on selected profile reject pre-mutation when isActionInFlight while non-selected profiles succeed")
    func round2ProfileUpdateDeleteInFlightConsistency() async throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let helper = MockHelperController()
        let connectStarted = AsyncGate()
        let connectRelease = AsyncGate()

        helper.setConnectHandler { call, current in
            if !call.replace {
                connectStarted.open()
                await connectRelease.wait()
            }
            return IPCCommandResult(
                ok: true,
                status: SessionStatus(
                    sessionID: current.sessionID + 1,
                    revision: current.revision + 1,
                    phase: .ready,
                    stage: .verifiedDNS
                ),
                message: nil
            )
        }

        let appVM = makeAppViewModel(root: root, helper: helper)
        let p1 = try appVM.addProfile(name: "Active", url: Self.sampleVLESSURL)
        let p2 = try appVM.addProfile(name: "Spare", url: Self.sampleHy2URL)
        let p3 = try appVM.addProfile(name: "Third", url: Self.sampleVLESSURL)
        #expect(appVM.selectedProfileID == p1.id)

        await appVM.start()
        defer { appVM.stop(); helper.finishStreams() }

        // Start connect() -> holds isActionInFlight == true while awaiting connectSession
        let connectTask = Task { @MainActor in
            await appVM.connect()
        }
        await connectStarted.wait()

        #expect(appVM.isActionInFlight)
        #expect(!appVM.canEditSelectedProfile)

        // 1. Selected profile URL edit during isActionInFlight must throw pre-mutation and leave ProfileStore intact
        let updatedURL = "vless://22222222-2222-2222-2222-222222222222@changed.example.com:443?security=tls&type=ws#Changed"
        await #expect(throws: AppViewModelError.sessionTransitionInProgress) {
            _ = try await appVM.updateProfile(id: p1.id, name: "Changed", url: updatedURL)
        }
        #expect(appVM.selectedProfile?.url == Self.sampleVLESSURL)
        #expect(appVM.profileStore.selectedProfile?.url == Self.sampleVLESSURL)

        // 2. Selected profile delete during isActionInFlight must throw pre-mutation and leave ProfileStore intact
        await #expect(throws: AppViewModelError.sessionTransitionInProgress) {
            try await appVM.deleteProfile(id: p1.id)
        }
        #expect(appVM.profiles.count == 3)
        #expect(appVM.selectedProfileID == p1.id)
        #expect(appVM.profileStore.profiles.count == 3)

        // 3. Name-only edit on selected profile (same URL) and edits/deletes on non-selected profiles succeed cleanly
        let renamedActive = try await appVM.updateProfile(id: p1.id, name: "Active Renamed", url: Self.sampleVLESSURL)
        #expect(renamedActive.name == "Active Renamed")
        let updatedSpare = try await appVM.updateProfile(id: p2.id, name: "Spare Updated", url: updatedURL)
        #expect(updatedSpare.url == updatedURL)
        try await appVM.deleteProfile(id: p3.id)
        #expect(appVM.profiles.count == 2)
        #expect(helper.connectCalls.count == 1)

        // Release initial connect -> session becomes .ready and canEditSelectedProfile becomes true
        connectRelease.open()
        await connectTask.value
        #expect(!appVM.isActionInFlight)
        #expect(appVM.canEditSelectedProfile)
        #expect(appVM.phase == .ready)

        // 4. Now editing selected profile URL or deleting selected profile replaces the active session cleanly
        let finalUpdated = try await appVM.updateProfile(id: p1.id, name: "Active Replaced", url: updatedURL)
        #expect(finalUpdated.url == updatedURL)
        #expect(helper.connectCalls.count == 2)
        #expect(helper.connectCalls.last?.replace == true)
        #expect(helper.connectCalls.last?.url == updatedURL)

        try await appVM.deleteProfile(id: p1.id)
        #expect(appVM.selectedProfileID == p2.id)
        #expect(helper.connectCalls.count == 3)
        #expect(helper.connectCalls.last?.replace == true)
        #expect(helper.connectCalls.last?.url == updatedURL)
    }

    @Test("Round 3: MonitorViewModel resets on .failed, drops stale pollOnce across sessionID change, and flags .app/Contents/ as regular")
    func round3MonitorFailedResetStaleSessionAndAppBundleDetection() async throws {
        // 1. Stale pollOnce returning for sessionID=1 after switching to sessionID=2 must be discarded, and .failed clears data.
        let gate = AsyncGate()
        let pollStarted = AsyncGate()
        let helper = RaceMockHelperController(onFetchConnections: {
            pollStarted.open()
            await gate.wait()
            return [
                ConnectionSnapshot(
                    id: "stale-conn",
                    startDate: Date(),
                    upload: 100,
                    download: 200,
                    chains: ["proxy"],
                    rule: "rule",
                    metadata: ConnectionMetadata(
                        network: "tcp",
                        host: "stale.example.com",
                        destinationIP: "198.51.100.99",
                        destinationPort: 443,
                        processPath: "/Applications/Safari.app/Contents/MacOS/Safari"
                    )
                )
            ]
        })

        let monitor = MonitorViewModel(helperClient: helper)
        monitor.handleSessionStatus(SessionStatus(sessionID: 1, revision: 1, phase: .ready, stage: .verifiedDNS))
        let stalePoll = Task { @MainActor in
            await monitor.pollOnce()
        }
        await pollStarted.wait()

        // Session restarts with sessionID = 2 while pollOnce is suspended.
        monitor.handleSessionStatus(SessionStatus(sessionID: 2, revision: 2, phase: .ready, stage: .verifiedDNS))
        gate.open()
        await stalePoll.value
        #expect(monitor.connections.isEmpty)
        #expect(monitor.observedProcesses.isEmpty)

        // Populate sessionID=2 via normal mock and verify .app/Contents/ regular-app detection + .failed reset.
        let liveHelper = MockHelperController()
        liveHelper.enqueueConnections([
            [
                makeSnapshot(
                    host: "app.example.com",
                    processPath: "/Applications/CustomHelperBrowser.app/Contents/MacOS/CustomHelperBrowser"
                )
            ]
        ])
        let liveMonitor = MonitorViewModel(helperClient: liveHelper)
        liveMonitor.handleSessionStatus(SessionStatus(sessionID: 2, revision: 1, phase: .ready, stage: .verifiedDNS))
        await liveMonitor.pollOnce()
        #expect(liveMonitor.connections.count == 1)
        #expect(liveMonitor.connections.first?.isRegularApp == true)
        #expect(liveMonitor.observedProcesses == ["CustomHelperBrowser"])

        liveMonitor.handleSessionStatus(
            SessionStatus(sessionID: 2, revision: 2, phase: .failed, stage: .coreExit, detail: "boom")
        )
        #expect(liveMonitor.connections.isEmpty)
        #expect(liveMonitor.observedProcesses.isEmpty)
        #expect(liveMonitor.isHelperReachable == true)
    }

    @Test("Round 3: AppViewModel debounces rapid routing edits, guards canDisconnect on .failed, disconnects on broken secret select, and counts helper sheets")
    func round3AppViewModelDebounceCanDisconnectBrokenSecretAndHelperSheet() async throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let helper = MockHelperController()
        helper.setConnectHandler { _, current in
            IPCCommandResult(
                ok: true,
                status: SessionStatus(
                    sessionID: current.sessionID + 1,
                    revision: current.revision + 1,
                    phase: .ready,
                    stage: .verifiedDNS
                ),
                message: nil
            )
        }
        let appVM = makeAppViewModel(
            root: root,
            helper: helper,
            rulesRefreshDebounceDuration: .milliseconds(90)
        )
        _ = try appVM.addProfile(name: "Main", url: Self.sampleVLESSURL)
        await appVM.start()
        defer { appVM.stop(); helper.finishStreams() }

        // 1. helperSheetRequestCount increments when requested.
        let initialSheetRequests = appVM.helperSheetRequestCount
        appVM.requestHelperSheetPresentation()
        #expect(appVM.helperSheetRequestCount == initialSheetRequests + 1)

        // 2. Connect -> canDisconnect is true on .starting/.ready/.degraded and false on .failed/.disconnected.
        await appVM.connect()
        #expect(appVM.phase == .ready)
        #expect(appVM.canDisconnect)

        // Rapid routing edits coalesce into one refreshSession call.
        #expect(appVM.routingViewModel.addDomain("one.example.com").added == ["one.example.com"])
        #expect(appVM.routingViewModel.addDomain("two.example.com").added == ["two.example.com"])
        #expect(appVM.routingViewModel.addDomain("three.example.com").added == ["three.example.com"])
        try await Task.sleep(for: .milliseconds(250))
        #expect(helper.refreshCalls.count == 1)

        // .failed -> canDisconnect is false.
        helper.emitPush(.sessionStatus(SessionStatus(sessionID: 1, revision: 99, phase: .failed, stage: .coreExit, detail: "err")))
        try await Task.sleep(for: .milliseconds(40))
        #expect(appVM.phase == .failed)
        #expect(!appVM.canDisconnect)

        // 3. Selecting a profile whose Keychain secret is missing while connected disconnects instead of replacing.
        let brokenRoot = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: brokenRoot) }
        let secretStore = InMemorySecretStore()
        let dataDir = brokenRoot.appendingPathComponent("data", isDirectory: true)
        let seedStore = ProfileStore(
            metadataURL: dataDir.appendingPathComponent("profiles-meta.json"),
            secretStore: secretStore
        )
        let pValid = try seedStore.addProfile(name: "Valid", url: Self.sampleVLESSURL)
        let pBroken = try seedStore.addProfile(name: "Broken", url: Self.sampleHy2URL)
        try seedStore.selectProfile(id: pValid.id)
        try secretStore.deleteURL(for: pBroken.id)

        let helper2 = MockHelperController()
        helper2.setConnectHandler { _, current in
            IPCCommandResult(
                ok: true,
                status: SessionStatus(
                    sessionID: current.sessionID + 1,
                    revision: current.revision + 1,
                    phase: .ready,
                    stage: .verifiedDNS
                ),
                message: nil
            )
        }
        let appVM2 = makeAppViewModel(
            root: brokenRoot,
            helper: helper2,
            secretStore: secretStore
        )
        await appVM2.start()
        defer { appVM2.stop(); helper2.finishStreams() }
        #expect(appVM2.selectedProfileID == pValid.id)

        await appVM2.connect()
        #expect(appVM2.phase == .ready)
        await appVM2.selectProfile(id: pBroken.id)
        #expect(helper2.disconnectCount == 1)
        #expect(helper2.connectCalls.count == 1)
    }

    // MARK: - Helper Factory

    private func makeAppViewModel(
        root: URL,
        helper: any HelperControlling,
        secretStore: any SecretStore = InMemorySecretStore(),
        externalIPService: any ExternalIPFetching = MockExternalIPFetcher { "198.51.100.42" },
        bypassPingService: any BypassPinging = MockBypassPinger { _ in 18 },
        processDiscovery: any ProcessDiscovering = MockProcessDiscoverer(),
        networkMonitor: any NetworkEventMonitoring = MockNetworkEventMonitor(),
        russiaPackSync: any RussiaPackSyncing = MockRussiaPackSync(),
        ruleSetSync: any RuleSetSyncing = MockRuleSetSync(),
        helperInstaller: any HelperInstalling = MockHelperInstallerService(installed: true),
        appVersion: String = "1.2.9",
        rulesRefreshDebounceDuration: Duration = .zero
    ) -> AppViewModel {
        let dataDir = root.appendingPathComponent("data", isDirectory: true)
        let logsDir = root.appendingPathComponent("logs", isDirectory: true)
        let profileStore = ProfileStore(
            metadataURL: dataDir.appendingPathComponent("profiles-meta.json"),
            secretStore: secretStore
        )
        let routingVM = RoutingViewModel(
            rulesFileURL: dataDir.appendingPathComponent("routing.json"),
            processDiscovery: processDiscovery
        )
        let monitorVM = MonitorViewModel(
            helperClient: helper,
            processDiscovery: processDiscovery
        )

        return AppViewModel(
            profileStore: profileStore,
            routingViewModel: routingVM,
            monitorViewModel: monitorVM,
            helperClient: helper,
            externalIPService: externalIPService,
            bypassPingService: bypassPingService,
            processDiscovery: processDiscovery,
            networkMonitor: networkMonitor,
            russiaPackSync: russiaPackSync,
            ruleSetSync: ruleSetSync,
            helperInstaller: helperInstaller,
            dataDirectoryURL: dataDir,
            logsDirectoryURL: logsDir,
            appVersion: appVersion,
            singBoxPath: "/usr/bin/true",
            rulesRefreshDebounceDuration: rulesRefreshDebounceDuration
        )
    }
}

private final class AsyncGate: @unchecked Sendable {
    private let lock = OSAllocatedUnfairLock<(opened: Bool, waiters: [CheckedContinuation<Void, Never>])>(
        initialState: (false, [])
    )

    func wait() async {
        await withCheckedContinuation { continuation in
            let alreadyOpen = lock.withLock { state -> Bool in
                if state.opened {
                    return true
                }
                state.waiters.append(continuation)
                return false
            }
            if alreadyOpen {
                continuation.resume()
            }
        }
    }

    func open() {
        let waiters = lock.withLock { state -> [CheckedContinuation<Void, Never>] in
            state.opened = true
            let list = state.waiters
            state.waiters.removeAll()
            return list
        }
        for waiter in waiters {
            waiter.resume()
        }
    }
}

private final class RaceMockHelperController: HelperControlling, @unchecked Sendable {
    private struct State: Sendable {
        var currentStatus: SessionStatus = .initial
        var onFetchConnections: (@Sendable () async throws -> [ConnectionSnapshot])?
        var onRefreshSession: (@Sendable (RoutingRules, String, SessionStatus) async throws -> IPCCommandResult)?
        var pushContinuations: [UUID: AsyncStream<HelperPushEvent>.Continuation] = [:]
    }

    private let lock: OSAllocatedUnfairLock<State>

    init(
        onFetchConnections: (@Sendable () async throws -> [ConnectionSnapshot])? = nil,
        onRefreshSession: (@Sendable (RoutingRules, String, SessionStatus) async throws -> IPCCommandResult)? = nil
    ) {
        self.lock = OSAllocatedUnfairLock(
            initialState: State(
                onFetchConnections: onFetchConnections,
                onRefreshSession: onRefreshSession
            )
        )
    }

    func setAsyncRefreshHandler(
        _ handler: @escaping @Sendable (RoutingRules, String, SessionStatus) async throws -> IPCCommandResult
    ) {
        lock.withLock { $0.onRefreshSession = handler }
    }

    var statusStream: AsyncStream<HelperPushEvent> {
        let id = UUID()
        return AsyncStream { continuation in
            lock.withLock { $0.pushContinuations[id] = continuation }
            continuation.onTermination = { [weak self] _ in
                _ = self?.lock.withLock { $0.pushContinuations.removeValue(forKey: id) }
            }
        }
    }

    func emitPush(_ event: HelperPushEvent) {
        let continuations = lock.withLock { state -> [AsyncStream<HelperPushEvent>.Continuation] in
            if case .sessionStatus(let status) = event {
                state.currentStatus = status
            }
            return Array(state.pushContinuations.values)
        }
        for continuation in continuations {
            continuation.yield(event)
        }
    }

    func finishStreams() {
        let continuations = lock.withLock { state -> [AsyncStream<HelperPushEvent>.Continuation] in
            let all = Array(state.pushContinuations.values)
            state.pushContinuations.removeAll()
            return all
        }
        for continuation in continuations {
            continuation.finish()
        }
    }

    func connectSocket() async throws {}
    func disconnectSocket() async {}
    func reconnect() async throws {}
    func hello(appVersion: String) async throws -> HelloReply {
        let status = lock.withLock { $0.currentStatus }
        return HelloReply(
            helperVersion: appVersion,
            protocolVersion: IPCProtocolConstants.protocolVersion,
            coreVersions: CoreVersions(singBox: "1.13.21", xray: "26.11.9"),
            status: status
        )
    }
    func fetchStatus() async throws -> SessionStatus { lock.withLock { $0.currentStatus } }
    func connectSession(url: String, rules: RoutingRules, dataDir: String, replace: Bool) async throws -> IPCCommandResult {
        IPCCommandResult(ok: true, status: lock.withLock { $0.currentStatus }, message: nil)
    }
    func refreshSession(rules: RoutingRules, dataDir: String) async throws -> IPCCommandResult {
        let (handler, status) = lock.withLock { ($0.onRefreshSession, $0.currentStatus) }
        if let handler {
            return try await handler(rules, dataDir, status)
        }
        return IPCCommandResult(ok: true, status: status, message: nil)
    }
    func disconnectSession() async throws -> IPCCommandResult {
        IPCCommandResult(ok: true, status: SessionStatus(sessionID: 1, revision: 99, phase: .disconnected, stage: .idle), message: nil)
    }
    func resetNetwork() async throws -> IPCCommandResult {
        IPCCommandResult(ok: true, status: lock.withLock { $0.currentStatus }, message: nil)
    }
    func fetchConnections() async throws -> [ConnectionSnapshot] {
        let handler = lock.withLock { $0.onFetchConnections }
        if let handler {
            return try await handler()
        }
        return []
    }
    func fetchDiagnostics(appVersion: String) async throws -> DiagnosticExport {
        DiagnosticExport(appVersion: appVersion, events: [])
    }
    func notifyNetworkChange(_ reason: NetworkChangeReason) async {}
    func setDebugLogging(_ enabled: Bool) async throws -> IPCCommandResult {
        IPCCommandResult(ok: true, status: lock.withLock { $0.currentStatus }, message: nil)
    }
}
