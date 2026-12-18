import Foundation
import MavlessokCore
import Observation
import os

// MARK: - Service Abstractions

/// Abstraction over `RussiaPackManager` supporting deterministic unit tests.
public protocol RussiaPackSyncing: Sendable {
    func ensureBase(in dataDir: URL) throws
    func updateFromRemote(in dataDir: URL) async throws
}

/// Live adapter backed by `MavlessokCore.RussiaPackManager`.
public struct LiveRussiaPackSync: RussiaPackSyncing, Sendable {
    private let manager: RussiaPackManager
    private let fetcher: any RemoteTextFetcher

    public init(
        manager: RussiaPackManager = RussiaPackManager(),
        fetcher: any RemoteTextFetcher = URLSessionRemoteFetcher()
    ) {
        self.manager = manager
        self.fetcher = fetcher
    }

    public func ensureBase(in dataDir: URL) throws {
        try manager.ensureBase(in: dataDir)
    }

    public func updateFromRemote(in dataDir: URL) async throws {
        try await manager.updateFromRemote(in: dataDir, fetcher: fetcher)
    }
}

/// Abstraction over `RuleSetManager` supporting deterministic unit tests.
public protocol RuleSetSyncing: Sendable {
    func resolveRuleSets(rules: RoutingRules, dataDir: URL, now: Date) async -> RuleSetResolution
    func downloadAndVerify(tags: [String], dataDir: URL, singBoxPath: String) async -> [String: Result<URL, Error>]
}

/// Live adapter backed by `MavlessokCore.RuleSetManager`.
public struct LiveRuleSetSync: RuleSetSyncing, Sendable {
    private let manager: RuleSetManager
    private let fetcher: any RemoteDataFetcher

    public init(
        manager: RuleSetManager = RuleSetManager(),
        fetcher: any RemoteDataFetcher = URLSessionRemoteFetcher()
    ) {
        self.manager = manager
        self.fetcher = fetcher
    }

    public func resolveRuleSets(rules: RoutingRules, dataDir: URL, now: Date) async -> RuleSetResolution {
        await manager.resolveRuleSets(rules: rules, dataDir: dataDir, now: now)
    }

    public func downloadAndVerify(tags: [String], dataDir: URL, singBoxPath: String) async -> [String: Result<URL, Error>] {
        await manager.downloadAndVerify(tags: tags, dataDir: dataDir, singBoxPath: singBoxPath, fetcher: fetcher)
    }
}

/// Abstraction over `HelperInstaller` supporting deterministic unit tests.
public protocol HelperInstalling: Sendable {
    func isInstalled() -> Bool
    func install() async throws
    func uninstall() async throws
}

/// Live adapter backed by `HelperInstaller` and `HelperInstallPaths`.
public struct LiveHelperInstaller: HelperInstalling, Sendable {
    public let installPaths: HelperInstallPaths

    public init(installPaths: HelperInstallPaths = .standard) {
        self.installPaths = installPaths
    }

    public func isInstalled() -> Bool {
        HelperInstaller.isInstalled(at: installPaths)
    }

    public func install() async throws {
        try await HelperInstaller.install(installPaths: installPaths)
    }

    public func uninstall() async throws {
        try await HelperInstaller.uninstall(installPaths: installPaths)
    }
}

/// Errors thrown by `AppViewModel` mutations when a session transition prevents safe profile updates.
public enum AppViewModelError: Error, LocalizedError, Equatable, Sendable {
    case sessionTransitionInProgress

    public var errorDescription: String? {
        switch self {
        case .sessionTransitionInProgress:
            return "Дождитесь завершения текущего подключения или переключения профиля."
        }
    }
}

// MARK: - Log & Diagnostic Export Types

/// Severity levels for the in-memory Event Log (`docs/04` §2.4).
public enum AppLogLevel: String, Codable, CaseIterable, Sendable {
    case info
    case success
    case warn
    case error
}

/// Single event line rendered in the Main Window log panel (capped at 250 entries).
public struct AppLogEntry: Identifiable, Equatable, Hashable, Sendable {
    public let id: UUID
    public let timestamp: Date
    public let level: AppLogLevel
    public let message: String
    public let formattedLine: String

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        level: AppLogLevel,
        message: String
    ) {
        self.id = id
        self.timestamp = timestamp
        self.level = level
        self.message = message
        self.formattedLine = "[\(Self.formatTime(timestamp))] \(message)"
    }

    private static func formatTime(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "HH:mm:ss"
        return formatter.string(from: date)
    }
}

/// Privacy-safe combined diagnostic export (`docs/03` §6.2, `docs/04` §2.4, `docs/06` §3 #7).
/// Strictly omits profile URLs, profile names, server hosts/IPs, user domains, and process names/paths.
public struct AppDiagnosticsExport: Codable, Equatable, Sendable {
    public struct SessionSummary: Codable, Equatable, Sendable {
        public let sessionID: UInt64
        public let revision: UInt64
        public let phase: SessionPhase
        public let stage: SessionStage

        public enum CodingKeys: String, CodingKey {
            case sessionID = "session_id"
            case revision
            case phase
            case stage
        }
    }

    public struct RoutingSummary: Codable, Equatable, Sendable {
        public let routingMode: RoutingMode
        public let domainCount: Int
        public let geoRuleCount: Int
        public let processCount: Int

        public enum CodingKeys: String, CodingKey {
            case routingMode = "routing_mode"
            case domainCount = "domain_count"
            case geoRuleCount = "geo_rule_count"
            case processCount = "process_count"
        }
    }

    public let appVersion: String
    public let exportedAtUTC: String
    public let helperInstalled: Bool
    public let helperConnected: Bool
    public let helperVersion: String?
    public let coreVersions: CoreVersions?
    public let profileCount: Int
    public let session: SessionSummary
    public let routingSummary: RoutingSummary
    public let events: [DiagnosticEvent]

    public enum CodingKeys: String, CodingKey {
        case appVersion = "app_version"
        case exportedAtUTC = "exported_at"
        case helperInstalled = "helper_installed"
        case helperConnected = "helper_connected"
        case helperVersion = "helper_version"
        case coreVersions = "core_versions"
        case profileCount = "profile_count"
        case session
        case routingSummary = "routing_summary"
        case events
    }
}

// MARK: - AppViewModel

/// Root `@MainActor @Observable` coordinator for `MavlessokApp` (`docs/03`, `docs/04`, `docs/05`).
///
/// Owns profile management, helper IPC lifecycle, monotonic `revision` status ordering,
/// session-bound `ExternalIP` / `BypassPing` probes, 250-entry event logs, anonymized diagnostic export,
/// background `RussiaPack` + `.srs` synchronization, and helper version/install checks.
@Observable
@MainActor
public final class AppViewModel {
    public static let maxLogEntries = 250

    // MARK: - Child ViewModels & Stores

    @ObservationIgnored public let profileStore: ProfileStore
    public let routingViewModel: RoutingViewModel
    public let monitorViewModel: MonitorViewModel

    // MARK: - Observable State

    public private(set) var profiles: [ProfileItem] = []
    public private(set) var selectedProfileID: UUID?
    public private(set) var profileLoadIssues: [ProfileLoadIssue] = []

    public private(set) var status: SessionStatus = .initial
    public private(set) var externalIP: String?
    public private(set) var isLoadingExternalIP: Bool = false
    public private(set) var pingMillis: Int?
    public private(set) var isPinging: Bool = false
    public private(set) var isActionInFlight: Bool = false

    public private(set) var isHelperInstalled: Bool
    public private(set) var isHelperConnected: Bool = false
    public private(set) var helperVersion: String?
    public private(set) var coreVersions: CoreVersions?
    public private(set) var needsHelperInstall: Bool
    public private(set) var needsHelperUpdate: Bool = false
    public private(set) var isInstallingHelper: Bool = false
    public private(set) var helperInstallError: String?

    public private(set) var hasPendingRules: Bool = false
    public private(set) var logs: [AppLogEntry] = []
    public private(set) var debugLoggingEnabled: Bool = false
    public private(set) var helperSheetRequestCount: Int = 0

    // MARK: - Dependencies & Task Coordination

    @ObservationIgnored private let helperClient: any HelperControlling
    @ObservationIgnored private let externalIPService: any ExternalIPFetching
    @ObservationIgnored private let bypassPingService: any BypassPinging
    @ObservationIgnored private let processDiscovery: any ProcessDiscovering
    @ObservationIgnored private let networkMonitor: any NetworkEventMonitoring
    @ObservationIgnored private let russiaPackSync: any RussiaPackSyncing
    @ObservationIgnored private let ruleSetSync: any RuleSetSyncing
    @ObservationIgnored private let helperInstaller: any HelperInstalling
    @ObservationIgnored public let dataDirectoryURL: URL
    @ObservationIgnored public let logsDirectoryURL: URL
    @ObservationIgnored public let appVersion: String
    @ObservationIgnored public let expectedHelperVersion: String
    @ObservationIgnored private let singBoxPath: String
    @ObservationIgnored private let rulesRefreshDebounceDuration: Duration
    @ObservationIgnored private let now: @Sendable () -> Date

    @ObservationIgnored private var isStarted = false
    @ObservationIgnored private var hasAcceptedStatusBaseline = false
    @ObservationIgnored private var isConnectingHello = false
    @ObservationIgnored private var shouldRetryRussiaPackOnReady = false
    @ObservationIgnored private var metricsGeneration: UInt64 = 0
    @ObservationIgnored private var pingGeneration: UInt64 = 0
    @ObservationIgnored private var ruleSetSyncGeneration: UInt64 = 0
    @ObservationIgnored private var rulesRefreshGeneration: UInt64 = 0
    @ObservationIgnored private var sessionCommandGeneration: UInt64 = 0
    @ObservationIgnored private var pendingRequiredTags: Set<String> = []
    @ObservationIgnored private var lastReadySessionID: UInt64?

    private final class TaskRegistry: @unchecked Sendable {
        private struct State: Sendable {
            var pushListenerTask: Task<Void, Never>?
            var connectionStateTask: Task<Void, Never>?
            var russiaPackTask: Task<Void, Never>?
            var rulesRefreshTask: Task<Void, Never>?
            var ruleSetSyncTask: Task<Void, Never>?
            var externalIPTask: Task<Void, Never>?
            var pingTask: Task<Void, Never>?
        }

        private let lock = OSAllocatedUnfairLock<State>(initialState: State())

        func setPushListener(_ task: Task<Void, Never>?) {
            let previous = lock.withLock { state -> Task<Void, Never>? in
                let old = state.pushListenerTask
                state.pushListenerTask = task
                return old
            }
            previous?.cancel()
        }

        func setConnectionStateListener(_ task: Task<Void, Never>?) {
            let previous = lock.withLock { state -> Task<Void, Never>? in
                let old = state.connectionStateTask
                state.connectionStateTask = task
                return old
            }
            previous?.cancel()
        }

        func setRussiaPackTask(_ task: Task<Void, Never>?) {
            let previous = lock.withLock { state -> Task<Void, Never>? in
                let old = state.russiaPackTask
                state.russiaPackTask = task
                return old
            }
            previous?.cancel()
        }

        func setRulesRefreshTask(_ task: Task<Void, Never>?) {
            let previous = lock.withLock { state -> Task<Void, Never>? in
                let old = state.rulesRefreshTask
                state.rulesRefreshTask = task
                return old
            }
            previous?.cancel()
        }

        func setRuleSetSyncTask(_ task: Task<Void, Never>?) {
            let previous = lock.withLock { state -> Task<Void, Never>? in
                let old = state.ruleSetSyncTask
                state.ruleSetSyncTask = task
                return old
            }
            previous?.cancel()
        }

        func setExternalIPTask(_ task: Task<Void, Never>?) {
            let previous = lock.withLock { state -> Task<Void, Never>? in
                let old = state.externalIPTask
                state.externalIPTask = task
                return old
            }
            previous?.cancel()
        }

        func setPingTask(_ task: Task<Void, Never>?) {
            let previous = lock.withLock { state -> Task<Void, Never>? in
                let old = state.pingTask
                state.pingTask = task
                return old
            }
            previous?.cancel()
        }

        func cancelAll() {
            let tasks = lock.withLock { state -> [Task<Void, Never>] in
                let all = [
                    state.pushListenerTask,
                    state.connectionStateTask,
                    state.russiaPackTask,
                    state.rulesRefreshTask,
                    state.ruleSetSyncTask,
                    state.externalIPTask,
                    state.pingTask
                ].compactMap { $0 }
                state = State()
                return all
            }
            for task in tasks {
                task.cancel()
            }
        }
    }

    @ObservationIgnored private let taskRegistry = TaskRegistry()

    // MARK: - Initialization

    public init(
        profileStore: ProfileStore = ProfileStore(),
        routingViewModel: RoutingViewModel? = nil,
        monitorViewModel: MonitorViewModel? = nil,
        helperClient: any HelperControlling = HelperClient(),
        externalIPService: any ExternalIPFetching = ExternalIPService(),
        bypassPingService: any BypassPinging = BypassPingService(),
        processDiscovery: any ProcessDiscovering = ProcessDiscoveryService(),
        networkMonitor: any NetworkEventMonitoring = NetworkEventMonitor(),
        russiaPackSync: any RussiaPackSyncing = LiveRussiaPackSync(),
        ruleSetSync: any RuleSetSyncing = LiveRuleSetSync(),
        helperInstaller: any HelperInstalling = LiveHelperInstaller(),
        dataDirectoryURL: URL = AppViewModel.defaultDataDirectoryURL(),
        logsDirectoryURL: URL = AppViewModel.defaultLogsDirectoryURL(),
        appVersion: String = HelperInstaller.resolveAppVersion(),
        expectedHelperVersion: String? = nil,
        singBoxPath: String? = nil,
        rulesRefreshDebounceDuration: Duration = .milliseconds(250),
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.profileStore = profileStore
        self.helperClient = helperClient
        self.externalIPService = externalIPService
        self.bypassPingService = bypassPingService
        self.processDiscovery = processDiscovery
        self.networkMonitor = networkMonitor
        self.russiaPackSync = russiaPackSync
        self.ruleSetSync = ruleSetSync
        self.helperInstaller = helperInstaller
        self.dataDirectoryURL = dataDirectoryURL
        self.logsDirectoryURL = logsDirectoryURL
        self.appVersion = appVersion
        self.expectedHelperVersion = expectedHelperVersion ?? appVersion
        self.singBoxPath = singBoxPath ?? Self.resolveDefaultSingBoxPath()
        self.rulesRefreshDebounceDuration = max(.zero, rulesRefreshDebounceDuration)
        self.now = now

        let resolvedRouting = routingViewModel ?? RoutingViewModel(
            rulesFileURL: dataDirectoryURL.appendingPathComponent("routing.json", isDirectory: false),
            processDiscovery: processDiscovery
        )
        let resolvedMonitor = monitorViewModel ?? MonitorViewModel(
            helperClient: helperClient,
            processDiscovery: processDiscovery,
            now: now
        )
        self.routingViewModel = resolvedRouting
        self.monitorViewModel = resolvedMonitor

        let installed = helperInstaller.isInstalled()
        self.isHelperInstalled = installed
        self.needsHelperInstall = !installed

        let debugMarkerURL = logsDirectoryURL.appendingPathComponent("debug.enabled", isDirectory: false)
        self.debugLoggingEnabled = FileManager.default.fileExists(atPath: debugMarkerURL.path)

        reloadProfiles()

        let existingCallback = resolvedRouting.onRulesChanged
        resolvedRouting.onRulesChanged = { [weak self] newRules in
            existingCallback?(newRules)
            self?.handleRulesChanged(newRules)
        }
    }

    deinit {
        taskRegistry.cancelAll()
        networkMonitor.stop()
    }

    // MARK: - Default Paths

    public static func defaultDataDirectoryURL() -> URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
        return appSupport.appendingPathComponent("mavlessok", isDirectory: true)
    }

    public static func defaultLogsDirectoryURL() -> URL {
        let logs = FileManager.default.urls(for: .libraryDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library", isDirectory: true)
        return logs
            .appendingPathComponent("Logs", isDirectory: true)
            .appendingPathComponent("mavlessok", isDirectory: true)
    }

    private static func resolveDefaultSingBoxPath() -> String {
        if let bundled = try? HelperInstaller.resolveBundlePaths(in: .main, requireRussiaPackLists: false).singBoxBinaryPath {
            return bundled
        }
        return HelperInstallPaths.standard.installedSingBoxPath
    }

    // MARK: - Computed UI Properties

    public var phase: SessionPhase { status.phase }
    public var stage: SessionStage { status.stage }
    public var statusDetail: String { status.detail }

    public var selectedProfile: ProfileItem? {
        guard let selectedProfileID else {
            return nil
        }
        return profiles.first { $0.id == selectedProfileID }
    }

    public var canConnect: Bool {
        (phase == .disconnected || phase == .failed)
            && selectedProfile != nil
            && !isActionInFlight
            && !isInstallingHelper
    }

    public var canDisconnect: Bool {
        phase == .starting || phase == .ready || phase == .degraded
    }

    public var isProfilePickerDisabled: Bool {
        phase == .starting || phase == .stopping || isActionInFlight
    }

    public var canEditSelectedProfile: Bool {
        !isActionInFlight && phase != .stopping
    }

    public var shouldPromptHelperSheet: Bool {
        needsHelperInstall || needsHelperUpdate
    }

    public var serverHostDisplay: String {
        guard let url = selectedProfile?.url,
              let host = ProfileParser.extractDisplayHost(url),
              !host.isEmpty
        else {
            return "—"
        }
        return host
    }

    public var externalIPDisplay: String {
        if isLoadingExternalIP {
            return "Определяем…"
        }
        return externalIP ?? "Неизвестно"
    }

    public var pingDisplay: String {
        if isPinging && pingMillis == nil {
            return "…"
        }
        if let pingMillis {
            return "\(pingMillis) мс"
        }
        return "—"
    }

    public var connectionHealthDisplay: String {
        switch phase {
        case .ready:
            return "Защищён"
        case .degraded:
            return "Нестабильно"
        case .starting:
            return "Подключение…"
        case .stopping:
            return "Отключение…"
        case .failed:
            return "Сбой"
        case .disconnected:
            return "Отключено"
        }
    }

    // MARK: - Static Profile Helpers for Views

    /// Validates a raw profile URL for `ProfileEditorSheet` (`docs/04` §2.2), returning `nil` if valid or a localized error.
    public static func validateProfileURL(_ rawURL: String) -> String? {
        do {
            _ = try ProfileParser.parse(rawURL)
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    /// Extracts URL-decoded `#remark` for auto-filling empty profile names (`docs/04` §2.2).
    public static func extractProfileRemark(_ rawURL: String) -> String? {
        ProfileParser.extractRemark(rawURL)
    }

    // MARK: - Lifecycle

    public func start() async {
        guard !isStarted else { return }
        isStarted = true

        refreshHelperInstallStatus()
        startPushStreamListener()
        startConnectionStateListenerIfSupported()

        networkMonitor.start { [weak self] reason in
            Task { @MainActor [weak self] in
                await self?.handleNetworkChange(reason)
            }
        }

        startBackgroundRussiaPackSync()
        scheduleRuleSetSync(for: routingViewModel.rules, triggerRefreshOnRequiredReady: false)

        if isHelperInstalled {
            await connectAndSyncHello(maxAttempts: 5, retryDelay: .milliseconds(200))
        } else {
            appendLog(level: .warn, message: "Системный помощник не установлен.")
        }
    }

    public func requestHelperSheetPresentation() {
        helperSheetRequestCount &+= 1
    }

    public func stop() {
        isStarted = false
        taskRegistry.cancelAll()
        networkMonitor.stop()
        monitorViewModel.stopPolling()
    }

    public func refreshHelperInstallStatus() {
        let installed = helperInstaller.isInstalled()
        isHelperInstalled = installed
        needsHelperInstall = !installed
        if !installed {
            isHelperConnected = false
            helperVersion = nil
            needsHelperUpdate = false
        }
    }

    public func reconnectHelper() async throws {
        isConnectingHello = true
        defer { isConnectingHello = false }
        resetStatusRevisionTracking()
        try await helperClient.reconnect()
        let reply = try await helperClient.hello(appVersion: appVersion)
        applyHelloReply(reply)
    }

    public func resetStatusRevisionTracking() {
        hasAcceptedStatusBaseline = false
    }

    // MARK: - Helper Installation & Removal

    public func installHelper() async {
        guard !isInstallingHelper else { return }
        isInstallingHelper = true
        helperInstallError = nil
        defer { isInstallingHelper = false }

        if phase != .disconnected && phase != .failed {
            await disconnect()
        }
        await helperClient.disconnectSocket()
        isHelperConnected = false

        do {
            try await helperInstaller.install()
            refreshHelperInstallStatus()
            appendLog(level: .success, message: "Системный помощник установлен.")
            resetStatusRevisionTracking()
            await connectAndSyncHello(maxAttempts: 15, retryDelay: .milliseconds(200))
        } catch HelperInstallerError.userCancelled {
            appendLog(level: .info, message: "Установка системного помощника отменена пользователем.")
            refreshHelperInstallStatus()
            if isHelperInstalled {
                resetStatusRevisionTracking()
                await connectAndSyncHello(maxAttempts: 5, retryDelay: .milliseconds(200))
            }
        } catch {
            helperInstallError = error.localizedDescription
            appendLog(level: .error, message: "Ошибка установки помощника: \(error.localizedDescription)")
            refreshHelperInstallStatus()
            if isHelperInstalled {
                resetStatusRevisionTracking()
                await connectAndSyncHello(maxAttempts: 5, retryDelay: .milliseconds(200))
            }
        }
    }

    public func uninstallHelper() async {
        guard !isInstallingHelper else { return }
        isInstallingHelper = true
        helperInstallError = nil
        defer { isInstallingHelper = false }

        if phase != .disconnected && phase != .failed {
            await disconnect()
        }
        await helperClient.disconnectSocket()
        isHelperConnected = false

        do {
            try await helperInstaller.uninstall()
            refreshHelperInstallStatus()
            isHelperConnected = false
            helperVersion = nil
            coreVersions = nil
            needsHelperUpdate = false
            resetStatusRevisionTracking()
            applySessionStatus(.initial, allowBaselineReset: true)
            appendLog(level: .info, message: "Системный помощник удалён.")
        } catch HelperInstallerError.userCancelled {
            appendLog(level: .info, message: "Удаление системного помощника отменено пользователем.")
            refreshHelperInstallStatus()
            if isHelperInstalled {
                resetStatusRevisionTracking()
                await connectAndSyncHello(maxAttempts: 5, retryDelay: .milliseconds(200))
            }
        } catch {
            helperInstallError = error.localizedDescription
            appendLog(level: .error, message: "Ошибка удаления помощника: \(error.localizedDescription)")
            refreshHelperInstallStatus()
            if isHelperInstalled {
                resetStatusRevisionTracking()
                await connectAndSyncHello(maxAttempts: 5, retryDelay: .milliseconds(200))
            }
        }
    }

    // MARK: - Profile Management

    public func reloadProfiles() {
        profiles = profileStore.loadProfiles()
        selectedProfileID = profileStore.selectedProfileID
        profileLoadIssues = profileStore.loadIssues
        for issue in profileLoadIssues {
            appendLog(level: .warn, message: describeProfileIssue(issue))
        }
    }

    public func secretError(for id: UUID) -> String? {
        profileStore.secretError(for: id)
    }

    @discardableResult
    public func addProfile(name: String, url: String) throws -> ProfileItem {
        let item = try profileStore.addProfile(name: name, url: url)
        syncProfileStoreSnapshot()
        appendLog(level: .info, message: "Добавлен профиль «\(item.name)».")
        return item
    }

    @discardableResult
    public func updateProfile(id: UUID, name: String, url: String) async throws -> ProfileItem {
        let wasSelected = (selectedProfile?.id == id)
        let previousURL = profiles.first { $0.id == id }?.url
        let trimmedURL = url.trimmingCharacters(in: .whitespacesAndNewlines)
        let urlChanged = (previousURL != trimmedURL)

        if wasSelected && urlChanged && (isActionInFlight || phase == .stopping) {
            throw AppViewModelError.sessionTransitionInProgress
        }

        let item = try profileStore.updateProfile(id: id, name: name, url: url)
        syncProfileStoreSnapshot()
        appendLog(level: .info, message: "Обновлён профиль «\(item.name)».")

        if wasSelected,
           urlChanged,
           (phase == .ready || phase == .degraded || phase == .starting)
        {
            await replaceSession(with: item)
        }
        return item
    }

    public func deleteProfile(id: UUID) async throws {
        let wasSelected = (selectedProfile?.id == id)
        if wasSelected && (isActionInFlight || phase == .stopping) {
            throw AppViewModelError.sessionTransitionInProgress
        }

        let removedName = profiles.first { $0.id == id }?.name ?? "Профиль"
        try profileStore.deleteProfile(id: id)
        syncProfileStoreSnapshot()
        appendLog(level: .info, message: "Удалён профиль «\(removedName)».")

        if wasSelected && (phase == .ready || phase == .degraded || phase == .starting) {
            if let replacement = selectedProfile, !replacement.url.isEmpty {
                await replaceSession(with: replacement)
            } else {
                await disconnect()
            }
        }
    }

    public func selectProfile(id: UUID?) async {
        guard !isProfilePickerDisabled else { return }
        let previousID = selectedProfileID
        do {
            try profileStore.selectProfile(id: id)
            syncProfileStoreSnapshot()
        } catch {
            appendLog(level: .error, message: "Не удалось выбрать профиль: \(error.localizedDescription)")
            return
        }

        guard selectedProfileID != previousID else { return }
        invalidateConnectionMetrics(clearValues: true)

        if phase == .ready || phase == .degraded {
            if let nextProfile = selectedProfile {
                if !nextProfile.url.isEmpty {
                    await replaceSession(with: nextProfile)
                } else {
                    let reason = secretError(for: nextProfile.id) ?? "Ссылка профиля «\(nextProfile.name)» недоступна в Keychain."
                    appendLog(level: .error, message: reason)
                    await disconnect()
                }
            } else {
                await disconnect()
            }
        }
    }

    // MARK: - Session Control

    public func connect() async {
        guard !isActionInFlight else { return }
        refreshHelperInstallStatus()
        guard isHelperInstalled else {
            needsHelperInstall = true
            appendLog(level: .warn, message: "Для подключения необходимо установить системный помощник.")
            return
        }

        guard let profile = selectedProfile else {
            appendLog(level: .warn, message: "Выберите или добавьте профиль перед подключением.")
            return
        }
        guard !profile.url.isEmpty else {
            let reason = secretError(for: profile.id) ?? "Ссылка профиля недоступна в Keychain."
            appendLog(level: .error, message: reason)
            return
        }

        isActionInFlight = true
        sessionCommandGeneration &+= 1
        let commandGen = sessionCommandGeneration
        defer { isActionInFlight = false }

        invalidateConnectionMetrics(clearValues: true)
        ensureRussiaPackBaseIfPossible()

        if !isHelperConnected {
            await connectAndSyncHello()
        }

        guard sessionCommandGeneration == commandGen else { return }

        do {
            let result = try await helperClient.connectSession(
                url: profile.url,
                rules: routingViewModel.rules,
                dataDir: dataDirectoryURL.path,
                replace: false
            )
            guard sessionCommandGeneration == commandGen else { return }
            applySessionStatus(result.status)
            if !result.ok, let message = result.message, !message.isEmpty {
                appendLog(level: .error, message: message)
                scheduleRuleSetSync(for: routingViewModel.rules, triggerRefreshOnRequiredReady: false)
            }
        } catch {
            guard sessionCommandGeneration == commandGen else { return }
            appendLog(level: .error, message: "Ошибка запуска сессии: \(error.localizedDescription)")
        }
    }

    public func disconnect() async {
        // Never gate disconnect behind connect/replace in-flight state so user cancel or Cmd+Q interrupts `starting`.
        sessionCommandGeneration &+= 1
        invalidateConnectionMetrics(clearValues: true)
        hasPendingRules = false
        pendingRequiredTags.removeAll()

        _ = await ensureHelperConnectedIfInstalled()

        do {
            let result = try await helperClient.disconnectSession()
            applySessionStatus(result.status)
            if !result.ok, let message = result.message, !message.isEmpty {
                appendLog(level: .error, message: message)
            }
        } catch {
            appendLog(level: .error, message: "Ошибка отключения: \(error.localizedDescription)")
        }
    }

    public func resetNetwork() async {
        let shouldLockAction = (phase == .disconnected || phase == .failed)
        if shouldLockAction {
            guard !isActionInFlight else { return }
            isActionInFlight = true
        }
        defer {
            if shouldLockAction {
                isActionInFlight = false
            }
        }

        sessionCommandGeneration &+= 1
        invalidateConnectionMetrics(clearValues: true)
        hasPendingRules = false
        pendingRequiredTags.removeAll()

        _ = await ensureHelperConnectedIfInstalled()

        do {
            let result = try await helperClient.resetNetwork()
            applySessionStatus(result.status)
            if result.ok {
                appendLog(level: .success, message: "Сетевые настройки и DNS-кэш сброшены.")
            } else if let message = result.message, !message.isEmpty {
                appendLog(level: .error, message: message)
            }
        } catch {
            appendLog(level: .error, message: "Ошибка сброса сети: \(error.localizedDescription)")
        }
    }

    public func refreshPing() {
        guard phase == .ready || phase == .degraded,
              let profile = selectedProfile,
              !profile.url.isEmpty
        else {
            return
        }
        startPingProbe(
            profileURL: profile.url,
            expectedSessionID: status.sessionID,
            expectedProfileID: profile.id,
            expectedMetricsGeneration: metricsGeneration
        )
    }

    public func refreshExternalIP() {
        guard phase == .ready || phase == .degraded else {
            return
        }
        startExternalIPFetch(
            expectedSessionID: status.sessionID,
            expectedProfileID: selectedProfile?.id,
            expectedMetricsGeneration: metricsGeneration
        )
    }

    // MARK: - Debug Logging & Diagnostics

    public func setDebugLoggingEnabled(_ enabled: Bool) async {
        let markerURL = logsDirectoryURL.appendingPathComponent("debug.enabled", isDirectory: false)
        do {
            try AtomicFileWriter.createDirectoryIfNeeded(logsDirectoryURL, permissions: 0o755)
            if enabled {
                if !FileManager.default.fileExists(atPath: markerURL.path) {
                    try Data().write(to: markerURL, options: .atomic)
                }
            } else if FileManager.default.fileExists(atPath: markerURL.path) {
                try FileManager.default.removeItem(at: markerURL)
            }
            debugLoggingEnabled = enabled
        } catch {
            appendLog(level: .error, message: "Не удалось переключить дебаг-логи: \(error.localizedDescription)")
            return
        }

        _ = await ensureHelperConnectedIfInstalled()

        let stateLabel = enabled ? "включены" : "выключены"
        if isHelperConnected || isHelperInstalled {
            do {
                _ = try await helperClient.setDebugLogging(enabled)
            } catch {
                appendLog(level: .warn, message: "Маркер дебаг-логов обновлён локально; помощник недоступен: \(error.localizedDescription)")
                return
            }
            appendLog(
                level: .info,
                message: "Дебаг-логи \(stateLabel)."
            )
            return
        }

        appendLog(
            level: .info,
            message: "Дебаг-логи \(stateLabel) локально."
        )
    }

    public func exportDiagnostics() async throws -> Data {
        var events: [DiagnosticEvent] = []
        _ = await ensureHelperConnectedIfInstalled()
        var helperReachable = isHelperConnected

        do {
            let helperExport = try await helperClient.fetchDiagnostics(appVersion: appVersion)
            events = helperExport.events
            helperReachable = true
        } catch {
            helperReachable = false
        }

        let export = AppDiagnosticsExport(
            appVersion: appVersion,
            exportedAtUTC: ConnectionSnapshot.formatRFC3339UTC(now()),
            helperInstalled: isHelperInstalled,
            helperConnected: helperReachable,
            helperVersion: helperVersion,
            coreVersions: coreVersions,
            profileCount: profiles.count,
            session: AppDiagnosticsExport.SessionSummary(
                sessionID: status.sessionID,
                revision: status.revision,
                phase: status.phase,
                stage: status.stage
            ),
            routingSummary: AppDiagnosticsExport.RoutingSummary(
                routingMode: routingViewModel.routingMode,
                domainCount: routingViewModel.rules.domains.count,
                geoRuleCount: routingViewModel.rules.geoRules.count,
                processCount: routingViewModel.rules.processes.count
            ),
            events: events
        )

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(export)
    }

    // MARK: - Event Log

    public func appendLog(level: AppLogLevel, message: String, timestamp: Date? = nil) {
        let sanitized = sanitizeLogMessage(message)
        let entry = AppLogEntry(timestamp: timestamp ?? now(), level: level, message: sanitized)
        logs.append(entry)
        if logs.count > Self.maxLogEntries {
            logs.removeFirst(logs.count - Self.maxLogEntries)
        }
    }

    public func clearLogs() {
        logs.removeAll()
    }

    // MARK: - Status Ingestion & Ordering

    public func applySessionStatus(_ incoming: SessionStatus, allowBaselineReset: Bool = false) {
        if !hasAcceptedStatusBaseline || allowBaselineReset {
            hasAcceptedStatusBaseline = true
        } else {
            // Strictly ignore out-of-order or duplicate revisions (`docs/03` §1).
            guard incoming.revision > status.revision else {
                return
            }
        }

        let previousStatus = status
        status = incoming
        monitorViewModel.handleSessionStatus(incoming)

        logStatusTransition(from: previousStatus, to: incoming)

        if isActiveProfileXray {
            hasPendingRules = false
            pendingRequiredTags.removeAll()
        }

        let enteredReady = incoming.phase == .ready
            && (previousStatus.phase != .ready || lastReadySessionID != incoming.sessionID)
        let sessionChangedWhileOperational = incoming.sessionID != previousStatus.sessionID
            && (incoming.phase == .ready || incoming.phase == .degraded)

        if enteredReady || sessionChangedWhileOperational {
            lastReadySessionID = incoming.sessionID
            startConnectionMetrics()
            if enteredReady && shouldRetryRussiaPackOnReady {
                shouldRetryRussiaPackOnReady = false
                startBackgroundRussiaPackSync()
            }
        } else if incoming.phase == .disconnected || incoming.phase == .failed || incoming.phase == .stopping {
            if incoming.phase == .disconnected || incoming.phase == .failed {
                lastReadySessionID = nil
                hasPendingRules = false
                pendingRequiredTags.removeAll()
            }
            invalidateConnectionMetrics(clearValues: incoming.phase == .disconnected || incoming.phase == .failed)
        }
    }

    // MARK: - Private Helper Sync & Event Streams

    private func ensureHelperConnectedIfInstalled() async -> Bool {
        refreshHelperInstallStatus()
        guard isHelperInstalled else { return false }
        if isHelperConnected { return true }
        await connectAndSyncHello(maxAttempts: 3, retryDelay: .milliseconds(150))
        return isHelperConnected
    }

    private func connectAndSyncHello(
        maxAttempts: Int = 1,
        retryDelay: Duration = .milliseconds(200)
    ) async {
        isConnectingHello = true
        defer { isConnectingHello = false }

        let attempts = max(1, maxAttempts)
        var lastError: Error?

        for attempt in 0..<attempts {
            guard !Task.isCancelled else { return }
            do {
                try await helperClient.connectSocket()
                let reply = try await helperClient.hello(appVersion: appVersion)
                applyHelloReply(reply)
                return
            } catch is CancellationError {
                return
            } catch {
                lastError = error
                if attempt + 1 < attempts {
                    try? await Task.sleep(for: retryDelay)
                }
            }
        }

        isHelperConnected = false
        if let lastError {
            appendLog(level: .warn, message: "Не удалось подключиться к помощнику: \(lastError.localizedDescription)")
        }
    }

    private func applyHelloReply(_ reply: HelloReply) {
        isHelperConnected = true
        helperVersion = reply.helperVersion
        coreVersions = reply.coreVersions
        needsHelperUpdate = (reply.helperVersion != expectedHelperVersion)
        if let remoteDebug = reply.debugLoggingEnabled {
            debugLoggingEnabled = remoteDebug
        }

        if needsHelperUpdate {
            appendLog(
                level: .warn,
                message: "Версия системного помощника (\(reply.helperVersion)) не совпадает с версией приложения (\(expectedHelperVersion)). Рекомендуется обновление."
            )
        }

        applySessionStatus(reply.status, allowBaselineReset: true)
    }

    private func startPushStreamListener() {
        let stream = helperClient.statusStream
        let task = Task<Void, Never> { @MainActor [weak self] in
            for await event in stream {
                guard !Task.isCancelled, let self else { break }
                switch event {
                case .sessionStatus(let incomingStatus):
                    self.applySessionStatus(incomingStatus)
                case .sessionMessage(let message):
                    if message.contains("ожидают списки") {
                        if !self.isActiveProfileXray {
                            self.hasPendingRules = true
                        }
                        self.appendLog(level: .warn, message: message)
                    } else if message.contains("Не удалось") {
                        self.appendLog(level: .error, message: message)
                    } else {
                        self.appendLog(level: .info, message: message)
                    }
                }
            }
        }
        taskRegistry.setPushListener(task)
    }

    private func startConnectionStateListenerIfSupported() {
        guard let concreteClient = helperClient as? HelperClient else {
            return
        }
        let stream = concreteClient.connectionStateStream
        let task = Task<Void, Never> { @MainActor [weak self] in
            var sawDisconnect = false
            for await connected in stream {
                guard !Task.isCancelled, let self else { break }
                self.isHelperConnected = connected
                if !connected {
                    sawDisconnect = true
                    self.invalidateConnectionMetrics(clearValues: true)
                } else if sawDisconnect {
                    sawDisconnect = false
                    guard !self.isConnectingHello else { continue }
                    self.resetStatusRevisionTracking()
                    if let reply = try? await self.helperClient.hello(appVersion: self.appVersion) {
                        self.applyHelloReply(reply)
                    }
                }
            }
        }
        taskRegistry.setConnectionStateListener(task)
    }

    private var isActiveProfileXray: Bool {
        guard let url = selectedProfile?.url,
              !url.isEmpty,
              let parsed = try? ProfileParser.parse(url)
        else {
            return false
        }
        return parsed.core == .xray
    }

    private func replaceSession(with profile: ProfileItem) async {
        guard !isActionInFlight else { return }
        guard !profile.url.isEmpty else {
            let reason = secretError(for: profile.id) ?? "Ссылка профиля недоступна в Keychain."
            appendLog(level: .error, message: reason)
            return
        }

        isActionInFlight = true
        sessionCommandGeneration &+= 1
        let commandGen = sessionCommandGeneration
        defer { isActionInFlight = false }

        hasPendingRules = false
        pendingRequiredTags.removeAll()
        taskRegistry.setRulesRefreshTask(nil)
        taskRegistry.setRuleSetSyncTask(nil)
        invalidateConnectionMetrics(clearValues: true)
        ensureRussiaPackBaseIfPossible()

        if !isHelperConnected {
            _ = await ensureHelperConnectedIfInstalled()
        }
        guard sessionCommandGeneration == commandGen else { return }

        do {
            let result = try await helperClient.connectSession(
                url: profile.url,
                rules: routingViewModel.rules,
                dataDir: dataDirectoryURL.path,
                replace: true
            )
            guard sessionCommandGeneration == commandGen else { return }
            applySessionStatus(result.status)
            if !result.ok, let message = result.message, !message.isEmpty {
                appendLog(level: .error, message: message)
            } else {
                appendLog(level: .info, message: "Переключение на профиль «\(profile.name)».")
            }
        } catch {
            guard sessionCommandGeneration == commandGen else { return }
            appendLog(level: .error, message: "Ошибка переключения профиля: \(error.localizedDescription)")
        }
    }

    private func handleRulesChanged(_ newRules: RoutingRules) {
        rulesRefreshGeneration &+= 1
        let refreshGen = rulesRefreshGeneration
        let isSessionOperational = phase == .ready || phase == .degraded || phase == .starting

        guard isSessionOperational else {
            taskRegistry.setRulesRefreshTask(nil)
            scheduleRuleSetSync(for: newRules, triggerRefreshOnRequiredReady: false)
            return
        }

        // Coalesce rapid edits/toggles before tearing down & rebuilding the tunnel; immediately send `refresh` afterward.
        let debounceDelay = rulesRefreshDebounceDuration
        let task = Task<Void, Never> { @MainActor [weak self] in
            if debounceDelay > .zero {
                try? await Task.sleep(for: debounceDelay)
            }
            guard let self, !Task.isCancelled, self.rulesRefreshGeneration == refreshGen else { return }
            do {
                let result = try await self.helperClient.refreshSession(
                    rules: newRules,
                    dataDir: self.dataDirectoryURL.path
                )
                guard !Task.isCancelled, self.rulesRefreshGeneration == refreshGen else { return }
                self.applySessionStatus(result.status)
                if let message = result.message, !message.isEmpty {
                    if message.contains("ожидают списки") {
                        if !self.isActiveProfileXray {
                            self.hasPendingRules = true
                        }
                        self.appendLog(level: .warn, message: message)
                    } else if result.ok {
                        self.appendLog(level: .info, message: message)
                    } else {
                        self.appendLog(level: .error, message: message)
                    }
                }
            } catch {
                guard !Task.isCancelled, self.rulesRefreshGeneration == refreshGen else { return }
                self.appendLog(level: .error, message: "Не удалось применить правила: \(error.localizedDescription)")
            }

            guard !Task.isCancelled, self.rulesRefreshGeneration == refreshGen else { return }
            let stillOperational = self.phase == .ready || self.phase == .degraded || self.phase == .starting
            let shouldRefreshAfterSync = stillOperational && !self.isActiveProfileXray
            self.scheduleRuleSetSync(for: newRules, triggerRefreshOnRequiredReady: shouldRefreshAfterSync)
        }
        taskRegistry.setRulesRefreshTask(task)
    }

    private func handleNetworkChange(_ reason: NetworkChangeReason) async {
        guard isHelperConnected, phase == .ready || phase == .degraded || phase == .starting else {
            return
        }
        await helperClient.notifyNetworkChange(reason)
        if phase == .ready {
            refreshExternalIP()
            refreshPing()
        }
    }

    // MARK: - Background RussiaPack & .srs Synchronization

    private func ensureRussiaPackBaseIfPossible() {
        do {
            try russiaPackSync.ensureBase(in: dataDirectoryURL)
        } catch {
            appendLog(level: .warn, message: "Не удалось проверить базу Russia Pack: \(error.localizedDescription)")
        }
    }

    private func startBackgroundRussiaPackSync() {
        ensureRussiaPackBaseIfPossible()

        let sync = russiaPackSync
        let dataDir = dataDirectoryURL
        let task = Task<Void, Never> { @MainActor [weak self] in
            do {
                try await sync.updateFromRemote(in: dataDir)
                self?.shouldRetryRussiaPackOnReady = false
            } catch is CancellationError {
                return
            } catch {
                self?.shouldRetryRussiaPackOnReady = true
                self?.appendLog(
                    level: .warn,
                    message: "Фоновое обновление Russia Pack не удалось: \(error.localizedDescription)"
                )
            }
        }
        taskRegistry.setRussiaPackTask(task)
    }

    private func scheduleRuleSetSync(
        for rules: RoutingRules,
        triggerRefreshOnRequiredReady: Bool
    ) {
        ruleSetSyncGeneration &+= 1
        let generation = ruleSetSyncGeneration
        let sync = ruleSetSync
        let dataDir = dataDirectoryURL
        let binaryPath = singBoxPath
        let currentNow = now()

        let task = Task<Void, Never> { @MainActor [weak self] in
            guard let self, !Task.isCancelled else { return }

            let resolution = await sync.resolveRuleSets(rules: rules, dataDir: dataDir, now: currentNow)
            guard !Task.isCancelled, self.ruleSetSyncGeneration == generation else { return }

            let canUsePendingRules = triggerRefreshOnRequiredReady && !self.isActiveProfileXray
            if canUsePendingRules {
                self.pendingRequiredTags = Set(resolution.missingRequired)
                self.hasPendingRules = !resolution.missingRequired.isEmpty
            } else {
                self.pendingRequiredTags.removeAll()
                self.hasPendingRules = false
            }

            var tagsToDownload: [String] = []
            var seen: Set<String> = []
            for tag in resolution.missingRequired + resolution.missingOptional + resolution.staleTags {
                if seen.insert(tag).inserted {
                    tagsToDownload.append(tag)
                }
            }
            guard !tagsToDownload.isEmpty else { return }

            let results = await sync.downloadAndVerify(
                tags: tagsToDownload,
                dataDir: dataDir,
                singBoxPath: binaryPath
            )
            guard !Task.isCancelled, self.ruleSetSyncGeneration == generation else { return }

            var failedRequired: [String] = []
            for tag in self.pendingRequiredTags {
                if case .failure(let error) = results[tag] {
                    failedRequired.append("\(tag) (\(error.localizedDescription))")
                }
            }
            if !failedRequired.isEmpty {
                self.appendLog(
                    level: .error,
                    message: "Не удалось загрузить обязательные списки Geo: \(failedRequired.joined(separator: ", "))"
                )
            }

            let requiredSucceeded = self.pendingRequiredTags.contains { tag in
                if case .success = results[tag] { return true }
                return false
            }
            let sessionActive = self.phase == .ready || self.phase == .degraded || self.phase == .starting

            if canUsePendingRules && sessionActive && !self.isActiveProfileXray && (self.hasPendingRules || requiredSucceeded) {
                let latestRules = self.routingViewModel.rules
                let postResolution = await sync.resolveRuleSets(
                    rules: latestRules,
                    dataDir: dataDir,
                    now: self.now()
                )
                guard !Task.isCancelled, self.ruleSetSyncGeneration == generation else { return }

                let stillActive = self.phase == .ready || self.phase == .degraded || self.phase == .starting
                guard stillActive, !self.isActiveProfileXray else {
                    self.pendingRequiredTags.removeAll()
                    self.hasPendingRules = false
                    return
                }

                if postResolution.missingRequired.isEmpty {
                    self.pendingRequiredTags.removeAll()
                    self.hasPendingRules = false
                    do {
                        let refreshResult = try await self.helperClient.refreshSession(
                            rules: latestRules,
                            dataDir: dataDir.path
                        )
                        guard !Task.isCancelled, self.ruleSetSyncGeneration == generation else { return }
                        self.applySessionStatus(refreshResult.status)
                        if refreshResult.ok {
                            if let message = refreshResult.message, !message.isEmpty {
                                if message.contains("ожидают списки") {
                                    if !self.isActiveProfileXray {
                                        self.hasPendingRules = true
                                    }
                                    self.appendLog(level: .warn, message: message)
                                } else {
                                    self.appendLog(level: .success, message: message)
                                }
                            } else {
                                self.appendLog(level: .success, message: "Списки Geo загружены, отложенные правила применены.")
                            }
                        } else {
                            let errorMessage = refreshResult.message ?? "Не удалось применить отложенные правила."
                            self.appendLog(level: .error, message: errorMessage)
                        }
                    } catch {
                        guard !Task.isCancelled, self.ruleSetSyncGeneration == generation else { return }
                        self.appendLog(
                            level: .error,
                            message: "Не удалось применить отложенные правила после загрузки списков: \(error.localizedDescription)"
                        )
                    }
                } else {
                    self.pendingRequiredTags = Set(postResolution.missingRequired)
                    self.hasPendingRules = false
                }
            }
        }

        taskRegistry.setRuleSetSyncTask(task)
    }

    // MARK: - Session-Bound Connection Metrics (ExternalIP & BypassPing)

    private func startConnectionMetrics() {
        invalidateConnectionMetrics(clearValues: false)

        let expectedSessionID = status.sessionID
        let expectedProfileID = selectedProfile?.id
        let profileURL = selectedProfile?.url
        let gen = metricsGeneration

        startExternalIPFetch(
            expectedSessionID: expectedSessionID,
            expectedProfileID: expectedProfileID,
            expectedMetricsGeneration: gen
        )

        if let profileURL, !profileURL.isEmpty, let expectedProfileID {
            startPingProbe(
                profileURL: profileURL,
                expectedSessionID: expectedSessionID,
                expectedProfileID: expectedProfileID,
                expectedMetricsGeneration: gen
            )
        } else {
            pingMillis = nil
            isPinging = false
        }
    }

    private func startExternalIPFetch(
        expectedSessionID: UInt64,
        expectedProfileID: UUID?,
        expectedMetricsGeneration: UInt64
    ) {
        isLoadingExternalIP = true
        let ipService = externalIPService
        let ipTask = Task<Void, Never> { @MainActor [weak self] in
            let fetchedIP = await ipService.fetchCurrentIP()
            guard !Task.isCancelled,
                  let self,
                  self.metricsGeneration == expectedMetricsGeneration,
                  self.status.sessionID == expectedSessionID,
                  self.selectedProfile?.id == expectedProfileID,
                  (self.status.phase == .ready || self.status.phase == .degraded)
            else {
                return
            }
            self.externalIP = fetchedIP
            self.isLoadingExternalIP = false
        }
        taskRegistry.setExternalIPTask(ipTask)
    }

    private func startPingProbe(
        profileURL: String,
        expectedSessionID: UInt64,
        expectedProfileID: UUID,
        expectedMetricsGeneration: UInt64
    ) {
        pingGeneration &+= 1
        let localPingGen = pingGeneration
        isPinging = true

        let pingService = bypassPingService
        let task = Task<Void, Never> { @MainActor [weak self] in
            let measured = await pingService.measurePing(profileURL: profileURL)
            guard !Task.isCancelled,
                  let self,
                  self.metricsGeneration == expectedMetricsGeneration,
                  self.pingGeneration == localPingGen,
                  self.status.sessionID == expectedSessionID,
                  self.selectedProfile?.id == expectedProfileID,
                  (self.status.phase == .ready || self.status.phase == .degraded)
            else {
                return
            }
            self.pingMillis = measured
            self.isPinging = false
        }
        taskRegistry.setPingTask(task)
    }

    private func invalidateConnectionMetrics(clearValues: Bool) {
        metricsGeneration &+= 1
        pingGeneration &+= 1
        taskRegistry.setExternalIPTask(nil)
        taskRegistry.setPingTask(nil)
        isLoadingExternalIP = false
        isPinging = false
        if clearValues {
            externalIP = nil
            pingMillis = nil
        }
    }

    // MARK: - Helpers

    private func syncProfileStoreSnapshot() {
        profiles = profileStore.profiles
        selectedProfileID = profileStore.selectedProfileID
        profileLoadIssues = profileStore.loadIssues
    }

    private func describeProfileIssue(_ issue: ProfileLoadIssue) -> String {
        switch issue {
        case .metadataUnreadable(let detail):
            return "Не удалось прочитать список профилей: \(detail)"
        case .metadataCorrupted(let detail):
            return "Повреждён файл профилей (создана резервная копия .bak): \(detail)"
        case .missingSecret(_, let name):
            return "Для профиля «\(name)» отсутствует ссылка в Keychain."
        case .secretLoadFailed(_, let name, let message):
            return "Ошибка чтения Keychain для профиля «\(name)»: \(message)"
        }
    }

    private func logStatusTransition(from previous: SessionStatus, to next: SessionStatus) {
        if previous.phase == next.phase && previous.stage == next.stage && previous.detail == next.detail {
            return
        }

        switch (next.phase, next.stage) {
        case (.starting, .configuration):
            appendLog(level: .info, message: "Запуск сессии (сессия #\(next.sessionID))…")
        case (.starting, .optionalRuleSets):
            if !next.detail.isEmpty {
                appendLog(level: .warn, message: "Дополнительные списки Geo загружаются в фоне: \(next.detail)")
            }
        case (.ready, .verifiedDNS):
            appendLog(level: .success, message: "Туннель подключён и DNS-проверка пройдена.")
        case (.degraded, .routeLost):
            appendLog(level: .warn, message: "Основной сетевой маршрут потерян.")
        case (.degraded, .dnsProbe):
            appendLog(level: .warn, message: "Контрольная DNS-проба не прошла; соединение нестабильно.")
        case (.stopping, _):
            appendLog(level: .info, message: "Отключение туннеля…")
        case (.disconnected, .cancelled):
            appendLog(level: .info, message: "Запуск сессии отменён.")
        case (.disconnected, .idle):
            if previous.phase != .disconnected {
                appendLog(level: .info, message: "Туннель отключён.")
            }
        case (.failed, _):
            let detail = next.detail.isEmpty ? "Неизвестная ошибка." : next.detail
            appendLog(level: .error, message: "Сбой сессии: \(detail)")
        default:
            break
        }
    }

    private func sanitizeLogMessage(_ raw: String) -> String {
        let secretSchemes = ["vless://", "hy2://", "hysteria2://", "hysteria://"]
        for scheme in secretSchemes where raw.localizedCaseInsensitiveContains(scheme) {
            return "[redacted-profile-url]"
        }
        return raw
    }
}
