import Darwin
import Foundation
import MavlessokCore
import os
import Security

/// Allocates ephemeral loopback UDP/TCP ports (`127.0.0.1:0`) for `session-dns` and Clash API (`docs/03` §3.1 #7).
public protocol PortAllocating: Sendable {
    func allocateUDPPort() throws -> UInt16
    func allocateTCPPort() throws -> UInt16
}

/// Errors thrown by `EphemeralPortAllocator`.
public enum PortAllocationError: Error, LocalizedError, Equatable, Sendable {
    case socketFailed(operation: String, errno: Int32)
    case exhaustedRetries

    public var errorDescription: String? {
        switch self {
        case .socketFailed(let operation, let code):
            return "Ephemeral port \(operation) failed (errno \(code): \(String(cString: Darwin.strerror(code))))."
        case .exhaustedRetries:
            return "Failed to allocate a non-zero ephemeral loopback port after retries."
        }
    }
}

/// Default `PortAllocating` implementation using BSD `socket` + `bind(127.0.0.1:0)` + `getsockname` + immediate `close`.
public struct EphemeralPortAllocator: PortAllocating, Sendable {
    public let maxAttempts: Int

    public init(maxAttempts: Int = 5) {
        self.maxAttempts = max(1, maxAttempts)
    }

    public func allocateUDPPort() throws -> UInt16 {
        try allocatePort(socketType: SOCK_DGRAM)
    }

    public func allocateTCPPort() throws -> UInt16 {
        try allocatePort(socketType: SOCK_STREAM)
    }

    private func allocatePort(socketType: Int32) throws -> UInt16 {
        for attempt in 0..<maxAttempts {
            let fd = Darwin.socket(AF_INET, socketType, 0)
            guard fd >= 0 else {
                let code = errno
                if (code == ENOBUFS || code == EAGAIN), attempt + 1 < maxAttempts {
                    continue
                }
                throw PortAllocationError.socketFailed(operation: "socket", errno: code)
            }
            defer { _ = Darwin.close(fd) }

            let existingFlags = Darwin.fcntl(fd, F_GETFD, 0)
            if existingFlags >= 0 && (existingFlags & FD_CLOEXEC) == 0 {
                _ = Darwin.fcntl(fd, F_SETFD, existingFlags | FD_CLOEXEC)
            }

            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = 0
            addr.sin_addr.s_addr = UInt32(INADDR_LOOPBACK).bigEndian

            let bindResult = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard bindResult == 0 else {
                let code = errno
                if (code == EADDRINUSE || code == EADDRNOTAVAIL), attempt + 1 < maxAttempts {
                    continue
                }
                throw PortAllocationError.socketFailed(operation: "bind", errno: code)
            }

            var boundAddr = sockaddr_in()
            var addrLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let socknameResult = withUnsafeMutablePointer(to: &boundAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.getsockname(fd, sockPtr, &addrLen)
                }
            }
            guard socknameResult == 0 else {
                throw PortAllocationError.socketFailed(operation: "getsockname", errno: errno)
            }

            let port = UInt16(bigEndian: boundAddr.sin_port)
            if port > 0 {
                return port
            }
        }
        throw PortAllocationError.exhaustedRetries
    }
}

/// Protocol over `RuleSetManager` allowing deterministic injection in `SessionActorTests`.
public protocol RuleSetManaging: Sendable {
    func resolveRuleSets(rules: RoutingRules, dataDir: URL, now: Date) async -> RuleSetResolution
    func downloadAndVerify(tags: [String], dataDir: URL, singBoxPath: String) async -> [String: Result<URL, Error>]
}

/// Production adapter bridging `MavlessokCore.RuleSetManager` and `RemoteDataFetcher` to `RuleSetManaging`.
public struct LiveRuleSetManager: RuleSetManaging, Sendable {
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

/// Factory creating a `CoreProcessProtocol` instance for a concrete core launch attempt.
public typealias CoreProcessFactory = @Sendable (
    _ core: CoreKind,
    _ binaryPath: String,
    _ configData: Data,
    _ tempConfigDirectory: URL,
    _ onLine: @Sendable @escaping (String) -> Void
) -> any CoreProcessProtocol

/// Runtime configuration and timing parameters for `SessionActor`.
public struct SessionActorConfiguration: Sendable {
    public static let defaultTunDNSIP = "172.28.240.2"
    public static let defaultProbeDomain = "example.com"

    public var singBoxBinaryPath: String
    public var xrayBinaryPath: String
    public var tempConfigDirectory: URL
    public var cacheDirectory: URL?
    public var tunDNSIP: String
    public var probeDomainOverride: String?
    public var environment: [String: String]
    public var tunActivationTimeout: Duration
    public var tunPollInterval: Duration
    public var tickInterval: Duration
    public var healthProbeInterval: TimeInterval
    public var quickRetryInterval: TimeInterval
    public var dnsProbeTimeoutSeconds: TimeInterval
    public var stallThresholdSeconds: TimeInterval
    public var autoStopSeconds: TimeInterval?
    public var utunTeardownPollAttempts: Int
    public var utunTeardownPollInterval: Duration
    public var now: @Sendable () -> Date

    public init(
        singBoxBinaryPath: String,
        xrayBinaryPath: String,
        tempConfigDirectory: URL,
        cacheDirectory: URL? = nil,
        tunDNSIP: String = SessionActorConfiguration.defaultTunDNSIP,
        probeDomainOverride: String? = nil,
        environment: [String: String] = ProcessInfo.processInfo.environment,
        tunActivationTimeout: Duration = .seconds(30),
        tunPollInterval: Duration = .milliseconds(50),
        tickInterval: Duration = .milliseconds(300),
        healthProbeInterval: TimeInterval = 10.0,
        quickRetryInterval: TimeInterval = 3.0,
        dnsProbeTimeoutSeconds: TimeInterval = 3.0,
        stallThresholdSeconds: TimeInterval = 15.0,
        autoStopSeconds: TimeInterval? = nil,
        utunTeardownPollAttempts: Int = 10,
        utunTeardownPollInterval: Duration = .milliseconds(50),
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.singBoxBinaryPath = singBoxBinaryPath
        self.xrayBinaryPath = xrayBinaryPath
        self.tempConfigDirectory = tempConfigDirectory
        self.cacheDirectory = cacheDirectory
        self.tunDNSIP = tunDNSIP
        self.probeDomainOverride = probeDomainOverride
        self.environment = environment
        self.tunActivationTimeout = tunActivationTimeout
        self.tunPollInterval = tunPollInterval
        self.tickInterval = tickInterval
        self.healthProbeInterval = healthProbeInterval
        self.quickRetryInterval = quickRetryInterval
        self.dnsProbeTimeoutSeconds = dnsProbeTimeoutSeconds
        self.stallThresholdSeconds = stallThresholdSeconds
        self.autoStopSeconds = autoStopSeconds
        self.utunTeardownPollAttempts = max(1, utunTeardownPollAttempts)
        self.utunTeardownPollInterval = utunTeardownPollInterval
        self.now = now
    }
}

private enum SessionLifecycleError: Error, LocalizedError {
    case cancelled
    case utunDidNotAppear(String)
    case missingRequiredRuleSets([String])
    case randomGenerationFailed(status: OSStatus)
    case coreExitedEarly(exitCode: Int32?, fatal: String?)
    case coreTimedOutWaitingForTun

    var errorDescription: String? {
        switch self {
        case .cancelled:
            return "START_CANCELLED"
        case .utunDidNotAppear(let name):
            return "TUN interface '\(name)' did not appear after core ready signal."
        case .missingRequiredRuleSets(let tags):
            return "Отсутствуют обязательные списки rule-set: \(tags.joined(separator: ", ")). Загрузка запущена в фоне."
        case .randomGenerationFailed(let status):
            return "SecRandomCopyBytes failed with OSStatus \(status)."
        case .coreExitedEarly(let exitCode, let fatal):
            if let fatal, !fatal.isEmpty {
                return fatal
            }
            if let exitCode {
                return "Core exited unexpectedly with status \(exitCode)."
            }
            return "Core exited unexpectedly during startup."
        case .coreTimedOutWaitingForTun:
            return "Timed out waiting for core TUN readiness."
        }
    }
}

/// Single authoritative owner of tunnel lifecycle, `epoch` cancellation, `revision` status ordering,
/// active `DnsProbe` health checks, `tick()` hysteresis, and crash-safe DNS rollback (`docs/03`, `docs/02` §5).
public actor SessionActor {
    private struct PendingRules: Sendable {
        let id: UUID
        let rules: RoutingRules
        let dataDir: URL
        let effectiveDataDir: URL
        let missingTags: [String]
    }

    private enum CleanupOrigin {
        case explicitStop(resetDNS: Bool)
        case internalRestart
        case coreExit(detail: String)
        case shutdown
    }

    private struct LaunchAttemptOutcome {
        var core: (any CoreProcessProtocol)?
        var tunName: String?
        var appliedDNS: Bool = false
    }

    private let configuration: SessionActorConfiguration
    private let network: any NetworkControlling
    private let logger: RollingLogger
    private let dnsProbe: any DnsProbeTransport
    private let clashAPI: any ClashAPIFetching
    private let portAllocator: any PortAllocating
    private let ruleSetManager: any RuleSetManaging
    private let russiaPack: RussiaPackManager
    private let diagnosticBuffer: DiagnosticBuffer
    private let coreFactory: CoreProcessFactory

    /// Non-isolated monotonic cancellation epoch incremented synchronously before queuing stop/reset/shutdown/replace.
    private nonisolated let epochLock = OSAllocatedUnfairLock<UInt64>(initialState: 0)
    /// Non-isolated handle to any active DNS probe task so epoch bumps abort blocked probes immediately.
    private nonisolated let activeProbeTaskLock = OSAllocatedUnfairLock<Task<Data, Error>?>(initialState: nil)
    /// Non-isolated push subscriber registry ensuring monotonic ordering and synchronous cleanup on termination.
    private nonisolated let subscribersLock = OSAllocatedUnfairLock<[UUID: AsyncStream<HelperPushEvent>.Continuation]>(
        initialState: [:]
    )

    private var queueTail: Task<Void, Never>?
    private var isShutDown = false
    private var status: SessionStatus = .initial
    private var sessionCounter: UInt64 = 0
    private var hasUnresolvedTeardownFailure = false
    private var hasPendingDNSRestoreFailure = false
    private var unresolvedTeardownTunName: String?

    // Active operational session state
    private var operational = false
    private var activeSessionID: UInt64?
    private var activeSessionEpoch: UInt64?
    private var activeURL: String?
    private var activeProfile: ParsedProfile?
    private var activeRules: RoutingRules?
    private var activeDataDir: URL?
    private var activeCore: (any CoreProcessProtocol)?
    private var activeTunName: String?
    private var activeDNSPort: UInt16 = 0
    private var activeProbeDomain: String = SessionActorConfiguration.defaultProbeDomain
    private var activeClashPort: UInt16 = 0
    private var activeClashSecret: String = ""
    private var appliedDNS = false

    // Health-check & hysteresis state
    private var nextDNSID: UInt16 = 1
    private var lastRouteGeneration: UInt64 = 0
    private var lastTickDate: Date = Date()
    private var probeAt: Date = Date()
    private var failedProbes: Int = 0
    private var changedRoute = false
    private var retried = false

    // Background tasks & pending rules
    private var tickGeneration: UInt64 = 0
    private var tickTask: Task<Void, Never>?
    private var autoStopGeneration: UInt64 = 0
    private var autoStopTask: Task<Void, Never>?
    private var pendingRules: PendingRules?
    private var pendingDownloadTask: Task<Void, Never>?
    private var backgroundRuleDownloads: [UUID: Task<Void, Never>] = [:]

    public static func defaultCoreFactory(
        core: CoreKind,
        binaryPath: String,
        configData: Data,
        tempConfigDirectory: URL,
        onLine: @Sendable @escaping (String) -> Void
    ) -> any CoreProcessProtocol {
        PosixCoreProcess(
            core: core,
            binaryPath: binaryPath,
            configData: configData,
            tempConfigDirectory: tempConfigDirectory,
            onLine: onLine
        )
    }

    public init(
        configuration: SessionActorConfiguration,
        network: any NetworkControlling,
        logger: RollingLogger,
        dnsProbe: any DnsProbeTransport = DnsProbeClient(),
        clashAPI: any ClashAPIFetching = ClashAPIClient(),
        portAllocator: any PortAllocating = EphemeralPortAllocator(),
        ruleSetManager: any RuleSetManaging = LiveRuleSetManager(),
        russiaPack: RussiaPackManager = RussiaPackManager(),
        diagnosticBuffer: DiagnosticBuffer = DiagnosticBuffer(),
        coreFactory: @escaping CoreProcessFactory = SessionActor.defaultCoreFactory
    ) {
        self.configuration = configuration
        self.network = network
        self.logger = logger
        self.dnsProbe = dnsProbe
        self.clashAPI = clashAPI
        self.portAllocator = portAllocator
        self.ruleSetManager = ruleSetManager
        self.russiaPack = russiaPack
        self.diagnosticBuffer = diagnosticBuffer
        self.coreFactory = coreFactory
    }

    // MARK: - Testing Hooks

    internal var currentEpochForTesting: UInt64 {
        epochLock.withLock { $0 }
    }

    internal var nextProbeDateForTesting: Date {
        probeAt
    }

    internal var hasPendingRulesForTesting: Bool {
        pendingRules != nil
    }

    // MARK: - Public Lifecycle & Query API

    public func subscribePushEvents(replayCurrentStatus: Bool = false) -> AsyncStream<HelperPushEvent> {
        let subscriberID = UUID()
        let initialSnapshot = replayCurrentStatus ? status : nil

        return AsyncStream(bufferingPolicy: .bufferingNewest(512)) { [subscribersLock] continuation in
            if let initialSnapshot {
                continuation.yield(.sessionStatus(initialSnapshot))
            }
            subscribersLock.withLock { $0[subscriberID] = continuation }
            continuation.onTermination = { [subscribersLock] _ in
                _ = subscribersLock.withLock { $0.removeValue(forKey: subscriberID) }
            }
        }
    }

    public func currentStatus() -> SessionStatus {
        status
    }

    public func diagnostics(appVersion: String) -> DiagnosticExport {
        diagnosticBuffer.exportJSON(appVersion: appVersion)
    }

    public func connections() async -> [ConnectionSnapshot] {
        guard operational, let profile = activeProfile else {
            return []
        }

        switch profile.core {
        case .xray:
            return activeCore?.xrayConnectionsSnapshot() ?? []
        case .singBox:
            let port = activeClashPort
            let secret = activeClashSecret
            guard port > 0 else { return [] }
            do {
                return try await clashAPI.fetchConnections(port: port, secret: secret)
            } catch {
                await logger.log(level: .debug, message: "Clash API connections poll failed: \(error.localizedDescription)")
                return []
            }
        }
    }

    public func connect(url: String, rules: RoutingRules, dataDir: URL, replace: Bool = false) async -> IPCCommandResult {
        guard !isShutDown else {
            return IPCCommandResult(ok: false, status: status, message: "Helper is shutting down.")
        }

        if operational || status.phase == .starting {
            let validated: RoutingRules
            do {
                validated = try rules.validated()
                _ = try ProfileParser.parse(url)
            } catch {
                return IPCCommandResult(ok: false, status: status, message: error.localizedDescription)
            }

            if operational,
               replace,
               activeURL == url,
               activeRules == validated,
               activeDataDir == dataDir,
               status.phase == .ready,
               let sessionEpoch = activeSessionEpoch,
               isEpochCurrent(sessionEpoch)
            {
                cancelPendingRulesState()
                return IPCCommandResult(ok: true, status: status, message: nil)
            }
        }

        let attemptEpoch: UInt64
        if replace {
            attemptEpoch = bumpEpochAndCancelProbe()
        } else {
            attemptEpoch = currentEpoch()
        }

        return await enqueue { [self] in
            await self.performConnect(
                url: url,
                rules: rules,
                dataDir: dataDir,
                replace: replace,
                attemptEpoch: attemptEpoch
            )
        }
    }

    public func refresh(rules: RoutingRules, dataDir: URL) async -> IPCCommandResult {
        let attemptEpoch = currentEpoch()
        return await enqueue { [self] in
            await self.performRefresh(rules: rules, dataDir: dataDir, attemptEpoch: attemptEpoch)
        }
    }

    public func disconnect() async -> IPCCommandResult {
        _ = bumpEpochAndCancelProbe()
        return await enqueue { [self] in
            await self.performDisconnect()
        }
    }

    public func resetNetwork() async -> IPCCommandResult {
        _ = bumpEpochAndCancelProbe()
        return await enqueue { [self] in
            await self.performResetNetwork()
        }
    }

    public func notifyNetworkChange(reason: NetworkChangeReason) async {
        let attemptEpoch = currentEpoch()
        await enqueue { [self] in
            await self.performNotifyNetworkChange(reason: reason, expectedEpoch: attemptEpoch)
        }
    }

    public func recordStartupDNSRestoreFailure(_ detail: String) async {
        await enqueue { [self] in
            await self.performRecordStartupDNSRestoreFailure(detail)
        }
    }

    private func performRecordStartupDNSRestoreFailure(_ detail: String) {
        guard !isShutDown else { return }
        hasUnresolvedTeardownFailure = true
        hasPendingDNSRestoreFailure = true
        diagnosticBuffer.record(
            sessionID: 0,
            kind: "dns_restore",
            at: configuration.now()
        )
        publishStatus(
            sessionID: 0,
            phase: .failed,
            stage: .dnsRestore,
            detail: detail
        )
    }

    public func shutdown() async {
        _ = bumpEpochAndCancelProbe()
        cancelAllBackgroundTasks()

        await enqueue { [self] in
            await self.performShutdown()
        }
    }

    // MARK: - FIFO Serialization & Non-Isolated Epoch Helpers

    private nonisolated func currentEpoch() -> UInt64 {
        epochLock.withLock { $0 }
    }

    private nonisolated func isEpochCurrent(_ expectedEpoch: UInt64) -> Bool {
        epochLock.withLock { $0 == expectedEpoch }
    }

    @discardableResult
    private nonisolated func bumpEpochAndCancelProbe() -> UInt64 {
        let nextEpoch = epochLock.withLock { value -> UInt64 in
            value &+= 1
            return value
        }
        cancelInFlightProbeTask()
        return nextEpoch
    }

    private nonisolated func compareAndBumpEpochAndCancelProbe(expectedEpoch: UInt64) -> UInt64? {
        let nextEpoch: UInt64? = epochLock.withLock { value in
            guard value == expectedEpoch else {
                return nil
            }
            value &+= 1
            return value
        }
        guard let nextEpoch else {
            return nil
        }
        cancelInFlightProbeTask()
        return nextEpoch
    }

    private nonisolated func cancelInFlightProbeTask() {
        let probeTask = activeProbeTaskLock.withLock { current -> Task<Data, Error>? in
            let task = current
            current = nil
            return task
        }
        probeTask?.cancel()
    }

    private func enqueue<T: Sendable>(
        _ operation: @Sendable @escaping () async -> T
    ) async -> T {
        let previous = queueTail
        let task = Task<T, Never> {
            if let previous {
                _ = await previous.value
            }
            return await operation()
        }
        queueTail = Task<Void, Never> {
            _ = await task.value
        }
        return await task.value
    }

    // MARK: - Serialized Command Handlers

    private func performConnect(
        url: String,
        rules: RoutingRules,
        dataDir: URL,
        replace: Bool,
        attemptEpoch: UInt64
    ) async -> IPCCommandResult {
        guard !isShutDown else {
            return IPCCommandResult(ok: false, status: status, message: "Helper is shutting down.")
        }
        guard isEpochCurrent(attemptEpoch) else {
            return cancelledLaunchResult()
        }

        if operational {
            if !replace {
                return IPCCommandResult(ok: false, status: status, message: "Session is already active.")
            }

            let validated: RoutingRules
            do {
                validated = try rules.validated()
                _ = try ProfileParser.parse(url)
            } catch {
                activeSessionEpoch = attemptEpoch
                if let activeSessionID {
                    startTimersForActiveSession(sessionID: activeSessionID, sessionEpoch: attemptEpoch)
                } else {
                    restartTickLoopForCurrentEpoch()
                }
                return IPCCommandResult(ok: false, status: status, message: error.localizedDescription)
            }

            if activeURL == url && activeRules == validated && activeDataDir == dataDir && status.phase == .ready {
                cancelPendingRulesState()
                activeSessionEpoch = attemptEpoch
                if let activeSessionID {
                    startTimersForActiveSession(sessionID: activeSessionID, sessionEpoch: attemptEpoch)
                } else {
                    restartTickLoopForCurrentEpoch()
                }
                return IPCCommandResult(ok: true, status: status, message: nil)
            }

            cancelPendingRulesState()
            let cleanupError = await performCleanup(origin: .internalRestart)
            if let cleanupError {
                return IPCCommandResult(ok: false, status: status, message: cleanupError)
            }
            guard isEpochCurrent(attemptEpoch) else {
                return cancelledLaunchResult()
            }
        } else if replace && hasUnresolvedTeardownFailure {
            if let recoveryError = await recoverLeftoverTeardownState() {
                return IPCCommandResult(ok: false, status: status, message: recoveryError)
            }
        }

        return await performLaunch(
            url: url,
            rules: rules,
            dataDir: dataDir,
            attemptEpoch: attemptEpoch,
            preserveRetryState: false
        )
    }

    private func performRefresh(
        rules: RoutingRules,
        dataDir: URL,
        attemptEpoch: UInt64
    ) async -> IPCCommandResult {
        guard !isShutDown else {
            return IPCCommandResult(ok: false, status: status, message: "Helper is shutting down.")
        }
        guard isEpochCurrent(attemptEpoch) else {
            return IPCCommandResult(ok: false, status: status, message: "START_CANCELLED")
        }
        guard operational, let url = activeURL, let profile = activeProfile else {
            return IPCCommandResult(ok: true, status: status, message: nil)
        }

        let validatedRules: RoutingRules
        let effectiveDataDir: URL
        do {
            validatedRules = try rules.validated()
            effectiveDataDir = try await stageDataDirectoryIfNeeded(from: dataDir)
        } catch {
            return IPCCommandResult(ok: false, status: status, message: error.localizedDescription)
        }

        if profile.core == .singBox && validatedRules.routingMode == .rule {
            let resolution = await ruleSetManager.resolveRuleSets(
                rules: validatedRules,
                dataDir: effectiveDataDir,
                now: configuration.now()
            )
            guard isEpochCurrent(attemptEpoch), operational else {
                return IPCCommandResult(ok: false, status: status, message: "Session state changed during refresh.")
            }

            if !resolution.missingRequired.isEmpty {
                cancelPendingRulesState()
                let pending = PendingRules(
                    id: UUID(),
                    rules: validatedRules,
                    dataDir: dataDir,
                    effectiveDataDir: effectiveDataDir,
                    missingTags: resolution.missingRequired
                )
                pendingRules = pending

                let message = "Новые правила ожидают списки: \(resolution.missingRequired.joined(separator: ", "))"
                await logger.log(level: .info, message: message)
                publishMessage(message)

                let singBoxPath = configuration.singBoxBinaryPath
                let manager = ruleSetManager
                let tags = resolution.missingRequired
                pendingDownloadTask = Task { [weak self] in
                    _ = await manager.downloadAndVerify(
                        tags: tags,
                        dataDir: effectiveDataDir,
                        singBoxPath: singBoxPath
                    )
                    guard !Task.isCancelled, let self else { return }
                    await self.enqueuePendingDownloadCompletion(
                        pendingID: pending.id,
                        expectedEpoch: attemptEpoch
                    )
                }

                return IPCCommandResult(ok: true, status: status, message: message)
            }
        }

        cancelPendingRulesState()
        let cleanupError = await performCleanup(origin: .internalRestart)
        if let cleanupError {
            return IPCCommandResult(ok: false, status: status, message: cleanupError)
        }
        guard isEpochCurrent(attemptEpoch) else {
            return cancelledLaunchResult()
        }

        return await performLaunch(
            url: url,
            rules: validatedRules,
            dataDir: dataDir,
            attemptEpoch: attemptEpoch,
            preserveRetryState: false
        )
    }

    private func enqueuePendingDownloadCompletion(pendingID: UUID, expectedEpoch: UInt64) async {
        await enqueue { [self] in
            await self.handlePendingRulesDownloadCompleted(pendingID: pendingID, expectedEpoch: expectedEpoch)
        }
    }

    private func handlePendingRulesDownloadCompleted(pendingID: UUID, expectedEpoch: UInt64) async {
        guard !isShutDown,
              operational,
              isEpochCurrent(expectedEpoch),
              let pending = pendingRules,
              pending.id == pendingID,
              let url = activeURL
        else {
            return
        }

        let resolution = await ruleSetManager.resolveRuleSets(
            rules: pending.rules,
            dataDir: pending.effectiveDataDir,
            now: configuration.now()
        )
        guard !isShutDown,
              operational,
              isEpochCurrent(expectedEpoch),
              pendingRules?.id == pendingID
        else {
            return
        }

        pendingRules = nil
        pendingDownloadTask = nil

        guard resolution.missingRequired.isEmpty else {
            let errorMessage = "Не удалось загрузить списки rule-set: \(resolution.missingRequired.joined(separator: ", "))"
            await logger.log(level: .warn, message: errorMessage)
            publishMessage(errorMessage)
            return
        }

        let cleanupError = await performCleanup(origin: .internalRestart)
        if cleanupError != nil {
            return
        }
        guard isEpochCurrent(expectedEpoch) else {
            _ = cancelledLaunchResult()
            return
        }

        _ = await performLaunch(
            url: url,
            rules: pending.rules,
            dataDir: pending.dataDir,
            attemptEpoch: expectedEpoch,
            preserveRetryState: false
        )
    }

    private func performDisconnect() async -> IPCCommandResult {
        cancelPendingRulesState()

        if !operational && activeCore == nil {
            if let recoveryError = await recoverLeftoverTeardownState() {
                return IPCCommandResult(ok: false, status: status, message: recoveryError)
            }

            if status.phase != .disconnected {
                let targetSessionID = status.sessionID
                publishStatus(sessionID: targetSessionID, phase: .disconnected, stage: .idle, detail: "")
            }
            return IPCCommandResult(ok: true, status: status, message: nil)
        }

        if let error = await performCleanup(origin: .explicitStop(resetDNS: false)) {
            return IPCCommandResult(ok: false, status: status, message: error)
        }
        return IPCCommandResult(ok: true, status: status, message: nil)
    }

    private func performResetNetwork() async -> IPCCommandResult {
        cancelPendingRulesState()
        var error = await performCleanup(origin: .explicitStop(resetDNS: true))
        if error != nil, hasPendingDNSRestoreFailure {
            let quarantined = await network.recoverCorruptJournalIfPresent()
            if quarantined {
                error = await performCleanup(origin: .explicitStop(resetDNS: true))
            }
        }
        if error == nil {
            await network.clearOrphanedTunDNSIfJournalEmpty(dnsIP: configuration.tunDNSIP)
        }
        if let error {
            return IPCCommandResult(ok: false, status: status, message: error)
        }
        return IPCCommandResult(ok: true, status: status, message: nil)
    }

    private func performNotifyNetworkChange(reason: NetworkChangeReason, expectedEpoch: UInt64) async {
        guard !isShutDown, operational, isEpochCurrent(expectedEpoch), let sessionID = activeSessionID else {
            return
        }

        let currentNow = configuration.now()
        changedRoute = true
        retried = false
        failedProbes = 0
        probeAt = currentNow

        if let coreKind = activeProfile?.core {
            if let _ = try? await network.applyTunDNS(configuration.tunDNSIP, core: coreKind) {
                appliedDNS = true
            }
        }

        let eventKind = (reason == .wake) ? "wake" : "route_changed"
        diagnosticBuffer.record(
            sessionID: sessionID,
            kind: eventKind,
            mode: activeRules?.routingMode,
            at: currentNow
        )
        await logger.log(level: .info, message: "[session=\(sessionID)] network change notified: \(reason.rawValue)")

        await performTick(generation: tickGeneration, expectedEpoch: expectedEpoch)
    }

    private func performShutdown() async {
        isShutDown = true
        cancelPendingRulesState()
        _ = await performCleanup(origin: .shutdown)

        let activeSubscribers = subscribersLock.withLock { dict -> [AsyncStream<HelperPushEvent>.Continuation] in
            let list = Array(dict.values)
            dict.removeAll()
            return list
        }
        for continuation in activeSubscribers {
            continuation.finish()
        }
    }

    // MARK: - Launch & Rollback

    private func performLaunch(
        url: String,
        rules: RoutingRules,
        dataDir: URL,
        attemptEpoch: UInt64,
        preserveRetryState: Bool
    ) async -> IPCCommandResult {
        sessionCounter &+= 1
        let sessionID = sessionCounter

        if !preserveRetryState {
            cancelPendingRulesState()
            changedRoute = false
            retried = false
        }
        failedProbes = 0

        guard isEpochCurrent(attemptEpoch) else {
            return cancelledLaunchResult(sessionID: sessionID)
        }

        publishStatus(sessionID: sessionID, phase: .starting, stage: .configuration, detail: "")
        await logger.log(level: .info, message: "[session=\(sessionID)] starting session")

        // 1. Always restore any leftover crash-journal DNS state first (`docs/03` §3.1 #2).
        do {
            try await network.restoreDNSFromJournal()
            appliedDNS = false
            hasPendingDNSRestoreFailure = false
        } catch {
            hasPendingDNSRestoreFailure = true
            hasUnresolvedTeardownFailure = true
            let detail = error.localizedDescription
            await logger.log(level: .error, message: "[session=\(sessionID)] pre-launch DNS restore failed: \(detail)")
            publishStatus(sessionID: sessionID, phase: .failed, stage: .dnsRestore, detail: detail)
            return IPCCommandResult(ok: false, status: status, message: detail)
        }
        if let staleTun = unresolvedTeardownTunName {
            if await network.utunExists(staleTun) {
                let detail = "TUN interface '\(staleTun)' remained active after core termination."
                await logger.log(level: .error, message: "[session=\(sessionID)] pre-launch TUN check failed: \(detail)")
                publishStatus(sessionID: sessionID, phase: .failed, stage: .cleanup, detail: detail)
                return IPCCommandResult(ok: false, status: status, message: detail)
            }
            unresolvedTeardownTunName = nil
        }
        hasUnresolvedTeardownFailure = false
        guard isEpochCurrent(attemptEpoch) else {
            return cancelledLaunchResult(sessionID: sessionID)
        }

        // 2. Validate rules, parse profile URL, stage read-only user data into cache if configured, ensure Russia Pack base files.
        let validatedRules: RoutingRules
        let profile: ParsedProfile
        let effectiveDataDir: URL
        do {
            validatedRules = try rules.validated()
            profile = try ProfileParser.parse(url)
            effectiveDataDir = try await stageDataDirectoryIfNeeded(from: dataDir)
            try russiaPack.ensureBase(in: effectiveDataDir)
        } catch {
            let detail = error.localizedDescription
            await logger.log(level: .error, message: "[session=\(sessionID)] configuration error: \(detail)")
            publishStatus(sessionID: sessionID, phase: .failed, stage: .configuration, detail: detail)
            return IPCCommandResult(ok: false, status: status, message: detail)
        }
        guard isEpochCurrent(attemptEpoch) else {
            return cancelledLaunchResult(sessionID: sessionID)
        }

        // 3. Resolve rule sets / Russia Pack domain attachments.
        var attachments = RuleSetAttachments()
        var insideDomains: [String] = []
        var outsideDomains: [String] = []

        switch profile.core {
        case .singBox:
            let resolution = await ruleSetManager.resolveRuleSets(
                rules: validatedRules,
                dataDir: effectiveDataDir,
                now: configuration.now()
            )
            guard isEpochCurrent(attemptEpoch) else {
                return cancelledLaunchResult(sessionID: sessionID)
            }

            if !resolution.missingRequired.isEmpty {
                triggerBackgroundRuleSetDownload(tags: resolution.missingRequired, dataDir: effectiveDataDir)
                let err = SessionLifecycleError.missingRequiredRuleSets(resolution.missingRequired)
                let detail = err.localizedDescription
                await logger.log(level: .warn, message: "[session=\(sessionID)] \(detail)")
                publishStatus(sessionID: sessionID, phase: .failed, stage: .configuration, detail: detail)
                return IPCCommandResult(ok: false, status: status, message: detail)
            }

            if !resolution.missingOptional.isEmpty {
                let tagsList = resolution.missingOptional.joined(separator: ", ")
                publishStatus(sessionID: sessionID, phase: .starting, stage: .optionalRuleSets, detail: tagsList)
            }

            let backgroundTags = deduplicatePreservingOrder(resolution.missingOptional + resolution.staleTags)
            if !backgroundTags.isEmpty {
                triggerBackgroundRuleSetDownload(tags: backgroundTags, dataDir: effectiveDataDir)
            }

            attachments = RuleSetAttachments(
                insidePath: effectiveDataDir.appendingPathComponent(RussiaPackManager.insideFileName).path,
                outsidePath: effectiveDataDir.appendingPathComponent(RussiaPackManager.outsideFileName).path,
                compiledSRSPaths: resolution.readyPaths
            )

        case .xray:
            do {
                insideDomains = try russiaPack.loadDomains(
                    from: effectiveDataDir.appendingPathComponent(RussiaPackManager.insideFileName)
                )
                outsideDomains = try russiaPack.loadDomains(
                    from: effectiveDataDir.appendingPathComponent(RussiaPackManager.outsideFileName)
                )
            } catch {
                let detail = error.localizedDescription
                await logger.log(level: .error, message: "[session=\(sessionID)] failed to load Russia Pack domains: \(detail)")
                publishStatus(sessionID: sessionID, phase: .failed, stage: .configuration, detail: detail)
                return IPCCommandResult(ok: false, status: status, message: detail)
            }
        }

        guard isEpochCurrent(attemptEpoch) else {
            return cancelledLaunchResult(sessionID: sessionID)
        }

        // 4. Pick free utun<N> (pickFreeUtun scans active interfaces via `ifconfig -l`), detect physical MTU, generate secrets.
        let tunName: String
        do {
            tunName = try await network.pickFreeUtun()
        } catch {
            let detail = error.localizedDescription
            await logger.log(level: .error, message: "[session=\(sessionID)] failed to pick free utun: \(detail)")
            publishStatus(sessionID: sessionID, phase: .failed, stage: .configuration, detail: detail)
            return IPCCommandResult(ok: false, status: status, message: detail)
        }
        guard isEpochCurrent(attemptEpoch) else {
            return cancelledLaunchResult(sessionID: sessionID)
        }

        let mtu = await network.detectPhysicalMTU(excludingUtun: nil)
        guard isEpochCurrent(attemptEpoch) else {
            return cancelledLaunchResult(sessionID: sessionID)
        }

        let probeDomain = resolveProbeDomain()
        let tunStage: SessionStage = (profile.core == .singBox) ? .singboxTun : .xrayTun

        var attemptOutcome = LaunchAttemptOutcome()
        var sessionDNSPort: UInt16 = 0
        var clashAPIPort: UInt16 = 0
        var clashSecret = ""

        do {
            let secrets = try Self.generateRandomSecrets()
            clashSecret = (profile.core == .singBox) ? secrets.clashSecret : ""
            nextDNSID = secrets.initialDNSID

            // Spawn core and activate TUN (with at most 1 retry on rare ephemeral port bind race).
            var launched = false
            for spawnAttempt in 0..<2 {
                sessionDNSPort = try portAllocator.allocateUDPPort()
                clashAPIPort = (profile.core == .singBox) ? try portAllocator.allocateTCPPort() : 0

                let runtime = CoreRuntimeConfig(
                    tunName: tunName,
                    mtu: mtu,
                    sessionDNSPort: sessionDNSPort,
                    probeDomain: probeDomain,
                    cacheDBPath: cacheDBURL(for: dataDir).path,
                    clashAPIPort: clashAPIPort,
                    clashSecret: clashSecret
                )

                let configData = try buildCoreConfig(
                    profile: profile,
                    rules: validatedRules,
                    attachments: attachments,
                    insideDomains: insideDomains,
                    outsideDomains: outsideDomains,
                    runtime: runtime
                )

                guard isEpochCurrent(attemptEpoch) else {
                    throw SessionLifecycleError.cancelled
                }

                if spawnAttempt == 0 {
                    publishStatus(sessionID: sessionID, phase: .starting, stage: tunStage, detail: "")
                }

                let binaryPath = (profile.core == .singBox)
                    ? configuration.singBoxBinaryPath
                    : configuration.xrayBinaryPath
                let loggerRef = logger
                let coreKind = profile.core

                let core = coreFactory(
                    coreKind,
                    binaryPath,
                    configData,
                    configuration.tempConfigDirectory
                ) { line in
                    if loggerRef.isDebugEnabled {
                        Task {
                            await loggerRef.logCoreLine(sessionID: sessionID, core: coreKind, line: line)
                        }
                    }
                }

                try core.start()
                attemptOutcome.core = core

                do {
                    try await activateTun(core: core, tunName: tunName, coreKind: coreKind, attemptEpoch: attemptEpoch)
                    attemptOutcome.tunName = tunName
                    launched = true
                    break
                } catch let err as SessionLifecycleError {
                    await core.stop()
                    attemptOutcome.core = nil

                    if case .coreExitedEarly(_, let fatal) = err,
                       spawnAttempt == 0,
                       let fatal,
                       fatal.localizedCaseInsensitiveContains("address already in use"),
                       isEpochCurrent(attemptEpoch)
                    {
                        await logger.log(
                            level: .warn,
                            message: "[session=\(sessionID)] ephemeral port collision detected; retrying port allocation"
                        )
                        continue
                    }
                    throw err
                }
            }

            guard launched, let core = attemptOutcome.core else {
                throw SessionLifecycleError.coreTimedOutWaitingForTun
            }

            // Re-verify core liveness and epoch strictly before mutating system DNS (`docs/03` §3.1 #10).
            guard isEpochCurrent(attemptEpoch) else {
                throw SessionLifecycleError.cancelled
            }
            guard core.isRunning(), core.currentSignals().fatal == nil else {
                let fatal = core.currentSignals().fatal
                let code = core.exitCode()
                throw SessionLifecycleError.coreExitedEarly(exitCode: code, fatal: fatal)
            }

            publishStatus(sessionID: sessionID, phase: .starting, stage: .dnsApply, detail: "")
            attemptOutcome.appliedDNS = true
            _ = try await network.applyTunDNS(configuration.tunDNSIP, core: profile.core)

            guard isEpochCurrent(attemptEpoch) else {
                throw SessionLifecycleError.cancelled
            }

            // Session is now operational; publish Ready only after active DnsProbe passes (`docs/03` §3.1 #12).
            let currentNow = configuration.now()
            operational = true
            activeSessionID = sessionID
            activeSessionEpoch = attemptEpoch
            activeURL = url
            activeProfile = profile
            activeRules = validatedRules
            activeDataDir = dataDir
            activeCore = core
            activeTunName = tunName
            activeDNSPort = sessionDNSPort
            activeProbeDomain = probeDomain
            activeClashPort = clashAPIPort
            activeClashSecret = clashSecret
            appliedDNS = true
            lastRouteGeneration = core.currentSignals().routeGeneration
            lastTickDate = currentNow
            probeAt = currentNow

            startTimersForActiveSession(sessionID: sessionID, sessionEpoch: attemptEpoch)

            // Run initial active DnsProbe before publishing Ready / verified_dns.
            await runProbeEvaluation(
                sessionID: sessionID,
                core: core,
                coreKind: profile.core,
                port: sessionDNSPort,
                domain: probeDomain,
                currentNow: currentNow,
                expectedEpoch: attemptEpoch,
                allowRecoveryRestart: false
            )

            if !operational {
                // Core died during initial DnsProbe; performCleanup already published failed/core_exit.
                return IPCCommandResult(ok: false, status: status, message: status.detail)
            }

            guard isEpochCurrent(attemptEpoch) else {
                // Roll back the just-started operational session due to cancellation during initial probe.
                cancelPendingRulesState()
                if let cleanupError = await performCleanup(origin: .internalRestart) {
                    return IPCCommandResult(ok: false, status: status, message: cleanupError)
                }
                return cancelledLaunchResult(sessionID: sessionID)
            }

            lastTickDate = configuration.now()
            return IPCCommandResult(ok: true, status: status, message: nil)
        } catch SessionLifecycleError.cancelled {
            if let rollbackError = await rollbackFailedAttempt(&attemptOutcome) {
                publishStatus(sessionID: sessionID, phase: .failed, stage: .cleanup, detail: rollbackError)
                return IPCCommandResult(ok: false, status: status, message: rollbackError)
            }
            return cancelledLaunchResult(sessionID: sessionID)
        } catch {
            let detail = error.localizedDescription
            await logger.log(level: .error, message: "[session=\(sessionID)] launch failed: \(detail)")
            let rollbackError = await rollbackFailedAttempt(&attemptOutcome)
            let combined = rollbackError.map { "\(detail); \($0)" } ?? detail
            let failureStage: SessionStage = (error is ConfigBuilderError || error is PortAllocationError)
                ? .configuration
                : tunStage
            publishStatus(sessionID: sessionID, phase: .failed, stage: failureStage, detail: combined)
            return IPCCommandResult(ok: false, status: status, message: combined)
        }
    }

    private func activateTun(
        core: any CoreProcessProtocol,
        tunName: String,
        coreKind: CoreKind,
        attemptEpoch: UInt64
    ) async throws {
        let deadline = ContinuousClock.now + configuration.tunActivationTimeout

        while true {
            guard isEpochCurrent(attemptEpoch) else {
                throw SessionLifecycleError.cancelled
            }

            let signals = core.currentSignals()
            let running = core.isRunning()

            if let fatal = signals.fatal {
                await core.stop()
                throw SessionLifecycleError.coreExitedEarly(exitCode: core.exitCode(), fatal: fatal)
            }

            if !running {
                // Drain pipe readers before inspecting final buffered FATAL lines and exit code.
                await core.stop()
                let postStopSignals = core.currentSignals()
                throw SessionLifecycleError.coreExitedEarly(
                    exitCode: core.exitCode(),
                    fatal: postStopSignals.fatal
                )
            }

            if signals.ready {
                break
            }

            if ContinuousClock.now >= deadline {
                throw SessionLifecycleError.coreTimedOutWaitingForTun
            }

            try? await Task.sleep(for: configuration.tunPollInterval)
        }

        guard isEpochCurrent(attemptEpoch) else {
            throw SessionLifecycleError.cancelled
        }

        let exists = await network.utunExists(tunName)
        guard isEpochCurrent(attemptEpoch) else {
            throw SessionLifecycleError.cancelled
        }
        guard exists else {
            throw SessionLifecycleError.utunDidNotAppear(tunName)
        }
    }

    @discardableResult
    private func rollbackFailedAttempt(_ outcome: inout LaunchAttemptOutcome) async -> String? {
        var errors: [String] = []
        if let core = outcome.core {
            await core.stop()
            outcome.core = nil
        }
        if let tunName = outcome.tunName {
            let removed = await waitUntilUtunRemoved(tunName)
            if !removed {
                unresolvedTeardownTunName = tunName
                errors.append("TUN interface '\(tunName)' remained active after core termination.")
            } else if unresolvedTeardownTunName == tunName {
                unresolvedTeardownTunName = nil
            }
            outcome.tunName = nil
        }
        if outcome.appliedDNS {
            do {
                try await network.restoreDNSFromJournal()
                appliedDNS = false
                hasPendingDNSRestoreFailure = false
            } catch {
                appliedDNS = true
                hasPendingDNSRestoreFailure = true
                let message = "Rollback DNS restore failed after aborted launch: \(error.localizedDescription)"
                await logger.log(level: .error, message: message)
                errors.append(message)
            }
            outcome.appliedDNS = false
        }
        if !errors.isEmpty {
            hasUnresolvedTeardownFailure = true
            return errors.joined(separator: "; ")
        }
        return nil
    }

    // MARK: - Cleanup

    private func performCleanup(origin: CleanupOrigin) async -> String? {
        stopTimersForActiveSession()

        let previousSessionID = activeSessionID ?? status.sessionID
        let coreToStop = activeCore
        let tunToVerify = activeTunName ?? unresolvedTeardownTunName
        let shouldRestoreDNS: Bool
        let shouldFlushDNS: Bool
        let suppressDisconnectedStatus: Bool
        let coreExitDetail: String?

        switch origin {
        case .explicitStop(let resetDNS):
            shouldRestoreDNS = appliedDNS || resetDNS
            shouldFlushDNS = resetDNS
            suppressDisconnectedStatus = false
            coreExitDetail = nil
        case .internalRestart:
            shouldRestoreDNS = appliedDNS
            shouldFlushDNS = false
            suppressDisconnectedStatus = true
            coreExitDetail = nil
        case .coreExit(let detail):
            shouldRestoreDNS = appliedDNS
            shouldFlushDNS = false
            suppressDisconnectedStatus = false
            coreExitDetail = detail
        case .shutdown:
            shouldRestoreDNS = appliedDNS
            shouldFlushDNS = false
            suppressDisconnectedStatus = false
            coreExitDetail = nil
        }

        let hadActiveResources = operational || coreToStop != nil || appliedDNS
        operational = false

        if hadActiveResources && !suppressDisconnectedStatus && coreExitDetail == nil {
            publishStatus(sessionID: previousSessionID, phase: .stopping, stage: .cleanup, detail: "")
        }

        var errors: [String] = []

        if let coreToStop {
            await coreToStop.stop()
        }

        if let tunToVerify {
            let removed = await waitUntilUtunRemoved(tunToVerify)
            if !removed {
                unresolvedTeardownTunName = tunToVerify
                errors.append("TUN interface '\(tunToVerify)' remained active after core termination.")
            } else if unresolvedTeardownTunName == tunToVerify {
                unresolvedTeardownTunName = nil
            }
        }

        if shouldRestoreDNS {
            do {
                try await network.restoreDNSFromJournal()
                appliedDNS = false
                hasPendingDNSRestoreFailure = false
            } catch {
                hasPendingDNSRestoreFailure = true
                errors.append("DNS restore failed: \(error.localizedDescription)")
            }
        }

        if shouldFlushDNS {
            do {
                try await network.flushDNSCache()
            } catch {
                errors.append("DNS cache flush failed: \(error.localizedDescription)")
            }
        }

        clearActiveSessionFields()

        if let coreExitDetail {
            let combined = errors.isEmpty ? coreExitDetail : ([coreExitDetail] + errors).joined(separator: "; ")
            hasUnresolvedTeardownFailure = !errors.isEmpty
            publishStatus(sessionID: previousSessionID, phase: .failed, stage: .coreExit, detail: combined)
            await logger.log(level: .error, message: "[session=\(previousSessionID)] core exited: \(combined)")
            return combined
        }

        if !errors.isEmpty {
            let combined = errors.joined(separator: "; ")
            hasUnresolvedTeardownFailure = true
            publishStatus(sessionID: previousSessionID, phase: .failed, stage: .cleanup, detail: combined)
            await logger.log(level: .error, message: "[session=\(previousSessionID)] cleanup failed: \(combined)")
            return combined
        }

        hasUnresolvedTeardownFailure = false
        if !suppressDisconnectedStatus {
            publishStatus(sessionID: previousSessionID, phase: .disconnected, stage: .idle, detail: "")
        }
        return nil
    }

    /// Re-verifies and resolves any leftover DNS or leaked `utun` state from a failed teardown.
    private func recoverLeftoverTeardownState() async -> String? {
        var errors: [String] = []

        if appliedDNS || hasPendingDNSRestoreFailure {
            do {
                try await network.restoreDNSFromJournal()
                appliedDNS = false
                hasPendingDNSRestoreFailure = false
            } catch {
                hasPendingDNSRestoreFailure = true
                errors.append("DNS restore failed: \(error.localizedDescription)")
            }
        }

        if let staleTun = unresolvedTeardownTunName {
            let removed = await waitUntilUtunRemoved(staleTun)
            if !removed {
                errors.append("TUN interface '\(staleTun)' remained active after core termination.")
            } else {
                unresolvedTeardownTunName = nil
            }
        }

        if errors.isEmpty {
            hasUnresolvedTeardownFailure = false
            return nil
        }

        hasUnresolvedTeardownFailure = true
        let targetSessionID = status.sessionID
        let existingDetail = (status.phase == .failed) ? status.detail : ""
        let mergedDetail = mergeFailureDetail(existing: existingDetail, newErrors: errors)
        let targetStage: SessionStage = (status.phase == .failed) ? status.stage : .cleanup
        if status.phase != .failed || status.detail != mergedDetail {
            publishStatus(sessionID: targetSessionID, phase: .failed, stage: targetStage, detail: mergedDetail)
        }
        await logger.log(
            level: .error,
            message: "[session=\(targetSessionID)] leftover teardown recovery failed: \(mergedDetail)"
        )
        return mergedDetail
    }

    private func mergeFailureDetail(existing: String, newErrors: [String]) -> String {
        var parts = existing.isEmpty ? [] : [existing]
        for error in newErrors where !existing.contains(error) {
            parts.append(error)
        }
        return parts.joined(separator: "; ")
    }

    private func clearActiveSessionFields() {
        activeSessionID = nil
        activeSessionEpoch = nil
        activeURL = nil
        activeProfile = nil
        activeRules = nil
        activeDataDir = nil
        activeCore = nil
        activeTunName = nil
        activeDNSPort = 0
        activeClashPort = 0
        activeClashSecret = ""
    }

    private func waitUntilUtunRemoved(_ tunName: String) async -> Bool {
        for attempt in 0..<configuration.utunTeardownPollAttempts {
            if !(await network.utunExists(tunName)) {
                return true
            }
            if attempt + 1 < configuration.utunTeardownPollAttempts {
                try? await Task.sleep(for: configuration.utunTeardownPollInterval)
            }
        }
        return !(await network.utunExists(tunName))
    }

    // MARK: - Tick Loop, DnsProbe & Auto-Recovery

    private func startTimersForActiveSession(sessionID: UInt64, sessionEpoch: UInt64) {
        stopTimersForActiveSession()
        restartTickLoopForCurrentEpoch()

        if let autoStopSeconds = configuration.autoStopSeconds, autoStopSeconds > 0, autoStopSeconds.isFinite {
            autoStopGeneration &+= 1
            let targetAutoGen = autoStopGeneration
            let clampedSeconds = min(max(1e-6, autoStopSeconds), 86_400.0 * 365.0)
            let sleepDuration = Duration.seconds(clampedSeconds)
            autoStopTask = Task { [weak self] in
                try? await Task.sleep(for: sleepDuration)
                guard !Task.isCancelled, let self else { return }
                await self.handleAutoStopTimer(
                    generation: targetAutoGen,
                    sessionID: sessionID,
                    expectedEpoch: sessionEpoch
                )
            }
        }
    }

    private func restartTickLoopForCurrentEpoch() {
        tickGeneration &+= 1
        tickTask?.cancel()
        let targetTickGen = tickGeneration
        let tickInterval = configuration.tickInterval
        let tickEpoch = currentEpoch()
        tickTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: tickInterval)
                guard !Task.isCancelled, let self else { break }
                await self.enqueueScheduledTick(generation: targetTickGen, expectedEpoch: tickEpoch)
            }
        }
    }

    private func stopTimersForActiveSession() {
        tickGeneration &+= 1
        tickTask?.cancel()
        tickTask = nil

        autoStopGeneration &+= 1
        autoStopTask?.cancel()
        autoStopTask = nil
    }

    private func enqueueScheduledTick(generation: UInt64, expectedEpoch: UInt64) async {
        await enqueue { [self] in
            await self.performTick(generation: generation, expectedEpoch: expectedEpoch)
        }
    }

    private func shouldExecuteAutoStop(generation: UInt64, sessionID: UInt64, stopEpoch: UInt64) -> Bool {
        !isShutDown
            && operational
            && autoStopGeneration == generation
            && activeSessionID == sessionID
            && isEpochCurrent(stopEpoch)
    }

    private func handleAutoStopTimer(generation: UInt64, sessionID: UInt64, expectedEpoch: UInt64) async {
        // Check actor state and CAS-bump epoch without any intermediate `await` so a queued
        // `connect(replace: true)` can never be cancelled by an expiring timer from the prior session.
        guard !isShutDown,
              operational,
              autoStopGeneration == generation,
              activeSessionID == sessionID,
              let stopEpoch = compareAndBumpEpochAndCancelProbe(expectedEpoch: expectedEpoch)
        else {
            return
        }

        await enqueue { [self] in
            await self.performAutoStop(generation: generation, sessionID: sessionID, stopEpoch: stopEpoch)
        }
    }

    private func performAutoStop(generation: UInt64, sessionID: UInt64, stopEpoch: UInt64) async {
        guard shouldExecuteAutoStop(generation: generation, sessionID: sessionID, stopEpoch: stopEpoch) else {
            return
        }
        await logger.log(
            level: .info,
            message: "[session=\(sessionID)] auto-stop timer elapsed; disconnecting cleanly"
        )
        guard shouldExecuteAutoStop(generation: generation, sessionID: sessionID, stopEpoch: stopEpoch) else {
            return
        }
        _ = await performDisconnect()
    }

    private func performTick(generation: UInt64, expectedEpoch: UInt64) async {
        guard !isShutDown,
              operational,
              tickGeneration == generation,
              isEpochCurrent(expectedEpoch),
              let core = activeCore,
              let profile = activeProfile,
              let sessionID = activeSessionID
        else {
            return
        }

        // 1. Check process liveness and fatal errors (`docs/03` §4.2 #1).
        let signals = core.currentSignals()
        if !core.isRunning() || signals.fatal != nil {
            await handleUnexpectedCoreExit(core: core, sessionID: sessionID)
            return
        }

        // 2. Apply pending rules if download completed concurrently during a recovery restart.
        if let pending = pendingRules, pendingDownloadTask == nil, let url = activeURL {
            let check = await ruleSetManager.resolveRuleSets(
                rules: pending.rules,
                dataDir: pending.effectiveDataDir,
                now: configuration.now()
            )
            if check.missingRequired.isEmpty {
                pendingRules = nil
                let cleanupError = await performCleanup(origin: .internalRestart)
                if cleanupError == nil && isEpochCurrent(expectedEpoch) {
                    _ = await performLaunch(
                        url: url,
                        rules: pending.rules,
                        dataDir: pending.dataDir,
                        attemptEpoch: expectedEpoch,
                        preserveRetryState: false
                    )
                }
                return
            }
        }

        // 3. Sleep / stall detector (`>= 15s` wall-clock gap between ticks, `docs/03` §4.2 #2).
        let currentNow = configuration.now()
        if currentNow.timeIntervalSince(lastTickDate) >= configuration.stallThresholdSeconds {
            changedRoute = true
            retried = false
            failedProbes = 0
            probeAt = currentNow
            diagnosticBuffer.record(
                sessionID: sessionID,
                kind: "resume_or_stall",
                mode: activeRules?.routingMode,
                at: currentNow
            )
            await logger.log(level: .info, message: "[session=\(sessionID)] detected sleep or stall gap")
        }
        lastTickDate = currentNow

        // 4. Core route generation change detector (`docs/03` §4.2 #3).
        if signals.routeGeneration != lastRouteGeneration {
            lastRouteGeneration = signals.routeGeneration
            changedRoute = true
            retried = false
            failedProbes = 0
            probeAt = currentNow
            let kind = (signals.route == false) ? "route_lost" : "route_changed"
            diagnosticBuffer.record(
                sessionID: sessionID,
                kind: kind,
                mode: activeRules?.routingMode,
                at: currentNow
            )
        }

        // 5. Route lost state (`docs/03` §4.2 #4): transition immediately and skip futile DNS probes.
        if signals.route == false {
            if status.phase != .degraded || status.stage != .routeLost {
                publishStatus(sessionID: sessionID, phase: .degraded, stage: .routeLost, detail: "")
            }
            return
        }

        // 6. Active DnsProbe when scheduled (`docs/03` §4.2 #5).
        guard currentNow >= probeAt else {
            return
        }

        await runProbeEvaluation(
            sessionID: sessionID,
            core: core,
            coreKind: profile.core,
            port: activeDNSPort,
            domain: activeProbeDomain,
            currentNow: currentNow,
            expectedEpoch: expectedEpoch,
            allowRecoveryRestart: true
        )
    }

    private func runProbeEvaluation(
        sessionID: UInt64,
        core: any CoreProcessProtocol,
        coreKind: CoreKind,
        port: UInt16,
        domain: String,
        currentNow: Date,
        expectedEpoch: UInt64,
        allowRecoveryRestart: Bool
    ) async {
        let outboundLabel = (coreKind == .singBox) ? "remote-dns via proxy" : "dns-probe via proxy"
        let dnsID = nextDNSID
        nextDNSID &+= 1

        let succeeded: Bool
        do {
            let query = try DnsProbePacket.buildAQuery(domain: domain, id: dnsID)
            let response = try await runCancellableDnsProbe(
                packet: query,
                port: port,
                timeoutSeconds: configuration.dnsProbeTimeoutSeconds,
                expectedEpoch: expectedEpoch
            )
            succeeded = DnsProbePacket.isValidResponse(response, expectedID: dnsID, requestLength: query.count)
        } catch is CancellationError {
            return
        } catch {
            await logger.log(
                level: .debug,
                message: "[session=\(sessionID)] DnsProbe failed (id=\(dnsID)): \(error.localizedDescription)"
            )
            succeeded = false
        }

        guard !isShutDown, operational, isEpochCurrent(expectedEpoch) else {
            return
        }

        // Re-check core liveness in case core crashed while the DNS probe was in flight.
        let postProbeSignals = core.currentSignals()
        if !core.isRunning() || postProbeSignals.fatal != nil {
            await handleUnexpectedCoreExit(core: core, sessionID: sessionID)
            return
        }

        let afterProbeNow = configuration.now()

        if succeeded {
            failedProbes = 0
            changedRoute = false
            retried = false
            probeAt = afterProbeNow.addingTimeInterval(configuration.healthProbeInterval)
            diagnosticBuffer.record(
                sessionID: sessionID,
                kind: "verified_dns",
                dnsID: dnsID,
                outbound: outboundLabel,
                mode: activeRules?.routingMode,
                at: afterProbeNow
            )
            if status.phase != .ready || status.stage != .verifiedDNS {
                publishStatus(sessionID: sessionID, phase: .ready, stage: .verifiedDNS, detail: "")
            }
            return
        }

        failedProbes += 1
        diagnosticBuffer.record(
            sessionID: sessionID,
            kind: "dns_probe",
            dnsID: dnsID,
            outbound: outboundLabel,
            mode: activeRules?.routingMode,
            at: afterProbeNow
        )

        if allowRecoveryRestart && changedRoute && failedProbes >= 2 && !retried {
            retried = true
            diagnosticBuffer.record(
                sessionID: sessionID,
                kind: "recovery_restart",
                mode: activeRules?.routingMode,
                at: afterProbeNow
            )
            await logger.log(
                level: .warn,
                message: "[session=\(sessionID)] triggering single recovery_restart after route change"
            )

            guard let url = activeURL, let rules = activeRules, let dataDir = activeDataDir else {
                return
            }

            let cleanupError = await performCleanup(origin: .internalRestart)
            if cleanupError != nil || !isEpochCurrent(expectedEpoch) {
                return
            }

            _ = await performLaunch(
                url: url,
                rules: rules,
                dataDir: dataDir,
                attemptEpoch: expectedEpoch,
                preserveRetryState: true
            )
            return
        }

        if failedProbes >= 2 || changedRoute || status.phase != .ready {
            if status.phase != .degraded || status.stage != .dnsProbe {
                publishStatus(sessionID: sessionID, phase: .degraded, stage: .dnsProbe, detail: "")
            }
            let retryDelay = (changedRoute && !retried && failedProbes == 1)
                ? configuration.quickRetryInterval
                : configuration.healthProbeInterval
            probeAt = afterProbeNow.addingTimeInterval(retryDelay)
        } else {
            // Single isolated steady-state failure: wait quickRetryInterval (3s) before degrading (`docs/03` §4.2 #5).
            probeAt = afterProbeNow.addingTimeInterval(configuration.quickRetryInterval)
        }
    }

    private func handleUnexpectedCoreExit(core: any CoreProcessProtocol, sessionID: UInt64) async {
        // Stop/drain readers first so any last FATAL line and exit code are captured.
        await core.stop()
        let signals = core.currentSignals()
        let detail = signals.fatal ?? "Core exited unexpectedly with code \(core.exitCode() ?? -1)."

        diagnosticBuffer.record(
            sessionID: sessionID,
            kind: "core_exit",
            mode: activeRules?.routingMode,
            at: configuration.now()
        )
        cancelPendingRulesState()
        _ = await performCleanup(origin: .coreExit(detail: detail))
    }

    private func runCancellableDnsProbe(
        packet: Data,
        port: UInt16,
        timeoutSeconds: TimeInterval,
        expectedEpoch: UInt64
    ) async throws -> Data {
        guard isEpochCurrent(expectedEpoch) else {
            throw CancellationError()
        }

        let transport = dnsProbe
        let probeTask = Task<Data, Error> {
            try await transport.sendQuery(packet, port: port, timeoutSeconds: timeoutSeconds)
        }
        activeProbeTaskLock.withLock { $0 = probeTask }
        defer {
            activeProbeTaskLock.withLock { current in
                if current == probeTask {
                    current = nil
                }
            }
        }

        if !isEpochCurrent(expectedEpoch) {
            probeTask.cancel()
        }

        return try await withTaskCancellationHandler {
            try await probeTask.value
        } onCancel: {
            probeTask.cancel()
        }
    }

    // MARK: - Helpers

    private func cancelPendingRulesState() {
        pendingDownloadTask?.cancel()
        pendingDownloadTask = nil
        pendingRules = nil
    }

    private func cancelAllBackgroundTasks() {
        cancelPendingRulesState()
        tickTask?.cancel()
        tickTask = nil
        autoStopTask?.cancel()
        autoStopTask = nil
        for (_, task) in backgroundRuleDownloads {
            task.cancel()
        }
        backgroundRuleDownloads.removeAll()
    }

    private func triggerBackgroundRuleSetDownload(tags: [String], dataDir: URL) {
        let taskID = UUID()
        let manager = ruleSetManager
        let singBoxPath = configuration.singBoxBinaryPath
        let task = Task { [weak self] in
            _ = await manager.downloadAndVerify(tags: tags, dataDir: dataDir, singBoxPath: singBoxPath)
            await self?.removeBackgroundDownloadTask(id: taskID)
        }
        backgroundRuleDownloads[taskID] = task
    }

    private func removeBackgroundDownloadTask(id: UUID) {
        backgroundRuleDownloads.removeValue(forKey: id)
    }

    private func cancelledLaunchResult(sessionID: UInt64? = nil) -> IPCCommandResult {
        if hasUnresolvedTeardownFailure && status.phase == .failed {
            return IPCCommandResult(ok: false, status: status, message: status.detail)
        }
        let targetSessionID = sessionID ?? status.sessionID
        publishStatus(
            sessionID: targetSessionID,
            phase: .disconnected,
            stage: .cancelled,
            detail: "START_CANCELLED"
        )
        return IPCCommandResult(ok: false, status: status, message: "START_CANCELLED")
    }

    private func publishStatus(sessionID: UInt64, phase: SessionPhase, stage: SessionStage, detail: String) {
        let nextRevision = status.revision &+ 1
        let next = SessionStatus(
            sessionID: sessionID,
            revision: nextRevision,
            phase: phase,
            stage: stage,
            detail: detail
        )
        status = next
        broadcastPushEvent(.sessionStatus(next))
    }

    private func publishMessage(_ message: String) {
        broadcastPushEvent(.sessionMessage(message))
    }

    private func broadcastPushEvent(_ event: HelperPushEvent) {
        let continuations = subscribersLock.withLock { Array($0.values) }
        for continuation in continuations {
            continuation.yield(event)
        }
    }

    private func resolveProbeDomain() -> String {
        let candidates = [
            configuration.probeDomainOverride,
            configuration.environment["MAVLESSOK_DNS_PROBE_NAME"],
            configuration.environment["VLESSOK_DNS_PROBE_NAME"]
        ]
        for candidate in candidates {
            if let trimmed = candidate?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty {
                return trimmed
            }
        }
        return SessionActorConfiguration.defaultProbeDomain
    }

    private func cacheDBURL(for dataDir: URL) -> URL {
        let directory = configuration.cacheDirectory ?? configuration.tempConfigDirectory
        return directory.appendingPathComponent("cache.db", isDirectory: false)
    }

    // MARK: - Read-Only User Data Staging

    private func effectiveDataDirectory(for userDataDir: URL) -> URL {
        guard let cacheDir = configuration.cacheDirectory else {
            return userDataDir
        }
        if Self.canonicalComparablePath(of: cacheDir) == Self.canonicalComparablePath(of: userDataDir) {
            return userDataDir
        }
        return cacheDir
    }

    /// Treats `userDataDir` strictly as read-only input when `configuration.cacheDirectory` is set and distinct,
    /// validating and atomically copying missing or newer Russia Pack / `.srs` files into `cacheDirectory`.
    private func stageDataDirectoryIfNeeded(from userDataDir: URL) async throws -> URL {
        let effectiveDir = effectiveDataDirectory(for: userDataDir)
        guard effectiveDir != userDataDir else {
            return userDataDir
        }

        try FileManager.default.createDirectory(
            at: effectiveDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )

        let userDirFD = Darwin.open(userDataDir.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        if userDirFD < 0 {
            let code = errno
            if code == ENOENT {
                return effectiveDir
            }
            if code == ELOOP {
                throw PathSecurityError.symlinkNotAllowed(userDataDir.path)
            }
            if code == ENOTDIR {
                throw PathSecurityError.notADirectory(userDataDir.path)
            }
            throw PathSecurityError.unresolvablePath(path: userDataDir.path, errno: code)
        }
        defer { _ = Darwin.close(userDirFD) }

        var userDirStat = stat()
        guard Darwin.fstat(userDirFD, &userDirStat) == 0 else {
            throw PathSecurityError.unresolvablePath(path: userDataDir.path, errno: errno)
        }
        guard (userDirStat.st_mode & (S_IWOTH | S_IWGRP)) == 0 else {
            throw PathSecurityError.insecurePermissions(
                path: userDataDir.path,
                mode: userDirStat.st_mode & 0o7777
            )
        }
        let expectedOwnerUID = userDirStat.st_uid

        let russiaPack = self.russiaPack
        for fileName in [RussiaPackManager.insideFileName, RussiaPackManager.outsideFileName] {
            let srcURL = userDataDir.appendingPathComponent(fileName, isDirectory: false)
            let dstURL = effectiveDir.appendingPathComponent(fileName, isDirectory: false)
            let staged = try await stageEntryIfNewer(
                dirFD: userDirFD,
                entryName: fileName,
                srcPath: srcURL.path,
                expectedOwnerUID: expectedOwnerUID,
                maxBytes: RussiaPackManager.maxDownloadBytes,
                destinationURL: dstURL,
                validateCandidate: { candidateURL in
                    (try? russiaPack.loadDomains(from: candidateURL)) != nil
                }
            )
            if staged == .rejectedValidation {
                await logger.log(
                    level: .warn,
                    message: "Skipped invalid user \(fileName) while staging cache from read-only data_dir"
                )
            }
        }

        let userGeoFD = Darwin.openat(
            userDirFD,
            RuleSetManager.cacheDirectoryName,
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
        )
        if userGeoFD < 0 {
            let code = errno
            if code == ENOENT {
                return effectiveDir
            }
            let geoPath = RuleSetManager.cacheDirectory(in: userDataDir).path
            if code == ELOOP {
                throw PathSecurityError.symlinkNotAllowed(geoPath)
            }
            if code == ENOTDIR {
                throw PathSecurityError.notADirectory(geoPath)
            }
            throw PathSecurityError.unresolvablePath(path: geoPath, errno: code)
        }
        defer { _ = Darwin.close(userGeoFD) }

        let userGeoDir = RuleSetManager.cacheDirectory(in: userDataDir)
        var userGeoStat = stat()
        guard Darwin.fstat(userGeoFD, &userGeoStat) == 0 else {
            throw PathSecurityError.unresolvablePath(path: userGeoDir.path, errno: errno)
        }
        guard userGeoStat.st_uid == expectedOwnerUID else {
            throw PathSecurityError.unexpectedOwner(
                path: userGeoDir.path,
                actualUID: userGeoStat.st_uid,
                expectedUID: expectedOwnerUID
            )
        }
        guard (userGeoStat.st_mode & (S_IWOTH | S_IWGRP)) == 0 else {
            throw PathSecurityError.insecurePermissions(
                path: userGeoDir.path,
                mode: userGeoStat.st_mode & 0o7777
            )
        }

        let cacheGeoDir = RuleSetManager.cacheDirectory(in: effectiveDir)
        let geoEntries = try FileManager.default.contentsOfDirectory(
            at: userGeoDir,
            includingPropertiesForKeys: nil,
            options: []
        )
        let singBoxPath = configuration.singBoxBinaryPath
        let shouldVerifySRS = URL(fileURLWithPath: singBoxPath).lastPathComponent == "sing-box"
            && FileManager.default.isExecutableFile(atPath: singBoxPath)
        let validateSRS: (@Sendable (URL) async -> Bool)? = shouldVerifySRS
            ? { @Sendable candidateURL in
                await RuleSetManager.verifyCompiledRuleSet(at: candidateURL, singBoxPath: singBoxPath)
            }
            : nil

        for entryURL in geoEntries where entryURL.pathExtension.lowercased() == "srs" {
            let stem = entryURL.deletingPathExtension().lastPathComponent
            guard let spec = try? RuleSetManager.spec(forTag: stem) else {
                continue
            }
            let dstURL = cacheGeoDir.appendingPathComponent("\(spec.tag).srs", isDirectory: false)
            let staged = try await stageEntryIfNewer(
                dirFD: userGeoFD,
                entryName: entryURL.lastPathComponent,
                srcPath: entryURL.path,
                expectedOwnerUID: expectedOwnerUID,
                maxBytes: RuleSetManager.maxDownloadBytes,
                destinationURL: dstURL,
                validateCandidate: validateSRS
            )
            if staged == .rejectedValidation {
                await logger.log(
                    level: .warn,
                    message: "Skipped invalid user \(spec.tag).srs while staging cache from read-only data_dir"
                )
            }
        }

        return effectiveDir
    }

    private enum StageEntryOutcome {
        case staged
        case skippedUpToDateOrAbsent
        case rejectedValidation
    }

    private func stageEntryIfNewer(
        dirFD: Int32,
        entryName: String,
        srcPath: String,
        expectedOwnerUID: uid_t,
        maxBytes: Int,
        destinationURL: URL,
        validateCandidate: (@Sendable (URL) async -> Bool)?
    ) async throws -> StageEntryOutcome {
        let srcFD = Darwin.openat(dirFD, entryName, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        if srcFD < 0 {
            let code = errno
            if code == ENOENT {
                return .skippedUpToDateOrAbsent
            }
            if code == ELOOP {
                throw PathSecurityError.symlinkNotAllowed(srcPath)
            }
            throw PathSecurityError.unresolvablePath(path: srcPath, errno: code)
        }
        defer { _ = Darwin.close(srcFD) }

        var srcStat = stat()
        guard Darwin.fstat(srcFD, &srcStat) == 0 else {
            throw PathSecurityError.unresolvablePath(path: srcPath, errno: errno)
        }
        guard (srcStat.st_mode & S_IFMT) == S_IFREG else {
            throw PathSecurityError.notARegularFile(srcPath)
        }
        guard srcStat.st_uid == expectedOwnerUID else {
            throw PathSecurityError.unexpectedOwner(
                path: srcPath,
                actualUID: srcStat.st_uid,
                expectedUID: expectedOwnerUID
            )
        }
        guard (srcStat.st_mode & (S_IWOTH | S_IWGRP)) == 0 else {
            throw PathSecurityError.insecurePermissions(
                path: srcPath,
                mode: srcStat.st_mode & 0o7777
            )
        }
        guard srcStat.st_size > 0, srcStat.st_size <= Int64(maxBytes) else {
            return .rejectedValidation
        }

        var dstStat = stat()
        if Darwin.lstat(destinationURL.path, &dstStat) == 0,
           (dstStat.st_mode & S_IFMT) == S_IFREG,
           dstStat.st_size > 0,
           !Self.isModifiedLater(srcStat.st_mtimespec, than: dstStat.st_mtimespec)
        {
            let existingValid: Bool
            if let validateCandidate {
                existingValid = await validateCandidate(destinationURL)
            } else {
                existingValid = true
            }
            if existingValid {
                return .skippedUpToDateOrAbsent
            }
        }

        guard let payload = try Self.readBoundedBytes(from: srcFD, maxBytes: maxBytes), !payload.isEmpty else {
            return .rejectedValidation
        }

        let destinationDir = destinationURL.deletingLastPathComponent()
        try AtomicFileWriter.createDirectoryIfNeeded(destinationDir, permissions: 0o755)

        let tempURL = destinationDir.appendingPathComponent(
            ".\(destinationURL.lastPathComponent).tmp.\(UUID().uuidString)",
            isDirectory: false
        )
        let tempFD = Darwin.open(tempURL.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o644)
        guard tempFD >= 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }

        var tempClosed = false
        var renamed = false
        defer {
            if !tempClosed {
                _ = Darwin.close(tempFD)
            }
            if !renamed {
                try? FileManager.default.removeItem(at: tempURL)
            }
        }

        if Darwin.fchmod(tempFD, 0o644) != 0 {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }

        try Self.writeAllBytes(payload, to: tempFD)
        if Darwin.fsync(tempFD) != 0 {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        _ = Darwin.fcntl(tempFD, F_FULLFSYNC)

        var times = [srcStat.st_atimespec, srcStat.st_mtimespec]
        _ = Darwin.futimens(tempFD, &times)

        tempClosed = true
        if Darwin.close(tempFD) != 0 {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }

        if let validateCandidate {
            let valid = await validateCandidate(tempURL)
            if !valid {
                return .rejectedValidation
            }
        }

        if Darwin.rename(tempURL.path, destinationURL.path) != 0 {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        renamed = true
        return .staged
    }

    private static func canonicalComparablePath(of url: URL) -> String {
        let standardized = url.standardizedFileURL.path
        if let realPtr = Darwin.realpath(standardized, nil) {
            defer { Darwin.free(realPtr) }
            return String(cString: realPtr)
        }
        var probe = url.standardizedFileURL
        var suffixComponents: [String] = []
        while probe.path != "/" {
            let last = probe.lastPathComponent
            probe = probe.deletingLastPathComponent()
            suffixComponents.append(last)
            if let realPtr = Darwin.realpath(probe.path, nil) {
                defer { Darwin.free(realPtr) }
                var resolved = URL(fileURLWithPath: String(cString: realPtr), isDirectory: true)
                for component in suffixComponents.reversed() {
                    resolved.appendPathComponent(component)
                }
                return resolved.standardizedFileURL.path
            }
        }
        return standardized
    }

    private static func isModifiedLater(_ candidate: timespec, than existing: timespec) -> Bool {
        if candidate.tv_sec != existing.tv_sec {
            return candidate.tv_sec > existing.tv_sec
        }
        return candidate.tv_nsec > existing.tv_nsec
    }

    private static func readBoundedBytes(from fd: Int32, maxBytes: Int) throws -> Data? {
        var buffer = [UInt8](repeating: 0, count: 65_536)
        var result = Data()
        while true {
            let bytesRead = Darwin.read(fd, &buffer, buffer.count)
            if bytesRead < 0 {
                if errno == EINTR { continue }
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
            if bytesRead == 0 {
                break
            }
            if result.count + bytesRead > maxBytes {
                return nil
            }
            result.append(contentsOf: buffer.prefix(bytesRead))
        }
        return result
    }

    private static func writeAllBytes(_ data: Data, to fd: Int32) throws {
        try data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else { return }
            var offset = 0
            while offset < rawBuffer.count {
                let written = Darwin.write(fd, base.advanced(by: offset), rawBuffer.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
                }
                if written == 0 {
                    throw POSIXError(.EIO)
                }
                offset += written
            }
        }
    }

    private func buildCoreConfig(
        profile: ParsedProfile,
        rules: RoutingRules,
        attachments: RuleSetAttachments,
        insideDomains: [String],
        outsideDomains: [String],
        runtime: CoreRuntimeConfig
    ) throws -> Data {
        switch profile.core {
        case .singBox:
            return try SingBoxConfigBuilder.build(
                profile: profile,
                rules: rules,
                attachments: attachments,
                runtime: runtime
            )
        case .xray:
            return try XrayConfigBuilder.build(
                profile: profile,
                rules: rules,
                insideDomains: insideDomains,
                outsideDomains: outsideDomains,
                runtime: runtime,
                processRuleSupportedOnDarwin: true
            )
        }
    }

    private func deduplicatePreservingOrder(_ items: [String]) -> [String] {
        var seen = Set<String>()
        var result: [String] = []
        result.reserveCapacity(items.count)
        for item in items where seen.insert(item).inserted {
            result.append(item)
        }
        return result
    }

    private static func generateRandomSecrets() throws -> (clashSecret: String, initialDNSID: UInt16) {
        var bytes = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard status == errSecSuccess else {
            throw SessionLifecycleError.randomGenerationFailed(status: status)
        }
        let hex = bytes.map { String(format: "%02x", $0) }.joined()
        let initialDNSID = (UInt16(bytes[0]) << 8) | UInt16(bytes[1])
        return (hex, initialDNSID)
    }
}
