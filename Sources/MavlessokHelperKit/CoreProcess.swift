import Darwin
import Foundation
import MavlessokCore
import os

/// Lifecycle and telemetry interface for a running tunneling core child process (`docs/03` §3.2, `docs/05` §2).
public protocol CoreProcessProtocol: AnyObject, Sendable {
    func start() throws
    func isRunning() -> Bool
    func exitCode() -> Int32?
    func stop() async
    func currentSignals() -> CoreSignalState
    func xrayConnectionsSnapshot() -> [ConnectionSnapshot]
}

/// Errors thrown by `PosixCoreProcess` when preparing config files or spawning the core process.
public enum CoreProcessError: Error, Equatable, Sendable, LocalizedError {
    case alreadyStarted
    case cancelledByStop
    case configDirectoryFailed(path: String, detail: String)
    case configWriteFailed(errno: Int32, path: String)
    case pipeCreationFailed(errno: Int32)
    case spawnAttributesFailed(errno: Int32)
    case spawnFailed(errno: Int32, binaryPath: String)

    public var errorDescription: String? {
        switch self {
        case .alreadyStarted:
            return "Core process has already been started or stopped."
        case .cancelledByStop:
            return "Core process startup was cancelled by stop()."
        case .configDirectoryFailed(let path, let detail):
            return "Failed to create temporary config directory at '\(path)': \(detail)"
        case .configWriteFailed(let code, let path):
            return "Failed to write temporary config at '\(path)' (errno \(code): \(String(cString: Darwin.strerror(code))))."
        case .pipeCreationFailed(let code):
            return "Failed to create stdout/stderr pipes (errno \(code): \(String(cString: Darwin.strerror(code))))."
        case .spawnAttributesFailed(let code):
            return "Failed to configure posix_spawn attributes (errno \(code): \(String(cString: Darwin.strerror(code))))."
        case .spawnFailed(let code, let binaryPath):
            return "Failed to spawn '\(binaryPath)' (errno \(code): \(String(cString: Darwin.strerror(code))))."
        }
    }
}

/// POSIX process manager using `posix_spawn`, process-group isolation (`setpgid`),
/// concurrent stdout/stderr observation, `SIGTERM` -> `SIGKILL` escalation, and `0600` temp config cleanup.
public final class PosixCoreProcess: CoreProcessProtocol, @unchecked Sendable {
    private enum LifecyclePhase: Sendable {
        case idle
        case starting
        case running
        case exited
        case failed
    }

    private struct State: Sendable {
        var phase: LifecyclePhase = .idle
        var pid: pid_t = -1
        var reaped: Bool = false
        var cachedExitCode: Int32?
        var tempConfigURL: URL?
        var observer = CoreLogObserver()
        var accessLogParser: XrayAccessLogParser?
        var readersStarted: Bool = false
        var activeReaders: Int = 0
        var stopRequested: Bool = false
        var startSettledContinuations: [CheckedContinuation<Void, Never>] = []
        var isStopping: Bool = false
        var didStop: Bool = false
        var stopContinuations: [CheckedContinuation<Void, Never>] = []
    }

    public let core: CoreKind
    public let binaryPath: String

    private let configData: Data
    private let tempConfigDirectory: URL
    private let gracefulTimeout: Duration
    private let readerDrainTimeout: Duration
    private let argumentsBuilder: (@Sendable (String) -> [String])?
    private let afterSpawnHook: (@Sendable () -> Void)?
    private let signalSender: @Sendable (pid_t, Int32) -> Void
    private let onLine: @Sendable (String) -> Void

    private let stdoutQueue: DispatchQueue
    private let stderrQueue: DispatchQueue
    private let reapQueue: DispatchQueue
    private let readersGroup = DispatchGroup()
    private let stateLock: OSAllocatedUnfairLock<State>

    public convenience init(
        core: CoreKind,
        binaryPath: String,
        configData: Data,
        tempConfigDirectory: URL,
        gracefulTimeout: Duration = .milliseconds(2500),
        readerDrainTimeout: Duration = .milliseconds(500),
        argumentsBuilder: (@Sendable (String) -> [String])? = nil,
        onLine: @Sendable @escaping (String) -> Void
    ) {
        self.init(
            core: core,
            binaryPath: binaryPath,
            configData: configData,
            tempConfigDirectory: tempConfigDirectory,
            gracefulTimeout: gracefulTimeout,
            readerDrainTimeout: readerDrainTimeout,
            argumentsBuilder: argumentsBuilder,
            afterSpawnHook: nil,
            signalSender: Self.sendSignalToProcessGroup,
            onLine: onLine
        )
    }

    internal init(
        core: CoreKind,
        binaryPath: String,
        configData: Data,
        tempConfigDirectory: URL,
        gracefulTimeout: Duration = .milliseconds(2500),
        readerDrainTimeout: Duration = .milliseconds(500),
        argumentsBuilder: (@Sendable (String) -> [String])? = nil,
        afterSpawnHook: (@Sendable () -> Void)? = nil,
        signalSender: @Sendable @escaping (pid_t, Int32) -> Void = PosixCoreProcess.sendSignalToProcessGroup,
        onLine: @Sendable @escaping (String) -> Void
    ) {
        self.core = core
        self.binaryPath = binaryPath
        self.configData = configData
        self.tempConfigDirectory = tempConfigDirectory
        self.gracefulTimeout = gracefulTimeout
        self.readerDrainTimeout = readerDrainTimeout
        self.argumentsBuilder = argumentsBuilder
        self.afterSpawnHook = afterSpawnHook
        self.signalSender = signalSender
        self.onLine = onLine
        self.stdoutQueue = DispatchQueue(label: "com.mavlessok.helper.core-process.stdout", qos: .userInitiated)
        self.stderrQueue = DispatchQueue(label: "com.mavlessok.helper.core-process.stderr", qos: .userInitiated)
        self.reapQueue = DispatchQueue(label: "com.mavlessok.helper.core-process.reap", qos: .userInitiated)
        self.stateLock = OSAllocatedUnfairLock(
            initialState: State(
                accessLogParser: core == .xray ? XrayAccessLogParser() : nil
            )
        )
    }

    deinit {
        let cleanup = stateLock.withLock { state -> (pid: pid_t, shouldReap: Bool, configURL: URL?) in
            let url = state.tempConfigURL
            state.tempConfigURL = nil
            guard !state.reaped, state.pid > 0 else {
                return (state.pid, false, url)
            }
            if state.activeReaders == 0, Self.reapIfExitedLocked(&state) {
                return (state.pid, false, url)
            }
            Self.signalProcessGroupIfAliveLocked(&state, signal: SIGKILL, signalSender: signalSender)
            return (state.pid, !state.reaped, url)
        }

        if cleanup.shouldReap && cleanup.pid > 0 {
            var status: Int32 = 0
            while Darwin.waitpid(cleanup.pid, &status, 0) < 0 && errno == EINTR {}
        }

        if let configURL = cleanup.configURL {
            _ = Darwin.unlink(configURL.path)
        }
    }

    /// Returns default CLI arguments for the selected core engine (`docs/01` §6.1–6.2).
    internal static func defaultArguments(for core: CoreKind, configPath: String) -> [String] {
        switch core {
        case .singBox:
            return ["run", "--disable-color", "-c", configPath]
        case .xray:
            return ["run", "-c", configPath]
        }
    }

    /// Builds child process environment, injecting `XRAY_LOCATION_ASSET` beside the `xray` binary.
    internal static func childEnvironment(
        for core: CoreKind,
        binaryPath: String,
        baseEnvironment: [String: String]
    ) -> [String: String] {
        var env = baseEnvironment
        if core == .xray {
            let assetDirectory = URL(fileURLWithPath: binaryPath).deletingLastPathComponent().path
            env["XRAY_LOCATION_ASSET"] = assetDirectory
        }
        return env
    }

    public func start() throws {
        let canStart = stateLock.withLock { state -> Bool in
            guard state.phase == .idle && !state.didStop && !state.isStopping && !state.stopRequested else {
                return false
            }
            state.phase = .starting
            return true
        }
        guard canStart else {
            throw CoreProcessError.alreadyStarted
        }

        var spawnedPIDForCleanup: pid_t = -1

        do {
            var stdoutReadFD: Int32 = -1
            var stdoutWriteFD: Int32 = -1
            var stderrReadFD: Int32 = -1
            var stderrWriteFD: Int32 = -1

            defer {
                if stdoutReadFD >= 0 { _ = Darwin.close(stdoutReadFD) }
                if stdoutWriteFD >= 0 { _ = Darwin.close(stdoutWriteFD) }
                if stderrReadFD >= 0 { _ = Darwin.close(stderrReadFD) }
                if stderrWriteFD >= 0 { _ = Darwin.close(stderrWriteFD) }
            }

            let configURL = try writeSecureTempConfig()
            let cancelledAfterConfig = stateLock.withLock { state -> Bool in
                state.tempConfigURL = configURL
                return state.stopRequested
            }
            if cancelledAfterConfig {
                throw CoreProcessError.cancelledByStop
            }

            var stdoutFDs: [Int32] = [-1, -1]
            guard Darwin.pipe(&stdoutFDs) == 0 else {
                throw CoreProcessError.pipeCreationFailed(errno: errno)
            }
            stdoutReadFD = stdoutFDs[0]
            stdoutWriteFD = stdoutFDs[1]

            var stderrFDs: [Int32] = [-1, -1]
            guard Darwin.pipe(&stderrFDs) == 0 else {
                throw CoreProcessError.pipeCreationFailed(errno: errno)
            }
            stderrReadFD = stderrFDs[0]
            stderrWriteFD = stderrFDs[1]

            try Self.setCloseOnExec(stdoutReadFD)
            try Self.setCloseOnExec(stderrReadFD)

            var fileActions: posix_spawn_file_actions_t?
            let faInitErr = posix_spawn_file_actions_init(&fileActions)
            guard faInitErr == 0 else {
                throw CoreProcessError.spawnAttributesFailed(errno: faInitErr)
            }
            defer { _ = posix_spawn_file_actions_destroy(&fileActions) }

            try Self.checkSpawnSetup(
                posix_spawn_file_actions_addopen(&fileActions, STDIN_FILENO, "/dev/null", O_RDONLY, 0)
            )
            try Self.checkSpawnSetup(
                posix_spawn_file_actions_adddup2(&fileActions, stdoutWriteFD, STDOUT_FILENO)
            )
            try Self.checkSpawnSetup(
                posix_spawn_file_actions_adddup2(&fileActions, stderrWriteFD, STDERR_FILENO)
            )

            var attr: posix_spawnattr_t?
            let attrInitErr = posix_spawnattr_init(&attr)
            guard attrInitErr == 0 else {
                throw CoreProcessError.spawnAttributesFailed(errno: attrInitErr)
            }
            defer { _ = posix_spawnattr_destroy(&attr) }

            // Isolate child in its own process group, close all non-file_actions descriptors,
            // and reset inherited ignored/masked signals (e.g. SIGTERM/SIGPIPE in daemon parent).
            let flags = Int16(
                POSIX_SPAWN_SETPGROUP
                    | POSIX_SPAWN_CLOEXEC_DEFAULT
                    | POSIX_SPAWN_SETSIGDEF
                    | POSIX_SPAWN_SETSIGMASK
            )
            try Self.checkSpawnSetup(posix_spawnattr_setflags(&attr, flags))
            try Self.checkSpawnSetup(posix_spawnattr_setpgroup(&attr, 0))

            var defaultSignals = sigset_t()
            sigfillset(&defaultSignals)
            sigdelset(&defaultSignals, SIGKILL)
            sigdelset(&defaultSignals, SIGSTOP)
            try Self.checkSpawnSetup(posix_spawnattr_setsigdefault(&attr, &defaultSignals))

            var emptyMask = sigset_t()
            sigemptyset(&emptyMask)
            try Self.checkSpawnSetup(posix_spawnattr_setsigmask(&attr, &emptyMask))

            let args = argumentsBuilder?(configURL.path) ?? Self.defaultArguments(for: core, configPath: configURL.path)
            let argvStrings = [binaryPath] + args
            let envDict = Self.childEnvironment(
                for: core,
                binaryPath: binaryPath,
                baseEnvironment: ProcessInfo.processInfo.environment
            )
            let envStrings = envDict.map { "\($0.key)=\($0.value)" }

            var cArgv = Self.makeNullTerminatedCStringArray(argvStrings)
            defer { Self.freeCStringArray(&cArgv) }

            var cEnvp = Self.makeNullTerminatedCStringArray(envStrings)
            defer { Self.freeCStringArray(&cEnvp) }

            if stateLock.withLock({ $0.stopRequested }) {
                throw CoreProcessError.cancelledByStop
            }

            var spawnedPID: pid_t = -1
            let spawnStatus = Darwin.posix_spawn(
                &spawnedPID,
                binaryPath,
                &fileActions,
                &attr,
                &cArgv,
                &cEnvp
            )

            // Parent must immediately close write ends so pipe readers see EOF when child exits.
            _ = Darwin.close(stdoutWriteFD)
            stdoutWriteFD = -1
            _ = Darwin.close(stderrWriteFD)
            stderrWriteFD = -1

            guard spawnStatus == 0, spawnedPID > 0 else {
                let code = spawnStatus != 0 ? spawnStatus : ECHILD
                throw CoreProcessError.spawnFailed(errno: code, binaryPath: binaryPath)
            }

            afterSpawnHook?()

            let pid = spawnedPID
            let ownedStdoutReadFD = stdoutReadFD
            let ownedStderrReadFD = stderrReadFD

            enum TransitionResult {
                case started([CheckedContinuation<Void, Never>])
                case cancelledByStop
            }

            let transition = stateLock.withLock { state -> TransitionResult in
                if state.stopRequested {
                    signalSender(pid, SIGKILL)
                    return .cancelledByStop
                }
                readersGroup.enter()
                readersGroup.enter()
                state.activeReaders = 2
                state.readersStarted = true
                state.pid = pid
                state.phase = .running
                let waiters = state.startSettledContinuations
                state.startSettledContinuations.removeAll()
                return .started(waiters)
            }

            switch transition {
            case .cancelledByStop:
                spawnedPIDForCleanup = pid
                throw CoreProcessError.cancelledByStop

            case .started(let waiters):
                stdoutReadFD = -1
                stderrReadFD = -1
                spawnReader(for: ownedStdoutReadFD, on: stdoutQueue)
                spawnReader(for: ownedStderrReadFD, on: stderrQueue)
                for waiter in waiters {
                    waiter.resume()
                }
            }
        } catch {
            let reapedSpawnedChild = spawnedPIDForCleanup > 0
            if reapedSpawnedChild {
                var status: Int32 = 0
                while Darwin.waitpid(spawnedPIDForCleanup, &status, 0) < 0 && errno == EINTR {}
            }

            unlinkTempConfig()

            let waiters = stateLock.withLock { state -> [CheckedContinuation<Void, Never>] in
                state.phase = .failed
                if reapedSpawnedChild {
                    state.reaped = true
                }
                let continuations = state.startSettledContinuations
                state.startSettledContinuations.removeAll()
                return continuations
            }
            for waiter in waiters {
                waiter.resume()
            }
            throw error
        }
    }

    public func isRunning() -> Bool {
        stateLock.withLock { state in
            guard state.phase == .running else {
                return false
            }
            if state.isStopping {
                return !Self.inspectExitedWithoutReapingLocked(&state)
            }
            return !Self.reapIfExitedLocked(&state)
        }
    }

    public func exitCode() -> Int32? {
        stateLock.withLock { state in
            if state.isStopping {
                _ = Self.inspectExitedWithoutReapingLocked(&state)
            } else {
                _ = Self.reapIfExitedLocked(&state)
            }
            return state.cachedExitCode
        }
    }

    public func currentSignals() -> CoreSignalState {
        stateLock.withLock { $0.observer.state }
    }

    public func xrayConnectionsSnapshot() -> [ConnectionSnapshot] {
        stateLock.withLock { $0.accessLogParser?.snapshot() ?? [] }
    }

    internal var isStopRequestedForTesting: Bool {
        stateLock.withLock { $0.stopRequested }
    }

    public func stop() async {
        enum StopAction {
            case alreadyDone
            case waitForStartToSettle
            case waitForInFlightStop
            case runStop(pid: pid_t, alreadyReaped: Bool, readersStarted: Bool)
        }

        while true {
            let action = stateLock.withLock { state -> StopAction in
                if state.didStop {
                    return .alreadyDone
                }
                if state.phase == .starting {
                    state.stopRequested = true
                    return .waitForStartToSettle
                }
                if state.isStopping {
                    return .waitForInFlightStop
                }
                state.isStopping = true
                return .runStop(
                    pid: state.pid,
                    alreadyReaped: state.reaped,
                    readersStarted: state.readersStarted
                )
            }

            switch action {
            case .alreadyDone:
                return

            case .waitForStartToSettle:
                await withCheckedContinuation { continuation in
                    let settledNow = stateLock.withLock { state -> Bool in
                        if state.phase != .starting {
                            return true
                        }
                        state.startSettledContinuations.append(continuation)
                        return false
                    }
                    if settledNow {
                        continuation.resume()
                    }
                }
                continue

            case .waitForInFlightStop:
                await withCheckedContinuation { continuation in
                    let resumeNow = stateLock.withLock { state -> Bool in
                        if state.didStop {
                            return true
                        }
                        state.stopContinuations.append(continuation)
                        return false
                    }
                    if resumeNow {
                        continuation.resume()
                    }
                }
                return

            case .runStop(let pid, let alreadyReaped, let readersStarted):
                if !alreadyReaped && pid > 0 {
                    await terminateAndReap(pid: pid)
                }

                unlinkTempConfig()

                if readersStarted {
                    await waitForReadersCompletion(timeout: readerDrainTimeout)
                }

                let waiters = stateLock.withLock { state -> [CheckedContinuation<Void, Never>] in
                    state.isStopping = false
                    state.didStop = true
                    let continuations = state.stopContinuations
                    state.stopContinuations.removeAll()
                    return continuations
                }
                for waiter in waiters {
                    waiter.resume()
                }
                return
            }
        }
    }

    // MARK: - Temp Config & Pipe Readers

    private func writeSecureTempConfig() throws -> URL {
        do {
            try FileManager.default.createDirectory(at: tempConfigDirectory, withIntermediateDirectories: true)
        } catch {
            throw CoreProcessError.configDirectoryFailed(
                path: tempConfigDirectory.path,
                detail: error.localizedDescription
            )
        }

        let filename = "mavlessok-\(core.rawValue)-\(UUID().uuidString).json"
        let configURL = tempConfigDirectory.appendingPathComponent(filename)

        let fd = Darwin.open(configURL.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        guard fd >= 0 else {
            throw CoreProcessError.configWriteFailed(errno: errno, path: configURL.path)
        }

        var fdClosed = false
        var completed = false
        defer {
            if !fdClosed {
                _ = Darwin.close(fd)
            }
            if !completed {
                _ = Darwin.unlink(configURL.path)
            }
        }

        if Darwin.fchmod(fd, 0o600) != 0 {
            throw CoreProcessError.configWriteFailed(errno: errno, path: configURL.path)
        }

        try Self.writeAll(configData, to: fd, path: configURL.path)

        fdClosed = true
        if Darwin.close(fd) != 0 {
            throw CoreProcessError.configWriteFailed(errno: errno, path: configURL.path)
        }

        completed = true
        return configURL
    }

    private func unlinkTempConfig() {
        let configURL = stateLock.withLock { state -> URL? in
            let url = state.tempConfigURL
            state.tempConfigURL = nil
            return url
        }
        if let configURL {
            _ = Darwin.unlink(configURL.path)
        }
    }

    private func markReaderFinished() {
        stateLock.withLock { state in
            if state.activeReaders > 0 {
                state.activeReaders -= 1
            }
        }
    }

    private func spawnReader(for fd: Int32, on queue: DispatchQueue) {
        queue.async { [weak self, readersGroup] in
            defer {
                _ = Darwin.close(fd)
                readersGroup.leave()
                self?.markReaderFinished()
            }

            var buffer = [UInt8](repeating: 0, count: 16_384)
            var pending = [UInt8]()

            while true {
                let bytesRead = Darwin.read(fd, &buffer, buffer.count)
                if bytesRead < 0 {
                    if errno == EINTR {
                        continue
                    }
                    break
                }
                if bytesRead == 0 {
                    break
                }
                guard let self else {
                    break
                }

                var segmentStart = 0
                for index in 0..<bytesRead {
                    if buffer[index] == 0x0A {
                        let line: String
                        if pending.isEmpty {
                            line = String(decoding: buffer[segmentStart..<index], as: UTF8.self)
                        } else {
                            pending.append(contentsOf: buffer[segmentStart..<index])
                            line = String(decoding: pending, as: UTF8.self)
                            pending.removeAll(keepingCapacity: true)
                        }
                        self.handleObservedLine(line)
                        segmentStart = index + 1
                    }
                }
                if segmentStart < bytesRead {
                    pending.append(contentsOf: buffer[segmentStart..<bytesRead])
                }
            }

            if !pending.isEmpty, let self {
                let line = String(decoding: pending, as: UTF8.self)
                self.handleObservedLine(line)
            }
        }
    }

    private func handleObservedLine(_ rawLine: String) {
        let line: String
        if rawLine.last == "\r" {
            line = String(rawLine.dropLast())
        } else {
            line = rawLine
        }

        stateLock.withLock { state in
            state.observer.observeLine(line, core: core)
            _ = state.accessLogParser?.observeLine(line)
        }
        onLine(line)
    }

    // MARK: - Termination & Reaping

    internal func reapIfExitedForTesting() -> Bool {
        stateLock.withLock { state in
            Self.reapIfExitedLocked(&state)
        }
    }

    internal func signalProcessGroupIfAliveForTesting(signal: Int32) -> Bool {
        stateLock.withLock { state in
            Self.signalProcessGroupIfAliveLocked(&state, signal: signal, signalSender: signalSender)
        }
    }

    private func terminateAndReap(pid: pid_t) async {
        enum TerminationStep {
            case alreadyFinished
            case waitForGracefulExit
        }

        let step = stateLock.withLock { state -> TerminationStep in
            if Self.isProcessAndReadersDoneLocked(&state) {
                _ = Self.reapIfExitedLocked(&state)
                return .alreadyFinished
            }
            _ = Self.signalProcessGroupIfAliveLocked(&state, signal: SIGTERM, signalSender: signalSender)
            return .waitForGracefulExit
        }
        if step == .alreadyFinished {
            return
        }

        let exitedGracefully = await waitForProcessAndReadersOrTimeout(
            timeout: gracefulTimeout,
            pollIntervalMs: 10
        )
        if exitedGracefully {
            stateLock.withLock { state in
                _ = Self.reapIfExitedLocked(&state)
            }
            return
        }

        let sentKill = stateLock.withLock { state -> Bool in
            Self.signalProcessGroupIfAliveLocked(&state, signal: SIGKILL, signalSender: signalSender)
        }
        if sentKill {
            _ = await waitUntilReaped(timeout: .seconds(5), pollIntervalMs: 2)
        } else {
            stateLock.withLock { state in
                _ = Self.reapIfExitedLocked(&state)
            }
        }
    }

    private func isReapedLocked() -> Bool {
        stateLock.withLock { state in
            Self.reapIfExitedLocked(&state)
        }
    }

    private func isProcessAndReadersDoneLocked() -> Bool {
        stateLock.withLock { state in
            Self.isProcessAndReadersDoneLocked(&state)
        }
    }

    private static func isProcessAndReadersDoneLocked(_ state: inout State) -> Bool {
        let exited = state.reaped || inspectExitedWithoutReapingLocked(&state)
        return exited && state.activeReaders == 0
    }

    private func waitForProcessAndReadersOrTimeout(timeout: Duration, pollIntervalMs: Int) async -> Bool {
        if isProcessAndReadersDoneLocked() {
            return true
        }

        let clock = ContinuousClock()
        let deadline = clock.now + timeout
        if clock.now >= deadline {
            return isProcessAndReadersDoneLocked()
        }

        return await withCheckedContinuation { continuation in
            reapQueue.async { [self] in
                self.pollProcessAndReadersOnQueue(
                    deadline: deadline,
                    pollIntervalMs: pollIntervalMs,
                    continuation: continuation
                )
            }
        }
    }

    private func pollProcessAndReadersOnQueue(
        deadline: ContinuousClock.Instant,
        pollIntervalMs: Int,
        continuation: CheckedContinuation<Bool, Never>
    ) {
        if isProcessAndReadersDoneLocked() {
            continuation.resume(returning: true)
            return
        }
        if ContinuousClock.now >= deadline {
            continuation.resume(returning: isProcessAndReadersDoneLocked())
            return
        }
        reapQueue.asyncAfter(deadline: .now() + .milliseconds(pollIntervalMs)) { [self] in
            self.pollProcessAndReadersOnQueue(
                deadline: deadline,
                pollIntervalMs: pollIntervalMs,
                continuation: continuation
            )
        }
    }

    private func waitUntilReaped(timeout: Duration, pollIntervalMs: Int) async -> Bool {
        if isReapedLocked() {
            return true
        }

        let clock = ContinuousClock()
        let deadline = clock.now + timeout
        if clock.now >= deadline {
            return isReapedLocked()
        }

        return await withCheckedContinuation { continuation in
            reapQueue.async { [self] in
                self.pollReapOnQueue(
                    deadline: deadline,
                    pollIntervalMs: pollIntervalMs,
                    continuation: continuation
                )
            }
        }
    }

    private func pollReapOnQueue(
        deadline: ContinuousClock.Instant,
        pollIntervalMs: Int,
        continuation: CheckedContinuation<Bool, Never>
    ) {
        if isReapedLocked() {
            continuation.resume(returning: true)
            return
        }
        if ContinuousClock.now >= deadline {
            continuation.resume(returning: isReapedLocked())
            return
        }
        reapQueue.asyncAfter(deadline: .now() + .milliseconds(pollIntervalMs)) { [self] in
            self.pollReapOnQueue(
                deadline: deadline,
                pollIntervalMs: pollIntervalMs,
                continuation: continuation
            )
        }
    }

    private func waitForReadersCompletion(timeout: Duration) async {
        if stateLock.withLock({ $0.activeReaders == 0 }) || timeout <= .zero {
            return
        }

        let pendingContinuation = OSAllocatedUnfairLock<CheckedContinuation<Void, Never>?>(initialState: nil)
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            if stateLock.withLock({ $0.activeReaders == 0 }) {
                continuation.resume()
                return
            }

            pendingContinuation.withLock { $0 = continuation }

            let timeoutTask = Task {
                try? await Task.sleep(for: timeout)
                let cont = pendingContinuation.withLock { box -> CheckedContinuation<Void, Never>? in
                    let current = box
                    box = nil
                    return current
                }
                cont?.resume()
            }

            readersGroup.notify(queue: reapQueue) {
                timeoutTask.cancel()
                let cont = pendingContinuation.withLock { box -> CheckedContinuation<Void, Never>? in
                    let current = box
                    box = nil
                    return current
                }
                cont?.resume()
            }
        }
    }

    // MARK: - POSIX Helpers

    @discardableResult
    private static func inspectExitedWithoutReapingLocked(_ state: inout State) -> Bool {
        if state.reaped {
            return true
        }
        guard state.pid > 0 else {
            return false
        }

        var info = siginfo_t()
        while true {
            info = siginfo_t()
            let result = Darwin.waitid(P_PID, id_t(state.pid), &info, WEXITED | WNOHANG | WNOWAIT)
            if result == 0 {
                guard info.si_pid == state.pid else {
                    return false
                }
                state.cachedExitCode = decodeWaitidStatus(code: info.si_code, status: info.si_status)
                state.phase = .exited
                return true
            }
            if errno == EINTR {
                continue
            }
            state.reaped = true
            if state.cachedExitCode == nil {
                state.cachedExitCode = -1
            }
            state.phase = .exited
            return true
        }
    }

    @discardableResult
    private static func reapIfExitedLocked(_ state: inout State) -> Bool {
        if state.reaped {
            return true
        }
        guard state.pid > 0 else {
            return false
        }

        var status: Int32 = 0
        while true {
            let result = Darwin.waitpid(state.pid, &status, WNOHANG)
            if result == 0 {
                return false
            }
            if result == state.pid {
                state.cachedExitCode = decodeExitStatus(status)
                state.reaped = true
                state.phase = .exited
                return true
            }
            if errno == EINTR {
                continue
            }
            // Mark reaped on ECHILD so waitpid is never called on a potentially recycled PID.
            state.reaped = true
            if state.cachedExitCode == nil {
                state.cachedExitCode = -1
            }
            state.phase = .exited
            return true
        }
    }

    private static func decodeWaitidStatus(code: Int32, status: Int32) -> Int32 {
        switch code {
        case CLD_EXITED:
            return status & 0xFF
        case CLD_KILLED, CLD_DUMPED:
            return 128 + status
        default:
            return 1
        }
    }

    private static func decodeExitStatus(_ status: Int32) -> Int32 {
        let low7 = status & 0x7F
        if low7 == 0 {
            return (status >> 8) & 0xFF
        }
        if low7 != 0x7F {
            return 128 + low7
        }
        return 1
    }

    @discardableResult
    private static func signalProcessGroupIfAliveLocked(
        _ state: inout State,
        signal: Int32,
        signalSender: (pid_t, Int32) -> Void
    ) -> Bool {
        guard !state.reaped, state.pid > 0 else {
            return false
        }

        if state.activeReaders > 0 {
            if !inspectExitedWithoutReapingLocked(&state) {
                signalSender(state.pid, signal)
                return true
            }
            if state.reaped {
                return false
            }
            if state.activeReaders > 0 {
                signalSender(state.pid, signal)
                return true
            }
        }

        if reapIfExitedLocked(&state) {
            return false
        }

        signalSender(state.pid, signal)
        return true
    }

    internal static func sendSignalToProcessGroup(pid: pid_t, signal: Int32) {
        guard pid > 0 else { return }
        if Darwin.kill(-pid, signal) != 0 {
            _ = Darwin.kill(pid, signal)
        }
    }

    private static func setCloseOnExec(_ fd: Int32) throws {
        let existingFlags = Darwin.fcntl(fd, F_GETFD, 0)
        guard existingFlags >= 0 else {
            throw CoreProcessError.pipeCreationFailed(errno: errno)
        }
        if (existingFlags & FD_CLOEXEC) == 0 {
            guard Darwin.fcntl(fd, F_SETFD, existingFlags | FD_CLOEXEC) == 0 else {
                throw CoreProcessError.pipeCreationFailed(errno: errno)
            }
        }
    }

    private static func checkSpawnSetup(_ result: Int32) throws {
        if result != 0 {
            throw CoreProcessError.spawnAttributesFailed(errno: result)
        }
    }

    private static func writeAll(_ data: Data, to fd: Int32, path: String) throws {
        try data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else { return }
            var offset = 0
            while offset < rawBuffer.count {
                let written = Darwin.write(fd, base.advanced(by: offset), rawBuffer.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw CoreProcessError.configWriteFailed(errno: errno, path: path)
                }
                if written == 0 {
                    throw CoreProcessError.configWriteFailed(errno: EIO, path: path)
                }
                offset += written
            }
        }
    }

    private static func makeNullTerminatedCStringArray(_ strings: [String]) -> [UnsafeMutablePointer<CChar>?] {
        var result = strings.map { strdup($0) }
        result.append(nil)
        return result
    }

    private static func freeCStringArray(_ array: inout [UnsafeMutablePointer<CChar>?]) {
        for ptr in array {
            if let ptr {
                free(ptr)
            }
        }
        array.removeAll()
    }
}
