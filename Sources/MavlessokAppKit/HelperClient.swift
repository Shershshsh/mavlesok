import Darwin
import Foundation
import MavlessokCore
import os

/// Configuration for `HelperClient` Unix domain socket IPC and reconnection behavior.
public struct HelperClientConfiguration: Equatable, Sendable {
    public var socketPath: String
    public var requestTimeout: TimeInterval
    public var reconnectEnabled: Bool
    public var reconnectInitialDelay: Duration
    public var reconnectMaxDelay: Duration
    public var maxFrameBytes: Int

    public init(
        socketPath: String = IPCProtocolConstants.socketPath,
        requestTimeout: TimeInterval = 45.0,
        reconnectEnabled: Bool = true,
        reconnectInitialDelay: Duration = .milliseconds(100),
        reconnectMaxDelay: Duration = .seconds(5),
        maxFrameBytes: Int = 2 * 1024 * 1024
    ) {
        self.socketPath = socketPath
        self.requestTimeout = max(0.1, requestTimeout)
        self.reconnectEnabled = reconnectEnabled
        self.reconnectInitialDelay = max(.milliseconds(10), reconnectInitialDelay)
        self.reconnectMaxDelay = max(self.reconnectInitialDelay, reconnectMaxDelay)
        self.maxFrameBytes = max(1024, maxFrameBytes)
    }
}

/// Errors thrown by `HelperClient`.
public enum HelperClientError: Error, LocalizedError, Equatable, Sendable {
    case invalidSocketPath(String)
    case socketUnavailable(path: String, errno: Int32, message: String)
    case notConnected
    case disconnected(reason: String)
    case timedOut(command: String)
    case invalidResponse(expected: String, actual: String)
    case serverError(IPCErrorPayload)
    case encodingFailed(String)

    public var errorDescription: String? {
        switch self {
        case .invalidSocketPath(let path):
            return "Invalid helper IPC socket path '\(path)'."
        case .socketUnavailable(let path, let code, let message):
            return "Helper socket unavailable at '\(path)' (errno \(code): \(message))."
        case .notConnected:
            return "Not connected to the mavlessok helper."
        case .disconnected(let reason):
            return "Helper IPC connection closed: \(reason)"
        case .timedOut(let command):
            return "Helper IPC command '\(command)' timed out."
        case .invalidResponse(let expected, let actual):
            return "Unexpected helper IPC response '\(actual)' (expected '\(expected)')."
        case .serverError(let payload):
            return "[\(payload.code)] \(payload.message)"
        case .encodingFailed(let detail):
            return "Failed to encode helper IPC frame: \(detail)"
        }
    }
}

/// Protocol over `HelperClient` allowing mock injection in ViewModels and lifecycle tests.
public protocol HelperControlling: Sendable {
    var statusStream: AsyncStream<HelperPushEvent> { get }

    func connectSocket() async throws
    func disconnectSocket() async
    func reconnect() async throws

    func hello(appVersion: String) async throws -> HelloReply
    func fetchStatus() async throws -> SessionStatus

    @discardableResult
    func connectSession(
        url: String,
        rules: RoutingRules,
        dataDir: String,
        replace: Bool
    ) async throws -> IPCCommandResult

    @discardableResult
    func refreshSession(
        rules: RoutingRules,
        dataDir: String
    ) async throws -> IPCCommandResult

    @discardableResult
    func disconnectSession() async throws -> IPCCommandResult

    @discardableResult
    func resetNetwork() async throws -> IPCCommandResult

    func fetchConnections() async throws -> [ConnectionSnapshot]
    func fetchDiagnostics(appVersion: String) async throws -> DiagnosticExport
    func notifyNetworkChange(_ reason: NetworkChangeReason) async

    @discardableResult
    func setDebugLogging(_ enabled: Bool) async throws -> IPCCommandResult
}

public extension HelperControlling {
    @discardableResult
    func connectSession(
        url: String,
        rules: RoutingRules,
        dataDir: String
    ) async throws -> IPCCommandResult {
        try await connectSession(url: url, rules: rules, dataDir: dataDir, replace: false)
    }

    func fetchDiagnostics() async throws -> DiagnosticExport {
        try await fetchDiagnostics(appVersion: "")
    }
}

/// NDJSON Unix domain socket IPC client communicating with `MavlessokHelper` (`docs/05` §5).
///
/// Uses non-blocking/POSIX `AF_UNIX` I/O on dedicated background `DispatchQueue`s with a wakeup self-pipe
/// so Swift cooperative threads are never blocked, correlates replies by monotonic request `id`, broadcasts
/// push events to `statusStream`, and automatically reconnects when the helper restarts.
public final class HelperClient: HelperControlling, @unchecked Sendable {
    private struct ClientState: Sendable {
        var wantsConnection: Bool = false
        var hasEstablishedSession: Bool = false
        var isDisposed: Bool = false
        var activeSession: SocketSession?
        var inFlightConnectTask: (id: UUID, task: Task<SocketSession, Error>)?
        var reconnectTask: (id: UUID, task: Task<Void, Never>)?
        var nextRequestID: UInt64 = 1
        var pushSubscribers: [UUID: AsyncStream<HelperPushEvent>.Continuation] = [:]
        var connectionSubscribers: [UUID: AsyncStream<Bool>.Continuation] = [:]
        var beforeConnectHook: (@Sendable () throws -> Void)?
    }

    public let configuration: HelperClientConfiguration

    private let stateLock = OSAllocatedUnfairLock<ClientState>(initialState: ClientState())
    private let connectQueue = DispatchQueue(label: "com.mavlessok.app.ipc.connect", qos: .userInitiated)

    public init(configuration: HelperClientConfiguration = HelperClientConfiguration()) {
        self.configuration = configuration
    }

    public convenience init(socketPath: String, requestTimeout: TimeInterval = 45.0) {
        self.init(
            configuration: HelperClientConfiguration(
                socketPath: socketPath,
                requestTimeout: requestTimeout
            )
        )
    }

    deinit {
        let cleanup = stateLock.withLock { state -> (
            session: SocketSession?,
            connectTask: Task<SocketSession, Error>?,
            reconnectTask: Task<Void, Never>?,
            pushContinuations: [AsyncStream<HelperPushEvent>.Continuation],
            connContinuations: [AsyncStream<Bool>.Continuation]
        ) in
            state.isDisposed = true
            state.wantsConnection = false
            state.hasEstablishedSession = false
            let session = state.activeSession
            let connectTask = state.inFlightConnectTask?.task
            let reconnectTask = state.reconnectTask?.task
            let pushContinuations = Array(state.pushSubscribers.values)
            let connContinuations = Array(state.connectionSubscribers.values)
            state.activeSession = nil
            state.inFlightConnectTask = nil
            state.reconnectTask = nil
            state.pushSubscribers.removeAll()
            state.connectionSubscribers.removeAll()
            return (session, connectTask, reconnectTask, pushContinuations, connContinuations)
        }

        cleanup.reconnectTask?.cancel()
        cleanup.connectTask?.cancel()
        cleanup.session?.initiateShutdown(explicit: true, reason: "HelperClient deallocated")
        for continuation in cleanup.pushContinuations {
            continuation.finish()
        }
        for continuation in cleanup.connContinuations {
            continuation.finish()
        }
    }

    public var isConnected: Bool {
        stateLock.withLock { state in
            guard let session = state.activeSession else { return false }
            return !session.isShuttingDown
        }
    }

    /// Multicast stream of unsolicited push events (`session_status`, `session_message`) from `MavlessokHelper`.
    public var statusStream: AsyncStream<HelperPushEvent> {
        let subscriberID = UUID()
        return AsyncStream { continuation in
            let shouldFinish = stateLock.withLock { state -> Bool in
                if state.isDisposed {
                    return true
                }
                state.pushSubscribers[subscriberID] = continuation
                return false
            }
            if shouldFinish {
                continuation.finish()
                return
            }
            continuation.onTermination = { [weak self] _ in
                self?.stateLock.withLock { state in
                    _ = state.pushSubscribers.removeValue(forKey: subscriberID)
                }
            }
        }
    }

    /// Multicast stream reporting socket connection state (`true` when connected, `false` when dropped/disconnected).
    public var connectionStateStream: AsyncStream<Bool> {
        let subscriberID = UUID()
        return AsyncStream { continuation in
            let shouldFinish = stateLock.withLock { state -> Bool in
                if state.isDisposed {
                    return true
                }
                state.connectionSubscribers[subscriberID] = continuation
                return false
            }
            if shouldFinish {
                continuation.finish()
                return
            }
            continuation.onTermination = { [weak self] _ in
                self?.stateLock.withLock { state in
                    _ = state.connectionSubscribers.removeValue(forKey: subscriberID)
                }
            }
        }
    }

    /// Finishes active multicast streams cleanly (useful for deterministic teardown in tests).
    public func finishStreams() {
        let continuations = stateLock.withLock { state -> (
            [AsyncStream<HelperPushEvent>.Continuation],
            [AsyncStream<Bool>.Continuation]
        ) in
            let pushes = Array(state.pushSubscribers.values)
            let conns = Array(state.connectionSubscribers.values)
            state.pushSubscribers.removeAll()
            state.connectionSubscribers.removeAll()
            return (pushes, conns)
        }
        for continuation in continuations.0 {
            continuation.finish()
        }
        for continuation in continuations.1 {
            continuation.finish()
        }
    }

    internal func initiateActiveSessionShutdownForTesting(explicit: Bool, reason: String) {
        let session = stateLock.withLock { $0.activeSession }
        session?.initiateShutdown(explicit: explicit, reason: reason)
    }

    internal func setBeforeConnectHookForTesting(_ hook: (@Sendable () throws -> Void)?) {
        stateLock.withLock { $0.beforeConnectHook = hook }
    }

    internal var inFlightConnectIDForTesting: UUID? {
        stateLock.withLock { $0.inFlightConnectTask?.id }
    }

    // MARK: - Socket Lifecycle

    public func connectSocket() async throws {
        _ = try await connectOrJoinExisting(markWanted: true)
    }

    public func disconnectSocket() async {
        let teardown = stateLock.withLock { state -> (
            session: SocketSession?,
            connectTask: Task<SocketSession, Error>?,
            reconnectTask: Task<Void, Never>?,
            connSubscribers: [AsyncStream<Bool>.Continuation]
        ) in
            state.wantsConnection = false
            state.hasEstablishedSession = false
            let session = state.activeSession
            let connectTask = state.inFlightConnectTask?.task
            let reconnectTask = state.reconnectTask?.task
            state.activeSession = nil
            state.inFlightConnectTask = nil
            state.reconnectTask = nil
            let connSubscribers = session != nil ? Array(state.connectionSubscribers.values) : []
            return (session, connectTask, reconnectTask, connSubscribers)
        }

        teardown.reconnectTask?.cancel()
        teardown.connectTask?.cancel()
        if let session = teardown.session {
            await session.shutdownAndWait(explicit: true, reason: "Disconnected by client")
        }
        for continuation in teardown.connSubscribers {
            continuation.yield(false)
        }
    }

    public func reconnect() async throws {
        await disconnectSocket()
        try await connectSocket()
    }

    // MARK: - IPC Commands

    public func hello(appVersion: String) async throws -> HelloReply {
        let envelope = try await sendCommand(
            .hello(HelperHelloPayload(appVersion: appVersion, protocolVersion: IPCProtocolConstants.protocolVersion)),
            commandName: "hello"
        )
        guard case .helloReply(let reply) = envelope.message else {
            throw HelperClientError.invalidResponse(expected: "hello_reply", actual: envelope.message.wireType)
        }
        return reply
    }

    public func fetchStatus() async throws -> SessionStatus {
        let envelope = try await sendCommand(.status, commandName: "status")
        guard case .statusReply(let status) = envelope.message else {
            throw HelperClientError.invalidResponse(expected: "status_reply", actual: envelope.message.wireType)
        }
        return status
    }

    @discardableResult
    public func connectSession(
        url: String,
        rules: RoutingRules,
        dataDir: String,
        replace: Bool = false
    ) async throws -> IPCCommandResult {
        let envelope = try await sendCommand(
            .connect(ConnectPayload(url: url, rules: rules, dataDir: dataDir, replace: replace)),
            commandName: "connect"
        )
        return try unwrapCommandResult(envelope, expectedCommand: "connect")
    }

    @discardableResult
    public func refreshSession(rules: RoutingRules, dataDir: String) async throws -> IPCCommandResult {
        let envelope = try await sendCommand(
            .refresh(RefreshPayload(rules: rules, dataDir: dataDir)),
            commandName: "refresh"
        )
        return try unwrapCommandResult(envelope, expectedCommand: "refresh")
    }

    @discardableResult
    public func disconnectSession() async throws -> IPCCommandResult {
        let envelope = try await sendCommand(.disconnect, commandName: "disconnect")
        return try unwrapCommandResult(envelope, expectedCommand: "disconnect")
    }

    @discardableResult
    public func resetNetwork() async throws -> IPCCommandResult {
        let envelope = try await sendCommand(.resetNetwork, commandName: "reset_network")
        return try unwrapCommandResult(envelope, expectedCommand: "reset_network")
    }

    public func fetchConnections() async throws -> [ConnectionSnapshot] {
        let envelope = try await sendCommand(.connections, commandName: "connections")
        guard case .connectionsReply(let snapshots) = envelope.message else {
            throw HelperClientError.invalidResponse(expected: "connections_reply", actual: envelope.message.wireType)
        }
        return snapshots
    }

    public func fetchDiagnostics(appVersion: String) async throws -> DiagnosticExport {
        let envelope = try await sendCommand(
            .diagnostics(DiagnosticsPayload(appVersion: appVersion)),
            commandName: "diagnostics"
        )
        guard case .diagnosticsReply(let export) = envelope.message else {
            throw HelperClientError.invalidResponse(expected: "diagnostics_reply", actual: envelope.message.wireType)
        }
        return export
    }

    public func notifyNetworkChange(_ reason: NetworkChangeReason) async {
        guard stateLock.withLock({ $0.wantsConnection && !$0.isDisposed }) else {
            return
        }
        _ = try? await sendCommand(
            .notifyNetworkChange(NotifyNetworkChangePayload(reason: reason)),
            commandName: "notify_network_change"
        )
    }

    @discardableResult
    public func setDebugLogging(_ enabled: Bool) async throws -> IPCCommandResult {
        let envelope = try await sendCommand(
            .setDebugLogging(SetDebugLoggingPayload(enabled: enabled)),
            commandName: "set_debug_logging"
        )
        return try unwrapCommandResult(envelope, expectedCommand: "set_debug_logging")
    }

    // MARK: - Request Dispatch & Reconnection

    private func unwrapCommandResult(_ envelope: IPCEnvelope, expectedCommand: String) throws -> IPCCommandResult {
        guard case .commandResult(let result) = envelope.message else {
            throw HelperClientError.invalidResponse(
                expected: "command_result(\(expectedCommand))",
                actual: envelope.message.wireType
            )
        }
        return result
    }

    private func sendCommand(_ message: IPCMessage, commandName: String) async throws -> IPCEnvelope {
        var didRetryAfterStaleWrite = false

        while true {
            let session = try await ensureConnectedSession()
            let requestID = stateLock.withLock { state -> UInt64 in
                let id = state.nextRequestID
                state.nextRequestID &+= 1
                if state.nextRequestID == 0 {
                    state.nextRequestID = 1
                }
                return id
            }

            let wireData: Data
            do {
                wireData = try IPCEnvelope(id: requestID, message: message).encodeNDJSONLine()
            } catch {
                throw HelperClientError.encodingFailed(error.localizedDescription)
            }

            do {
                return try await session.sendRequest(
                    id: requestID,
                    wireData: wireData,
                    timeoutSeconds: configuration.requestTimeout,
                    commandName: commandName
                )
            } catch let sendFailure as SocketSendError {
                switch sendFailure {
                case .writeFailedBeforeSend:
                    if !didRetryAfterStaleWrite,
                       configuration.reconnectEnabled,
                       stateLock.withLock({ $0.wantsConnection && !$0.isDisposed })
                    {
                        didRetryAfterStaleWrite = true
                        clearDroppedSession(id: session.id)
                        continue
                    }
                    throw HelperClientError.disconnected(reason: "Socket write failed before sending '\(commandName)'.")
                case .wrapped(let clientError):
                    throw clientError
                }
            }
        }
    }

    private func ensureConnectedSession() async throws -> SocketSession {
        enum ConnectionStep {
            case ready(SocketSession)
            case needsConnect(sleepingReconnectTask: Task<Void, Never>?)
            case notConnected
        }

        let step = stateLock.withLock { state -> ConnectionStep in
            guard state.wantsConnection, !state.isDisposed else {
                return .notConnected
            }
            if let active = state.activeSession, !active.isShuttingDown {
                return .ready(active)
            }
            let sleepingTask = state.reconnectTask?.task
            state.reconnectTask = nil
            return .needsConnect(sleepingReconnectTask: sleepingTask)
        }

        switch step {
        case .ready(let session):
            return session
        case .notConnected:
            throw HelperClientError.notConnected
        case .needsConnect(let sleepingReconnectTask):
            sleepingReconnectTask?.cancel()
            return try await connectOrJoinExisting(markWanted: false)
        }
    }

    private func connectOrJoinExisting(markWanted: Bool) async throws -> SocketSession {
        enum Action {
            case disposed
            case notWanted
            case alreadyConnected(SocketSession)
            case join(Task<SocketSession, Error>)
            case startNew(Task<SocketSession, Error>)
        }

        let action = stateLock.withLock { state -> Action in
            if state.isDisposed {
                return .disposed
            }
            if markWanted {
                state.wantsConnection = true
                state.reconnectTask?.task.cancel()
                state.reconnectTask = nil
            } else if !state.wantsConnection {
                return .notWanted
            }

            if let active = state.activeSession, !active.isShuttingDown {
                return .alreadyConnected(active)
            }
            if let existing = state.inFlightConnectTask {
                return .join(existing.task)
            }

            let config = self.configuration
            let connectID = UUID()
            let connectTask = Task<SocketSession, Error> { [weak self] in
                guard let self else {
                    throw HelperClientError.disconnected(reason: "HelperClient deallocated")
                }
                return try await self.openAndStartSession(connectID: connectID, configuration: config)
            }
            state.inFlightConnectTask = (connectID, connectTask)
            return .startNew(connectTask)
        }

        switch action {
        case .disposed:
            throw HelperClientError.disconnected(reason: "HelperClient deallocated")
        case .notWanted:
            throw HelperClientError.notConnected
        case .alreadyConnected(let session):
            return session
        case .join(let task), .startNew(let task):
            return try await task.value
        }
    }

    private func openAndStartSession(
        connectID: UUID,
        configuration: HelperClientConfiguration
    ) async throws -> SocketSession {
        do {
            let descriptors = try await openConnectedSocket(path: configuration.socketPath)
            let session = SocketSession(
                fd: descriptors.fd,
                stopReadFD: descriptors.stopReadFD,
                stopWriteFD: descriptors.stopWriteFD,
                maxFrameBytes: configuration.maxFrameBytes
            )

            let installed = stateLock.withLock { state -> (
                accepted: Bool,
                connSubscribers: [AsyncStream<Bool>.Continuation]
            ) in
                let isCurrentTask = state.inFlightConnectTask?.id == connectID
                if isCurrentTask {
                    state.inFlightConnectTask = nil
                }
                guard isCurrentTask, state.wantsConnection, !state.isDisposed, !Task.isCancelled else {
                    if isCurrentTask {
                        handleConnectFailureLocked(&state)
                    }
                    return (false, [])
                }
                if let previous = state.activeSession, !previous.isShuttingDown {
                    previous.initiateShutdown(explicit: true, reason: "Replaced by new connection")
                }
                state.activeSession = session
                state.hasEstablishedSession = true
                return (true, Array(state.connectionSubscribers.values))
            }

            guard installed.accepted else {
                session.abortBeforeStart()
                throw HelperClientError.disconnected(reason: "Connection aborted before activation")
            }

            session.start(
                onPush: { [weak self] pushEvent in
                    self?.broadcastPush(pushEvent)
                },
                onClosed: { [weak self] sessionID, explicit in
                    self?.handleSessionClosed(sessionID: sessionID, explicit: explicit)
                }
            )

            for continuation in installed.connSubscribers {
                continuation.yield(true)
            }
            return session
        } catch {
            stateLock.withLock { state in
                if state.inFlightConnectTask?.id == connectID {
                    state.inFlightConnectTask = nil
                    handleConnectFailureLocked(&state)
                }
            }
            throw error
        }
    }

    private func openConnectedSocket(path: String) async throws -> (fd: Int32, stopReadFD: Int32, stopWriteFD: Int32) {
        let beforeHook = stateLock.withLock { $0.beforeConnectHook }
        return try await withCheckedThrowingContinuation { continuation in
            connectQueue.async {
                do {
                    try beforeHook?()
                    let result = try Self.createAndConnectDescriptors(socketPath: path)
                    continuation.resume(returning: result)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private static func createAndConnectDescriptors(
        socketPath: String
    ) throws -> (fd: Int32, stopReadFD: Int32, stopWriteFD: Int32) {
        guard !socketPath.isEmpty, socketPath.hasPrefix("/"), !socketPath.utf8.contains(0) else {
            throw HelperClientError.invalidSocketPath(socketPath)
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8CString)
        guard pathBytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else {
            throw HelperClientError.invalidSocketPath(socketPath)
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { rawPtr in
            rawPtr.copyBytes(from: pathBytes.map { UInt8(bitPattern: $0) })
        }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)

        let sockFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard sockFD >= 0 else {
            let code = errno
            throw HelperClientError.socketUnavailable(
                path: socketPath,
                errno: code,
                message: String(cString: Darwin.strerror(code))
            )
        }

        var closedSocket = false
        defer {
            if !closedSocket {
                _ = Darwin.close(sockFD)
            }
        }

        try? setCloseOnExec(sockFD)
        configureNoSigPipe(sockFD)

        let connectResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(sockFD, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connectResult == 0 else {
            let code = errno
            throw HelperClientError.socketUnavailable(
                path: socketPath,
                errno: code,
                message: String(cString: Darwin.strerror(code))
            )
        }

        var pipeFDs: [Int32] = [-1, -1]
        guard Darwin.pipe(&pipeFDs) == 0 else {
            let code = errno
            throw HelperClientError.socketUnavailable(
                path: socketPath,
                errno: code,
                message: String(cString: Darwin.strerror(code))
            )
        }

        try? setCloseOnExec(pipeFDs[0])
        try? setCloseOnExec(pipeFDs[1])
        setNonBlocking(pipeFDs[1], enabled: true)

        closedSocket = true
        return (sockFD, pipeFDs[0], pipeFDs[1])
    }

    private func broadcastPush(_ event: HelperPushEvent) {
        let subscribers = stateLock.withLock { state -> [AsyncStream<HelperPushEvent>.Continuation] in
            guard !state.isDisposed else { return [] }
            return Array(state.pushSubscribers.values)
        }
        for continuation in subscribers {
            continuation.yield(event)
        }
    }

    private func clearDroppedSession(id: UUID) {
        let connSubscribers = stateLock.withLock { state -> [AsyncStream<Bool>.Continuation] in
            guard state.activeSession?.id == id else { return [] }
            state.activeSession = nil
            return Array(state.connectionSubscribers.values)
        }
        for continuation in connSubscribers {
            continuation.yield(false)
        }
    }

    private func handleSessionClosed(sessionID: UUID, explicit: Bool) {
        let connSubscribers = stateLock.withLock { state -> [AsyncStream<Bool>.Continuation] in
            var connSubscribers: [AsyncStream<Bool>.Continuation] = []
            if state.activeSession?.id == sessionID {
                state.activeSession = nil
                connSubscribers = Array(state.connectionSubscribers.values)
            }

            if !explicit {
                startReconnectIfNeededLocked(&state)
            }
            return connSubscribers
        }

        for continuation in connSubscribers {
            continuation.yield(false)
        }
    }

    private func handleConnectFailureLocked(_ state: inout ClientState) {
        if !state.hasEstablishedSession {
            state.wantsConnection = false
        } else {
            startReconnectIfNeededLocked(&state)
        }
    }

    private func startReconnectIfNeededLocked(_ state: inout ClientState) {
        let shouldStart = state.wantsConnection
            && state.hasEstablishedSession
            && !state.isDisposed
            && configuration.reconnectEnabled
            && state.activeSession == nil
            && state.reconnectTask == nil
            && state.inFlightConnectTask == nil

        guard shouldStart else { return }
        let taskID = UUID()
        let task = Task<Void, Never> { [weak self] in
            await self?.runAutoReconnectLoop(taskID: taskID)
        }
        state.reconnectTask = (taskID, task)
    }

    private func runAutoReconnectLoop(taskID: UUID) async {
        defer {
            stateLock.withLock { state in
                if state.reconnectTask?.id == taskID {
                    state.reconnectTask = nil
                }
            }
        }

        var delay = configuration.reconnectInitialDelay
        while !Task.isCancelled {
            do {
                try await Task.sleep(for: delay)
            } catch {
                return
            }

            let canAttempt = stateLock.withLock { state in
                state.wantsConnection && !state.isDisposed && state.activeSession == nil
            }
            guard canAttempt, !Task.isCancelled else {
                return
            }

            do {
                _ = try await connectOrJoinExisting(markWanted: false)
                return
            } catch {
                let nextDelay = delay * 2
                delay = min(nextDelay, configuration.reconnectMaxDelay)
            }
        }
    }

    private static func setCloseOnExec(_ fd: Int32) throws {
        let flags = Darwin.fcntl(fd, F_GETFD, 0)
        if flags >= 0, (flags & FD_CLOEXEC) == 0 {
            _ = Darwin.fcntl(fd, F_SETFD, flags | FD_CLOEXEC)
        }
    }

    private static func setNonBlocking(_ fd: Int32, enabled: Bool) {
        let flags = Darwin.fcntl(fd, F_GETFL, 0)
        guard flags >= 0 else { return }
        let updated = enabled ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK)
        _ = Darwin.fcntl(fd, F_SETFL, updated)
    }

    private static func configureNoSigPipe(_ fd: Int32) {
        var one: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    }
}

// MARK: - SocketSession

internal enum SocketSendError: Error, Sendable {
    case writeFailedBeforeSend
    case wrapped(HelperClientError)
}

internal final class SocketSession: @unchecked Sendable {
    private struct PendingRequest {
        let continuation: CheckedContinuation<IPCEnvelope, Error>
        var timeoutTask: Task<Void, Never>?
    }

    private struct State {
        var fd: Int32
        var stopReadFD: Int32
        var stopWriteFD: Int32
        var shuttingDown: Bool = false
        var explicitShutdown: Bool = false
        var shutdownReason: String = "Connection closed"
        var closed: Bool = false
        var pendingRequests: [UInt64: PendingRequest] = [:]
        var lifecycleFinished: Bool = false
        var lifecycleContinuations: [CheckedContinuation<Void, Never>] = []
    }

    let id = UUID()
    private let maxFrameBytes: Int
    private let lock: OSAllocatedUnfairLock<State>
    private let readerQueue = DispatchQueue(label: "com.mavlessok.app.ipc.session.read", qos: .userInitiated)
    private let writeQueue = DispatchQueue(label: "com.mavlessok.app.ipc.session.write", qos: .userInitiated)
    private let writeGroup = DispatchGroup()

    init(fd: Int32, stopReadFD: Int32, stopWriteFD: Int32, maxFrameBytes: Int) {
        var noSigPipe: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        self.maxFrameBytes = maxFrameBytes
        self.lock = OSAllocatedUnfairLock(
            initialState: State(fd: fd, stopReadFD: stopReadFD, stopWriteFD: stopWriteFD)
        )
    }

    deinit {
        closeAllDescriptorsOnce()
    }

    var isShuttingDown: Bool {
        lock.withLock { $0.shuttingDown || $0.closed }
    }

    func abortBeforeStart() {
        initiateShutdown(explicit: true, reason: "Aborted before start")
        failAllPending(reason: "Aborted before start")
        closeAllDescriptorsOnce()
        markLifecycleFinished()
    }

    func start(
        onPush: @Sendable @escaping (HelperPushEvent) -> Void,
        onClosed: @Sendable @escaping (_ sessionID: UUID, _ explicit: Bool) -> Void
    ) {
        readerQueue.async { [self] in
            self.runReaderLoop(onPush: onPush)
            let (reason, explicit) = self.lock.withLock { state -> (String, Bool) in
                state.shuttingDown = true
                return (state.shutdownReason, state.explicitShutdown)
            }
            self.writeGroup.wait()
            self.failAllPending(reason: reason)
            self.closeAllDescriptorsOnce()
            self.markLifecycleFinished()
            onClosed(self.id, explicit)
        }
    }

    func initiateShutdown(explicit: Bool, reason: String) {
        lock.withLock { state in
            if explicit {
                state.explicitShutdown = true
            }
            guard !state.shuttingDown, !state.closed else { return }
            state.shuttingDown = true
            state.shutdownReason = reason
            if state.fd >= 0 {
                _ = Darwin.shutdown(state.fd, SHUT_RDWR)
            }
            if state.stopWriteFD >= 0 {
                var byte: UInt8 = 1
                _ = Darwin.write(state.stopWriteFD, &byte, 1)
            }
        }
    }

    func shutdownAndWait(explicit: Bool, reason: String) async {
        initiateShutdown(explicit: explicit, reason: reason)
        await withCheckedContinuation { continuation in
            let finished = lock.withLock { state -> Bool in
                if state.lifecycleFinished {
                    return true
                }
                state.lifecycleContinuations.append(continuation)
                return false
            }
            if finished {
                continuation.resume()
            }
        }
    }

    func sendRequest(
        id requestID: UInt64,
        wireData: Data,
        timeoutSeconds: TimeInterval,
        commandName: String
    ) async throws -> IPCEnvelope {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let registered = lock.withLock { state -> Bool in
                    guard !state.shuttingDown, !state.closed, state.fd >= 0, !Task.isCancelled else {
                        return false
                    }
                    state.pendingRequests[requestID] = PendingRequest(continuation: continuation, timeoutTask: nil)
                    writeGroup.enter()
                    return true
                }

                guard registered else {
                    if Task.isCancelled {
                        continuation.resume(throwing: CancellationError())
                    } else {
                        continuation.resume(throwing: SocketSendError.writeFailedBeforeSend)
                    }
                    return
                }

                let timeoutTask = Task<Void, Never> { [weak self] in
                    do {
                        try await Task.sleep(for: .seconds(timeoutSeconds))
                    } catch {
                        return
                    }
                    self?.failPendingRequest(
                        id: requestID,
                        error: SocketSendError.wrapped(.timedOut(command: commandName))
                    )
                }

                lock.withLock { state in
                    if var pending = state.pendingRequests[requestID] {
                        pending.timeoutTask = timeoutTask
                        state.pendingRequests[requestID] = pending
                    } else {
                        timeoutTask.cancel()
                    }
                }

                enqueueWrite(requestID: requestID, wireData: wireData)
            }
        } onCancel: {
            failPendingRequest(id: requestID, error: CancellationError())
        }
    }

    private func enqueueWrite(requestID: UInt64, wireData: Data) {
        writeQueue.async { [self] in
            defer { self.writeGroup.leave() }

            let fd = self.lock.withLock { state -> Int32 in
                guard !state.shuttingDown,
                      !state.closed,
                      state.pendingRequests[requestID] != nil
                else {
                    return -1
                }
                return state.fd
            }
            guard fd >= 0 else {
                self.failPendingRequest(id: requestID, error: SocketSendError.writeFailedBeforeSend)
                return
            }

            let writeOutcome = self.writeAll(wireData, to: fd)
            if !writeOutcome.succeeded {
                self.initiateShutdown(explicit: false, reason: "Socket write error")
                if writeOutcome.bytesWritten == 0 {
                    self.failPendingRequest(id: requestID, error: SocketSendError.writeFailedBeforeSend)
                } else {
                    self.failPendingRequest(
                        id: requestID,
                        error: SocketSendError.wrapped(.disconnected(reason: "Partial write before socket failure"))
                    )
                }
            }
        }
    }

    private func writeAll(_ data: Data, to fd: Int32) -> (succeeded: Bool, bytesWritten: Int) {
        data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else { return (true, 0) }
            var offset = 0
            while offset < rawBuffer.count {
                if isShuttingDown {
                    return (false, offset)
                }
                let written = Darwin.write(fd, base.advanced(by: offset), rawBuffer.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    return (false, offset)
                }
                if written == 0 {
                    return (false, offset)
                }
                offset += written
            }
            return (true, offset)
        }
    }

    private func runReaderLoop(onPush: @Sendable @escaping (HelperPushEvent) -> Void) {
        let descriptors = lock.withLock { state -> (fd: Int32, stopReadFD: Int32) in
            guard !state.shuttingDown, !state.closed else { return (-1, -1) }
            return (state.fd, state.stopReadFD)
        }
        let fd = descriptors.fd
        let stopReadFD = descriptors.stopReadFD
        guard fd >= 0, stopReadFD >= 0 else { return }

        var lineBuffer = Data()
        var chunk = [UInt8](repeating: 0, count: 16_384)

        while !isShuttingDown {
            var pollFDs = [
                pollfd(fd: fd, events: Int16(POLLIN), revents: 0),
                pollfd(fd: stopReadFD, events: Int16(POLLIN), revents: 0)
            ]
            let ready = Darwin.poll(&pollFDs, 2, -1)
            if ready < 0 {
                if errno == EINTR { continue }
                lock.withLock { $0.shutdownReason = "Socket poll failed (errno \(errno))" }
                break
            }
            if (pollFDs[1].revents & Int16(POLLIN | POLLHUP | POLLERR)) != 0 || isShuttingDown {
                break
            }
            let revents = pollFDs[0].revents
            if (revents & Int16(POLLNVAL)) != 0 {
                lock.withLock { $0.shutdownReason = "Invalid socket descriptor" }
                break
            }
            guard (revents & Int16(POLLIN | POLLHUP | POLLERR)) != 0 else {
                continue
            }

            let bytesRead = Darwin.read(fd, &chunk, chunk.count)
            if bytesRead < 0 {
                let code = errno
                if code == EINTR { continue }
                if code == EAGAIN || code == EWOULDBLOCK { continue }
                lock.withLock { $0.shutdownReason = "Socket read failed (errno \(code))" }
                break
            }
            if bytesRead == 0 {
                lock.withLock { $0.shutdownReason = "Helper closed IPC connection (EOF)" }
                break
            }

            var slice = chunk[..<bytesRead]
            var terminate = false

            while !slice.isEmpty {
                if let newlineIndex = slice.firstIndex(of: 0x0A) {
                    let segment = slice[..<newlineIndex]
                    if lineBuffer.count + segment.count + 1 > maxFrameBytes {
                        lock.withLock { $0.shutdownReason = "Incoming IPC frame exceeded maxFrameBytes (\(maxFrameBytes))" }
                        terminate = true
                        break
                    }
                    lineBuffer.append(contentsOf: segment)
                    let frameData = lineBuffer
                    lineBuffer.removeAll(keepingCapacity: true)
                    slice = slice[slice.index(after: newlineIndex)...]

                    if let envelope = try? IPCEnvelope.decodeNDJSONLine(frameData) {
                        dispatchIncomingEnvelope(envelope, onPush: onPush)
                    }
                } else {
                    if lineBuffer.count + slice.count > maxFrameBytes {
                        lock.withLock { $0.shutdownReason = "Incoming IPC frame exceeded maxFrameBytes (\(maxFrameBytes))" }
                        terminate = true
                        break
                    }
                    lineBuffer.append(contentsOf: slice)
                    break
                }
            }

            if terminate {
                break
            }
        }
    }

    private func dispatchIncomingEnvelope(
        _ envelope: IPCEnvelope,
        onPush: @Sendable (HelperPushEvent) -> Void
    ) {
        if let pushEvent = envelope.message.pushEvent {
            onPush(pushEvent)
            return
        }

        guard envelope.id > 0 else {
            return
        }

        let pending = lock.withLock { state in
            state.pendingRequests.removeValue(forKey: envelope.id)
        }
        guard let pending else { return }
        pending.timeoutTask?.cancel()

        if case .error(let payload) = envelope.message {
            pending.continuation.resume(throwing: SocketSendError.wrapped(.serverError(payload)))
        } else {
            pending.continuation.resume(returning: envelope)
        }
    }

    private func failPendingRequest(id requestID: UInt64, error: Error) {
        let pending = lock.withLock { state in
            state.pendingRequests.removeValue(forKey: requestID)
        }
        guard let pending else { return }
        pending.timeoutTask?.cancel()
        pending.continuation.resume(throwing: error)
    }

    private func failAllPending(reason: String) {
        let drained = lock.withLock { state -> [PendingRequest] in
            let list = Array(state.pendingRequests.values)
            state.pendingRequests.removeAll()
            return list
        }
        for pending in drained {
            pending.timeoutTask?.cancel()
            pending.continuation.resume(
                throwing: SocketSendError.wrapped(.disconnected(reason: reason))
            )
        }
    }

    private func closeAllDescriptorsOnce() {
        let fds = lock.withLock { state -> (Int32, Int32, Int32) in
            guard !state.closed else { return (-1, -1, -1) }
            state.closed = true
            state.shuttingDown = true
            let fd = state.fd
            let readFD = state.stopReadFD
            let writeFD = state.stopWriteFD
            state.fd = -1
            state.stopReadFD = -1
            state.stopWriteFD = -1
            return (fd, readFD, writeFD)
        }
        if fds.0 >= 0 { _ = Darwin.close(fds.0) }
        if fds.1 >= 0 { _ = Darwin.close(fds.1) }
        if fds.2 >= 0 { _ = Darwin.close(fds.2) }
    }

    private func markLifecycleFinished() {
        let continuations = lock.withLock { state -> [CheckedContinuation<Void, Never>] in
            state.lifecycleFinished = true
            let list = state.lifecycleContinuations
            state.lifecycleContinuations.removeAll()
            return list
        }
        for continuation in continuations {
            continuation.resume()
        }
    }
}
