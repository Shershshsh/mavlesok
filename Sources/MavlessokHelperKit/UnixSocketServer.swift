import Darwin
import Foundation
import MavlessokCore
import os

// MARK: - Unix Socket Server

/// Errors thrown while configuring, binding, or starting `UnixSocketServer`.
public enum UnixSocketServerError: Error, LocalizedError, Equatable, Sendable {
    case invalidSocketPath(String)
    case socketPathTooLong(path: String, maxBytes: Int)
    case insecureSocketDirectory(path: String, detail: String)
    case socketPathOccupied(String)
    case socketSetupFailed(operation: String, errno: Int32)
    case alreadyStarted

    public var errorDescription: String? {
        switch self {
        case .invalidSocketPath(let path):
            return "Invalid Unix socket path '\(path)'."
        case .socketPathTooLong(let path, let maxBytes):
            return "Unix socket path '\(path)' exceeds sun_path capacity (\(maxBytes) UTF-8 bytes)."
        case .insecureSocketDirectory(let path, let detail):
            return "Socket parent directory '\(path)' failed safety validation: \(detail)"
        case .socketPathOccupied(let path):
            return "Socket path '\(path)' already exists and is not a Unix domain socket."
        case .socketSetupFailed(let operation, let code):
            return "Unix socket \(operation) failed (errno \(code): \(String(cString: Darwin.strerror(code))))."
        case .alreadyStarted:
            return "UnixSocketServer has already been started."
        }
    }
}

/// NDJSON Unix domain socket server authenticating clients with `LOCAL_PEERCRED` and `LOCAL_PEERPID` (`docs/05` §5).
public final class UnixSocketServer: @unchecked Sendable {
    private enum ServerPhase: Sendable {
        case idle
        case starting
        case running
        case stopping
        case stopped
    }

    private struct SocketIdentity: Equatable, Sendable {
        let device: dev_t
        let inode: ino_t
    }

    private struct ServerState: Sendable {
        var phase: ServerPhase = .idle
        var listenFD: Int32 = -1
        var wakeupReadFD: Int32 = -1
        var wakeupWriteFD: Int32 = -1
        var boundSocketIdentity: SocketIdentity?
        var acceptLoopFinished: Bool = false
        var acceptLoopContinuations: [CheckedContinuation<Void, Never>] = []
        var clients: [UUID: ClientConnection] = [:]
        var stopTask: Task<Void, Never>?
    }

    private final class ClientConnection: @unchecked Sendable {
        private struct WriteState: Sendable {
            var fd: Int32
            var closed: Bool = false
            var shuttingDown: Bool = false
        }

        private struct TaskState: Sendable {
            var pushTask: Task<Void, Never>?
            var inFlightCommands: [UUID: Task<Void, Never>] = [:]
            var lifecycleFinished: Bool = false
            var lifecycleContinuations: [CheckedContinuation<Void, Never>] = []
        }

        let id: UUID
        let peerPID: pid_t
        let peerExecutablePath: String

        private let stopReadFD: Int32
        private let stopWriteFD: Int32
        private let writeLock: OSAllocatedUnfairLock<WriteState>
        private let taskLock = OSAllocatedUnfairLock<TaskState>(initialState: TaskState())
        private let pipeCloseLock = OSAllocatedUnfairLock<Bool>(initialState: false)
        private let readerQueue: DispatchQueue

        init(id: UUID, fd: Int32, stopReadFD: Int32, stopWriteFD: Int32, peerPID: pid_t, peerExecutablePath: String) {
            self.id = id
            self.peerPID = peerPID
            self.peerExecutablePath = peerExecutablePath
            self.stopReadFD = stopReadFD
            self.stopWriteFD = stopWriteFD
            self.writeLock = OSAllocatedUnfairLock(initialState: WriteState(fd: fd))
            self.readerQueue = DispatchQueue(
                label: "com.mavlessok.helper.ipc.client.\(id.uuidString)",
                qos: .userInitiated
            )
        }

        deinit {
            closeDescriptorOnce()
            closeStopPipeOnce()
        }

        var isShuttingDown: Bool {
            writeLock.withLock { $0.shuttingDown || $0.closed }
        }

        func setPushTask(_ task: Task<Void, Never>) {
            let shouldCancel = taskLock.withLock { state -> Bool in
                if writeLock.withLock({ $0.shuttingDown || $0.closed }) {
                    return true
                }
                state.pushTask = task
                return false
            }
            if shouldCancel {
                task.cancel()
            }
        }

        func trackCommandTask(_ taskID: UUID, _ task: Task<Void, Never>) {
            let shouldCancel = taskLock.withLock { state -> Bool in
                if writeLock.withLock({ $0.shuttingDown || $0.closed }) {
                    return true
                }
                state.inFlightCommands[taskID] = task
                return false
            }
            if shouldCancel {
                task.cancel()
            }
        }

        func untrackCommandTask(_ taskID: UUID) {
            _ = taskLock.withLock { state in
                state.inFlightCommands.removeValue(forKey: taskID)
            }
        }

        @discardableResult
        func sendEnvelope(_ envelope: IPCEnvelope) -> Bool {
            let data: Data
            do {
                data = try envelope.encodeNDJSONLine()
            } catch {
                return false
            }
            return sendRawData(data)
        }

        func initiateShutdown() {
            let fdToShutdown = writeLock.withLock { state -> Int32 in
                guard !state.shuttingDown, !state.closed else { return -1 }
                state.shuttingDown = true
                return state.fd
            }
            if fdToShutdown >= 0 {
                _ = Darwin.shutdown(fdToShutdown, SHUT_RDWR)
            }

            if !pipeCloseLock.withLock({ $0 }) {
                var byte: UInt8 = 1
                _ = Darwin.write(stopWriteFD, &byte, 1)
            }

            let tasksToCancel = taskLock.withLock { state -> (Task<Void, Never>?, [Task<Void, Never>]) in
                let push = state.pushTask
                let commands = Array(state.inFlightCommands.values)
                return (push, commands)
            }
            tasksToCancel.0?.cancel()
            for task in tasksToCancel.1 {
                task.cancel()
            }
        }

        func runReaderLoop(
            maxFrameBytes: Int,
            onEnvelope: @Sendable @escaping (IPCEnvelope) -> Void,
            onMalformedFrame: @Sendable @escaping (Error) -> Void,
            onOversizedFrame: @Sendable @escaping () -> Void
        ) async {
            let fd = writeLock.withLock { $0.fd }
            guard fd >= 0 else { return }

            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                readerQueue.async { [weak self] in
                    defer { continuation.resume() }
                    guard let self else { return }

                    var lineBuffer = Data()
                    var chunk = [UInt8](repeating: 0, count: 16_384)

                    while !self.isShuttingDown {
                        var pollFDs = [
                            pollfd(fd: fd, events: Int16(POLLIN), revents: 0),
                            pollfd(fd: self.stopReadFD, events: Int16(POLLIN), revents: 0)
                        ]
                        let ready = Darwin.poll(&pollFDs, 2, -1)
                        if ready < 0 {
                            if errno == EINTR { continue }
                            break
                        }
                        if (pollFDs[1].revents & Int16(POLLIN | POLLHUP | POLLERR)) != 0 || self.isShuttingDown {
                            break
                        }
                        let revents = pollFDs[0].revents
                        if (revents & Int16(POLLNVAL)) != 0 {
                            break
                        }
                        guard (revents & Int16(POLLIN | POLLHUP | POLLERR)) != 0 else {
                            continue
                        }

                        let bytesRead = Darwin.read(fd, &chunk, chunk.count)
                        if bytesRead < 0 {
                            if errno == EINTR { continue }
                            if errno == EAGAIN || errno == EWOULDBLOCK { continue }
                            break
                        }
                        if bytesRead == 0 {
                            break
                        }

                        var slice = chunk[..<bytesRead]
                        var shouldTerminateConnection = false

                        while !slice.isEmpty {
                            if let newlineIndex = slice.firstIndex(of: 0x0A) {
                                let segment = slice[..<newlineIndex]
                                if lineBuffer.count + segment.count + 1 > maxFrameBytes {
                                    onOversizedFrame()
                                    shouldTerminateConnection = true
                                    break
                                }

                                lineBuffer.append(contentsOf: segment)
                                let frameData = lineBuffer
                                lineBuffer.removeAll(keepingCapacity: true)
                                slice = slice[slice.index(after: newlineIndex)...]

                                do {
                                    let envelope = try IPCEnvelope.decodeNDJSONLine(frameData)
                                    onEnvelope(envelope)
                                } catch {
                                    onMalformedFrame(error)
                                }
                            } else {
                                if lineBuffer.count + slice.count > maxFrameBytes {
                                    onOversizedFrame()
                                    shouldTerminateConnection = true
                                    break
                                }
                                lineBuffer.append(contentsOf: slice)
                                break
                            }
                        }

                        if shouldTerminateConnection {
                            break
                        }
                    }
                }
            }
        }

        func finishAndAwaitPushAndCommands() async {
            initiateShutdown()

            let pushTask = taskLock.withLock { state -> Task<Void, Never>? in
                state.pushTask
            }
            if let pushTask {
                _ = await pushTask.value
            }

            closeDescriptorOnce()
            closeStopPipeOnce()
            markLifecycleFinished()
        }

        func waitUntilClosed() async {
            await withCheckedContinuation { continuation in
                let alreadyFinished = taskLock.withLock { state -> Bool in
                    if state.lifecycleFinished {
                        return true
                    }
                    state.lifecycleContinuations.append(continuation)
                    return false
                }
                if alreadyFinished {
                    continuation.resume()
                }
            }
        }

        private func sendRawData(_ data: Data) -> Bool {
            let outcome = writeLock.withLock { state -> (succeeded: Bool, shouldShutdown: Bool) in
                guard !state.closed, !state.shuttingDown, state.fd >= 0 else {
                    return (false, false)
                }
                let result = data.withUnsafeBytes { rawBuffer -> Bool in
                    guard let base = rawBuffer.baseAddress else { return true }
                    var offset = 0
                    while offset < rawBuffer.count {
                        let written = Darwin.write(state.fd, base.advanced(by: offset), rawBuffer.count - offset)
                        if written < 0 {
                            if errno == EINTR { continue }
                            return false
                        }
                        if written == 0 {
                            return false
                        }
                        offset += written
                    }
                    return true
                }
                return (result, !result)
            }
            if outcome.shouldShutdown {
                initiateShutdown()
            }
            return outcome.succeeded
        }

        private func closeDescriptorOnce() {
            let fdToClose = writeLock.withLock { state -> Int32 in
                guard !state.closed else { return -1 }
                state.closed = true
                state.shuttingDown = true
                let fd = state.fd
                state.fd = -1
                return fd
            }
            if fdToClose >= 0 {
                _ = Darwin.close(fdToClose)
            }
        }

        private func closeStopPipeOnce() {
            let shouldClose = pipeCloseLock.withLock { alreadyClosed -> Bool in
                guard !alreadyClosed else { return false }
                alreadyClosed = true
                return true
            }
            if shouldClose {
                if stopReadFD >= 0 { _ = Darwin.close(stopReadFD) }
                if stopWriteFD >= 0 { _ = Darwin.close(stopWriteFD) }
            }
        }

        private func markLifecycleFinished() {
            let continuations = taskLock.withLock { state -> [CheckedContinuation<Void, Never>] in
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

    public static let defaultMaxFrameBytes: Int = 1024 * 1024

    public let socketPath: String
    public let allowedUID: uid_t
    public let helperVersion: String
    public let allowedClientExecutablePrefixes: [String]
    public let maxFrameBytes: Int

    private let sessionActor: SessionActor
    private let logger: RollingLogger
    private let coresVersionProvider: @Sendable () async -> CoreVersions
    private let acceptQueue = DispatchQueue(label: "com.mavlessok.helper.ipc.accept", qos: .userInitiated)
    private let stateLock = OSAllocatedUnfairLock<ServerState>(initialState: ServerState())

    public init(
        socketPath: String = IPCProtocolConstants.socketPath,
        allowedUID: uid_t,
        sessionActor: SessionActor,
        logger: RollingLogger,
        helperVersion: String = HelperConfiguration.defaultHelperVersion,
        allowedClientExecutablePrefixes: [String] = [],
        maxFrameBytes: Int = UnixSocketServer.defaultMaxFrameBytes,
        coresVersionProvider: @escaping @Sendable () async -> CoreVersions = { CoreVersions() }
    ) {
        self.socketPath = socketPath
        self.allowedUID = allowedUID
        self.sessionActor = sessionActor
        self.logger = logger
        self.helperVersion = helperVersion
        self.allowedClientExecutablePrefixes = allowedClientExecutablePrefixes
        self.maxFrameBytes = max(1024, maxFrameBytes)
        self.coresVersionProvider = coresVersionProvider
    }

    deinit {
        let cleanup = stateLock.withLock { state -> (
            listenFD: Int32,
            wakeupReadFD: Int32,
            wakeupWriteFD: Int32,
            identity: SocketIdentity?,
            clients: [ClientConnection]
        ) in
            let listenFD = state.listenFD
            let wakeupReadFD = state.wakeupReadFD
            let wakeupWriteFD = state.wakeupWriteFD
            let identity = state.boundSocketIdentity
            let clients = Array(state.clients.values)
            state.listenFD = -1
            state.wakeupReadFD = -1
            state.wakeupWriteFD = -1
            state.boundSocketIdentity = nil
            state.clients.removeAll()
            return (listenFD, wakeupReadFD, wakeupWriteFD, identity, clients)
        }

        for client in cleanup.clients {
            client.initiateShutdown()
        }
        if cleanup.wakeupWriteFD >= 0 { _ = Darwin.close(cleanup.wakeupWriteFD) }
        if cleanup.wakeupReadFD >= 0 { _ = Darwin.close(cleanup.wakeupReadFD) }
        if cleanup.listenFD >= 0 { _ = Darwin.close(cleanup.listenFD) }
        if let identity = cleanup.identity {
            Self.unlinkSocketIfOwned(at: socketPath, expectedIdentity: identity)
        }
    }

    /// Binds the Unix domain socket with `0666` permissions and begins accepting authenticated peers.
    public func start() async throws {
        try validateSocketPathSyntax()
        try prepareSocketParentDirectory()

        let canStart = stateLock.withLock { state -> Bool in
            guard state.phase == .idle else { return false }
            state.phase = .starting
            return true
        }
        guard canStart else {
            throw UnixSocketServerError.alreadyStarted
        }

        var listenFD: Int32 = -1
        var wakeupReadFD: Int32 = -1
        var wakeupWriteFD: Int32 = -1
        var boundIdentity: SocketIdentity?
        var started = false

        defer {
            if !started {
                if wakeupWriteFD >= 0 { _ = Darwin.close(wakeupWriteFD) }
                if wakeupReadFD >= 0 { _ = Darwin.close(wakeupReadFD) }
                if listenFD >= 0 { _ = Darwin.close(listenFD) }
                if let boundIdentity {
                    Self.unlinkSocketIfOwned(at: socketPath, expectedIdentity: boundIdentity)
                }
                stateLock.withLock { state in
                    state.phase = .idle
                    state.listenFD = -1
                    state.wakeupReadFD = -1
                    state.wakeupWriteFD = -1
                    state.boundSocketIdentity = nil
                }
            }
        }

        try removeStaleSocketIfPresent()

        var wakeupFDs: [Int32] = [-1, -1]
        guard Darwin.pipe(&wakeupFDs) == 0 else {
            throw UnixSocketServerError.socketSetupFailed(operation: "pipe", errno: errno)
        }
        wakeupReadFD = wakeupFDs[0]
        wakeupWriteFD = wakeupFDs[1]
        try Self.setCloseOnExec(wakeupReadFD)
        try Self.setCloseOnExec(wakeupWriteFD)

        listenFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard listenFD >= 0 else {
            throw UnixSocketServerError.socketSetupFailed(operation: "socket", errno: errno)
        }
        try Self.setCloseOnExec(listenFD)
        Self.configureNoSigPipe(listenFD)
        try Self.setNonBlocking(listenFD, enabled: true)

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8CString)
        let maxSunPathSize = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count <= maxSunPathSize else {
            throw UnixSocketServerError.socketPathTooLong(path: socketPath, maxBytes: maxSunPathSize - 1)
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { rawPtr in
            rawPtr.copyBytes(from: pathBytes.map { UInt8(bitPattern: $0) })
        }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)

        let bindResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(listenFD, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindResult == 0 else {
            throw UnixSocketServerError.socketSetupFailed(operation: "bind", errno: errno)
        }

        var st = stat()
        if Darwin.lstat(socketPath, &st) == 0 {
            boundIdentity = SocketIdentity(device: st.st_dev, inode: st.st_ino)
        }

        // Apply exact 0666 socket permissions before listen() so no concurrent umask mutation is needed.
        guard Darwin.chmod(socketPath, 0o666) == 0 else {
            throw UnixSocketServerError.socketSetupFailed(operation: "chmod", errno: errno)
        }

        guard Darwin.listen(listenFD, 16) == 0 else {
            throw UnixSocketServerError.socketSetupFailed(operation: "listen", errno: errno)
        }

        let finalListenFD = listenFD
        let finalWakeupReadFD = wakeupReadFD
        let finalWakeupWriteFD = wakeupWriteFD
        let finalBoundIdentity = boundIdentity

        stateLock.withLock { state in
            state.phase = .running
            state.listenFD = finalListenFD
            state.wakeupReadFD = finalWakeupReadFD
            state.wakeupWriteFD = finalWakeupWriteFD
            state.boundSocketIdentity = finalBoundIdentity
            state.acceptLoopFinished = false
        }
        started = true

        acceptQueue.async { [weak self] in
            self?.runAcceptLoop(listenFD: finalListenFD, wakeupReadFD: finalWakeupReadFD)
        }

        await logger.log(
            level: .info,
            message: "IPC Unix socket server listening at \(socketPath) (allowedUID=\(allowedUID))"
        )
    }

    /// Stops accepting connections, disconnects all active clients, and unlinks the owned socket file.
    public func stop() async {
        let existingOrNewStopTask: Task<Void, Never>? = stateLock.withLock { state -> Task<Void, Never>? in
            switch state.phase {
            case .idle:
                state.phase = .stopped
                return nil
            case .stopped:
                return state.stopTask
            case .stopping:
                return state.stopTask
            case .starting, .running:
                state.phase = .stopping
                let task = Task<Void, Never> { [self] in
                    await self.performStop()
                }
                state.stopTask = task
                return task
            }
        }

        if let existingOrNewStopTask {
            await existingOrNewStopTask.value
        }
    }

    // MARK: - Stop & Cleanup

    private func performStop() async {
        let snapshot = stateLock.withLock { state -> (
            wakeupWriteFD: Int32,
            clients: [ClientConnection],
            identity: SocketIdentity?
        ) in
            let clients = Array(state.clients.values)
            return (state.wakeupWriteFD, clients, state.boundSocketIdentity)
        }

        if snapshot.wakeupWriteFD >= 0 {
            var byte: UInt8 = 1
            _ = Darwin.write(snapshot.wakeupWriteFD, &byte, 1)
        }

        for client in snapshot.clients {
            client.initiateShutdown()
        }

        await waitForAcceptLoopExit()

        for client in snapshot.clients {
            await client.waitUntilClosed()
        }

        let remainingClients = stateLock.withLock { state -> [ClientConnection] in
            let list = Array(state.clients.values)
            state.clients.removeAll()
            return list
        }
        for client in remainingClients {
            client.initiateShutdown()
            await client.waitUntilClosed()
        }

        let fdsToClose = stateLock.withLock { state -> (listenFD: Int32, wakeupReadFD: Int32, wakeupWriteFD: Int32) in
            let tuple = (state.listenFD, state.wakeupReadFD, state.wakeupWriteFD)
            state.listenFD = -1
            state.wakeupReadFD = -1
            state.wakeupWriteFD = -1
            state.boundSocketIdentity = nil
            state.phase = .stopped
            return tuple
        }

        if fdsToClose.listenFD >= 0 { _ = Darwin.close(fdsToClose.listenFD) }
        if fdsToClose.wakeupReadFD >= 0 { _ = Darwin.close(fdsToClose.wakeupReadFD) }
        if fdsToClose.wakeupWriteFD >= 0 { _ = Darwin.close(fdsToClose.wakeupWriteFD) }

        if let identity = snapshot.identity {
            Self.unlinkSocketIfOwned(at: socketPath, expectedIdentity: identity)
        }

        await logger.log(level: .info, message: "IPC Unix socket server stopped (\(socketPath))")
    }

    private func waitForAcceptLoopExit() async {
        await withCheckedContinuation { continuation in
            let alreadyFinished = stateLock.withLock { state -> Bool in
                if state.acceptLoopFinished || state.listenFD < 0 {
                    return true
                }
                state.acceptLoopContinuations.append(continuation)
                return false
            }
            if alreadyFinished {
                continuation.resume()
            }
        }
    }

    // MARK: - Accept & Client Handling

    private func isStoppingOrStopped() -> Bool {
        stateLock.withLock { $0.phase == .stopping || $0.phase == .stopped }
    }

    private func runAcceptLoop(listenFD: Int32, wakeupReadFD: Int32) {
        defer {
            let continuations = stateLock.withLock { state -> [CheckedContinuation<Void, Never>] in
                if state.listenFD == listenFD {
                    _ = Darwin.close(listenFD)
                    state.listenFD = -1
                }
                state.acceptLoopFinished = true
                let list = state.acceptLoopContinuations
                state.acceptLoopContinuations.removeAll()
                return list
            }
            for continuation in continuations {
                continuation.resume()
            }
        }

        while !isStoppingOrStopped() {
            var pollFDs = [
                pollfd(fd: listenFD, events: Int16(POLLIN), revents: 0),
                pollfd(fd: wakeupReadFD, events: Int16(POLLIN), revents: 0)
            ]
            let ready = Darwin.poll(&pollFDs, 2, -1)
            if ready < 0 {
                if errno == EINTR { continue }
                let code = errno
                let loggerRef = logger
                Task {
                    await loggerRef.log(level: .error, message: "IPC poll() failed (errno \(code))")
                }
                break
            }

            if (pollFDs[1].revents & Int16(POLLIN | POLLHUP | POLLERR)) != 0 || isStoppingOrStopped() {
                break
            }

            if (pollFDs[0].revents & Int16(POLLIN)) != 0 {
                acceptPendingConnections(listenFD: listenFD)
            } else if (pollFDs[0].revents & Int16(POLLERR | POLLHUP | POLLNVAL)) != 0 {
                break
            }
        }
    }

    private func acceptPendingConnections(listenFD: Int32) {
        while !isStoppingOrStopped() {
            let clientFD = Darwin.accept(listenFD, nil, nil)
            if clientFD < 0 {
                let code = errno
                if code == EINTR { continue }
                if code == EAGAIN || code == EWOULDBLOCK { break }
                break
            }

            try? Self.setCloseOnExec(clientFD)
            Self.configureNoSigPipe(clientFD)
            try? Self.setNonBlocking(clientFD, enabled: false)
            Self.configureSendTimeout(clientFD, seconds: 5)

            switch verifyPeerCredentials(clientFD: clientFD) {
            case .failure(let reason):
                _ = Darwin.close(clientFD)
                let loggerRef = logger
                Task {
                    await loggerRef.log(level: .warn, message: "Rejected IPC client connection: \(reason)")
                }
            case .success(let peer):
                startAuthenticatedClient(fd: clientFD, peerPID: peer.pid, executablePath: peer.executablePath)
            }
        }
    }

    private struct VerifiedPeer {
        let uid: uid_t
        let pid: pid_t
        let executablePath: String
    }

    private enum PeerVerificationResult {
        case success(VerifiedPeer)
        case failure(String)
    }

    private func verifyPeerCredentials(clientFD: Int32) -> PeerVerificationResult {
        var cred = xucred()
        var credLen = socklen_t(MemoryLayout<xucred>.size)
        let credStatus = Darwin.getsockopt(clientFD, SOL_LOCAL, LOCAL_PEERCRED, &cred, &credLen)
        guard credStatus == 0, credLen == socklen_t(MemoryLayout<xucred>.size) else {
            return .failure("getsockopt(LOCAL_PEERCRED) failed (errno \(errno))")
        }
        guard cred.cr_version == XUCRED_VERSION else {
            return .failure("unexpected xucred version \(cred.cr_version)")
        }
        guard cred.cr_uid == allowedUID else {
            return .failure("UID \(cred.cr_uid) is not authorized (expected \(allowedUID))")
        }

        var peerPID: pid_t = 0
        var pidLen = socklen_t(MemoryLayout<pid_t>.size)
        let pidStatus = Darwin.getsockopt(clientFD, SOL_LOCAL, LOCAL_PEERPID, &peerPID, &pidLen)
        guard pidStatus == 0, pidLen == socklen_t(MemoryLayout<pid_t>.size), peerPID > 0 else {
            return .failure("getsockopt(LOCAL_PEERPID) failed or returned invalid PID \(peerPID)")
        }

        var pathBuffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let pathLen = Darwin.proc_pidpath(peerPID, &pathBuffer, UInt32(pathBuffer.count))
        guard pathLen > 0 else {
            return .failure("proc_pidpath(\(peerPID)) failed (errno \(errno))")
        }

        let executablePath = String(
            decoding: pathBuffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) },
            as: UTF8.self
        )
        guard !executablePath.isEmpty, Darwin.access(executablePath, F_OK) == 0 else {
            return .failure("peer executable path '\(executablePath)' does not exist for PID \(peerPID)")
        }

        if !allowedClientExecutablePrefixes.isEmpty {
            let matchesPrefix = allowedClientExecutablePrefixes.contains { prefix in
                executablePath.hasPrefix(prefix)
            }
            guard matchesPrefix else {
                return .failure("peer executable '\(executablePath)' (PID \(peerPID)) outside allowed prefixes")
            }
        }

        return .success(VerifiedPeer(uid: cred.cr_uid, pid: peerPID, executablePath: executablePath))
    }

    private func startAuthenticatedClient(fd: Int32, peerPID: pid_t, executablePath: String) {
        var stopFDs: [Int32] = [-1, -1]
        guard Darwin.pipe(&stopFDs) == 0 else {
            _ = Darwin.close(fd)
            return
        }
        try? Self.setCloseOnExec(stopFDs[0])
        try? Self.setCloseOnExec(stopFDs[1])

        let clientID = UUID()
        let client = ClientConnection(
            id: clientID,
            fd: fd,
            stopReadFD: stopFDs[0],
            stopWriteFD: stopFDs[1],
            peerPID: peerPID,
            peerExecutablePath: executablePath
        )

        let inserted = stateLock.withLock { state -> Bool in
            guard state.phase == .running else { return false }
            state.clients[clientID] = client
            return true
        }
        guard inserted else {
            client.initiateShutdown()
            _ = Darwin.close(fd)
            _ = Darwin.close(stopFDs[0])
            _ = Darwin.close(stopFDs[1])
            return
        }

        Task { [weak self, logger, sessionActor, maxFrameBytes] in
            guard let self else {
                await client.finishAndAwaitPushAndCommands()
                return
            }

            await logger.log(
                level: .debug,
                message: "Accepted IPC peer pid=\(peerPID) path=\(executablePath)"
            )

            // Subscribe BEFORE reading commands so no status transition triggered by this client can be missed.
            let pushStream = await sessionActor.subscribePushEvents(replayCurrentStatus: true)
            let pushTask = Task {
                for await event in pushStream {
                    if Task.isCancelled || client.isShuttingDown {
                        break
                    }
                    let sent = client.sendEnvelope(IPCEnvelope(id: 0, pushEvent: event))
                    if !sent {
                        break
                    }
                }
            }
            client.setPushTask(pushTask)

            await client.runReaderLoop(
                maxFrameBytes: maxFrameBytes,
                onEnvelope: { [weak self] envelope in
                    guard let self else { return }
                    let cmdID = UUID()
                    let task = Task { [weak self] in
                        defer { client.untrackCommandTask(cmdID) }
                        guard let self, !Task.isCancelled, !client.isShuttingDown else { return }
                        let reply = await self.handleCommandEnvelope(envelope)
                        guard !Task.isCancelled, !client.isShuttingDown else { return }
                        _ = client.sendEnvelope(reply)
                    }
                    client.trackCommandTask(cmdID, task)
                },
                onMalformedFrame: { error in
                    _ = client.sendEnvelope(
                        IPCEnvelope(
                            id: 0,
                            message: .error(
                                IPCErrorPayload(code: "invalid_frame", message: error.localizedDescription)
                            )
                        )
                    )
                },
                onOversizedFrame: { [logger] in
                    _ = client.sendEnvelope(
                        IPCEnvelope(
                            id: 0,
                            message: .error(
                                IPCErrorPayload(
                                    code: "frame_too_large",
                                    message: "IPC frame exceeds maximum size of \(maxFrameBytes) bytes."
                                )
                            )
                        )
                    )
                    Task {
                        await logger.log(
                            level: .warn,
                            message: "Closed IPC client pid=\(peerPID) due to oversized NDJSON frame (> \(maxFrameBytes) bytes)"
                        )
                    }
                }
            )

            await client.finishAndAwaitPushAndCommands()
            self.removeClient(id: clientID)
        }
    }

    private func removeClient(id: UUID) {
        _ = stateLock.withLock { state in
            state.clients.removeValue(forKey: id)
        }
    }

    // MARK: - IPC Command Dispatch

    private func handleCommandEnvelope(_ envelope: IPCEnvelope) async -> IPCEnvelope {
        let requestID = envelope.id

        switch envelope.message {
        case .hello(let payload):
            if payload.protocolVersion != IPCProtocolConstants.protocolVersion {
                await logger.log(
                    level: .warn,
                    message: "IPC hello protocol_version mismatch: client=\(payload.protocolVersion) helper=\(IPCProtocolConstants.protocolVersion) app_version=\(payload.appVersion)"
                )
            }
            async let versionsTask = coresVersionProvider()
            async let statusTask = sessionActor.currentStatus()
            let (coreVersions, status) = await (versionsTask, statusTask)
            return IPCEnvelope(
                id: requestID,
                message: .helloReply(
                    HelloReply(
                        helperVersion: helperVersion,
                        protocolVersion: IPCProtocolConstants.protocolVersion,
                        coreVersions: coreVersions,
                        status: status
                    )
                )
            )

        case .status:
            let current = await sessionActor.currentStatus()
            return IPCEnvelope(id: requestID, message: .statusReply(current))

        case .connect(let payload):
            let validatedDir: URL
            do {
                validatedDir = try PathSecurity.validateDataDirectory(payload.dataDir, expectedOwnerUID: allowedUID)
                try PathSecurity.validateDataFilesIfPresent(
                    in: validatedDir,
                    rules: payload.rules,
                    expectedOwnerUID: allowedUID
                )
            } catch {
                await logger.log(
                    level: .warn,
                    message: "Rejected connect data_dir '\(payload.dataDir)': \(error.localizedDescription)"
                )
                return IPCEnvelope(
                    id: requestID,
                    message: .error(IPCErrorPayload(code: "invalid_path", message: error.localizedDescription))
                )
            }

            let result = await sessionActor.connect(
                url: payload.url,
                rules: payload.rules,
                dataDir: validatedDir,
                replace: payload.replace
            )
            return IPCEnvelope(id: requestID, message: .commandResult(result))

        case .refresh(let payload):
            let validatedDir: URL
            do {
                validatedDir = try PathSecurity.validateDataDirectory(payload.dataDir, expectedOwnerUID: allowedUID)
                try PathSecurity.validateDataFilesIfPresent(
                    in: validatedDir,
                    rules: payload.rules,
                    expectedOwnerUID: allowedUID
                )
            } catch {
                await logger.log(
                    level: .warn,
                    message: "Rejected refresh data_dir '\(payload.dataDir)': \(error.localizedDescription)"
                )
                return IPCEnvelope(
                    id: requestID,
                    message: .error(IPCErrorPayload(code: "invalid_path", message: error.localizedDescription))
                )
            }

            let result = await sessionActor.refresh(rules: payload.rules, dataDir: validatedDir)
            return IPCEnvelope(id: requestID, message: .commandResult(result))

        case .disconnect:
            let result = await sessionActor.disconnect()
            return IPCEnvelope(id: requestID, message: .commandResult(result))

        case .resetNetwork:
            let result = await sessionActor.resetNetwork()
            return IPCEnvelope(id: requestID, message: .commandResult(result))

        case .connections:
            let snapshots = await sessionActor.connections()
            return IPCEnvelope(id: requestID, message: .connectionsReply(snapshots))

        case .diagnostics(let payload):
            let export = await sessionActor.diagnostics(appVersion: payload?.appVersion ?? "")
            return IPCEnvelope(id: requestID, message: .diagnosticsReply(export))

        case .notifyNetworkChange(let payload):
            await sessionActor.notifyNetworkChange(reason: payload.reason)
            let status = await sessionActor.currentStatus()
            return IPCEnvelope(
                id: requestID,
                message: .commandResult(IPCCommandResult(ok: true, status: status, message: nil))
            )

        case .setDebugLogging(let payload):
            do {
                try RollingLogger.setDebugMarker(enabled: payload.enabled, in: logger.logsDirectory)
                await logger.log(
                    level: .info,
                    message: "Debug logging marker \(payload.enabled ? "enabled" : "disabled") for next helper start"
                )
                let status = await sessionActor.currentStatus()
                return IPCEnvelope(
                    id: requestID,
                    message: .commandResult(
                        IPCCommandResult(
                            ok: true,
                            status: status,
                            message: "Debug logging \(payload.enabled ? "enabled" : "disabled") for next launch."
                        )
                    )
                )
            } catch {
                return IPCEnvelope(
                    id: requestID,
                    message: .error(IPCErrorPayload(code: "logging_error", message: error.localizedDescription))
                )
            }

        case .helloReply, .statusReply, .commandResult, .connectionsReply, .diagnosticsReply, .error, .sessionStatus, .sessionMessage:
            return IPCEnvelope(
                id: requestID,
                message: .error(
                    IPCErrorPayload(
                        code: "unsupported_command",
                        message: "Unexpected message type '\(envelope.message.wireType)' from client."
                    )
                )
            )
        }
    }

    // MARK: - Socket Filesystem & Descriptor Utilities

    private func validateSocketPathSyntax() throws {
        guard !socketPath.isEmpty, socketPath.hasPrefix("/"), !socketPath.utf8.contains(0) else {
            throw UnixSocketServerError.invalidSocketPath(socketPath)
        }
        let maxSunPath = MemoryLayout.size(ofValue: sockaddr_un().sun_path)
        guard socketPath.utf8.count < maxSunPath else {
            throw UnixSocketServerError.socketPathTooLong(path: socketPath, maxBytes: maxSunPath - 1)
        }
    }

    private func prepareSocketParentDirectory() throws {
        let parentURL = URL(fileURLWithPath: socketPath, isDirectory: false).deletingLastPathComponent()
        let parentPath = parentURL.path
        let fileManager = FileManager.default

        var st = stat()
        if Darwin.lstat(parentPath, &st) == 0 {
            if (st.st_mode & S_IFMT) == S_IFLNK {
                // System directories like /tmp -> private/tmp are root-owned symlinks; resolve and inspect target via lstat.
                guard let realCString = Darwin.realpath(parentPath, nil) else {
                    throw UnixSocketServerError.insecureSocketDirectory(
                        path: parentPath,
                        detail: "Could not resolve symlink target (errno \(errno))."
                    )
                }
                defer { Darwin.free(realCString) }
                let resolvedParentPath = String(cString: realCString)
                guard Darwin.lstat(resolvedParentPath, &st) == 0 else {
                    throw UnixSocketServerError.insecureSocketDirectory(
                        path: parentPath,
                        detail: "Could not stat resolved target '\(resolvedParentPath)' (errno \(errno))."
                    )
                }
            }
            guard (st.st_mode & S_IFMT) == S_IFDIR else {
                throw UnixSocketServerError.insecureSocketDirectory(path: parentPath, detail: "Not a directory.")
            }

            let isWorldWritableWithoutSticky = (st.st_mode & (S_IWOTH | S_ISVTX)) == S_IWOTH
            if isWorldWritableWithoutSticky {
                throw UnixSocketServerError.insecureSocketDirectory(
                    path: parentPath,
                    detail: "Directory is world-writable without sticky bit."
                )
            }

            if Darwin.geteuid() == 0 && (parentPath == IPCProtocolConstants.socketDirectoryPath || parentPath == "/private\(IPCProtocolConstants.socketDirectoryPath)") {
                if st.st_uid != 0 || st.st_gid != 0 {
                    _ = Darwin.chown(parentPath, 0, 0)
                }
                if (st.st_mode & 0o7777) != 0o755 {
                    guard Darwin.chmod(parentPath, 0o755) == 0 else {
                        throw UnixSocketServerError.socketSetupFailed(operation: "chmod socket dir", errno: errno)
                    }
                }
            }
            return
        }

        try fileManager.createDirectory(
            at: parentURL,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o755]
        )
        guard Darwin.chmod(parentPath, 0o755) == 0 else {
            throw UnixSocketServerError.socketSetupFailed(operation: "chmod socket dir", errno: errno)
        }
        if Darwin.geteuid() == 0 {
            _ = Darwin.chown(parentPath, 0, 0)
        }
    }

    private func removeStaleSocketIfPresent() throws {
        var st = stat()
        if Darwin.lstat(socketPath, &st) == 0 {
            guard (st.st_mode & S_IFMT) == S_IFSOCK else {
                throw UnixSocketServerError.socketPathOccupied(socketPath)
            }
            guard Darwin.unlink(socketPath) == 0 else {
                throw UnixSocketServerError.socketSetupFailed(operation: "unlink stale socket", errno: errno)
            }
        } else if errno != ENOENT {
            throw UnixSocketServerError.socketSetupFailed(operation: "lstat", errno: errno)
        }
    }

    private static func unlinkSocketIfOwned(at path: String, expectedIdentity: SocketIdentity) {
        var st = stat()
        guard Darwin.lstat(path, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFSOCK,
              st.st_dev == expectedIdentity.device,
              st.st_ino == expectedIdentity.inode
        else {
            return
        }
        _ = Darwin.unlink(path)
    }

    private static func setCloseOnExec(_ fd: Int32) throws {
        let flags = Darwin.fcntl(fd, F_GETFD, 0)
        guard flags >= 0 else {
            throw UnixSocketServerError.socketSetupFailed(operation: "fcntl(F_GETFD)", errno: errno)
        }
        if (flags & FD_CLOEXEC) == 0 {
            guard Darwin.fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0 else {
                throw UnixSocketServerError.socketSetupFailed(operation: "fcntl(F_SETFD)", errno: errno)
            }
        }
    }

    private static func setNonBlocking(_ fd: Int32, enabled: Bool) throws {
        let flags = Darwin.fcntl(fd, F_GETFL, 0)
        guard flags >= 0 else {
            throw UnixSocketServerError.socketSetupFailed(operation: "fcntl(F_GETFL)", errno: errno)
        }
        let targetFlags = enabled ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK)
        if targetFlags != flags {
            guard Darwin.fcntl(fd, F_SETFL, targetFlags) == 0 else {
                throw UnixSocketServerError.socketSetupFailed(operation: "fcntl(F_SETFL)", errno: errno)
            }
        }
    }

    private static func configureNoSigPipe(_ fd: Int32) {
        var one: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    }

    private static func configureSendTimeout(_ fd: Int32, seconds: Int) {
        var timeout = timeval(tv_sec: seconds, tv_usec: 0)
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
    }
}

// MARK: - CLI Configuration & Core Version Probing

/// Errors emitted while parsing `MavlessokHelper` command-line arguments.
public enum HelperCLIError: Error, LocalizedError, Equatable, Sendable {
    case unknownFlag(String)
    case missingValue(String)
    case invalidValue(flag: String, value: String, reason: String)

    public var errorDescription: String? {
        switch self {
        case .unknownFlag(let flag):
            return "Unknown CLI flag: \(flag)"
        case .missingValue(let flag):
            return "Missing value for CLI flag: \(flag)"
        case .invalidValue(let flag, let value, let reason):
            return "Invalid value '\(value)' for \(flag): \(reason)"
        }
    }
}

/// Parsed configuration for the `MavlessokHelper` daemon binary (`docs/05` §5–6, `docs/06` §3).
public struct HelperConfiguration: Equatable, Sendable {
    public static let defaultHelperVersion = "1.0.0"
    public static let defaultStateDirectoryPath = "/Library/Application Support/com.mavlessok.helper"
    public static let defaultLogsDirectoryPath = "/Library/Logs/mavlessok-helper"
    public static let defaultCoresDirectoryPath = "/Library/Application Support/com.mavlessok.helper/bin"

    public let socketPath: String
    public let allowedUID: uid_t
    public let coresDirectory: URL
    public let stateDirectory: URL
    public let logsDirectory: URL
    public let autoStopSeconds: TimeInterval?
    public let helperVersion: String
    public let allowedClientExecutablePrefixes: [String]
    public let printVersionAndExit: Bool
    public let printHelpAndExit: Bool

    public var singBoxBinaryPath: String {
        coresDirectory.appendingPathComponent("sing-box", isDirectory: false).path
    }

    public var xrayBinaryPath: String {
        coresDirectory.appendingPathComponent("xray", isDirectory: false).path
    }

    public var dnsRestoreJournalURL: URL {
        stateDirectory.appendingPathComponent("dns-restore.json", isDirectory: false)
    }

    public var tempConfigDirectory: URL {
        stateDirectory.appendingPathComponent("run", isDirectory: true)
    }

    public var cacheDirectory: URL {
        stateDirectory.appendingPathComponent("cache", isDirectory: true)
    }

    public static var usageText: String {
        """
        Usage: MavlessokHelper [options]
          --socket-path <path>           Unix socket path (default: \(IPCProtocolConstants.socketPath))
          --allowed-uid <uid>            Authorized client UID (default: /dev/console owner when root, else current UID)
          --cores-dir <dir>              Directory containing sing-box and xray (default: \(defaultCoresDirectoryPath))
          --state-dir <dir>              State directory for dns-restore.json and runtime files (default: \(defaultStateDirectoryPath))
          --logs-dir <dir>               Log directory (default: \(defaultLogsDirectoryPath))
          --auto-stop-seconds <N>        Optional safety auto-stop timeout in seconds (> 0)
          --helper-version <ver>         Override reported helper_version (default: \(defaultHelperVersion))
          --allowed-client-prefix <path> Restrict peer executable path prefix (repeatable)
          --version, -v                  Print helper version and exit
          --help, -h                     Show this help message and exit
        """
    }

    public init(
        socketPath: String,
        allowedUID: uid_t,
        coresDirectory: URL,
        stateDirectory: URL,
        logsDirectory: URL,
        autoStopSeconds: TimeInterval? = nil,
        helperVersion: String = HelperConfiguration.defaultHelperVersion,
        allowedClientExecutablePrefixes: [String] = [],
        printVersionAndExit: Bool = false,
        printHelpAndExit: Bool = false
    ) {
        self.socketPath = socketPath
        self.allowedUID = allowedUID
        self.coresDirectory = coresDirectory
        self.stateDirectory = stateDirectory
        self.logsDirectory = logsDirectory
        self.autoStopSeconds = autoStopSeconds
        self.helperVersion = helperVersion
        self.allowedClientExecutablePrefixes = allowedClientExecutablePrefixes
        self.printVersionAndExit = printVersionAndExit
        self.printHelpAndExit = printHelpAndExit
    }

    public static func parse(
        arguments: [String] = CommandLine.arguments,
        effectiveUID: uid_t = Darwin.geteuid(),
        processUID: uid_t = Darwin.getuid(),
        consoleUIDProvider: () -> uid_t? = HelperConfiguration.readConsoleOwnerUID
    ) throws -> HelperConfiguration {
        var socketPath = IPCProtocolConstants.socketPath
        var explicitAllowedUID: uid_t?
        var coresDirectoryPath = defaultCoresDirectoryPath
        var stateDirectoryPath = defaultStateDirectoryPath
        var logsDirectoryPath = defaultLogsDirectoryPath
        var autoStopSeconds: TimeInterval?
        var helperVersion = defaultHelperVersion
        var allowedClientPrefixes: [String] = []
        var printVersionAndExit = false
        var printHelpAndExit = false

        var index = 1
        while index < arguments.count {
            let arg = arguments[index]

            func requireValue(for flag: String) throws -> String {
                let nextIndex = index + 1
                guard nextIndex < arguments.count else {
                    throw HelperCLIError.missingValue(flag)
                }
                index = nextIndex
                let value = arguments[nextIndex]
                guard !value.isEmpty, !value.utf8.contains(0) else {
                    throw HelperCLIError.invalidValue(
                        flag: flag,
                        value: value,
                        reason: "Value must be non-empty without NUL bytes."
                    )
                }
                return value
            }

            switch arg {
            case "--socket-path":
                let value = try requireValue(for: arg)
                let maxSunPath = MemoryLayout.size(ofValue: sockaddr_un().sun_path) - 1
                guard value.hasPrefix("/"), !value.utf8.contains(0) else {
                    throw HelperCLIError.invalidValue(flag: arg, value: value, reason: "Socket path must be absolute.")
                }
                guard value.utf8.count <= maxSunPath else {
                    throw HelperCLIError.invalidValue(
                        flag: arg,
                        value: value,
                        reason: "Socket path exceeds \(maxSunPath) bytes."
                    )
                }
                socketPath = value

            case "--allowed-uid":
                let value = try requireValue(for: arg)
                guard let parsed = UInt32(value), value.allSatisfy(\.isASCII) else {
                    throw HelperCLIError.invalidValue(flag: arg, value: value, reason: "Expected non-negative UID integer.")
                }
                explicitAllowedUID = uid_t(parsed)

            case "--cores-dir":
                coresDirectoryPath = try requireValue(for: arg)

            case "--state-dir":
                stateDirectoryPath = try requireValue(for: arg)

            case "--logs-dir":
                logsDirectoryPath = try requireValue(for: arg)

            case "--auto-stop-seconds":
                let value = try requireValue(for: arg)
                guard let seconds = Double(value), seconds.isFinite, seconds > 0 else {
                    throw HelperCLIError.invalidValue(
                        flag: arg,
                        value: value,
                        reason: "Expected a finite positive number of seconds."
                    )
                }
                autoStopSeconds = seconds

            case "--helper-version":
                helperVersion = try requireValue(for: arg)

            case "--allowed-client-prefix":
                let value = try requireValue(for: arg)
                allowedClientPrefixes.append(value)

            case "--version", "-v":
                printVersionAndExit = true

            case "--help", "-h":
                printHelpAndExit = true

            default:
                throw HelperCLIError.unknownFlag(arg)
            }

            index += 1
        }

        let resolvedUID: uid_t
        if let explicitAllowedUID {
            resolvedUID = explicitAllowedUID
        } else if effectiveUID == 0, let consoleUID = consoleUIDProvider() {
            resolvedUID = consoleUID
        } else {
            resolvedUID = processUID
        }

        return HelperConfiguration(
            socketPath: socketPath,
            allowedUID: resolvedUID,
            coresDirectory: URL(fileURLWithPath: coresDirectoryPath, isDirectory: true),
            stateDirectory: URL(fileURLWithPath: stateDirectoryPath, isDirectory: true),
            logsDirectory: URL(fileURLWithPath: logsDirectoryPath, isDirectory: true),
            autoStopSeconds: autoStopSeconds,
            helperVersion: helperVersion,
            allowedClientExecutablePrefixes: allowedClientPrefixes,
            printVersionAndExit: printVersionAndExit,
            printHelpAndExit: printHelpAndExit
        )
    }

    public static func readConsoleOwnerUID() -> uid_t? {
        guard let resolvedPtr = Darwin.realpath("/dev/console", nil) else {
            return nil
        }
        defer { Darwin.free(resolvedPtr) }
        var st = stat()
        guard Darwin.lstat(resolvedPtr, &st) == 0 else {
            return nil
        }
        return st.st_uid
    }
}

/// Pure parsers extracting core versions from `sing-box version` and `xray version` outputs.
public enum CoreVersionParser: Sendable {
    public static func parseSingBoxVersion(_ output: String) -> String? {
        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.hasPrefix("sing-box version ") {
                let version = line.dropFirst("sing-box version ".count).trimmingCharacters(in: .whitespacesAndNewlines)
                return version.isEmpty ? nil : version
            }
        }
        return nil
    }

    public static func parseXrayVersion(_ output: String) -> String? {
        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard line.hasPrefix("Xray ") else { continue }
            let tokens = line.split(whereSeparator: \.isWhitespace)
            if tokens.count >= 2 {
                let version = String(tokens[1])
                return version.isEmpty ? nil : version
            }
        }
        return nil
    }
}

/// Queries bundled `sing-box` and `xray` binaries for their version numbers without failing helper startup.
public enum CoreVersionProber: Sendable {
    public static func probe(
        singBoxPath: String,
        xrayPath: String,
        executor: any CommandExecutor = ProcessCommandExecutor(timeout: .seconds(5))
    ) async -> CoreVersions {
        async let singBoxVersion = probeSingle(binaryPath: singBoxPath, parser: CoreVersionParser.parseSingBoxVersion, executor: executor)
        async let xrayVersion = probeSingle(binaryPath: xrayPath, parser: CoreVersionParser.parseXrayVersion, executor: executor)
        return await CoreVersions(singBox: singBoxVersion, xray: xrayVersion)
    }

    private static func probeSingle(
        binaryPath: String,
        parser: (String) -> String?,
        executor: any CommandExecutor
    ) async -> String? {
        guard FileManager.default.isExecutableFile(atPath: binaryPath) else {
            return nil
        }
        guard let result = try? await executor.run(binaryPath, arguments: ["version"]),
              result.exitCode == 0
        else {
            return nil
        }
        return parser(result.stdout) ?? parser(result.stderr)
    }
}
