import Darwin
import Foundation
import MavlessokCore
import os

/// Interface for measuring direct latency to a VPN server bypassing any active TUN interface (`docs/03` §5.2).
public protocol BypassPinging: Sendable {
    func measurePing(profileURL: String) async -> Int?
}

/// Runs macOS networking utilities (`/sbin/route`, `/usr/sbin/netstat`, `/sbin/ping`, `/sbin/ping6`)
/// asynchronously with bounded execution timeouts.
public protocol SystemCommandRunning: Sendable {
    func run(
        _ executable: String,
        arguments: [String],
        timeout: Duration
    ) async throws -> (exitCode: Int32, stdout: String, stderr: String)
}

/// Live `SystemCommandRunning` implementation backed by `Foundation.Process`,
/// draining stdout/stderr concurrently and terminating stalled subprocesses cleanly.
public struct ProcessSystemCommandRunner: SystemCommandRunning, Sendable {
    public init() {}

    public func run(
        _ executable: String,
        arguments: [String],
        timeout: Duration
    ) async throws -> (exitCode: Int32, stdout: String, stderr: String) {
        try Task.checkCancellation()
        guard executable.hasPrefix("/") else {
            throw POSIXError(.EINVAL)
        }
        let runner = ProcessRunner(executable: executable, arguments: arguments)
        return try await runner.execute(timeout: timeout)
    }

    private final class ProcessRunner: @unchecked Sendable {
        private struct State: Sendable {
            var stdoutData = Data()
            var stderrData = Data()
            var exitCode: Int32 = -1
            var processExited = false
            var didComplete = false
            var timedOut = false
            var cancelled = false
            var continuation: CheckedContinuation<(exitCode: Int32, stdout: String, stderr: String), Error>?
            var timeoutTask: Task<Void, Never>?
            var killTask: Task<Void, Never>?
        }

        private let executable: String
        private let arguments: [String]
        private let process = Process()
        private let stdoutPipe = Pipe()
        private let stderrPipe = Pipe()
        private let stateLock = OSAllocatedUnfairLock<State>(initialState: State())

        init(executable: String, arguments: [String]) {
            self.executable = executable
            self.arguments = arguments
            process.executableURL = URL(fileURLWithPath: executable)
            process.arguments = arguments
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = stdoutPipe
            process.standardError = stderrPipe
        }

        func execute(timeout: Duration) async throws -> (exitCode: Int32, stdout: String, stderr: String) {
            do {
                try process.run()
            } catch {
                try? stdoutPipe.fileHandleForReading.close()
                try? stdoutPipe.fileHandleForWriting.close()
                try? stderrPipe.fileHandleForReading.close()
                try? stderrPipe.fileHandleForWriting.close()
                throw error
            }

            let ioQueue = DispatchQueue.global(qos: .userInitiated)
            let group = DispatchGroup()

            group.enter()
            ioQueue.async { [stdoutPipe, stateLock] in
                let data = (try? stdoutPipe.fileHandleForReading.readToEnd()) ?? Data()
                try? stdoutPipe.fileHandleForReading.close()
                stateLock.withLock { $0.stdoutData = data }
                group.leave()
            }

            group.enter()
            ioQueue.async { [stderrPipe, stateLock] in
                let data = (try? stderrPipe.fileHandleForReading.readToEnd()) ?? Data()
                try? stderrPipe.fileHandleForReading.close()
                stateLock.withLock { $0.stderrData = data }
                group.leave()
            }

            group.enter()
            ioQueue.async { [process, stateLock] in
                process.waitUntilExit()
                let status = process.terminationStatus
                let pendingKill = stateLock.withLock { state -> Task<Void, Never>? in
                    state.exitCode = status
                    state.processExited = true
                    let killTask = state.killTask
                    state.killTask = nil
                    return killTask
                }
                pendingKill?.cancel()
                group.leave()
            }

            group.notify(queue: ioQueue) { [weak self] in
                self?.finishExecution()
            }

            let timeoutTask = Task.detached { [weak self] in
                try? await Task.sleep(for: timeout)
                guard !Task.isCancelled else { return }
                self?.terminateProcess(timedOut: true)
            }

            let shouldCancelTimeoutImmediately = stateLock.withLock { state -> Bool in
                if state.processExited || state.didComplete {
                    return true
                }
                state.timeoutTask = timeoutTask
                return false
            }
            if shouldCancelTimeoutImmediately {
                timeoutTask.cancel()
            }

            return try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    let immediate = stateLock.withLock { state -> Result<(exitCode: Int32, stdout: String, stderr: String), Error>? in
                        if state.didComplete {
                            return Self.buildResult(from: state)
                        }
                        state.continuation = continuation
                        return nil
                    }
                    if let immediate {
                        continuation.resume(with: immediate)
                    }
                }
            } onCancel: { [weak self] in
                self?.terminateProcess(timedOut: false)
            }
        }

        private func finishExecution() {
            let payload = stateLock.withLock { state -> (
                continuation: CheckedContinuation<(exitCode: Int32, stdout: String, stderr: String), Error>?,
                result: Result<(exitCode: Int32, stdout: String, stderr: String), Error>,
                timeoutTask: Task<Void, Never>?,
                killTask: Task<Void, Never>?
            )? in
                guard !state.didComplete else { return nil }
                state.didComplete = true
                let timeoutTask = state.timeoutTask
                state.timeoutTask = nil
                let killTask = state.killTask
                state.killTask = nil
                let continuation = state.continuation
                state.continuation = nil
                return (continuation, Self.buildResult(from: state), timeoutTask, killTask)
            }

            guard let payload else { return }
            payload.timeoutTask?.cancel()
            payload.killTask?.cancel()
            payload.continuation?.resume(with: payload.result)
        }

        private func terminateProcess(timedOut: Bool) {
            let shouldSignal = stateLock.withLock { state -> Bool in
                if state.processExited || state.didComplete {
                    return false
                }
                if timedOut {
                    state.timedOut = true
                } else {
                    state.cancelled = true
                }
                return true
            }
            guard shouldSignal else { return }

            process.terminate()

            let killTask = Task.detached { [weak self] in
                try? await Task.sleep(for: .milliseconds(200))
                guard !Task.isCancelled else { return }
                self?.forceKillIfRunning()
            }
            let installed = stateLock.withLock { state -> Bool in
                if state.processExited || state.didComplete {
                    return false
                }
                state.killTask?.cancel()
                state.killTask = killTask
                return true
            }
            if !installed {
                killTask.cancel()
            }
        }

        private func forceKillIfRunning() {
            stateLock.withLock { state in
                guard !state.processExited, !state.didComplete else { return }
                let pid = process.processIdentifier
                if pid > 0 {
                    _ = Darwin.kill(pid, SIGKILL)
                }
            }
        }

        private static func buildResult(
            from state: State
        ) -> Result<(exitCode: Int32, stdout: String, stderr: String), Error> {
            if state.cancelled {
                return .failure(CancellationError())
            }
            if state.timedOut {
                return .failure(POSIXError(.ETIMEDOUT))
            }
            let stdout = String(decoding: state.stdoutData, as: UTF8.self)
            let stderr = String(decoding: state.stderrData, as: UTF8.self)
            return .success((state.exitCode, stdout, stderr))
        }
    }
}

/// Measures direct server latency outside the active TUN interface using `IP_BOUND_IF` / `IPV6_BOUND_IF`
/// TCP connect with a 2.5-second timeout and BSD `ping` / `ping6` ICMP fallback (`docs/03` §5.2, `docs/05` §3).
public final class BypassPingService: BypassPinging, Sendable {
    public static let defaultTCPTimeout: Duration = .milliseconds(2500)
    public static let defaultCommandTimeout: Duration = .seconds(3)

    private static let routeExecutable = "/sbin/route"
    private static let netstatExecutable = "/usr/sbin/netstat"
    private static let pingExecutable = "/sbin/ping"
    private static let ping6Executable = "/sbin/ping6"

    private struct ResolvedTarget: Sendable {
        let family: Int32
        let addressData: Data
        let ipString: String
        let isLoopback: Bool
    }

    public let tcpTimeout: Duration
    public let commandTimeout: Duration
    private let commandRunner: any SystemCommandRunning

    public init(
        tcpTimeout: Duration = defaultTCPTimeout,
        commandTimeout: Duration = defaultCommandTimeout,
        commandRunner: any SystemCommandRunning = ProcessSystemCommandRunner()
    ) {
        self.tcpTimeout = max(.milliseconds(100), tcpTimeout)
        self.commandTimeout = max(.milliseconds(500), commandTimeout)
        self.commandRunner = commandRunner
    }

    /// Parses a profile URL via `ProfileParser` (normalizing Hysteria 2 port-hopping to the first port)
    /// and extracts `(host, port, isIP)`.
    internal static func parseTarget(from profileURL: String) -> (host: String, port: UInt16, isIP: Bool)? {
        guard let parsed = try? ProfileParser.parse(profileURL),
              !parsed.server.isEmpty,
              parsed.port > 0
        else {
            return nil
        }
        return (parsed.server, parsed.port, parsed.isIP)
    }

    public func measurePing(profileURL: String) async -> Int? {
        guard !Task.isCancelled,
              let parsedTarget = Self.parseTarget(from: profileURL),
              let resolvedTarget = await resolveTarget(host: parsedTarget.host, port: parsedTarget.port),
              !Task.isCancelled
        else {
            return nil
        }

        let physicalInterface = await resolvePrimaryPhysicalInterface(forFamily: resolvedTarget.family)
        guard !Task.isCancelled else {
            return nil
        }

        // Require an explicit physical interface for non-loopback targets so traffic never silently falls back onto utun.
        if physicalInterface == nil && !resolvedTarget.isLoopback {
            return nil
        }

        // Loopback addresses (127.0.0.0/8, ::1) only route through lo0 on Darwin; binding IP_BOUND_IF to en0 fails with EADDRNOTAVAIL.
        let tcpBindInterface = resolvedTarget.isLoopback ? "lo0" : (physicalInterface ?? "lo0")
        if let tcpMillis = await measureTCPConnect(target: resolvedTarget, interfaceName: tcpBindInterface) {
            return tcpMillis
        }

        guard !Task.isCancelled else {
            return nil
        }

        let icmpInterface = physicalInterface ?? "lo0"
        return await measureICMPPing(target: resolvedTarget, interfaceName: icmpInterface)
    }

    // MARK: - Host Resolution

    private func resolveTarget(host: String, port: UInt16) async -> ResolvedTarget? {
        if let literal = Self.parseNumericTarget(host: host, port: port) {
            return literal
        }

        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(returning: Self.resolveHostname(host: host, port: port))
            }
        }
    }

    private static func parseNumericTarget(host: String, port: UInt16) -> ResolvedTarget? {
        var addr4 = in_addr()
        if !host.utf8.contains(0), host.withCString({ inet_pton(AF_INET, $0, &addr4) }) == 1 {
            var sin = sockaddr_in()
            sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            sin.sin_family = sa_family_t(AF_INET)
            sin.sin_port = port.bigEndian
            sin.sin_addr = addr4
            let data = withUnsafeBytes(of: sin) { Data($0) }
            let isLoopback = (UInt32(bigEndian: addr4.s_addr) >> 24) == 127
            return ResolvedTarget(
                family: AF_INET,
                addressData: data,
                ipString: formatIP(family: AF_INET, addr: &addr4) ?? host,
                isLoopback: isLoopback
            )
        }

        var addr6 = in6_addr()
        if !host.utf8.contains(0), host.withCString({ inet_pton(AF_INET6, $0, &addr6) }) == 1 {
            var sin6 = sockaddr_in6()
            sin6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            sin6.sin6_family = sa_family_t(AF_INET6)
            sin6.sin6_port = port.bigEndian
            sin6.sin6_addr = addr6
            let data = withUnsafeBytes(of: sin6) { Data($0) }
            let isLoopback = isIPv6Loopback(addr6)
            return ResolvedTarget(
                family: AF_INET6,
                addressData: data,
                ipString: formatIP(family: AF_INET6, addr: &addr6) ?? host,
                isLoopback: isLoopback
            )
        }

        return nil
    }

    private static func resolveHostname(host: String, port: UInt16) -> ResolvedTarget? {
        guard !host.isEmpty, !host.utf8.contains(0) else {
            return nil
        }

        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM

        var rawList: UnsafeMutablePointer<addrinfo>?
        let status = host.withCString { hostPtr in
            String(port).withCString { portPtr in
                getaddrinfo(hostPtr, portPtr, &hints, &rawList)
            }
        }
        guard status == 0, let head = rawList else {
            return nil
        }
        defer { freeaddrinfo(head) }

        var ipv6Fallback: ResolvedTarget?
        var cursor: UnsafeMutablePointer<addrinfo>? = head
        while let current = cursor {
            let info = current.pointee
            if info.ai_family == AF_INET,
               let sockAddr = info.ai_addr,
               Int(info.ai_addrlen) >= MemoryLayout<sockaddr_in>.size
            {
                let sin = sockAddr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                var addr4 = sin.sin_addr
                if let ip = formatIP(family: AF_INET, addr: &addr4) {
                    let isLoopback = (UInt32(bigEndian: addr4.s_addr) >> 24) == 127
                    return ResolvedTarget(
                        family: AF_INET,
                        addressData: withUnsafeBytes(of: sin) { Data($0) },
                        ipString: ip,
                        isLoopback: isLoopback
                    )
                }
            } else if ipv6Fallback == nil,
                      info.ai_family == AF_INET6,
                      let sockAddr = info.ai_addr,
                      Int(info.ai_addrlen) >= MemoryLayout<sockaddr_in6>.size
            {
                let sin6 = sockAddr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
                var addr6 = sin6.sin6_addr
                if let ip = formatIP(family: AF_INET6, addr: &addr6) {
                    let isLoopback = isIPv6Loopback(addr6)
                    ipv6Fallback = ResolvedTarget(
                        family: AF_INET6,
                        addressData: withUnsafeBytes(of: sin6) { Data($0) },
                        ipString: ip,
                        isLoopback: isLoopback
                    )
                }
            }
            cursor = info.ai_next
        }

        return ipv6Fallback
    }

    // MARK: - Physical Interface Resolution

    private func resolvePrimaryPhysicalInterface(forFamily family: Int32) async -> String? {
        if let routeResult = try? await commandRunner.run(
            Self.routeExecutable,
            arguments: ["-n", "get", "default"],
            timeout: commandTimeout
        ),
           routeResult.exitCode == 0,
           let iface = SystemNetworkParsers.parseRouteGetDefault(routeResult.stdout, ignoreUtun: true),
           iface != "lo0",
           Self.isValidInterfaceName(iface)
        {
            return iface
        }

        if let netstatResult = try? await commandRunner.run(
            Self.netstatExecutable,
            arguments: ["-rn", "-f", "inet"],
            timeout: commandTimeout
        ),
           netstatResult.exitCode == 0,
           let iface = SystemNetworkParsers.parseNetstatPrimaryPhysicalInterface(netstatResult.stdout),
           iface != "lo0",
           Self.isValidInterfaceName(iface)
        {
            return iface
        }

        if family == AF_INET6,
           let route6Result = try? await commandRunner.run(
               Self.routeExecutable,
               arguments: ["-n", "get", "-inet6", "default"],
               timeout: commandTimeout
           ),
           route6Result.exitCode == 0,
           let iface = SystemNetworkParsers.parseRouteGetDefault(route6Result.stdout, ignoreUtun: true),
           iface != "lo0",
           Self.isValidInterfaceName(iface)
        {
            return iface
        }

        return nil
    }

    // MARK: - Interface-Bound TCP Connect

    private func measureTCPConnect(target: ResolvedTarget, interfaceName: String) async -> Int? {
        guard !Task.isCancelled, Self.isValidInterfaceName(interfaceName) else {
            return nil
        }

        var pipeFDs: [Int32] = [-1, -1]
        guard Darwin.pipe(&pipeFDs) == 0 else {
            return nil
        }
        Self.setCloseOnExec(pipeFDs[0])
        Self.setCloseOnExec(pipeFDs[1])
        Self.setNonBlocking(pipeFDs[0])
        Self.setNonBlocking(pipeFDs[1])

        let cancelReadFD = pipeFDs[0]
        let cancelWriteLock = OSAllocatedUnfairLock<Int32?>(initialState: pipeFDs[1])
        let timeoutNanoseconds = Self.nanoseconds(for: tcpTimeout)

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                DispatchQueue.global(qos: .userInitiated).async {
                    defer {
                        let writeFD = cancelWriteLock.withLock { fd -> Int32? in
                            let current = fd
                            fd = nil
                            return current
                        }
                        if let writeFD, writeFD >= 0 {
                            _ = Darwin.close(writeFD)
                        }
                        _ = Darwin.close(cancelReadFD)
                    }

                    let result = Self.performBlockingBoundTCPConnect(
                        target: target,
                        interfaceName: interfaceName,
                        timeoutNanoseconds: timeoutNanoseconds,
                        cancelReadFD: cancelReadFD
                    )
                    continuation.resume(returning: result)
                }
            }
        } onCancel: {
            cancelWriteLock.withLock { writeFD in
                if let writeFD, writeFD >= 0 {
                    var wakeByte: UInt8 = 1
                    _ = Darwin.write(writeFD, &wakeByte, 1)
                }
            }
        }
    }

    private static func performBlockingBoundTCPConnect(
        target: ResolvedTarget,
        interfaceName: String,
        timeoutNanoseconds: UInt64,
        cancelReadFD: Int32
    ) -> Int? {
        let interfaceIndex = interfaceName.withCString { Darwin.if_nametoindex($0) }
        guard interfaceIndex != 0 else {
            return nil
        }

        let fd = Darwin.socket(target.family, SOCK_STREAM, 0)
        guard fd >= 0 else {
            return nil
        }
        defer { _ = Darwin.close(fd) }

        setCloseOnExec(fd)
        var one: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        setNonBlocking(fd)

        var mutableIndex = interfaceIndex
        let bindStatus: Int32
        if target.family == AF_INET {
            bindStatus = Darwin.setsockopt(
                fd,
                IPPROTO_IP,
                IP_BOUND_IF,
                &mutableIndex,
                socklen_t(MemoryLayout<UInt32>.size)
            )
        } else {
            bindStatus = Darwin.setsockopt(
                fd,
                IPPROTO_IPV6,
                IPV6_BOUND_IF,
                &mutableIndex,
                socklen_t(MemoryLayout<UInt32>.size)
            )
        }
        guard bindStatus == 0 else {
            return nil
        }

        let startNs = DispatchTime.now().uptimeNanoseconds
        let connectStatus: Int32 = target.addressData.withUnsafeBytes { rawBuffer in
            guard let sockPtr = rawBuffer.baseAddress?.assumingMemoryBound(to: sockaddr.self) else {
                return -1
            }
            return Darwin.connect(fd, sockPtr, socklen_t(rawBuffer.count))
        }

        if connectStatus == 0 {
            return elapsedMillis(since: startNs)
        }
        guard errno == EINPROGRESS else {
            return nil
        }

        let deadlineNs = startNs &+ timeoutNanoseconds
        while true {
            if Task.isCancelled {
                return nil
            }
            let nowNs = DispatchTime.now().uptimeNanoseconds
            guard nowNs < deadlineNs else {
                return nil
            }
            let remainingNs = deadlineNs - nowNs
            let remainingMs = max(1, Int32(min(Int64(Int32.max), Int64((remainingNs + 999_999) / 1_000_000))))

            var fds = [
                pollfd(fd: fd, events: Int16(POLLOUT), revents: 0),
                pollfd(fd: cancelReadFD, events: Int16(POLLIN), revents: 0)
            ]
            let pollStatus = Darwin.poll(&fds, nfds_t(fds.count), remainingMs)
            if pollStatus < 0 {
                if errno == EINTR {
                    continue
                }
                return nil
            }
            if pollStatus == 0 {
                return nil
            }
            if (fds[1].revents & Int16(POLLIN | POLLHUP | POLLERR)) != 0 {
                return nil
            }

            let sockEvents = fds[0].revents
            if (sockEvents & Int16(POLLOUT | POLLERR | POLLHUP | POLLNVAL)) != 0 {
                var socketError: Int32 = 0
                var errorLength = socklen_t(MemoryLayout<Int32>.size)
                guard Darwin.getsockopt(fd, SOL_SOCKET, SO_ERROR, &socketError, &errorLength) == 0,
                      socketError == 0
                else {
                    return nil
                }
                guard (sockEvents & Int16(POLLOUT)) != 0 else {
                    return nil
                }
                return elapsedMillis(since: startNs)
            }
        }
    }

    // MARK: - BSD ping / ping6 Fallback

    private func measureICMPPing(target: ResolvedTarget, interfaceName: String) async -> Int? {
        guard !Task.isCancelled, Self.isValidInterfaceName(interfaceName) else {
            return nil
        }

        let executable: String
        let arguments: [String]
        if target.family == AF_INET {
            executable = Self.pingExecutable
            arguments = ["-c", "1", "-t", "2", "-b", interfaceName, target.ipString]
        } else {
            executable = Self.ping6Executable
            arguments = ["-c", "1", "-B", interfaceName, target.ipString]
        }

        guard let result = try? await commandRunner.run(executable, arguments: arguments, timeout: commandTimeout),
              result.exitCode == 0
        else {
            return nil
        }

        return SystemNetworkParsers.parseBSDPingMillis(result.stdout)
    }

    // MARK: - Utilities

    private static func elapsedMillis(since startNs: UInt64) -> Int {
        let endNs = DispatchTime.now().uptimeNanoseconds
        let elapsedNs = endNs >= startNs ? endNs - startNs : 0
        return max(1, Int(elapsedNs / 1_000_000))
    }

    private static func nanoseconds(for duration: Duration) -> UInt64 {
        let comps = duration.components
        let secondsNs = max(0, comps.seconds) * 1_000_000_000
        let attosecondsNs = max(0, comps.attoseconds) / 1_000_000_000
        return UInt64(clamping: secondsNs + attosecondsNs)
    }

    private static func setCloseOnExec(_ fd: Int32) {
        let flags = Darwin.fcntl(fd, F_GETFD, 0)
        if flags >= 0, (flags & FD_CLOEXEC) == 0 {
            _ = Darwin.fcntl(fd, F_SETFD, flags | FD_CLOEXEC)
        }
    }

    private static func setNonBlocking(_ fd: Int32) {
        let flags = Darwin.fcntl(fd, F_GETFL, 0)
        if flags >= 0, (flags & O_NONBLOCK) == 0 {
            _ = Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }
    }

    private static func isValidInterfaceName(_ name: String) -> Bool {
        guard !name.isEmpty, !name.hasPrefix("-"), name.count <= 32 else {
            return false
        }
        return name.unicodeScalars.allSatisfy { scalar in
            scalar.isASCII && (CharacterSet.alphanumerics.contains(scalar) || scalar == "_" || scalar == ".")
        }
    }

    private static func isIPv6Loopback(_ addr: in6_addr) -> Bool {
        withUnsafeBytes(of: addr) { raw in
            (0..<15).allSatisfy { raw[$0] == 0 } && raw[15] == 1
        }
    }

    private static func formatIP<T>(family: Int32, addr: inout T) -> String? {
        let bufferLength = family == AF_INET ? Int(INET_ADDRSTRLEN) : Int(INET6_ADDRSTRLEN)
        var buffer = [CChar](repeating: 0, count: bufferLength)
        return withUnsafePointer(to: &addr) { ptr in
            guard inet_ntop(family, ptr, &buffer, socklen_t(bufferLength)) != nil else {
                return nil
            }
            return buffer.withUnsafeBufferPointer { bufPtr -> String? in
                guard let base = bufPtr.baseAddress else { return nil }
                return String(cString: base)
            }
        }
    }
}
