import Darwin
import Foundation
import os

/// Transport abstraction for sending raw DNS UDP probe packets (`docs/03` §4.1).
public protocol DnsProbeTransport: Sendable {
    func sendQuery(_ packet: Data, port: UInt16, timeoutSeconds: TimeInterval) async throws -> Data
}

/// Errors emitted by `DnsProbeClient` during local UDP DNS probing.
public enum DnsProbeError: Error, LocalizedError, Equatable, Sendable {
    case invalidPort(UInt16)
    case emptyPacket
    case invalidTimeout(TimeInterval)
    case socketFailed(operation: String, errno: Int32)
    case timedOut
    case emptyResponse

    public var errorDescription: String? {
        switch self {
        case .invalidPort(let port):
            return "Invalid DNS probe port \(port)."
        case .emptyPacket:
            return "DNS probe packet must not be empty."
        case .invalidTimeout(let timeout):
            return "Invalid DNS probe timeout \(timeout)s."
        case .socketFailed(let operation, let code):
            return "DNS probe \(operation) failed (errno \(code): \(String(cString: Darwin.strerror(code))))."
        case .timedOut:
            return "DNS probe timed out waiting for response."
        case .emptyResponse:
            return "DNS probe received an empty datagram."
        }
    }
}

/// Raw BSD `AF_INET` `SOCK_DGRAM` UDP probe client communicating with `127.0.0.1:<port>` (`docs/03` §4.1).
/// Uses `FD_CLOEXEC`, `poll()` timeout enforcement, and immediate cancellation wakeup via a self-pipe.
public final class DnsProbeClient: DnsProbeTransport, Sendable {
    private static let maxDatagramBytes = 65_535
    private let ioQueue = DispatchQueue(label: "com.mavlessok.helper.dns-probe", qos: .userInitiated)

    public init() {}

    public func sendQuery(
        _ packet: Data,
        port: UInt16,
        timeoutSeconds: TimeInterval = 3.0
    ) async throws -> Data {
        try Task.checkCancellation()

        guard port > 0 else {
            throw DnsProbeError.invalidPort(port)
        }
        guard !packet.isEmpty else {
            throw DnsProbeError.emptyPacket
        }
        guard timeoutSeconds > 0, timeoutSeconds.isFinite else {
            throw DnsProbeError.invalidTimeout(timeoutSeconds)
        }

        let cancelPipe = try CancelPipe()

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                ioQueue.async {
                    defer { cancelPipe.closeAll() }
                    do {
                        let response = try Self.performBlockingUDPExchange(
                            packet: packet,
                            port: port,
                            timeoutSeconds: timeoutSeconds,
                            cancelPipe: cancelPipe
                        )
                        continuation.resume(returning: response)
                    } catch {
                        continuation.resume(throwing: error)
                    }
                }
            }
        } onCancel: {
            cancelPipe.signalCancel()
        }
    }

    private static func performBlockingUDPExchange(
        packet: Data,
        port: UInt16,
        timeoutSeconds: TimeInterval,
        cancelPipe: CancelPipe
    ) throws -> Data {
        if cancelPipe.isCancelled {
            throw CancellationError()
        }

        let sockFD = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        guard sockFD >= 0 else {
            throw DnsProbeError.socketFailed(operation: "socket", errno: errno)
        }
        defer { _ = Darwin.close(sockFD) }

        try setCloseOnExec(sockFD)

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = UInt32(INADDR_LOOPBACK).bigEndian

        let connectStatus = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(sockFD, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connectStatus == 0 else {
            throw DnsProbeError.socketFailed(operation: "connect", errno: errno)
        }

        let sentBytes = try packet.withUnsafeBytes { rawBuffer -> Int in
            guard let base = rawBuffer.baseAddress else { return 0 }
            while true {
                if cancelPipe.isCancelled {
                    throw CancellationError()
                }
                let count = Darwin.send(sockFD, base, rawBuffer.count, 0)
                if count < 0 {
                    if errno == EINTR {
                        continue
                    }
                    throw DnsProbeError.socketFailed(operation: "send", errno: errno)
                }
                return count
            }
        }
        guard sentBytes == packet.count else {
            throw DnsProbeError.socketFailed(operation: "send", errno: EMSGSIZE)
        }

        let clampedSeconds = min(max(1e-6, timeoutSeconds), 86_400.0 * 365.0)
        let timeoutNanos = Int64(max(1.0, clampedSeconds * 1_000_000_000.0))
        let deadline = ContinuousClock.now + Duration.nanoseconds(timeoutNanos)
        let cancelReadFD = cancelPipe.readDescriptor

        while true {
            if cancelPipe.isCancelled {
                throw CancellationError()
            }

            let remaining = deadline - ContinuousClock.now
            guard remaining > .zero else {
                throw DnsProbeError.timedOut
            }
            let remainingMillis = Self.durationToPollMilliseconds(remaining)

            var fds = [
                pollfd(fd: sockFD, events: Int16(POLLIN), revents: 0),
                pollfd(fd: cancelReadFD, events: Int16(POLLIN), revents: 0)
            ]

            let pollResult: Int32 = fds.withUnsafeMutableBufferPointer { buffer in
                guard let base = buffer.baseAddress else { return -1 }
                return Darwin.poll(base, nfds_t(buffer.count), remainingMillis)
            }

            if pollResult < 0 {
                if errno == EINTR {
                    continue
                }
                throw DnsProbeError.socketFailed(operation: "poll", errno: errno)
            }
            if pollResult == 0 {
                throw DnsProbeError.timedOut
            }

            if fds[1].revents != 0 || cancelPipe.isCancelled {
                throw CancellationError()
            }

            let revents = fds[0].revents
            if (revents & Int16(POLLIN)) != 0 {
                var receiveBuffer = [UInt8](repeating: 0, count: maxDatagramBytes)
                while true {
                    let received = Darwin.recv(sockFD, &receiveBuffer, receiveBuffer.count, 0)
                    if received < 0 {
                        if errno == EINTR {
                            continue
                        }
                        throw DnsProbeError.socketFailed(operation: "recv", errno: errno)
                    }
                    guard received > 0 else {
                        throw DnsProbeError.emptyResponse
                    }
                    return Data(receiveBuffer[0..<received])
                }
            }

            if (revents & Int16(POLLERR | POLLHUP | POLLNVAL)) != 0 {
                var socketError: Int32 = 0
                var errorLen = socklen_t(MemoryLayout<Int32>.size)
                _ = Darwin.getsockopt(sockFD, SOL_SOCKET, SO_ERROR, &socketError, &errorLen)
                let code = socketError != 0 ? socketError : ECONNREFUSED
                throw DnsProbeError.socketFailed(operation: "recv", errno: code)
            }
        }
    }

    private static func setCloseOnExec(_ fd: Int32) throws {
        let existing = Darwin.fcntl(fd, F_GETFD, 0)
        guard existing >= 0 else {
            throw DnsProbeError.socketFailed(operation: "fcntl(F_GETFD)", errno: errno)
        }
        if (existing & FD_CLOEXEC) == 0 {
            guard Darwin.fcntl(fd, F_SETFD, existing | FD_CLOEXEC) == 0 else {
                throw DnsProbeError.socketFailed(operation: "fcntl(F_SETFD)", errno: errno)
            }
        }
    }

    private static func durationToPollMilliseconds(_ duration: Duration) -> Int32 {
        let (seconds, attoseconds) = duration.components
        let millisFromSeconds = seconds * 1_000
        let millisFromFraction = (attoseconds + 999_999_999_999_999) / 1_000_000_000_000_000
        let total = millisFromSeconds + millisFromFraction
        if total <= 1 {
            return 1
        }
        if total > Int64(Int32.max) {
            return Int32.max
        }
        return Int32(total)
    }

    private final class CancelPipe: Sendable {
        private struct State: Sendable {
            var readFD: Int32
            var writeFD: Int32
            var cancelled: Bool = false
        }

        private let stateLock: OSAllocatedUnfairLock<State>
        let readDescriptor: Int32

        init() throws {
            var fds: [Int32] = [-1, -1]
            guard Darwin.pipe(&fds) == 0 else {
                throw DnsProbeError.socketFailed(operation: "pipe", errno: errno)
            }

            do {
                try DnsProbeClient.setCloseOnExec(fds[0])
                try DnsProbeClient.setCloseOnExec(fds[1])
            } catch {
                _ = Darwin.close(fds[0])
                _ = Darwin.close(fds[1])
                throw error
            }

            self.readDescriptor = fds[0]
            self.stateLock = OSAllocatedUnfairLock(initialState: State(readFD: fds[0], writeFD: fds[1]))
        }

        deinit {
            closeAll()
        }

        var isCancelled: Bool {
            stateLock.withLock { $0.cancelled }
        }

        func signalCancel() {
            let writeFD = stateLock.withLock { state -> Int32 in
                state.cancelled = true
                let fd = state.writeFD
                state.writeFD = -1
                return fd
            }
            if writeFD >= 0 {
                // Closing the write end immediately signals POLLHUP on readDescriptor inside poll().
                _ = Darwin.close(writeFD)
            }
        }

        func closeAll() {
            let fds = stateLock.withLock { state -> (Int32, Int32) in
                let r = state.readFD
                let w = state.writeFD
                state.readFD = -1
                state.writeFD = -1
                return (r, w)
            }
            if fds.0 >= 0 { _ = Darwin.close(fds.0) }
            if fds.1 >= 0 { _ = Darwin.close(fds.1) }
        }
    }
}
