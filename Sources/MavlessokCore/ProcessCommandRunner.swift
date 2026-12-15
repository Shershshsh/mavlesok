import Darwin
import Foundation
import os

/// Captured stdout, stderr, and exit status from `ProcessCommandRunner`.
public struct ProcessCommandOutput: Equatable, Sendable {
    public let exitCode: Int32
    public let stdout: String
    public let stderr: String

    public init(exitCode: Int32, stdout: String, stderr: String) {
        self.exitCode = exitCode
        self.stdout = stdout
        self.stderr = stderr
    }
}

/// Typed launch and timeout errors emitted by `ProcessCommandRunner`.
public enum ProcessCommandError: Error, Equatable, Sendable, LocalizedError {
    case invalidExecutablePath(String)
    case launchFailed(executable: String, detail: String)
    case timedOut(executable: String, arguments: [String])

    public var errorDescription: String? {
        switch self {
        case .invalidExecutablePath(let path):
            return "Executable path must be absolute without NUL bytes: '\(path)'."
        case .launchFailed(let executable, let detail):
            return "Failed to launch '\(executable)': \(detail)"
        case .timedOut(let executable, let arguments):
            return "Command '\(executable) \(arguments.joined(separator: " "))' timed out."
        }
    }
}

/// Async, cancellation-aware subprocess runner built on `Foundation.Process.terminationHandler`
/// without blocking a thread synchronously, draining stdout and stderr concurrently.
public enum ProcessCommandRunner: Sendable {
    public static func run(
        _ executable: String,
        arguments: [String],
        timeout: Duration
    ) async throws -> ProcessCommandOutput {
        try Task.checkCancellation()
        guard executable.hasPrefix("/"), !executable.utf8.contains(0) else {
            throw ProcessCommandError.invalidExecutablePath(executable)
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
            var continuation: CheckedContinuation<ProcessCommandOutput, Error>?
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

        func execute(timeout: Duration) async throws -> ProcessCommandOutput {
            let group = DispatchGroup()
            group.enter() // terminationHandler
            group.enter() // stdout reader
            group.enter() // stderr reader

            process.terminationHandler = { [weak self, group] terminatedProcess in
                let status = terminatedProcess.terminationStatus
                if let self {
                    self.handleTermination(status: status, group: group)
                } else {
                    group.leave()
                }
            }

            do {
                try process.run()
            } catch {
                process.terminationHandler = nil
                try? stdoutPipe.fileHandleForReading.close()
                try? stdoutPipe.fileHandleForWriting.close()
                try? stderrPipe.fileHandleForReading.close()
                try? stderrPipe.fileHandleForWriting.close()
                group.leave()
                group.leave()
                group.leave()
                throw ProcessCommandError.launchFailed(
                    executable: executable,
                    detail: error.localizedDescription
                )
            }

            let ioQueue = DispatchQueue.global(qos: .userInitiated)

            ioQueue.async { [stdoutPipe, stateLock, group] in
                let data = (try? stdoutPipe.fileHandleForReading.readToEnd()) ?? Data()
                try? stdoutPipe.fileHandleForReading.close()
                stateLock.withLock { $0.stdoutData = data }
                group.leave()
            }

            ioQueue.async { [stderrPipe, stateLock, group] in
                let data = (try? stderrPipe.fileHandleForReading.readToEnd()) ?? Data()
                try? stderrPipe.fileHandleForReading.close()
                stateLock.withLock { $0.stderrData = data }
                group.leave()
            }

            group.notify(queue: ioQueue) { [weak self] in
                self?.finishExecution()
            }

            let timeoutTask = Task.detached { [weak self] in
                do {
                    try await Task.sleep(for: timeout)
                } catch {
                    return
                }
                self?.terminateProcess(markingTimedOut: true)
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
                    let immediateResult = stateLock.withLock { state -> Result<ProcessCommandOutput, Error>? in
                        if state.didComplete {
                            return Self.buildResult(from: state, executable: executable, arguments: arguments)
                        }
                        state.continuation = continuation
                        return nil
                    }
                    if let immediateResult {
                        continuation.resume(with: immediateResult)
                    }
                }
            } onCancel: { [weak self] in
                self?.terminateProcess(markingTimedOut: false)
            }
        }

        private func handleTermination(status: Int32, group: DispatchGroup) {
            let (shouldLeave, killTask) = stateLock.withLock { state -> (Bool, Task<Void, Never>?) in
                guard !state.processExited else {
                    return (false, nil)
                }
                state.exitCode = status
                state.processExited = true
                let pendingKill = state.killTask
                state.killTask = nil
                return (true, pendingKill)
            }
            killTask?.cancel()
            if shouldLeave {
                group.leave()
            }
        }

        private func finishExecution() {
            let payload = stateLock.withLock { state -> (
                continuation: CheckedContinuation<ProcessCommandOutput, Error>?,
                result: Result<ProcessCommandOutput, Error>,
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
                let result = Self.buildResult(from: state, executable: executable, arguments: arguments)
                return (continuation, result, timeoutTask, killTask)
            }

            guard let payload else { return }
            payload.timeoutTask?.cancel()
            payload.killTask?.cancel()
            payload.continuation?.resume(with: payload.result)
        }

        private func terminateProcess(markingTimedOut: Bool) {
            let shouldSignal = stateLock.withLock { state -> Bool in
                if state.processExited || state.didComplete {
                    return false
                }
                if markingTimedOut {
                    state.timedOut = true
                } else {
                    state.cancelled = true
                }
                return true
            }
            guard shouldSignal else { return }

            if process.isRunning {
                process.terminate()
            }

            let killTask = Task.detached { [weak self] in
                do {
                    try await Task.sleep(for: .milliseconds(200))
                } catch {
                    return
                }
                self?.forceKillIfStillRunning()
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

        private func forceKillIfStillRunning() {
            stateLock.withLock { state in
                guard !state.processExited, !state.didComplete else { return }
                let pid = process.processIdentifier
                if process.isRunning, pid > 0 {
                    _ = Darwin.kill(pid, SIGKILL)
                }
            }
        }

        private static func buildResult(
            from state: State,
            executable: String,
            arguments: [String]
        ) -> Result<ProcessCommandOutput, Error> {
            if state.cancelled {
                return .failure(CancellationError())
            }
            if state.timedOut {
                return .failure(ProcessCommandError.timedOut(executable: executable, arguments: arguments))
            }
            let stdout = String(decoding: state.stdoutData, as: UTF8.self)
            let stderr = String(decoding: state.stderrData, as: UTF8.self)
            return .success(ProcessCommandOutput(exitCode: state.exitCode, stdout: stdout, stderr: stderr))
        }
    }
}
