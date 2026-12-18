import Darwin
import Foundation
import MavlessokCore
import MavlessokHelperKit
import os

@main
struct MavlessokHelperMain {
    private final class ShutdownSignalWaiter: @unchecked Sendable {
        private struct State: Sendable {
            var receivedSignal: Int32?
            var continuation: CheckedContinuation<Int32, Never>?
        }

        private let lock = OSAllocatedUnfairLock<State>(initialState: State())
        private var sources: [DispatchSourceSignal] = []

        func install() {
            Darwin.signal(SIGTERM, SIG_IGN)
            Darwin.signal(SIGINT, SIG_IGN)

            let queue = DispatchQueue(label: "com.mavlessok.helper.signals", qos: .userInitiated)
            for sig in [SIGTERM, SIGINT] {
                let source = DispatchSource.makeSignalSource(signal: sig, queue: queue)
                source.setEventHandler { [weak self] in
                    self?.trigger(signal: sig)
                }
                source.resume()
                sources.append(source)
            }
        }

        func wait() async -> Int32 {
            await withCheckedContinuation { continuation in
                let immediateSignal = lock.withLock { state -> Int32? in
                    if let sig = state.receivedSignal {
                        return sig
                    }
                    state.continuation = continuation
                    return nil
                }
                if let immediateSignal {
                    continuation.resume(returning: immediateSignal)
                }
            }
        }

        func cancel() {
            for source in sources {
                source.cancel()
            }
            sources.removeAll()
        }

        private func trigger(signal: Int32) {
            let continuation = lock.withLock { state -> CheckedContinuation<Int32, Never>? in
                guard state.receivedSignal == nil else { return nil }
                state.receivedSignal = signal
                let cont = state.continuation
                state.continuation = nil
                return cont
            }
            continuation?.resume(returning: signal)
        }
    }

    static func main() async {
        // Never terminate on SIGPIPE when a peer disconnects mid-write.
        Darwin.signal(SIGPIPE, SIG_IGN)

        let config: HelperConfiguration
        do {
            config = try HelperConfiguration.parse(arguments: CommandLine.arguments)
        } catch {
            writeStderr("MavlessokHelper: \(error.localizedDescription)\n")
            writeStderr(HelperConfiguration.usageText + "\n")
            Darwin.exit(EX_USAGE)
        }

        if config.printHelpAndExit {
            print(HelperConfiguration.usageText)
            return
        }
        if config.printVersionAndExit {
            print("MavlessokHelper \(config.helperVersion)")
            return
        }

        do {
            try ensureHelperDirectories(for: config)
        } catch {
            writeStderr("MavlessokHelper failed to initialize directories: \(error.localizedDescription)\n")
            Darwin.exit(EXIT_FAILURE)
        }

        let logger = RollingLogger(logsDirectory: config.logsDirectory)
        let allowedUIDLabel = config.allowedUID.map(String.init) ?? "active-console-user"
        await logger.log(
            level: .info,
            message: "Starting MavlessokHelper v\(config.helperVersion) (uid=\(Darwin.getuid()), euid=\(Darwin.geteuid()), allowedUID=\(allowedUIDLabel), socket=\(config.socketPath), autoStop=\(config.autoStopSeconds.map { String($0) } ?? "none"))"
        )

        let diagnosticBuffer = DiagnosticBuffer()
        let journal = DnsRestoreJournal(fileURL: config.dnsRestoreJournalURL)
        let network = MacNetworkManager(journal: journal)

        // Crash recovery: restore any leftover DNS mutations from an interrupted previous run before accepting clients.
        var startupDNSRestoreError: String?
        do {
            try await network.restoreDNSFromJournal()
        } catch {
            let detail = error.localizedDescription
            startupDNSRestoreError = detail
            await logger.log(
                level: .error,
                message: "Startup DNS restore from journal failed: \(detail)"
            )
        }

        let coreVersions = await CoreVersionProber.probe(
            singBoxPath: config.singBoxBinaryPath,
            xrayPath: config.xrayBinaryPath
        )
        await logger.log(
            level: .info,
            message: "Detected core versions: sing-box=\(coreVersions.singBox ?? "missing"), xray=\(coreVersions.xray ?? "missing")"
        )

        let sessionConfiguration = SessionActorConfiguration(
            singBoxBinaryPath: config.singBoxBinaryPath,
            xrayBinaryPath: config.xrayBinaryPath,
            tempConfigDirectory: config.tempConfigDirectory,
            cacheDirectory: config.cacheDirectory,
            autoStopSeconds: config.autoStopSeconds
        )
        let sessionActor = SessionActor(
            configuration: sessionConfiguration,
            network: network,
            logger: logger,
            diagnosticBuffer: diagnosticBuffer
        )
        if let startupDNSRestoreError {
            await sessionActor.recordStartupDNSRestoreFailure(startupDNSRestoreError)
        }

        let server = UnixSocketServer(
            socketPath: config.socketPath,
            peerUIDPolicy: config.peerUIDPolicy,
            sessionActor: sessionActor,
            logger: logger,
            helperVersion: config.helperVersion,
            allowedClientExecutablePrefixes: config.allowedClientExecutablePrefixes,
            coresVersionProvider: { coreVersions }
        )

        let signalWaiter = ShutdownSignalWaiter()
        signalWaiter.install()

        do {
            try await server.start()
        } catch {
            await logger.log(level: .error, message: "Failed to start UnixSocketServer: \(error.localizedDescription)")
            await sessionActor.shutdown()
            signalWaiter.cancel()
            writeStderr("MavlessokHelper failed to start IPC server: \(error.localizedDescription)\n")
            Darwin.exit(EXIT_FAILURE)
        }

        let receivedSignal = await signalWaiter.wait()
        let signalName = (receivedSignal == SIGTERM) ? "SIGTERM" : "SIGINT"
        await logger.log(level: .info, message: "Received \(signalName); shutting down helper cleanly")

        await sessionActor.shutdown()
        await server.stop()
        signalWaiter.cancel()

        await logger.log(level: .info, message: "MavlessokHelper shutdown complete")
    }

    private static func ensureHelperDirectories(for config: HelperConfiguration) throws {
        let fileManager = FileManager.default
        let privateDirs = [config.stateDirectory, config.tempConfigDirectory, config.cacheDirectory]
        for dir in privateDirs {
            try fileManager.createDirectory(
                at: dir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            _ = Darwin.chmod(dir.path, 0o700)
        }

        // Remove orphaned temporary core configs (containing profile credentials) left by any abrupt SIGKILL/reboot.
        if let tempItems = try? fileManager.contentsOfDirectory(
            at: config.tempConfigDirectory,
            includingPropertiesForKeys: nil
        ) {
            for item in tempItems where item.lastPathComponent.hasPrefix("mavlessok-") && item.pathExtension == "json" {
                try? fileManager.removeItem(at: item)
            }
        }
        try fileManager.createDirectory(
            at: config.logsDirectory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o755]
        )
        _ = Darwin.chmod(config.logsDirectory.path, 0o755)
    }

    private static func writeStderr(_ text: String) {
        if let data = text.data(using: .utf8) {
            try? FileHandle.standardError.write(contentsOf: data)
        }
    }
}
