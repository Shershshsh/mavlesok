import Darwin
import Foundation
import MavlessokCore
@testable import MavlessokHelperKit
import Testing

@Suite("CoreProcess")
struct CoreProcessTests {
    private func makeTempDirectory() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .resolvingSymlinksInPath()
            .appendingPathComponent("mavlessok-core-process-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func jsonFiles(in directory: URL) throws -> [URL] {
        try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "json" }
    }

    private func waitUntil(
        timeout: Duration = .seconds(3),
        pollInterval: Duration = .milliseconds(15),
        condition: @Sendable () -> Bool
    ) async -> Bool {
        let clock = ContinuousClock()
        let deadline = clock.now + timeout
        while clock.now < deadline {
            if condition() {
                return true
            }
            try? await Task.sleep(for: pollInterval)
        }
        return condition()
    }

    @Test("defaultArguments and childEnvironment match sing-box and xray specifications")
    func defaultArgumentsAndEnvironment() {
        let singBoxArgs = PosixCoreProcess.defaultArguments(for: .singBox, configPath: "/tmp/sb.json")
        #expect(singBoxArgs == ["run", "--disable-color", "-c", "/tmp/sb.json"])

        let xrayArgs = PosixCoreProcess.defaultArguments(for: .xray, configPath: "/tmp/xr.json")
        #expect(xrayArgs == ["run", "-c", "/tmp/xr.json"])

        let baseEnv = ["PATH": "/usr/bin:/bin", "XRAY_LOCATION_ASSET": "/wrong/path"]
        let singBoxEnv = PosixCoreProcess.childEnvironment(
            for: .singBox,
            binaryPath: "/opt/cores/sing-box",
            baseEnvironment: baseEnv
        )
        #expect(singBoxEnv["PATH"] == "/usr/bin:/bin")

        let xrayEnv = PosixCoreProcess.childEnvironment(
            for: .xray,
            binaryPath: "/opt/cores/xray",
            baseEnvironment: baseEnv
        )
        #expect(xrayEnv["XRAY_LOCATION_ASSET"] == "/opt/cores")
    }

    @Test("starts with 0600 temp config, parses stderr readiness, stops gracefully on SIGTERM, and removes config")
    func startsWith0600ConfigAndStopsGracefullyOnSigTerm() async throws {
        let tempDir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let configData = Data(#"{"secret":"test-token-123"}"#.utf8)
        let lines = LockedLines()

        let script = """
        trap 'kill $child 2>/dev/null; exit 0' TERM
        printf '+0400 2026-12-11 00:33:24 INFO sing-box started (0.02s)\\n' >&2
        printf 'stdout-ready config=%s\\n' "$1"
        sleep 30 &
        child=$!
        wait $child
        """

        let process = PosixCoreProcess(
            core: .singBox,
            binaryPath: "/bin/sh",
            configData: configData,
            tempConfigDirectory: tempDir,
            gracefulTimeout: .milliseconds(2500),
            argumentsBuilder: { configPath in
                ["-c", script, "sh", configPath]
            },
            onLine: { line in
                lines.append(line)
            }
        )

        try process.start()
        #expect(process.isRunning())
        #expect(process.exitCode() == nil)

        // Verify temp config exists on disk with exact 0600 permissions and matching bytes.
        let configsBeforeStop = try jsonFiles(in: tempDir)
        #expect(configsBeforeStop.count == 1)
        let configURL = try #require(configsBeforeStop.first)
        #expect(try Data(contentsOf: configURL) == configData)

        var st = stat()
        let statResult = Darwin.lstat(configURL.path, &st)
        #expect(statResult == 0)
        #expect((st.st_mode & 0o777) == 0o600)

        let readyObserved = await waitUntil {
            process.currentSignals().ready && lines.contains(where: { $0.contains("stdout-ready config=") })
        }
        #expect(readyObserved)
        let expectedConfigPath = tempDir.appendingPathComponent(configURL.lastPathComponent).path
        #expect(
            lines.contains(where: { $0.contains("stdout-ready config=\(expectedConfigPath)") }),
            "expectedConfigPath=\(expectedConfigPath) lines=\(lines.snapshot())"
        )

        let clock = ContinuousClock()
        let stopStart = clock.now
        await process.stop()
        let stopElapsed = clock.now - stopStart

        #expect(stopElapsed < .milliseconds(1500))
        #expect(!process.isRunning())
        #expect(process.exitCode() == 0)
        #expect(try jsonFiles(in: tempDir).isEmpty)

        // Calling stop() again (and concurrently) must be idempotent.
        await withTaskGroup(of: Void.self) { group in
            group.addTask { await process.stop() }
            group.addTask { await process.stop() }
        }
        #expect(!process.isRunning())
        #expect(process.exitCode() == 0)
    }

    @Test("escalates to SIGKILL on process group after gracefulTimeout when SIGTERM is ignored and removes config")
    func escalatesToSigKillAfterGracefulTimeoutWhenSigTermIgnored() async throws {
        let tempDir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let lines = LockedLines()
        let script = """
        trap '' TERM
        printf 'ignored-term-ready\n'
        sleep 30 &
        wait
        """

        let process = PosixCoreProcess(
            core: .singBox,
            binaryPath: "/bin/sh",
            configData: Data("{}".utf8),
            tempConfigDirectory: tempDir,
            gracefulTimeout: .milliseconds(300),
            argumentsBuilder: { _ in
                ["-c", script]
            },
            onLine: { line in
                lines.append(line)
            }
        )

        try process.start()
        let ready = await waitUntil { lines.contains("ignored-term-ready") }
        #expect(ready)
        #expect(process.isRunning())
        #expect(try jsonFiles(in: tempDir).count == 1)

        let clock = ContinuousClock()
        let stopStart = clock.now
        await process.stop()
        let elapsed = clock.now - stopStart

        // Must wait at least ~gracefulTimeout (300ms) and terminate whole group well before 30s sleep.
        #expect(elapsed >= .milliseconds(250))
        #expect(elapsed < .seconds(3))
        #expect(!process.isRunning())
        #expect(process.exitCode() == 128 + SIGKILL)
        #expect(try jsonFiles(in: tempDir).isEmpty)
    }

    @Test("drains high-volume stdout and stderr concurrently without pipe buffer deadlock")
    func drainsHighVolumeStdoutAndStderrConcurrentlyWithoutDeadlock() async throws {
        let tempDir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let lines = LockedLines()
        let payload = String(repeating: "A", count: 120)
        // Write 1,500 lines (~190 KiB) on stderr and 1,500 lines (~190 KiB) on stdout simultaneously.
        let script = """
        (
          i=1
          while [ $i -le 1500 ]; do
            printf 'ERR:%04d:%s\n' "$i" '\(payload)' >&2
            i=$((i + 1))
          done
        ) &
        err_pid=$!
        i=1
        while [ $i -le 1500 ]; do
          printf 'OUT:%04d:%s\n' "$i" '\(payload)'
          i=$((i + 1))
        done
        wait $err_pid
        printf '2026/12/11 00:33:52.444399 [Warning] core: Xray 26.11.9 started\n'
        """

        let process = PosixCoreProcess(
            core: .xray,
            binaryPath: "/bin/sh",
            configData: Data("{}".utf8),
            tempConfigDirectory: tempDir,
            argumentsBuilder: { _ in ["-c", script] },
            onLine: { line in
                lines.append(line)
            }
        )

        try process.start()
        let exited = await waitUntil(timeout: .seconds(10)) { !process.isRunning() }
        #expect(exited)

        await process.stop()
        #expect(process.exitCode() == 0)
        #expect(process.currentSignals().ready)

        let captured = lines.snapshot()
        let outLines = captured.filter { $0.hasPrefix("OUT:") }
        let errLines = captured.filter { $0.hasPrefix("ERR:") }
        #expect(outLines.count == 1500)
        #expect(errLines.count == 1500)
        #expect(outLines.first?.hasPrefix("OUT:0001:") == true)
        #expect(outLines.last?.hasPrefix("OUT:1500:") == true)
        #expect(errLines.first?.hasPrefix("ERR:0001:") == true)
        #expect(errLines.last?.hasPrefix("ERR:1500:") == true)
        #expect(try jsonFiles(in: tempDir).isEmpty)
    }

    @Test("sets XRAY_LOCATION_ASSET, populates XrayAccessLogParser, and captures FATAL + natural exitCode")
    func setsXrayLocationAssetParsesAccessLogsAndCapturesNaturalExit() async throws {
        let tempDir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let lines = LockedLines()
        let script = """
        printf 'ASSET=%s\n' "$XRAY_LOCATION_ASSET"
        printf '2026/12/11 00:33:52.444399 [Warning] core: Xray 26.11.9 started\n'
        printf '2026/12/11 00:33:52.598119 from tcp:172.28.240.1:56424 accepted tcp:youtube.com:443 [tun-in -> proxy]\n'
        printf '2026/12/11 00:34:00.000000 [Info] [tun] update interface en0\n'
        printf 'FATAL simulated xray crash\n' >&2
        exit 42
        """

        let process = PosixCoreProcess(
            core: .xray,
            binaryPath: "/bin/sh",
            configData: Data("{}".utf8),
            tempConfigDirectory: tempDir,
            argumentsBuilder: { _ in ["-c", script] },
            onLine: { line in
                lines.append(line)
            }
        )

        try process.start()
        let exited = await waitUntil { !process.isRunning() }
        #expect(exited)
        #expect(process.exitCode() == 42)

        // Calling stop() after natural exit must drain remaining pipe data and unlink temp config.
        await process.stop()
        #expect(process.exitCode() == 42)
        #expect(try jsonFiles(in: tempDir).isEmpty)

        #expect(lines.contains("ASSET=/bin"))

        let signals = process.currentSignals()
        #expect(signals.ready)
        #expect(signals.route == true)
        #expect(signals.routeGeneration == 1)
        #expect(signals.fatal == "FATAL simulated xray crash")

        let connections = process.xrayConnectionsSnapshot()
        #expect(connections.count == 1)
        #expect(connections.first?.chains == ["proxy"])
        #expect(connections.first?.rule == "rule")
        #expect(connections.first?.metadata.host == "youtube.com")
        #expect(connections.first?.metadata.destinationPort == 443)
    }

    @Test("closes leaked descriptors via POSIX_SPAWN_CLOEXEC_DEFAULT and cleans up on spawn failure or deinit")
    func enforcesCloexecDefaultAndCleansUpOnFailureAndDeinit() async throws {
        let tempDir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: tempDir) }

        // 1. Verify parent descriptors without FD_CLOEXEC are closed in child via POSIX_SPAWN_CLOEXEC_DEFAULT.
        let devNullFD = Darwin.open("/dev/null", O_RDONLY)
        #expect(devNullFD >= 0)
        let probeFD: Int32 = 19
        let dupRes = Darwin.dup2(devNullFD, probeFD)
        Darwin.close(devNullFD)
        #expect(dupRes == probeFD)
        defer { _ = Darwin.close(probeFD) }

        let lines = LockedLines()
        let cloexecProcess = PosixCoreProcess(
            core: .singBox,
            binaryPath: "/bin/sh",
            configData: Data("{}".utf8),
            tempConfigDirectory: tempDir,
            argumentsBuilder: { _ in
                ["-c", "if ( : <&\(probeFD) ) 2>/dev/null; then echo LEAKED; else echo ISOLATED; fi; read stdin_line && echo STDIN_NOT_EOF || echo STDIN_EOF"]
            },
            onLine: { line in
                lines.append(line)
            }
        )
        try cloexecProcess.start()
        let cloexecExited = await waitUntil { !cloexecProcess.isRunning() }
        #expect(cloexecExited)
        await cloexecProcess.stop()
        #expect(lines.contains("ISOLATED"))
        #expect(lines.contains("STDIN_EOF"))
        #expect(try jsonFiles(in: tempDir).isEmpty)

        // 2. Verify start() failure removes temp config and leaves clean state; double start throws.
        let missingProcess: any CoreProcessProtocol = PosixCoreProcess(
            core: .singBox,
            binaryPath: "/nonexistent/mavlessok-missing-core-\(UUID().uuidString)",
            configData: Data("{}".utf8),
            tempConfigDirectory: tempDir,
            onLine: { _ in }
        )
        #expect(throws: CoreProcessError.self) {
            try missingProcess.start()
        }
        #expect(throws: CoreProcessError.alreadyStarted) {
            try missingProcess.start()
        }
        #expect(!missingProcess.isRunning())
        #expect(missingProcess.exitCode() == nil)
        #expect(try jsonFiles(in: tempDir).isEmpty)
        await missingProcess.stop()

        let doubleStartProcess = PosixCoreProcess(
            core: .singBox,
            binaryPath: "/bin/sh",
            configData: Data("{}".utf8),
            tempConfigDirectory: tempDir,
            argumentsBuilder: { _ in ["-c", "sleep 30"] },
            onLine: { _ in }
        )
        try doubleStartProcess.start()
        #expect(throws: CoreProcessError.alreadyStarted) {
            try doubleStartProcess.start()
        }
        await doubleStartProcess.stop()
        #expect(throws: CoreProcessError.alreadyStarted) {
            try doubleStartProcess.start()
        }

        // 3. Verify POSIX_SPAWN_SETSIGMASK clears thread-blocked signals in spawned child.
        try await verifySpawnResetsBlockedSignalMask(tempDir: tempDir)

        // 4. Verify deinit kills running child and unlinks temp config if owner drops process without stop().
        try launchAndDropWithoutStop(tempDir: tempDir)
        let configCleanedInDeinit = await waitUntil {
            ((try? jsonFiles(in: tempDir)) ?? [tempDir]).isEmpty
        }
        #expect(configCleanedInDeinit)
    }

    private func verifySpawnResetsBlockedSignalMask(tempDir: URL) async throws {
        let lines = LockedLines()
        let process = PosixCoreProcess(
            core: .singBox,
            binaryPath: "/bin/sh",
            configData: Data("{}".utf8),
            tempConfigDirectory: tempDir,
            argumentsBuilder: { _ in ["-c", "kill -USR1 $$; printf 'SURVIVED\\n'"] },
            onLine: { line in
                lines.append(line)
            }
        )

        var blocked = sigset_t()
        sigemptyset(&blocked)
        sigaddset(&blocked, SIGUSR1)
        var previousMask = sigset_t()
        #expect(Darwin.pthread_sigmask(SIG_BLOCK, &blocked, &previousMask) == 0)
        do {
            try process.start()
        } catch {
            _ = Darwin.pthread_sigmask(SIG_SETMASK, &previousMask, nil)
            throw error
        }
        #expect(Darwin.pthread_sigmask(SIG_SETMASK, &previousMask, nil) == 0)

        let exited = await waitUntil { !process.isRunning() }
        #expect(exited)
        await process.stop()
        #expect(process.exitCode() == 128 + SIGUSR1)
        #expect(!lines.contains("SURVIVED"))
        #expect(try jsonFiles(in: tempDir).isEmpty)
    }

    private func launchAndDropWithoutStop(tempDir: URL) throws {
        let orphan = PosixCoreProcess(
            core: .singBox,
            binaryPath: "/bin/sh",
            configData: Data(#"{"orphan":true}"#.utf8),
            tempConfigDirectory: tempDir,
            argumentsBuilder: { _ in ["-c", "sleep 30"] },
            onLine: { _ in }
        )
        try orphan.start()
        #expect(orphan.isRunning())
        #expect(try jsonFiles(in: tempDir).count == 1)
    }
}

private final class LockedLines: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String] = []

    func append(_ line: String) {
        lock.withLock {
            storage.append(line)
        }
    }

    func contains(_ target: String) -> Bool {
        lock.withLock {
            storage.contains(target)
        }
    }

    func contains(where predicate: (String) -> Bool) -> Bool {
        lock.withLock {
            storage.contains(where: predicate)
        }
    }

    func snapshot() -> [String] {
        lock.withLock {
            storage
        }
    }
}
