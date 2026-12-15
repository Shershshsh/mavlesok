import Darwin
import Foundation
import MavlessokCore
@testable import MavlessokHelperKit
import os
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
            gracefulTimeout: .seconds(5),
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

        #expect(stopElapsed < .seconds(3))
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
        #expect(elapsed < .seconds(5))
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
        let probeFD = Darwin.open("/dev/null", O_RDONLY)
        #expect(probeFD >= 0)
        defer { _ = Darwin.close(probeFD) }
        let probeFlags = Darwin.fcntl(probeFD, F_GETFD, 0)
        #expect(probeFlags >= 0 && (probeFlags & FD_CLOEXEC) == 0)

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

    @Test("kills same-PGID grandchild holding stdout/stderr after parent exits on SIGTERM or naturally")
    func killsSameProcessGroupGrandchildHoldingPipesAfterParentExits() async throws {
        let tempDir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: tempDir) }

        // Case A: Direct child catches TERM and exits 0 immediately, leaving a true forked
        // same-PGID grandchild ignoring TERM and holding stdout/stderr open for 30s.
        let grandchildPidFile = tempDir.appendingPathComponent("grandchild-a.pid")
        let lines = LockedLines()
        let perlCaseA = """
        $SIG{TERM} = sub { exit 0; };
        my $parent_pid = $$;
        my $child = fork();
        die "fork failed" unless defined $child;
        if ($child == 0) {
            $SIG{TERM} = 'IGNORE';
            $|=1;
            open my $fh, ">", $ARGV[0] or die $!;
            print $fh "$parent_pid:$$";
            close $fh;
            print "grandchild-ready\\n";
            select(undef, undef, undef, 30.0);
            exit 0;
        }
        select(undef, undef, undef, 30.0);
        """

        var recordedDirectA: pid_t?
        var recordedGrandchildA: pid_t?
        defer {
            if let direct = recordedDirectA, direct > 0 {
                _ = Darwin.kill(-direct, SIGKILL)
            }
            if let pid = recordedGrandchildA, pid > 0 {
                _ = Darwin.kill(pid, SIGKILL)
            }
        }

        let processA = PosixCoreProcess(
            core: .singBox,
            binaryPath: "/usr/bin/perl",
            configData: Data(#"{"secret":"grandchild-a"}"#.utf8),
            tempConfigDirectory: tempDir,
            gracefulTimeout: .milliseconds(200),
            readerDrainTimeout: .seconds(8),
            argumentsBuilder: { _ in ["-e", perlCaseA, grandchildPidFile.path] },
            onLine: { lines.append($0) }
        )

        try processA.start()
        let readyA = await waitUntil {
            lines.contains("grandchild-ready") && FileManager.default.fileExists(atPath: grandchildPidFile.path)
        }
        #expect(readyA)
        let partsA = try String(contentsOf: grandchildPidFile, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .split(separator: ":")
            .compactMap { Int32($0) }
        #expect(partsA.count == 2)
        let directPidA = try #require(partsA.first)
        let grandchildPidA = try #require(partsA.last)
        recordedDirectA = directPidA
        recordedGrandchildA = grandchildPidA
        #expect(grandchildPidA != directPidA)
        #expect(Darwin.kill(grandchildPidA, 0) == 0)

        let clock = ContinuousClock()
        let stopStartA = clock.now
        await processA.stop()
        let elapsedA = clock.now - stopStartA

        // With readerDrainTimeout == 8s and a 30s grandchild sleep, stop() can only finish < 5s
        // if SIGKILL actually killed the same-PGID grandchild and closed the pipe.
        #expect(elapsedA >= .milliseconds(150))
        #expect(elapsedA < .seconds(5))
        #expect(!processA.isRunning())
        #expect(processA.exitCode() == 0)
        #expect(try jsonFiles(in: tempDir).isEmpty)
        let grandchildDead = await waitUntil(timeout: .seconds(5)) {
            Darwin.kill(grandchildPidA, 0) == -1 && errno == ESRCH
        }
        #expect(grandchildDead)

        // Case B: Direct child forks same-PGID grandchild holding pipes & ignoring TERM, then exits 0 naturally before stop().
        let naturalPidFile = tempDir.appendingPathComponent("grandchild-b.pid")
        let linesB = LockedLines()
        let perlCaseB = """
        my $parent_pid = $$;
        my $child = fork();
        die "fork failed" unless defined $child;
        if ($child == 0) {
            $SIG{TERM} = 'IGNORE';
            $|=1;
            open my $fh, ">", $ARGV[0] or die $!;
            print $fh "$parent_pid:$$";
            close $fh;
            print "natural-grandchild-ready\\n";
            select(undef, undef, undef, 30.0);
            exit 0;
        }
        exit 0;
        """

        var recordedDirectB: pid_t?
        var recordedGrandchildB: pid_t?
        defer {
            if let direct = recordedDirectB, direct > 0 {
                _ = Darwin.kill(-direct, SIGKILL)
            }
            if let pid = recordedGrandchildB, pid > 0 {
                _ = Darwin.kill(pid, SIGKILL)
            }
        }

        let processB = PosixCoreProcess(
            core: .singBox,
            binaryPath: "/usr/bin/perl",
            configData: Data(#"{"secret":"grandchild-b"}"#.utf8),
            tempConfigDirectory: tempDir,
            gracefulTimeout: .milliseconds(200),
            readerDrainTimeout: .seconds(8),
            argumentsBuilder: { _ in ["-e", perlCaseB, naturalPidFile.path] },
            onLine: { linesB.append($0) }
        )

        try processB.start()
        let readyB = await waitUntil {
            linesB.contains("natural-grandchild-ready") && FileManager.default.fileExists(atPath: naturalPidFile.path)
        }
        #expect(readyB)
        let partsB = try String(contentsOf: naturalPidFile, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .split(separator: ":")
            .compactMap { Int32($0) }
        #expect(partsB.count == 2)
        let directPidB = try #require(partsB.first)
        let grandchildPidB = try #require(partsB.last)
        recordedDirectB = directPidB
        recordedGrandchildB = grandchildPidB
        #expect(grandchildPidB != directPidB)
        #expect(Darwin.kill(grandchildPidB, 0) == 0)

        // Deterministically wait for the direct child to exit naturally (WNOWAIT avoids reaping it before stop()).
        let directChildExitedWithoutReap = await waitUntil(timeout: .seconds(5), pollInterval: .milliseconds(5)) {
            var info = siginfo_t()
            let rc = Darwin.waitid(P_PID, id_t(directPidB), &info, WEXITED | WNOHANG | WNOWAIT)
            return rc == 0 && info.si_pid == directPidB
        }
        #expect(directChildExitedWithoutReap)

        let stopStartB = clock.now
        await processB.stop()
        let elapsedB = clock.now - stopStartB

        #expect(elapsedB >= .milliseconds(150))
        #expect(elapsedB < .seconds(5))
        #expect(!processB.isRunning())
        #expect(processB.exitCode() == 0)
        #expect(try jsonFiles(in: tempDir).isEmpty)
        let naturalGrandchildDead = await waitUntil(timeout: .seconds(5)) {
            Darwin.kill(grandchildPidB, 0) == -1 && errno == ESRCH
        }
        #expect(naturalGrandchildDead)
    }

    @Test("stop() unlinks temp config immediately and returns within bounded drain timeout when escaped descendant holds pipe")
    func stopUnlinksConfigAndReturnsPromptlyWhenEscapedDescendantHoldsPipe() async throws {
        let tempDir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let escapedPidFile = tempDir.appendingPathComponent("escaped.pid")
        let lines = LockedLines()
        // Child spawns a new-session (POSIX::setsid) grandchild keeping stdout open for 3s.
        let perlProgram = """
        use POSIX qw(setsid);
        my $pid = fork();
        die "fork failed" unless defined $pid;
        if ($pid == 0) {
            setsid();
            open my $fh, ">", $ARGV[0] or die $!;
            print $fh $$;
            close $fh;
            select(undef, undef, undef, 4.5);
            print "late-eof-line\\n";
            exit 0;
        }
        $|=1;
        print "parent-ready\\n";
        select(undef, undef, undef, 30.0);
        """

        var escapedPID: pid_t?
        defer {
            if let pid = escapedPID, pid > 0 {
                _ = Darwin.kill(pid, SIGKILL)
            }
        }

        let process = PosixCoreProcess(
            core: .singBox,
            binaryPath: "/usr/bin/perl",
            configData: Data(#"{"secret":"escaped"}"#.utf8),
            tempConfigDirectory: tempDir,
            gracefulTimeout: .milliseconds(100),
            readerDrainTimeout: .milliseconds(600),
            argumentsBuilder: { _ in ["-e", perlProgram, escapedPidFile.path] },
            onLine: { lines.append($0) }
        )

        try process.start()
        let ready = await waitUntil {
            lines.contains("parent-ready") && FileManager.default.fileExists(atPath: escapedPidFile.path)
        }
        #expect(ready)
        if let pidString = try? String(contentsOf: escapedPidFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
           let parsed = Int32(pidString) {
            escapedPID = parsed
        }
        let pid = try #require(escapedPID)

        let clock = ContinuousClock()
        let stopStart = clock.now
        let stopTask = Task {
            await process.stop()
        }

        // Temp config must be unlinked immediately after terminateAndReap, BEFORE readerDrainTimeout (600ms) completes.
        let unlinkedWhileDraining = await waitUntil(timeout: .milliseconds(500), pollInterval: .milliseconds(10)) {
            ((try? self.jsonFiles(in: tempDir)) ?? [tempDir]).isEmpty
        }
        #expect(unlinkedWhileDraining)

        await stopTask.value
        let stopElapsed = clock.now - stopStart

        // stop() must return promptly after readerDrainTimeout instead of waiting 4.5s for the escaped grandchild's pipe EOF.
        #expect(stopElapsed >= .milliseconds(500))
        #expect(stopElapsed < .seconds(3))
        #expect(try jsonFiles(in: tempDir).isEmpty)
        #expect(!process.isRunning())
        // Escaped grandchild is still alive when stop() returns, then finishes later (testing safe late EOF).
        #expect(Darwin.kill(pid, 0) == 0)

        let lateEOFReached = await waitUntil(timeout: .seconds(8)) {
            Darwin.kill(pid, 0) != 0 && errno == ESRCH
        }
        #expect(lateEOFReached)

        // Also verify late EOF arriving AFTER PosixCoreProcess deinit does not crash or leak config.
        let deinitPidFile = tempDir.appendingPathComponent("escaped-deinit.pid")
        var deinitEscapedPID: pid_t?
        defer {
            if let pid = deinitEscapedPID, pid > 0 {
                _ = Darwin.kill(pid, SIGKILL)
            }
        }
        deinitEscapedPID = try await launchStopAndDropWithEscapedDescendant(
            tempDir: tempDir,
            pidFile: deinitPidFile,
            perlProgram: perlProgram
        )
        let dPid = try #require(deinitEscapedPID)
        let deinitLateEOFReached = await waitUntil(timeout: .seconds(5)) {
            Darwin.kill(dPid, 0) != 0 && errno == ESRCH
        }
        #expect(deinitLateEOFReached)
        #expect(try jsonFiles(in: tempDir).isEmpty)
    }

    private func launchStopAndDropWithEscapedDescendant(
        tempDir: URL,
        pidFile: URL,
        perlProgram: String
    ) async throws -> pid_t {
        let lines = LockedLines()
        let process = PosixCoreProcess(
            core: .singBox,
            binaryPath: "/usr/bin/perl",
            configData: Data(#"{"secret":"escaped-deinit"}"#.utf8),
            tempConfigDirectory: tempDir,
            gracefulTimeout: .milliseconds(80),
            readerDrainTimeout: .milliseconds(120),
            argumentsBuilder: { _ in ["-e", perlProgram, pidFile.path] },
            onLine: { lines.append($0) }
        )
        try process.start()
        let ready = await waitUntil {
            lines.contains("parent-ready") && FileManager.default.fileExists(atPath: pidFile.path)
        }
        #expect(ready)
        let pidString = try String(contentsOf: pidFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        let escapedPID = try #require(Int32(pidString))
        await process.stop()
        #expect(try jsonFiles(in: tempDir).isEmpty)
        #expect(Darwin.kill(escapedPID, 0) == 0)
        return escapedPID
    }

    @Test("concurrent stop() racing against start() during starting phase never leaks child process or temp config")
    func concurrentStopDuringStartingDoesNotLeakChildOrConfig() async throws {
        let tempDir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: tempDir) }

        // Case A: stop() wins during .starting before posix_spawn.
        let spawnedPidFile = tempDir.appendingPathComponent("raced-child.pid")
        let enteredBuilder = OSAllocatedUnfairLock(initialState: false)
        let stopAttempted = DispatchSemaphore(value: 0)

        let script = """
        printf '%s\n' "$$" > '\(spawnedPidFile.path)'
        sleep 10
        """

        let process = PosixCoreProcess(
            core: .singBox,
            binaryPath: "/bin/sh",
            configData: Data(#"{"secret":"race"}"#.utf8),
            tempConfigDirectory: tempDir,
            argumentsBuilder: { _ in
                enteredBuilder.withLock { $0 = true }
                _ = stopAttempted.wait(timeout: .now() + .seconds(2))
                return ["-c", script]
            },
            onLine: { _ in }
        )

        let startTask = Task.detached { () -> Error? in
            do {
                try process.start()
                return nil
            } catch {
                return error
            }
        }

        let gotToBuilder = await waitUntil(timeout: .seconds(2), pollInterval: .milliseconds(5)) {
            enteredBuilder.withLock { $0 }
        }
        #expect(gotToBuilder)

        let stopTask = Task {
            await process.stop()
        }
        let stopEnteredStarting = await waitUntil(timeout: .seconds(5), pollInterval: .milliseconds(5)) {
            process.isStopRequestedForTesting
        }
        #expect(stopEnteredStarting)
        stopAttempted.signal()

        let startError = await startTask.value
        await stopTask.value

        #expect((startError as? CoreProcessError) == .cancelledByStop)
        #expect(!process.isRunning())
        #expect(try jsonFiles(in: tempDir).isEmpty)

        if let pidString = try? String(contentsOf: spawnedPidFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
           let leakedPID = Int32(pidString) {
            _ = Darwin.kill(leakedPID, SIGKILL)
            Issue.record("Child process \(leakedPID) was spawned and leaked despite concurrent stop()")
        }

        // Case B: stop() arrives immediately after posix_spawn, before transitioning to .running.
        let postSpawnPidFile = tempDir.appendingPathComponent("post-spawn-raced.pid")
        let enteredAfterSpawn = OSAllocatedUnfairLock(initialState: false)
        let stopSignalledAfterSpawn = DispatchSemaphore(value: 0)
        let postSpawnSignals = OSAllocatedUnfairLock(initialState: [(pid_t, Int32)]())

        let postSpawnProcess = PosixCoreProcess(
            core: .singBox,
            binaryPath: "/bin/sh",
            configData: Data(#"{"secret":"post-spawn-race"}"#.utf8),
            tempConfigDirectory: tempDir,
            argumentsBuilder: { _ in
                ["-c", "printf '%s\\n' \"$$\" > '\(postSpawnPidFile.path)'; sleep 10"]
            },
            afterSpawnHook: {
                enteredAfterSpawn.withLock { $0 = true }
                _ = stopSignalledAfterSpawn.wait(timeout: .now() + .seconds(2))
            },
            signalSender: { pid, sig in
                postSpawnSignals.withLock { $0.append((pid, sig)) }
                PosixCoreProcess.sendSignalToProcessGroup(pid: pid, signal: sig)
            },
            onLine: { _ in }
        )

        let postSpawnStartTask = Task.detached { () -> Error? in
            do {
                try postSpawnProcess.start()
                return nil
            } catch {
                return error
            }
        }

        let gotToAfterSpawn = await waitUntil(timeout: .seconds(2), pollInterval: .milliseconds(5)) {
            enteredAfterSpawn.withLock { $0 }
        }
        #expect(gotToAfterSpawn)

        let postSpawnStopTask = Task {
            await postSpawnProcess.stop()
        }
        let postSpawnStopRequested = await waitUntil(timeout: .seconds(5), pollInterval: .milliseconds(5)) {
            postSpawnProcess.isStopRequestedForTesting
        }
        #expect(postSpawnStopRequested)
        stopSignalledAfterSpawn.signal()

        let postSpawnError = await postSpawnStartTask.value
        await postSpawnStopTask.value

        #expect((postSpawnError as? CoreProcessError) == .cancelledByStop)
        #expect(!postSpawnProcess.isRunning())
        #expect(try jsonFiles(in: tempDir).isEmpty)
        let sentKillInPostSpawn = postSpawnSignals.withLock { $0.contains(where: { $0.1 == SIGKILL }) }
        #expect(sentKillInPostSpawn)

        if let pidString = try? String(contentsOf: postSpawnPidFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
           let spawnedPID = Int32(pidString) {
            let dead = await waitUntil(timeout: .seconds(5)) {
                Darwin.kill(spawnedPID, 0) != 0 && errno == ESRCH
            }
            if !dead {
                _ = Darwin.kill(spawnedPID, SIGKILL)
            }
            #expect(dead)
        }

        // Case C: Unhooked concurrent start() / stop() stress iterations never leak a child process or config.
        for iteration in 0..<20 {
            let stressPidFile = tempDir.appendingPathComponent("stress-\(iteration).pid")
            let stressProcess = PosixCoreProcess(
                core: .singBox,
                binaryPath: "/bin/sh",
                configData: Data(#"{"secret":"stress"}"#.utf8),
                tempConfigDirectory: tempDir,
                gracefulTimeout: .milliseconds(100),
                readerDrainTimeout: .milliseconds(100),
                argumentsBuilder: { _ in
                    ["-c", "printf '%s\\n' \"$$\" > '\(stressPidFile.path)'; sleep 10"]
                },
                onLine: { _ in }
            )

            let sStart = Task.detached {
                try? stressProcess.start()
            }
            let sStop = Task.detached {
                await stressProcess.stop()
            }
            _ = await sStart.value
            _ = await sStop.value

            #expect(!stressProcess.isRunning())
            #expect(try jsonFiles(in: tempDir).isEmpty)
            if let pidString = try? String(contentsOf: stressPidFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
               let pid = Int32(pidString) {
                let dead = await waitUntil(timeout: .seconds(5)) {
                    Darwin.kill(pid, 0) != 0 && errno == ESRCH
                }
                if !dead {
                    _ = Darwin.kill(pid, SIGKILL)
                }
                #expect(dead)
            }
        }
    }

    @Test("signalProcessGroup never signals after reapIfExitedLocked marks reaped = true")
    func signalProcessGroupNeverSignalsAfterReapIfExitedLocked() async throws {
        let tempDir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: tempDir) }

        // Deterministic verification: reapIfExitedLocked sets reaped = true; subsequent signal attempts send 0 signals.
        let recordedSignals = OSAllocatedUnfairLock(initialState: [(pid_t, Int32)]())
        let process = PosixCoreProcess(
            core: .singBox,
            binaryPath: "/bin/sh",
            configData: Data("{}".utf8),
            tempConfigDirectory: tempDir,
            argumentsBuilder: { _ in ["-c", "exit 0"] },
            signalSender: { pid, sig in
                recordedSignals.withLock { $0.append((pid, sig)) }
                PosixCoreProcess.sendSignalToProcessGroup(pid: pid, signal: sig)
            },
            onLine: { _ in }
        )

        try process.start()
        let reaped = await waitUntil { process.reapIfExitedForTesting() }
        #expect(reaped)
        #expect(!process.isRunning())
        #expect(process.exitCode() == 0)

        #expect(!process.signalProcessGroupIfAliveForTesting(signal: SIGTERM))
        #expect(!process.signalProcessGroupIfAliveForTesting(signal: SIGKILL))
        await process.stop()

        #expect(recordedSignals.withLock { $0.isEmpty })
        #expect(try jsonFiles(in: tempDir).isEmpty)

        // Concurrent stress: isRunning(), exitCode(), and stop() racing on quick-exiting processes
        // must never invoke Darwin.kill after waitpid has reaped the child.
        let signaledAfterReap = OSAllocatedUnfairLock(initialState: false)
        for _ in 0..<25 {
            let raceProcess = PosixCoreProcess(
                core: .singBox,
                binaryPath: "/bin/sh",
                configData: Data("{}".utf8),
                tempConfigDirectory: tempDir,
                gracefulTimeout: .milliseconds(50),
                readerDrainTimeout: .milliseconds(50),
                argumentsBuilder: { _ in ["-c", "exit 0"] },
                signalSender: { pid, sig in
                    var info = siginfo_t()
                    let check = Darwin.waitid(P_PID, id_t(pid), &info, WEXITED | WNOHANG | WNOWAIT)
                    if check != 0 {
                        signaledAfterReap.withLock { $0 = true }
                    }
                    PosixCoreProcess.sendSignalToProcessGroup(pid: pid, signal: sig)
                },
                onLine: { _ in }
            )

            try raceProcess.start()
            await withTaskGroup(of: Void.self) { group in
                group.addTask {
                    for _ in 0..<20 {
                        _ = raceProcess.isRunning()
                        _ = raceProcess.exitCode()
                        await Task.yield()
                    }
                }
                group.addTask {
                    await raceProcess.stop()
                }
            }
            #expect(try jsonFiles(in: tempDir).isEmpty)
        }

        #expect(!signaledAfterReap.withLock { $0 })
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
