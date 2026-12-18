import Darwin
import Foundation
import MavlessokCore
@testable import MavlessokHelperKit
import Testing

@Suite("RollingLogger")
struct RollingLoggerTests {
    private func makeTempDirectory() throws -> URL {
        let base = FileManager.default.temporaryDirectory
        let dir = base.appendingPathComponent("mavlessok-rolling-logger-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    @Test("prunes_old_debug_and_legacy_timestamped_logs")
    func prunesOldDebugAndLegacyTimestampedLogs() throws {
        let dir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }

        try RollingLogger.setDebugMarker(enabled: true, in: dir)

        let latestURL = dir.appendingPathComponent("mavlessok-helper_latest.log")
        let latestBackupURL = dir.appendingPathComponent("mavlessok-helper_latest.1.log")
        try Data("latest-content\n".utf8).write(to: latestURL)
        try Data("backup-content\n".utf8).write(to: latestBackupURL)

        let baseDate = Date(timeIntervalSince1970: 1_760_000_000)
        var oldFilesByIndex: [Int: URL] = [:]
        for index in 1...10 {
            let name = String(format: "mavlessok-helper_debug_20261010_0000%02d_000.log", index)
            let fileURL = dir.appendingPathComponent(name)
            try Data("debug-\(index)\n".utf8).write(to: fileURL)
            let mtime = baseDate.addingTimeInterval(TimeInterval(index * 60))
            try FileManager.default.setAttributes([.modificationDate: mtime], ofItemAtPath: fileURL.path)
            oldFilesByIndex[index] = fileURL
        }

        let logger = RollingLogger(logsDirectory: dir, maxDebugFiles: 6)
        #expect(logger.isDebugEnabled == true)

        let contents = try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
        let debugFiles = contents.filter {
            $0.lastPathComponent.hasPrefix("mavlessok-helper_debug_") && $0.pathExtension == "log"
        }

        // 5 newest pre-existing debug files + 1 newly opened active debug file = 6 total.
        #expect(debugFiles.count == 6)

        for index in 1...5 {
            if let oldURL = oldFilesByIndex[index] {
                #expect(!FileManager.default.fileExists(atPath: oldURL.path))
            }
        }
        for index in 6...10 {
            if let keptURL = oldFilesByIndex[index] {
                #expect(FileManager.default.fileExists(atPath: keptURL.path))
            }
        }

        #expect(FileManager.default.fileExists(atPath: latestURL.path))
        #expect(FileManager.default.fileExists(atPath: latestBackupURL.path))
        #expect(try String(contentsOf: latestURL, encoding: .utf8) == "latest-content\n")
        #expect(try String(contentsOf: latestBackupURL, encoding: .utf8) == "backup-content\n")
    }

    @Test("rotates normal latest log on startup and when exceeding maxBytes")
    func rotatesNormalLatestLogOnStartupAndMaxBytes() async throws {
        let dir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }

        let latestURL = dir.appendingPathComponent("mavlessok-helper_latest.log")
        let backupURL = dir.appendingPathComponent("mavlessok-helper_latest.1.log")
        try Data("previous-launch-line\n".utf8).write(to: latestURL)

        let logger = RollingLogger(logsDirectory: dir, maxBytes: 512)
        #expect(logger.isDebugEnabled == false)

        // Startup must rotate pre-existing latest.log -> latest.1.log
        #expect(FileManager.default.fileExists(atPath: backupURL.path))
        #expect(try String(contentsOf: backupURL, encoding: .utf8) == "previous-launch-line\n")

        let payload = String(repeating: "x", count: 140)
        for index in 1...3 {
            await logger.log(level: .info, message: "entry-\(index)-\(payload)")
        }

        let firstLatestText = try String(contentsOf: latestURL, encoding: .utf8)
        let firstBackupText = try String(contentsOf: backupURL, encoding: .utf8)
        #expect(firstBackupText.contains("entry-1-"))
        #expect(firstBackupText.contains("entry-2-"))
        #expect(firstLatestText.contains("entry-3-"))

        for index in 4...6 {
            await logger.log(level: .info, message: "entry-\(index)-\(payload)")
        }

        let latestText = try String(contentsOf: latestURL, encoding: .utf8)
        let backupText = try String(contentsOf: backupURL, encoding: .utf8)

        #expect(backupText.contains("entry-3-"))
        #expect(backupText.contains("entry-4-"))
        #expect(!backupText.contains("entry-1-"))
        #expect(latestText.contains("entry-5-"))
        #expect(latestText.contains("entry-6-"))

        let latestSize = try FileManager.default.attributesOfItem(atPath: latestURL.path)[.size] as? UInt64 ?? 0
        let backupSize = try FileManager.default.attributesOfItem(atPath: backupURL.path)[.size] as? UInt64 ?? 0
        #expect(latestSize <= 512)
        #expect(backupSize <= 512)
    }

    @Test("skips core and debug lines without debug.enabled and writes formatted core lines with marker")
    func skipsCoreAndDebugLinesWithoutMarkerAndFormatsWithMarker() async throws {
        let dir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }

        let normalLogger = RollingLogger(logsDirectory: dir)
        #expect(normalLogger.isDebugEnabled == false)

        await normalLogger.log(level: .info, message: "helper booted")
        await normalLogger.log(level: .debug, message: "hidden-debug")
        await normalLogger.logCoreLine(sessionID: 1, core: .singBox, line: "hidden-core-line")

        let latestURL = dir.appendingPathComponent("mavlessok-helper_latest.log")
        let normalContent = try String(contentsOf: latestURL, encoding: .utf8)
        #expect(normalContent.contains("helper booted"))
        #expect(!normalContent.contains("hidden-debug"))
        #expect(!normalContent.contains("hidden-core-line"))

        try RollingLogger.setDebugMarker(enabled: true, in: dir)
        #expect(FileManager.default.fileExists(atPath: dir.appendingPathComponent("debug.enabled").path))

        let debugLogger = RollingLogger(logsDirectory: dir)
        #expect(debugLogger.isDebugEnabled == true)

        await debugLogger.log(level: .debug, message: "visible-debug")
        await debugLogger.logCoreLine(sessionID: 1, core: .singBox, line: "singbox started")
        await debugLogger.logCoreLine(sessionID: 2, core: .xray, line: "xray started")

        let debugFiles = try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
            .filter { $0.lastPathComponent.hasPrefix("mavlessok-helper_debug_") && $0.pathExtension == "log" }
        #expect(debugFiles.count == 1)

        let debugContent = try String(contentsOf: debugFiles[0], encoding: .utf8)
        #expect(debugContent.contains("visible-debug"))
        #expect(debugContent.contains("[session=1 sing-box] singbox started"))
        #expect(debugContent.contains("[session=2 xray] xray started"))

        // Disabling marker works and is idempotent when called again.
        try RollingLogger.setDebugMarker(enabled: false, in: dir)
        #expect(!FileManager.default.fileExists(atPath: dir.appendingPathComponent("debug.enabled").path))
        try RollingLogger.setDebugMarker(enabled: false, in: dir)
    }

    @Test("rotates and prunes debug files when exceeding maxBytes")
    func rotatesAndPrunesDebugLogsAtMaxBytes() async throws {
        let dir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }

        try RollingLogger.setDebugMarker(enabled: true, in: dir)
        let logger = RollingLogger(logsDirectory: dir, maxBytes: 256, maxDebugFiles: 3)

        let payload = String(repeating: "d", count: 100)
        for index in 1...10 {
            await logger.logCoreLine(sessionID: 7, core: .singBox, line: "line-\(index)-\(payload)")
        }

        let debugFiles = try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
            .filter { $0.lastPathComponent.hasPrefix("mavlessok-helper_debug_") && $0.pathExtension == "log" }
        #expect(debugFiles.count == 3)

        let combined = try debugFiles
            .map { try String(contentsOf: $0, encoding: .utf8) }
            .joined(separator: "\n")
        #expect(combined.contains("[session=7 sing-box] line-10-"))
    }

    @Test("sets O_CLOEXEC on initial and rotated log descriptors in normal and debug modes")
    func setsCloseOnExecOnOpenLogDescriptors() async throws {
        let normalDir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: normalDir) }

        let normalLogger = RollingLogger(logsDirectory: normalDir, maxBytes: 120)
        let initialNormalFD = await normalLogger.currentFileDescriptorForTesting
        #expect(initialNormalFD >= 0)
        #expect((Darwin.fcntl(initialNormalFD, F_GETFD) & FD_CLOEXEC) != 0)

        let payload = String(repeating: "a", count: 90)
        await normalLogger.log(level: .info, message: "first-\(payload)")
        await normalLogger.log(level: .info, message: "second-\(payload)")

        let rotatedNormalFD = await normalLogger.currentFileDescriptorForTesting
        #expect(rotatedNormalFD >= 0)
        #expect((Darwin.fcntl(rotatedNormalFD, F_GETFD) & FD_CLOEXEC) != 0)

        let debugDir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: debugDir) }
        try RollingLogger.setDebugMarker(enabled: true, in: debugDir)

        let debugLogger = RollingLogger(logsDirectory: debugDir, maxBytes: 120, maxDebugFiles: 3)
        let initialDebugFD = await debugLogger.currentFileDescriptorForTesting
        #expect(initialDebugFD >= 0)
        #expect((Darwin.fcntl(initialDebugFD, F_GETFD) & FD_CLOEXEC) != 0)

        await debugLogger.log(level: .debug, message: "d1-\(payload)")
        await debugLogger.log(level: .debug, message: "d2-\(payload)")

        let rotatedDebugFD = await debugLogger.currentFileDescriptorForTesting
        #expect(rotatedDebugFD >= 0)
        #expect((Darwin.fcntl(rotatedDebugFD, F_GETFD) & FD_CLOEXEC) != 0)
    }

    @Test("resets invalid file descriptor on write failure without corrupting byte accounting and recovers")
    func recoversFromBrokenFileDescriptorWithoutCorruptingByteCount() async throws {
        let dir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }

        let logger = RollingLogger(logsDirectory: dir, maxBytes: 4096)
        await logger.log(level: .info, message: "first-valid-line")

        let latestURL = dir.appendingPathComponent("mavlessok-helper_latest.log")
        let bytesAfterFirst = await logger.currentBytesForTesting
        let diskBytesAfterFirst = try FileManager.default.attributesOfItem(atPath: latestURL.path)[.size] as? UInt64 ?? 0
        #expect(bytesAfterFirst == diskBytesAfterFirst)
        #expect(bytesAfterFirst > 0)

        // Redirect fd to a read-only /dev/null descriptor via dup2 so write fails with EBADF
        // while keeping the fd slot reserved against concurrent-test reuse.
        let fd = await logger.currentFileDescriptorForTesting
        #expect(fd >= 0)
        let devNullFD = Darwin.open("/dev/null", O_RDONLY | O_CLOEXEC)
        #expect(devNullFD >= 0)
        defer {
            if devNullFD >= 0 && devNullFD != fd {
                _ = Darwin.close(devNullFD)
            }
        }
        #expect(Darwin.dup2(devNullFD, fd) == fd)

        await logger.log(level: .info, message: "dropped-during-ebadf")
        #expect(await logger.currentFileDescriptorForTesting == -1)
        #expect(await logger.currentBytesForTesting == bytesAfterFirst)

        // Next write must reopen the log file, append cleanly, and sync byte accounting.
        await logger.log(level: .info, message: "recovered-line")
        #expect(await logger.currentFileDescriptorForTesting >= 0)

        let finalDiskBytes = try FileManager.default.attributesOfItem(atPath: latestURL.path)[.size] as? UInt64 ?? 0
        #expect(await logger.currentBytesForTesting == finalDiskBytes)

        let text = try String(contentsOf: latestURL, encoding: .utf8)
        #expect(text.contains("first-valid-line"))
        #expect(!text.contains("dropped-during-ebadf"))
        #expect(text.contains("recovered-line"))
    }

    @Test("preserves newly opened active debug file during rotation even when future-mtime debug files exist")
    func preservesNewlyOpenedActiveDebugFileWhenFutureMtimeFilesExist() async throws {
        let dir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }

        try RollingLogger.setDebugMarker(enabled: true, in: dir)

        let future1 = dir.appendingPathComponent("mavlessok-helper_debug_20990101_000001_000.log")
        let future2 = dir.appendingPathComponent("mavlessok-helper_debug_20990101_000002_000.log")
        try Data("future-1\n".utf8).write(to: future1)
        try Data("future-2\n".utf8).write(to: future2)
        let futureDate1 = Date().addingTimeInterval(3600)
        let futureDate2 = Date().addingTimeInterval(7200)
        try FileManager.default.setAttributes([.modificationDate: futureDate1], ofItemAtPath: future1.path)
        try FileManager.default.setAttributes([.modificationDate: futureDate2], ofItemAtPath: future2.path)

        let logger = RollingLogger(logsDirectory: dir, maxBytes: 180, maxDebugFiles: 3)

        let payload = String(repeating: "f", count: 120)
        for index in 1...4 {
            await logger.logCoreLine(sessionID: 9, core: .xray, line: "rotate-\(index)-\(payload)")
            let activeURL = await logger.currentLogFileURL
            #expect(FileManager.default.fileExists(atPath: activeURL.path))
        }

        let activeURL = await logger.currentLogFileURL
        #expect(FileManager.default.fileExists(atPath: activeURL.path))
        let activeText = try String(contentsOf: activeURL, encoding: .utf8)
        #expect(activeText.contains("[session=9 xray] rotate-4-"))

        let debugFiles = try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
            .filter { $0.lastPathComponent.hasPrefix("mavlessok-helper_debug_") && $0.pathExtension == "log" }
        #expect(debugFiles.count == 3)
    }

    @Test("setDebugEnabled toggles debug.enabled and rotates log target at runtime with 0644 permissions")
    func setDebugEnabledRuntimeSwitchAndFilePermissions() async throws {
        let dir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }

        let logger = RollingLogger(logsDirectory: dir)
        #expect(logger.isDebugEnabled == false)
        await logger.log(level: .info, message: "before-debug")

        let latestURL = dir.appendingPathComponent("mavlessok-helper_latest.log")
        #expect(await logger.currentLogFileURL == latestURL)
        var latestStat = stat()
        #expect(Darwin.lstat(latestURL.path, &latestStat) == 0)
        #expect((latestStat.st_mode & 0o777) == 0o644)

        try await logger.setDebugEnabled(true)
        #expect(logger.isDebugEnabled == true)
        let markerURL = dir.appendingPathComponent("debug.enabled")
        var markerStat = stat()
        #expect(Darwin.lstat(markerURL.path, &markerStat) == 0)
        #expect((markerStat.st_mode & 0o777) == 0o644)

        let debugURL = await logger.currentLogFileURL
        #expect(debugURL.lastPathComponent.hasPrefix("mavlessok-helper_debug_"))
        await logger.logCoreLine(sessionID: 1, core: .xray, line: "runtime-debug-line")
        var debugStat = stat()
        #expect(Darwin.lstat(debugURL.path, &debugStat) == 0)
        #expect((debugStat.st_mode & 0o777) == 0o644)
        #expect((try String(contentsOf: debugURL, encoding: .utf8)).contains("runtime-debug-line"))

        try await logger.setDebugEnabled(false)
        #expect(logger.isDebugEnabled == false)
        #expect(!FileManager.default.fileExists(atPath: markerURL.path))
        #expect(await logger.currentLogFileURL == latestURL)
        await logger.log(level: .info, message: "after-debug")
        #expect((try String(contentsOf: latestURL, encoding: .utf8)).contains("after-debug"))
    }
}
