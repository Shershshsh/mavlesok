import Foundation
import MavlessokCore
import MavlessokHelperKit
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
}
