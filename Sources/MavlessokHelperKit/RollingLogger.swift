import Darwin
import Foundation
import MavlessokCore
import os

/// Severity level for entries written by `RollingLogger`.
public enum LogLevel: String, Codable, CaseIterable, Sendable {
    case info
    case warn
    case error
    case debug

    fileprivate var tag: String {
        rawValue.uppercased()
    }
}

/// Rolling file logger for `MavlessokHelper` (`docs/03-session-lifecycle-and-reliability.md` §6.1).
///
/// - Normal mode (`!isDebugEnabled`): writes to `<prefix>_latest.log` and rotates to `<prefix>_latest.1.log`
///   at startup (if a prior file exists) and whenever appending would exceed `maxBytes` (default 8 MiB).
/// - Debug mode (`isDebugEnabled` via `<logsDirectory>/debug.enabled`): writes to timestamped
///   `<prefix>_debug_YYYYMMDD_HHMMSS_mmm.log` files, rotates at `maxBytes`, and retains at most `maxDebugFiles`
///   newest debug files without touching `latest.log` or `latest.1.log`.
public actor RollingLogger {
    public nonisolated let logsDirectory: URL
    public nonisolated let prefix: String
    public nonisolated let maxBytes: UInt64
    public nonisolated let maxDebugFiles: Int

    private nonisolated let debugStateLock: OSAllocatedUnfairLock<Bool>
    public nonisolated var isDebugEnabled: Bool {
        debugStateLock.withLock { $0 }
    }

    private var activeFileURL: URL
    private var fileDescriptor: Int32 = -1
    private var currentBytes: UInt64 = 0

    /// Creates a `RollingLogger` for `logsDirectory`, inspecting `debug.enabled` at initialization.
    public init(
        logsDirectory: URL,
        prefix: String = "mavlessok-helper",
        maxBytes: UInt64 = 8 * 1024 * 1024,
        maxDebugFiles: Int = 6
    ) {
        self.logsDirectory = logsDirectory
        self.prefix = prefix
        self.maxBytes = max(1, maxBytes)
        self.maxDebugFiles = max(1, maxDebugFiles)

        try? FileManager.default.createDirectory(at: logsDirectory, withIntermediateDirectories: true)

        let markerURL = Self.debugMarkerURL(in: logsDirectory)
        let debugEnabled = FileManager.default.fileExists(atPath: markerURL.path)
        self.debugStateLock = OSAllocatedUnfairLock(initialState: debugEnabled)

        if debugEnabled {
            Self.pruneDebugLogs(
                in: logsDirectory,
                prefix: prefix,
                keepingAtMost: max(0, self.maxDebugFiles - 1)
            )
            let initialURL = Self.makeUniqueDebugFileURL(in: logsDirectory, prefix: prefix)
            self.activeFileURL = initialURL
            self.fileDescriptor = Self.openAppendDescriptor(at: initialURL)
        } else {
            let latestURL = Self.latestFileURL(in: logsDirectory, prefix: prefix)
            let backupURL = Self.latestBackupFileURL(in: logsDirectory, prefix: prefix)
            Self.rotateLatestIfPresent(latestURL: latestURL, backupURL: backupURL)
            self.activeFileURL = latestURL
            self.fileDescriptor = Self.openAppendDescriptor(at: latestURL)
        }
    }

    deinit {
        if fileDescriptor >= 0 {
            _ = Darwin.close(fileDescriptor)
        }
    }

    /// URL of the currently active log file.
    public var currentLogFileURL: URL {
        activeFileURL
    }

    /// Exposes the underlying file descriptor for unit tests verifying `O_CLOEXEC` and fd recovery.
    internal var currentFileDescriptorForTesting: Int32 {
        fileDescriptor
    }

    /// Exposes `currentBytes` for unit tests verifying accurate write accounting.
    internal var currentBytesForTesting: UInt64 {
        currentBytes
    }

    /// Appends a formatted log entry. `.debug` messages are ignored unless `isDebugEnabled` is `true`.
    public func log(level: LogLevel, message: String) {
        if level == .debug && !isDebugEnabled {
            return
        }
        let line = "\(Self.formatLineTimestamp(Date())) [\(level.tag)] \(message)\n"
        appendUTF8Line(line)
    }

    /// Appends a raw core stdout/stderr line only when `isDebugEnabled` is `true`.
    public func logCoreLine(sessionID: UInt64, core: CoreKind, line: String) {
        guard isDebugEnabled else { return }
        log(level: .debug, message: "[session=\(sessionID) \(core.rawValue)] \(line)")
    }

    /// Dynamically toggles debug logging on disk and immediately rotates the active log file.
    public func setDebugEnabled(_ enabled: Bool) throws {
        try Self.setDebugMarker(enabled: enabled, in: logsDirectory)
        let previous = debugStateLock.withLock { current -> Bool in
            let old = current
            current = enabled
            return old
        }
        if previous != enabled || fileDescriptor < 0 {
            rotateActiveFile()
        }
        log(level: .info, message: "Debug logging \(enabled ? "enabled" : "disabled") (live).")
    }

    /// Creates or removes `<logsDirectory>/debug.enabled`, normalizing permissions to `0644`.
    public static func setDebugMarker(enabled: Bool, in logsDirectory: URL) throws {
        try FileManager.default.createDirectory(at: logsDirectory, withIntermediateDirectories: true)
        let markerURL = debugMarkerURL(in: logsDirectory)
        if enabled {
            if !FileManager.default.fileExists(atPath: markerURL.path) {
                try Data().write(to: markerURL, options: .atomic)
            }
            _ = Darwin.chmod(markerURL.path, 0o644)
        } else if FileManager.default.fileExists(atPath: markerURL.path) {
            try FileManager.default.removeItem(at: markerURL)
        }
    }

    // MARK: - Writing & Rotation

    private func appendUTF8Line(_ line: String) {
        let data = Data(line.utf8)
        guard !data.isEmpty else { return }

        if currentBytes > 0 && currentBytes + UInt64(data.count) > maxBytes {
            rotateActiveFile()
        }

        if fileDescriptor < 0 {
            try? FileManager.default.createDirectory(at: logsDirectory, withIntermediateDirectories: true)
            fileDescriptor = Self.openAppendDescriptor(at: activeFileURL)
            if fileDescriptor >= 0 {
                currentBytes = Self.fileSize(of: fileDescriptor)
            }
        }
        guard fileDescriptor >= 0 else { return }

        let result = Self.writeAll(data, to: fileDescriptor)
        currentBytes += UInt64(result.bytesWritten)
        if result.failed {
            _ = Darwin.close(fileDescriptor)
            fileDescriptor = -1
        }
    }

    private func rotateActiveFile() {
        if fileDescriptor >= 0 {
            _ = Darwin.close(fileDescriptor)
            fileDescriptor = -1
        }
        currentBytes = 0

        if isDebugEnabled {
            Self.pruneDebugLogs(
                in: logsDirectory,
                prefix: prefix,
                keepingAtMost: max(0, maxDebugFiles - 1)
            )
            let nextURL = Self.makeUniqueDebugFileURL(in: logsDirectory, prefix: prefix)
            activeFileURL = nextURL
            fileDescriptor = Self.openAppendDescriptor(at: nextURL)
        } else {
            let latestURL = Self.latestFileURL(in: logsDirectory, prefix: prefix)
            let backupURL = Self.latestBackupFileURL(in: logsDirectory, prefix: prefix)
            Self.rotateLatestIfPresent(latestURL: latestURL, backupURL: backupURL)
            activeFileURL = latestURL
            fileDescriptor = Self.openAppendDescriptor(at: latestURL)
        }
    }

    // MARK: - File Helpers

    private static func debugMarkerURL(in logsDirectory: URL) -> URL {
        logsDirectory.appendingPathComponent("debug.enabled")
    }

    private static func latestFileURL(in logsDirectory: URL, prefix: String) -> URL {
        logsDirectory.appendingPathComponent("\(prefix)_latest.log")
    }

    private static func latestBackupFileURL(in logsDirectory: URL, prefix: String) -> URL {
        logsDirectory.appendingPathComponent("\(prefix)_latest.1.log")
    }

    private static func rotateLatestIfPresent(latestURL: URL, backupURL: URL) {
        guard FileManager.default.fileExists(atPath: latestURL.path) else { return }
        _ = Darwin.rename(latestURL.path, backupURL.path)
    }

    private static func openAppendDescriptor(at url: URL) -> Int32 {
        let fd = Darwin.open(url.path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0o644)
        if fd >= 0 {
            _ = Darwin.fchmod(fd, 0o644)
        }
        return fd
    }

    private static func fileSize(of fd: Int32) -> UInt64 {
        var st = stat()
        guard Darwin.fstat(fd, &st) == 0, st.st_size > 0 else {
            return 0
        }
        return UInt64(st.st_size)
    }

    private static func writeAll(_ data: Data, to fd: Int32) -> (bytesWritten: Int, failed: Bool) {
        data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else { return (0, false) }
            var offset = 0
            while offset < rawBuffer.count {
                let written = Darwin.write(fd, base.advanced(by: offset), rawBuffer.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    return (offset, true)
                }
                if written == 0 {
                    return (offset, true)
                }
                offset += written
            }
            return (offset, false)
        }
    }

    private static func makeUniqueDebugFileURL(in logsDirectory: URL, prefix: String, now: Date = Date()) -> URL {
        var candidateDate = now
        for _ in 0..<10_000 {
            let stamp = formatFilenameTimestamp(candidateDate)
            let url = logsDirectory.appendingPathComponent("\(prefix)_debug_\(stamp).log")
            if !FileManager.default.fileExists(atPath: url.path) {
                return url
            }
            candidateDate = candidateDate.addingTimeInterval(0.001)
        }
        return logsDirectory.appendingPathComponent("\(prefix)_debug_\(formatFilenameTimestamp(now))_\(UUID().uuidString).log")
    }

    private static func pruneDebugLogs(in logsDirectory: URL, prefix: String, keepingAtMost limit: Int) {
        let debugPrefix = "\(prefix)_debug_"
        guard let entries = try? FileManager.default.contentsOfDirectory(
            at: logsDirectory,
            includingPropertiesForKeys: [.isRegularFileKey, .contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else {
            return
        }

        let debugEntries: [(url: URL, mtime: Date, name: String)] = entries.compactMap { url in
            let name = url.lastPathComponent
            guard name.hasPrefix(debugPrefix), url.pathExtension == "log" else {
                return nil
            }
            let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .contentModificationDateKey])
            guard values?.isRegularFile != false else { return nil }
            let mtime = values?.contentModificationDate ?? Date.distantPast
            return (url, mtime, name)
        }

        guard debugEntries.count > limit else { return }

        let sortedNewestFirst = debugEntries.sorted { lhs, rhs in
            if lhs.mtime != rhs.mtime {
                return lhs.mtime > rhs.mtime
            }
            return lhs.name > rhs.name
        }

        for entry in sortedNewestFirst.dropFirst(limit) {
            try? FileManager.default.removeItem(at: entry.url)
        }
    }

    // MARK: - Formatting

    private static func formatFilenameTimestamp(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "yyyyMMdd_HHmmss_SSS"
        return formatter.string(from: date)
    }

    private static func formatLineTimestamp(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "yyyy-MM-dd'T'HH:mm:ss.SSS'Z'"
        return formatter.string(from: date)
    }
}
