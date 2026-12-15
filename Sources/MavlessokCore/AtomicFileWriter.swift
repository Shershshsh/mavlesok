import Darwin
import Foundation

/// Shared atomic file writer using same-directory temp files, `fsync`, `F_FULLFSYNC`, exact `fchmod` permissions, and POSIX `rename`.
public enum AtomicFileWriter: Sendable {
    /// Creates `directoryURL` and any missing parent directories with explicit `permissions` (immune to process `umask`).
    public static func createDirectoryIfNeeded(_ directoryURL: URL, permissions: mode_t = 0o755) throws {
        var isDir: ObjCBool = false
        if FileManager.default.fileExists(atPath: directoryURL.path, isDirectory: &isDir) {
            if isDir.boolValue {
                return
            }
            throw POSIXError(.ENOTDIR)
        }
        var linkStat = stat()
        if Darwin.lstat(directoryURL.path, &linkStat) == 0 {
            // Dangling symlink or non-directory entry at directoryURL.
            throw POSIXError(.EEXIST)
        }

        let parent = directoryURL.deletingLastPathComponent()
        if parent.path != directoryURL.path && !parent.path.isEmpty {
            try createDirectoryIfNeeded(parent, permissions: permissions)
        }

        do {
            try FileManager.default.createDirectory(
                at: directoryURL,
                withIntermediateDirectories: false,
                attributes: [.posixPermissions: Int(permissions)]
            )
            _ = Darwin.chmod(directoryURL.path, permissions)
        } catch {
            var retryIsDir: ObjCBool = false
            if FileManager.default.fileExists(atPath: directoryURL.path, isDirectory: &retryIsDir),
               retryIsDir.boolValue
            {
                return
            }
            throw error
        }
    }

    /// Writes `data` to a uniquely named temp file in the same directory as `destinationURL`, flushes it to disk, and returns its URL.
    public static func writeTempFile(
        data: Data,
        nextTo destinationURL: URL,
        permissions: mode_t = 0o644
    ) throws -> URL {
        let directoryURL = destinationURL.deletingLastPathComponent()
        try createDirectoryIfNeeded(directoryURL, permissions: 0o755)

        let tempURL = directoryURL.appendingPathComponent(".\(destinationURL.lastPathComponent).tmp.\(UUID().uuidString)")
        let fd = Darwin.open(tempURL.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, permissions)
        guard fd >= 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }

        var isClosed = false
        var completed = false
        defer {
            if !isClosed {
                _ = Darwin.close(fd)
            }
            if !completed {
                try? FileManager.default.removeItem(at: tempURL)
            }
        }

        if Darwin.fchmod(fd, permissions) != 0 {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }

        try data.withUnsafeBytes { rawBuffer in
            guard let baseAddress = rawBuffer.baseAddress else { return }
            var totalWritten = 0
            while totalWritten < rawBuffer.count {
                let remaining = rawBuffer.count - totalWritten
                let written = Darwin.write(fd, baseAddress.advanced(by: totalWritten), remaining)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
                }
                if written == 0 {
                    throw POSIXError(.EIO)
                }
                totalWritten += written
            }
        }

        if Darwin.fsync(fd) != 0 {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        // Best-effort APFS drive cache flush in addition to POSIX fsync.
        _ = Darwin.fcntl(fd, F_FULLFSYNC)

        isClosed = true
        if Darwin.close(fd) != 0 {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }

        completed = true
        return tempURL
    }

    /// Runs optional pre-rename work (such as backup creation) and atomically renames `tempURL` onto `destinationURL`.
    public static func commitTempFile(
        _ tempURL: URL,
        to destinationURL: URL,
        beforeRename: (() throws -> Void)? = nil
    ) throws {
        try beforeRename?()
        if Darwin.rename(tempURL.path, destinationURL.path) != 0 {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
    }

    /// Writes `data` atomically to `destinationURL` with `fsync`, `F_FULLFSYNC`, optional `beforeRename` hook, and `rename`.
    public static func writeAtomically(
        _ data: Data,
        to destinationURL: URL,
        permissions: mode_t = 0o644,
        beforeRename: (() throws -> Void)? = nil
    ) throws {
        let tempURL = try writeTempFile(data: data, nextTo: destinationURL, permissions: permissions)
        var renamed = false
        defer {
            if !renamed {
                try? FileManager.default.removeItem(at: tempURL)
            }
        }
        try commitTempFile(tempURL, to: destinationURL, beforeRename: beforeRename)
        renamed = true
    }
}
