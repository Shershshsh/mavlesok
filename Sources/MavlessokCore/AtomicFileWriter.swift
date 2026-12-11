import Darwin
import Foundation

/// Shared atomic file writer using same-directory temp files, `fsync`, `F_FULLFSYNC`, and POSIX `rename`.
internal enum AtomicFileWriter: Sendable {
    /// Writes `data` to a uniquely named temp file in the same directory as `destinationURL`, flushes it to disk, and returns its URL.
    static func writeTempFile(
        data: Data,
        nextTo destinationURL: URL,
        permissions: mode_t = 0o644
    ) throws -> URL {
        let directoryURL = destinationURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directoryURL, withIntermediateDirectories: true)

        let tempURL = directoryURL.appendingPathComponent(".\(destinationURL.lastPathComponent).tmp.\(UUID().uuidString)")
        let fd = Darwin.open(tempURL.path, O_WRONLY | O_CREAT | O_EXCL, permissions)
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
    static func commitTempFile(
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
    static func writeAtomically(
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
