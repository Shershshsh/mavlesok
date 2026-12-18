import Darwin
import Foundation

/// Single service DNS state persisted to `dns-restore.json` before mutating system DNS (`docs/05` §4.2).
public struct DnsRestoreEntry: Codable, Equatable, Hashable, Sendable {
    public let serviceName: String
    public let originalServers: [String]

    public init(serviceName: String, originalServers: [String]) {
        self.serviceName = serviceName
        self.originalServers = originalServers
    }
}

/// Errors thrown by `DnsRestoreJournal` when reading, persisting, or pruning `dns-restore.json`.
public enum DnsRestoreJournalError: Error, Equatable, Sendable, LocalizedError {
    case directoryCreationFailed(path: String, detail: String)
    case writeFailed(errno: Int32, path: String)
    case encodeFailed(detail: String)
    case decodeFailed(path: String, detail: String)
    case removeFailed(path: String, detail: String)

    public var errorDescription: String? {
        switch self {
        case .directoryCreationFailed(let path, let detail):
            return "Failed to create DNS restore journal directory '\(path)': \(detail)"
        case .writeFailed(let code, let path):
            return "Failed to persist DNS restore journal '\(path)' (errno \(code): \(String(cString: Darwin.strerror(code))))."
        case .encodeFailed(let detail):
            return "Failed to encode DNS restore journal entries: \(detail)"
        case .decodeFailed(let path, let detail):
            return "Failed to decode DNS restore journal '\(path)': \(detail)"
        case .removeFailed(let path, let detail):
            return "Failed to remove DNS restore journal '\(path)': \(detail)"
        }
    }
}

internal struct FileSyncOperations: Sendable {
    let fsyncFile: @Sendable (Int32) -> Int32
    let fullFsyncFile: @Sendable (Int32) -> Int32

    static let live = FileSyncOperations(
        fsyncFile: { Darwin.fsync($0) },
        fullFsyncFile: { Darwin.fcntl($0, F_FULLFSYNC) }
    )
}

/// Crash-safe journal for pre-VPN system DNS settings (`docs/03` §3.1–3.2, `docs/05` §4.2).
///
/// Writes atomically using a same-directory temporary file with `0600` permissions, `fsync`,
/// best-effort `F_FULLFSYNC`, and POSIX `rename`.
public actor DnsRestoreJournal {
    public nonisolated let fileURL: URL
    private nonisolated let syncOps: FileSyncOperations

    public init(fileURL: URL) {
        self.init(fileURL: fileURL, syncOps: .live)
    }

    internal init(fileURL: URL, syncOps: FileSyncOperations) {
        self.fileURL = fileURL
        self.syncOps = syncOps
    }

    /// Atomically persists `entries` (deduplicated by `serviceName`, preserving first-seen original DNS).
    /// Passing an empty list removes any stale journal file.
    public func record(_ entries: [DnsRestoreEntry]) throws {
        var seen = Set<String>()
        let deduplicated = entries.filter { seen.insert($0.serviceName).inserted }
        guard !deduplicated.isEmpty else {
            try removeFileIfExists()
            return
        }
        try writeEntriesAtomically(deduplicated)
    }

    /// Loads pending restore entries from `dns-restore.json`, returning `[]` if the file does not exist.
    public func loadEntries() throws -> [DnsRestoreEntry] {
        let data: Data
        do {
            data = try Data(contentsOf: fileURL)
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return []
        } catch let error as POSIXError where error.code == .ENOENT {
            return []
        } catch {
            throw DnsRestoreJournalError.decodeFailed(
                path: fileURL.path,
                detail: error.localizedDescription
            )
        }

        do {
            return try JSONDecoder().decode([DnsRestoreEntry].self, from: data)
        } catch {
            throw DnsRestoreJournalError.decodeFailed(
                path: fileURL.path,
                detail: error.localizedDescription
            )
        }
    }

    /// Removes recovered `services` from `dns-restore.json`, deleting the file when none remain.
    public func removeRecovered(services: Set<String>) throws {
        guard !services.isEmpty else { return }

        let entries = try loadEntries()
        guard !entries.isEmpty else { return }

        let remaining = entries.filter { !services.contains($0.serviceName) }
        if remaining.isEmpty {
            try removeFileIfExists()
        } else if remaining.count != entries.count {
            try writeEntriesAtomically(remaining)
        }
    }

    /// Moves a corrupted `dns-restore.json` aside (`dns-restore.json.corrupt`) during explicit reset recovery.
    public func quarantineCorruptJournalIfPresent() throws {
        let fm = FileManager.default
        guard fm.fileExists(atPath: fileURL.path) else { return }
        let corruptURL = fileURL.deletingLastPathComponent()
            .appendingPathComponent(fileURL.lastPathComponent + ".corrupt", isDirectory: false)
        try? fm.removeItem(at: corruptURL)
        try fm.moveItem(at: fileURL, to: corruptURL)
    }

    // MARK: - Atomic Persistence

    private func writeEntriesAtomically(_ entries: [DnsRestoreEntry]) throws {
        let data: Data
        do {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            data = try encoder.encode(entries)
        } catch {
            throw DnsRestoreJournalError.encodeFailed(detail: error.localizedDescription)
        }

        let directoryURL = fileURL.deletingLastPathComponent()
        do {
            try FileManager.default.createDirectory(at: directoryURL, withIntermediateDirectories: true)
        } catch {
            throw DnsRestoreJournalError.directoryCreationFailed(
                path: directoryURL.path,
                detail: error.localizedDescription
            )
        }

        let tempURL = directoryURL.appendingPathComponent(".\(fileURL.lastPathComponent).tmp.\(UUID().uuidString)")
        let fd = Darwin.open(tempURL.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        guard fd >= 0 else {
            throw DnsRestoreJournalError.writeFailed(errno: errno, path: tempURL.path)
        }

        var fdClosed = false
        var renamed = false
        defer {
            if !fdClosed {
                _ = Darwin.close(fd)
            }
            if !renamed {
                _ = Darwin.unlink(tempURL.path)
            }
        }

        if Darwin.fchmod(fd, 0o600) != 0 {
            throw DnsRestoreJournalError.writeFailed(errno: errno, path: tempURL.path)
        }

        try Self.writeAll(data, to: fd, path: tempURL.path)

        if syncOps.fsyncFile(fd) != 0 {
            throw DnsRestoreJournalError.writeFailed(errno: errno, path: tempURL.path)
        }
        // Best-effort APFS/HFS+ drive cache flush in addition to POSIX fsync.
        _ = syncOps.fullFsyncFile(fd)

        fdClosed = true
        if Darwin.close(fd) != 0 {
            throw DnsRestoreJournalError.writeFailed(errno: errno, path: tempURL.path)
        }

        if Darwin.rename(tempURL.path, fileURL.path) != 0 {
            throw DnsRestoreJournalError.writeFailed(errno: errno, path: fileURL.path)
        }
        renamed = true

        Self.syncDirectoryBestEffort(at: directoryURL)
    }

    private func removeFileIfExists() throws {
        do {
            try FileManager.default.removeItem(at: fileURL)
        } catch let error as CocoaError where error.code == .fileNoSuchFile {
            return
        } catch let error as POSIXError where error.code == .ENOENT {
            return
        } catch {
            throw DnsRestoreJournalError.removeFailed(
                path: fileURL.path,
                detail: error.localizedDescription
            )
        }
    }

    private static func writeAll(_ data: Data, to fd: Int32, path: String) throws {
        try data.withUnsafeBytes { rawBuffer in
            guard let baseAddress = rawBuffer.baseAddress else { return }
            var offset = 0
            while offset < rawBuffer.count {
                let written = Darwin.write(fd, baseAddress.advanced(by: offset), rawBuffer.count - offset)
                if written < 0 {
                    if errno == EINTR {
                        continue
                    }
                    throw DnsRestoreJournalError.writeFailed(errno: errno, path: path)
                }
                if written == 0 {
                    throw DnsRestoreJournalError.writeFailed(errno: EIO, path: path)
                }
                offset += written
            }
        }
    }

    private static func syncDirectoryBestEffort(at directoryURL: URL) {
        let dirFD = Darwin.open(directoryURL.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard dirFD >= 0 else { return }
        defer { _ = Darwin.close(dirFD) }
        _ = Darwin.fsync(dirFD)
    }
}
