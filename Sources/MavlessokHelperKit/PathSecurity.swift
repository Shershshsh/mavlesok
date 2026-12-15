import Darwin
import Foundation
import MavlessokCore

/// Security validation errors emitted by `PathSecurity` when checking IPC-supplied directories and data files.
public enum PathSecurityError: Error, LocalizedError, Equatable, Sendable {
    case emptyPath
    case nulByteInPath
    case relativePath(String)
    case traversalNotAllowed(String)
    case unresolvablePath(path: String, errno: Int32)
    case symlinkNotAllowed(String)
    case notADirectory(String)
    case notARegularFile(String)
    case unexpectedOwner(path: String, actualUID: uid_t, expectedUID: uid_t)
    case insecurePermissions(path: String, mode: mode_t)
    case escapedDataDirectory(path: String, root: String)

    public var errorDescription: String? {
        switch self {
        case .emptyPath:
            return "Data directory path must not be empty."
        case .nulByteInPath:
            return "Path must not contain NUL bytes."
        case .relativePath(let path):
            return "Path must be absolute: '\(path)'."
        case .traversalNotAllowed(let path):
            return "Path traversal components ('.' or '..') are not allowed: '\(path)'."
        case .unresolvablePath(let path, let code):
            return "Path '\(path)' could not be resolved (errno \(code): \(String(cString: Darwin.strerror(code))))."
        case .symlinkNotAllowed(let path):
            return "Symbolic links are not allowed at '\(path)'."
        case .notADirectory(let path):
            return "Expected a directory at '\(path)'."
        case .notARegularFile(let path):
            return "Expected a regular file at '\(path)'."
        case .unexpectedOwner(let path, let actualUID, let expectedUID):
            return "Path '\(path)' is owned by UID \(actualUID), expected UID \(expectedUID)."
        case .insecurePermissions(let path, let mode):
            return "Path '\(path)' has unsafe group- or world-writable permissions (\(String(mode, radix: 8)))."
        case .escapedDataDirectory(let path, let root):
            return "Resolved path '\(path)' escapes validated data directory '\(root)'."
        }
    }
}

/// Validates user-supplied `data_dir` paths and data files before privileged core execution (`docs/05` §5.2).
public enum PathSecurity: Sendable {
    /// Validates that `path` is an absolute, traversal-free, non-symlink directory owned by `expectedOwnerUID`
    /// without world-writable (`S_IWOTH`) permissions, returning its canonical `realpath` URL.
    public static func validateDataDirectory(_ path: String, expectedOwnerUID: uid_t) throws -> URL {
        let trimmed = try validateRawPathSyntax(path)

        var linkStat = stat()
        guard Darwin.lstat(trimmed, &linkStat) == 0 else {
            throw PathSecurityError.unresolvablePath(path: path, errno: errno)
        }
        guard (linkStat.st_mode & S_IFMT) != S_IFLNK else {
            throw PathSecurityError.symlinkNotAllowed(path)
        }
        guard (linkStat.st_mode & S_IFMT) == S_IFDIR else {
            throw PathSecurityError.notADirectory(path)
        }

        let resolvedPath = try resolveRealPath(trimmed)
        let resolvedStat = try lstatMetadata(at: resolvedPath)
        guard (resolvedStat.st_mode & S_IFMT) == S_IFDIR else {
            throw PathSecurityError.notADirectory(resolvedPath)
        }
        guard resolvedStat.st_uid == expectedOwnerUID else {
            throw PathSecurityError.unexpectedOwner(
                path: resolvedPath,
                actualUID: resolvedStat.st_uid,
                expectedUID: expectedOwnerUID
            )
        }
        guard (resolvedStat.st_mode & (S_IWOTH | S_IWGRP)) == 0 else {
            throw PathSecurityError.insecurePermissions(path: resolvedPath, mode: resolvedStat.st_mode & 0o7777)
        }

        return URL(fileURLWithPath: resolvedPath, isDirectory: true)
    }

    /// Validates that `fileURL` is a regular, non-symlink file strictly inside `validatedDataDir`,
    /// owned by `expectedOwnerUID`, and not world-writable (`S_IWOTH`).
    @discardableResult
    public static func validateReadableFile(
        at fileURL: URL,
        inside validatedDataDir: URL,
        expectedOwnerUID: uid_t
    ) throws -> URL {
        guard fileURL.isFileURL else {
            throw PathSecurityError.relativePath(fileURL.absoluteString)
        }

        let canonicalRoot = try validateDataDirectory(validatedDataDir.path, expectedOwnerUID: expectedOwnerUID)
        let trimmedFile = try validateRawPathSyntax(fileURL.path)

        var linkStat = stat()
        guard Darwin.lstat(trimmedFile, &linkStat) == 0 else {
            throw PathSecurityError.unresolvablePath(path: fileURL.path, errno: errno)
        }
        guard (linkStat.st_mode & S_IFMT) != S_IFLNK else {
            throw PathSecurityError.symlinkNotAllowed(fileURL.path)
        }
        guard (linkStat.st_mode & S_IFMT) == S_IFREG else {
            throw PathSecurityError.notARegularFile(fileURL.path)
        }

        let resolvedFile = try resolveRealPath(trimmedFile)
        guard isStrictlyInside(path: resolvedFile, rootPath: canonicalRoot.path) else {
            throw PathSecurityError.escapedDataDirectory(path: resolvedFile, root: canonicalRoot.path)
        }

        let resolvedStat = try lstatMetadata(at: resolvedFile)
        guard (resolvedStat.st_mode & S_IFMT) == S_IFREG else {
            throw PathSecurityError.notARegularFile(resolvedFile)
        }
        guard resolvedStat.st_uid == expectedOwnerUID else {
            throw PathSecurityError.unexpectedOwner(
                path: resolvedFile,
                actualUID: resolvedStat.st_uid,
                expectedUID: expectedOwnerUID
            )
        }
        guard (resolvedStat.st_mode & (S_IWOTH | S_IWGRP)) == 0 else {
            throw PathSecurityError.insecurePermissions(path: resolvedFile, mode: resolvedStat.st_mode & 0o7777)
        }

        return URL(fileURLWithPath: resolvedFile, isDirectory: false)
    }

    /// Validates `inside.json`, `outside.json`, `geo-v1.13/`, and existing `.srs` files inside `dataDir` if present,
    /// ensuring no symlink escapes or unsafe ownership/permissions exist before `SessionActor` reads them.
    public static func validateDataFilesIfPresent(
        in dataDir: URL,
        rules: RoutingRules,
        expectedOwnerUID: uid_t
    ) throws {
        let canonicalRoot = try validateDataDirectory(dataDir.path, expectedOwnerUID: expectedOwnerUID)

        let russiaPackFiles = [
            canonicalRoot.appendingPathComponent(RussiaPackManager.insideFileName, isDirectory: false),
            canonicalRoot.appendingPathComponent(RussiaPackManager.outsideFileName, isDirectory: false)
        ]
        for fileURL in russiaPackFiles {
            if try entryExistsViaLstat(at: fileURL.path) {
                try validateReadableFile(at: fileURL, inside: canonicalRoot, expectedOwnerUID: expectedOwnerUID)
            }
        }

        let geoDir = RuleSetManager.cacheDirectory(in: canonicalRoot)
        if try entryExistsViaLstat(at: geoDir.path) {
            try validateInternalDirectory(
                at: geoDir,
                inside: canonicalRoot,
                expectedOwnerUID: expectedOwnerUID
            )

            let existingEntries = try FileManager.default.contentsOfDirectory(
                at: geoDir,
                includingPropertiesForKeys: nil,
                options: []
            )
            for entryURL in existingEntries where entryURL.pathExtension.lowercased() == "srs" {
                try validateReadableFile(at: entryURL, inside: canonicalRoot, expectedOwnerUID: expectedOwnerUID)
            }

            var targetTags = [RuleSetManager.adsRuleSetTag]
            for rawGeoRule in rules.geoRules {
                if let parsed = try? GeoRuleValidator.parseEntry(rawGeoRule),
                   let spec = parsed.associatedRuleSetSpec {
                    targetTags.append(spec.tag)
                }
            }
            for tag in Set(targetTags) {
                if let srsURL = try? RuleSetManager.srsURL(forTag: tag, in: canonicalRoot),
                   try entryExistsViaLstat(at: srsURL.path)
                {
                    try validateReadableFile(at: srsURL, inside: canonicalRoot, expectedOwnerUID: expectedOwnerUID)
                }
            }
        }
    }

    // MARK: - Helpers

    private static func validateRawPathSyntax(_ path: String) throws -> String {
        guard !path.isEmpty else {
            throw PathSecurityError.emptyPath
        }
        guard !path.utf8.contains(0) else {
            throw PathSecurityError.nulByteInPath
        }
        guard path.hasPrefix("/") else {
            throw PathSecurityError.relativePath(path)
        }
        let components = path.split(separator: "/", omittingEmptySubsequences: true)
        if components.contains(".") || components.contains("..") {
            throw PathSecurityError.traversalNotAllowed(path)
        }

        var trimmed = path
        while trimmed.count > 1 && trimmed.hasSuffix("/") {
            trimmed.removeLast()
        }
        return trimmed
    }

    private static func validateInternalDirectory(
        at directoryURL: URL,
        inside canonicalRoot: URL,
        expectedOwnerUID: uid_t
    ) throws {
        let trimmed = try validateRawPathSyntax(directoryURL.path)
        let linkStat = try lstatMetadata(at: trimmed)
        guard (linkStat.st_mode & S_IFMT) != S_IFLNK else {
            throw PathSecurityError.symlinkNotAllowed(directoryURL.path)
        }
        guard (linkStat.st_mode & S_IFMT) == S_IFDIR else {
            throw PathSecurityError.notADirectory(directoryURL.path)
        }

        let resolvedDir = try resolveRealPath(trimmed)
        guard isStrictlyInside(path: resolvedDir, rootPath: canonicalRoot.path) else {
            throw PathSecurityError.escapedDataDirectory(path: resolvedDir, root: canonicalRoot.path)
        }

        let resolvedStat = try lstatMetadata(at: resolvedDir)
        guard (resolvedStat.st_mode & S_IFMT) == S_IFDIR else {
            throw PathSecurityError.notADirectory(resolvedDir)
        }
        guard resolvedStat.st_uid == expectedOwnerUID else {
            throw PathSecurityError.unexpectedOwner(
                path: resolvedDir,
                actualUID: resolvedStat.st_uid,
                expectedUID: expectedOwnerUID
            )
        }
        guard (resolvedStat.st_mode & (S_IWOTH | S_IWGRP)) == 0 else {
            throw PathSecurityError.insecurePermissions(path: resolvedDir, mode: resolvedStat.st_mode & 0o7777)
        }
    }

    private static func entryExistsViaLstat(at path: String) throws -> Bool {
        var st = stat()
        if Darwin.lstat(path, &st) == 0 {
            return true
        }
        let code = errno
        if code == ENOENT {
            return false
        }
        throw PathSecurityError.unresolvablePath(path: path, errno: code)
    }

    private static func lstatMetadata(at path: String) throws -> stat {
        var st = stat()
        guard Darwin.lstat(path, &st) == 0 else {
            throw PathSecurityError.unresolvablePath(path: path, errno: errno)
        }
        return st
    }

    private static func resolveRealPath(_ path: String) throws -> String {
        guard let cString = Darwin.realpath(path, nil) else {
            throw PathSecurityError.unresolvablePath(path: path, errno: errno)
        }
        defer { Darwin.free(cString) }
        return String(cString: cString)
    }

    private static func isStrictlyInside(path: String, rootPath: String) -> Bool {
        let prefix = (rootPath == "/") ? "/" : (rootPath + "/")
        return path.hasPrefix(prefix)
    }
}
