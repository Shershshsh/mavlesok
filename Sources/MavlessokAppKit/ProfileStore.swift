import Darwin
import Foundation
import MavlessokCore
import os

/// User-visible VPN profile combining non-sensitive metadata with its secret URL hydrated from `SecretStore`.
public struct ProfileItem: Identifiable, Codable, Equatable, Hashable, Sendable {
    public let id: UUID
    public var name: String
    public var url: String

    public init(id: UUID = UUID(), name: String, url: String) {
        self.id = id
        self.name = name
        self.url = url
    }
}

/// Non-fatal issues encountered when loading `profiles-meta.json` or hydrating secrets from Keychain.
public enum ProfileLoadIssue: Equatable, Sendable {
    case metadataUnreadable(String)
    case metadataCorrupted(String)
    case missingSecret(profileID: UUID, name: String)
    case secretLoadFailed(profileID: UUID, name: String, message: String)

    public var profileID: UUID? {
        switch self {
        case .missingSecret(let profileID, _), .secretLoadFailed(let profileID, _, _):
            return profileID
        case .metadataUnreadable, .metadataCorrupted:
            return nil
        }
    }
}

/// Errors thrown by `ProfileStore` mutations.
public enum ProfileStoreError: Error, LocalizedError, Equatable, Sendable {
    case profileNotFound(UUID)

    public var errorDescription: String? {
        switch self {
        case .profileNotFound(let id):
            return "Profile \(id.uuidString) was not found."
        }
    }
}

/// Persists non-secret profile metadata (`{ id, name }`, `selectedProfileID`) atomically to `profiles-meta.json`
/// while storing secret connection URLs exclusively in `SecretStore` (`KeychainStore`).
public final class ProfileStore: @unchecked Sendable {
    private struct ProfileMetadataRecord: Codable, Equatable, Sendable {
        let id: UUID
        var name: String
    }

    private struct ProfilesMetadataFile: Codable, Equatable, Sendable {
        var selectedProfileID: UUID?
        var profiles: [ProfileMetadataRecord]
    }

    private struct State: Sendable {
        var profiles: [ProfileItem] = []
        var selectedProfileID: UUID?
        var loadIssues: [ProfileLoadIssue] = []
        var secretErrors: [UUID: String] = [:]
    }

    public let metadataURL: URL
    private let secretStore: any SecretStore
    private let ioQueue = DispatchQueue(label: "com.mavlessok.app.profile-store")
    private let stateLock = OSAllocatedUnfairLock<State>(initialState: State())

    public init(
        metadataURL: URL = ProfileStore.defaultMetadataURL(),
        secretStore: any SecretStore = KeychainStore()
    ) {
        self.metadataURL = metadataURL
        self.secretStore = secretStore
    }

    /// Default path: `~/Library/Application Support/mavlessok/profiles-meta.json` (`docs/05` §3).
    public static func defaultMetadataURL() -> URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
        return appSupport
            .appendingPathComponent("mavlessok", isDirectory: true)
            .appendingPathComponent("profiles-meta.json", isDirectory: false)
    }

    public var profiles: [ProfileItem] {
        stateLock.withLock { $0.profiles }
    }

    public var selectedProfileID: UUID? {
        stateLock.withLock { $0.selectedProfileID }
    }

    public var selectedProfile: ProfileItem? {
        stateLock.withLock { state in
            guard let selectedID = state.selectedProfileID else {
                return state.profiles.first
            }
            return state.profiles.first { $0.id == selectedID } ?? state.profiles.first
        }
    }

    public var loadIssues: [ProfileLoadIssue] {
        stateLock.withLock { $0.loadIssues }
    }

    public func secretError(for id: UUID) -> String? {
        stateLock.withLock { $0.secretErrors[id] }
    }

    /// Loads `profiles-meta.json` and hydrates each profile's secret URL from `SecretStore` without crashing on Keychain errors.
    @discardableResult
    public func loadProfiles() -> [ProfileItem] {
        ioQueue.sync {
            let fileManager = FileManager.default
            guard fileManager.fileExists(atPath: metadataURL.path) else {
                let emptyState = State()
                stateLock.withLock { $0 = emptyState }
                return []
            }

            let rawData: Data
            do {
                rawData = try Data(contentsOf: metadataURL)
            } catch {
                let issue = ProfileLoadIssue.metadataUnreadable(error.localizedDescription)
                stateLock.withLock {
                    $0 = State(profiles: [], selectedProfileID: nil, loadIssues: [issue], secretErrors: [:])
                }
                return []
            }

            let decoded: ProfilesMetadataFile
            do {
                decoded = try JSONDecoder().decode(ProfilesMetadataFile.self, from: rawData)
            } catch {
                let backupURL = metadataURL.appendingPathExtension("bak")
                try? Self.writeAtomically(rawData, to: backupURL)
                let issue = ProfileLoadIssue.metadataCorrupted(error.localizedDescription)
                stateLock.withLock {
                    $0 = State(profiles: [], selectedProfileID: nil, loadIssues: [issue], secretErrors: [:])
                }
                return []
            }

            var hydrated: [ProfileItem] = []
            hydrated.reserveCapacity(decoded.profiles.count)
            var issues: [ProfileLoadIssue] = []
            var secretErrors: [UUID: String] = [:]

            for record in decoded.profiles {
                do {
                    if let secretURL = try secretStore.loadURL(for: record.id), !secretURL.isEmpty {
                        hydrated.append(ProfileItem(id: record.id, name: record.name, url: secretURL))
                    } else {
                        let message = "Profile URL is missing from Keychain."
                        issues.append(.missingSecret(profileID: record.id, name: record.name))
                        secretErrors[record.id] = message
                        hydrated.append(ProfileItem(id: record.id, name: record.name, url: ""))
                    }
                } catch {
                    let message = error.localizedDescription
                    issues.append(.secretLoadFailed(profileID: record.id, name: record.name, message: message))
                    secretErrors[record.id] = message
                    hydrated.append(ProfileItem(id: record.id, name: record.name, url: ""))
                }
            }

            let resolvedSelectedID: UUID?
            if let requestedID = decoded.selectedProfileID,
               hydrated.contains(where: { $0.id == requestedID })
            {
                resolvedSelectedID = requestedID
            } else {
                resolvedSelectedID = hydrated.first?.id
            }

            let finalState = State(
                profiles: hydrated,
                selectedProfileID: resolvedSelectedID,
                loadIssues: issues,
                secretErrors: secretErrors
            )
            stateLock.withLock {
                $0 = finalState
            }
            return hydrated
        }
    }

    /// Validates `url` via `ProfileParser.parse(_:)`, auto-fills blank names from `#remark` / display host,
    /// writes the secret to `SecretStore` first, and atomically writes metadata without URLs.
    @discardableResult
    public func addProfile(name: String, url: String) throws -> ProfileItem {
        let trimmedURL = url.trimmingCharacters(in: .whitespacesAndNewlines)
        _ = try ProfileParser.parse(trimmedURL)
        let resolvedName = Self.resolveName(name, url: trimmedURL)

        return try ioQueue.sync {
            let current = stateLock.withLock { $0 }
            let newItem = ProfileItem(id: UUID(), name: resolvedName, url: trimmedURL)

            try secretStore.saveURL(trimmedURL, for: newItem.id)

            let nextProfiles = current.profiles + [newItem]
            let nextSelectedID = current.selectedProfileID ?? newItem.id

            do {
                try Self.persistMetadata(profiles: nextProfiles, selectedProfileID: nextSelectedID, to: metadataURL)
            } catch {
                try? secretStore.deleteURL(for: newItem.id)
                throw error
            }

            stateLock.withLock { state in
                state.profiles = nextProfiles
                state.selectedProfileID = nextSelectedID
                state.secretErrors.removeValue(forKey: newItem.id)
                state.loadIssues.removeAll { $0.profileID == newItem.id }
            }
            return newItem
        }
    }

    /// Validates `url` via `ProfileParser.parse(_:)`, updates the secret in `SecretStore`, and atomically persists metadata.
    @discardableResult
    public func updateProfile(id: UUID, name: String, url: String) throws -> ProfileItem {
        let trimmedURL = url.trimmingCharacters(in: .whitespacesAndNewlines)
        _ = try ProfileParser.parse(trimmedURL)
        let resolvedName = Self.resolveName(name, url: trimmedURL)

        return try ioQueue.sync {
            let current = stateLock.withLock { $0 }
            guard let existingIndex = current.profiles.firstIndex(where: { $0.id == id }) else {
                throw ProfileStoreError.profileNotFound(id)
            }
            let previousItem = current.profiles[existingIndex]
            let updatedItem = ProfileItem(id: id, name: resolvedName, url: trimmedURL)

            try secretStore.saveURL(trimmedURL, for: id)

            var mutableProfiles = current.profiles
            mutableProfiles[existingIndex] = updatedItem
            let nextProfiles = mutableProfiles

            do {
                try Self.persistMetadata(
                    profiles: nextProfiles,
                    selectedProfileID: current.selectedProfileID,
                    to: metadataURL
                )
            } catch {
                if !previousItem.url.isEmpty,
                   current.secretErrors[id] == nil,
                   previousItem.url != trimmedURL
                {
                    try? secretStore.saveURL(previousItem.url, for: id)
                }
                throw error
            }

            stateLock.withLock { state in
                state.profiles = nextProfiles
                state.secretErrors.removeValue(forKey: id)
                state.loadIssues.removeAll { $0.profileID == id }
            }
            return updatedItem
        }
    }

    /// Deletes the profile's secret from `SecretStore`, atomically updates metadata, and adjusts `selectedProfileID` if needed.
    public func deleteProfile(id: UUID) throws {
        try ioQueue.sync {
            let current = stateLock.withLock { $0 }
            guard let existingIndex = current.profiles.firstIndex(where: { $0.id == id }) else {
                throw ProfileStoreError.profileNotFound(id)
            }
            let previousItem = current.profiles[existingIndex]

            try secretStore.deleteURL(for: id)

            var mutableProfiles = current.profiles
            mutableProfiles.remove(at: existingIndex)
            let nextProfiles = mutableProfiles
            let nextSelectedID: UUID?
            if current.selectedProfileID == id {
                nextSelectedID = nextProfiles.first?.id
            } else {
                nextSelectedID = current.selectedProfileID
            }

            do {
                try Self.persistMetadata(
                    profiles: nextProfiles,
                    selectedProfileID: nextSelectedID,
                    to: metadataURL
                )
            } catch {
                if !previousItem.url.isEmpty, current.secretErrors[id] == nil {
                    try? secretStore.saveURL(previousItem.url, for: id)
                }
                throw error
            }

            stateLock.withLock { state in
                state.profiles = nextProfiles
                state.selectedProfileID = nextSelectedID
                state.secretErrors.removeValue(forKey: id)
                state.loadIssues.removeAll { $0.profileID == id }
            }
        }
    }

    /// Updates and persists `selectedProfileID`.
    public func selectProfile(id: UUID?) throws {
        try ioQueue.sync {
            let current = stateLock.withLock { $0 }
            if let id, !current.profiles.contains(where: { $0.id == id }) {
                throw ProfileStoreError.profileNotFound(id)
            }

            try Self.persistMetadata(
                profiles: current.profiles,
                selectedProfileID: id,
                to: metadataURL
            )

            stateLock.withLock { state in
                state.selectedProfileID = id
            }
        }
    }

    // MARK: - Helpers

    private static func resolveName(_ rawName: String, url: String) -> String {
        let trimmedName = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedName.isEmpty {
            return trimmedName
        }
        if let remark = ProfileParser.extractRemark(url)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !remark.isEmpty
        {
            return remark
        }
        if let displayHost = ProfileParser.extractDisplayHost(url)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !displayHost.isEmpty
        {
            return displayHost
        }
        return "Profile"
    }

    private static func persistMetadata(
        profiles: [ProfileItem],
        selectedProfileID: UUID?,
        to metadataURL: URL
    ) throws {
        let metadata = ProfilesMetadataFile(
            selectedProfileID: selectedProfileID,
            profiles: profiles.map { ProfileMetadataRecord(id: $0.id, name: $0.name) }
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(metadata)
        try writeAtomically(data, to: metadataURL)
    }

    private static func writeAtomically(_ data: Data, to destinationURL: URL) throws {
        let directoryURL = destinationURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directoryURL, withIntermediateDirectories: true)

        let tempURL = directoryURL.appendingPathComponent(".\(destinationURL.lastPathComponent).tmp.\(UUID().uuidString)")
        let fd = Darwin.open(tempURL.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        guard fd >= 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }

        var isClosed = false
        var renamed = false
        defer {
            if !isClosed {
                _ = Darwin.close(fd)
            }
            if !renamed {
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
                if written == 0 {
                    throw POSIXError(.EIO)
                }
                totalWritten += written
            }
        }

        if Darwin.fsync(fd) != 0 {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        _ = Darwin.fcntl(fd, F_FULLFSYNC)

        isClosed = true
        if Darwin.close(fd) != 0 {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }

        if Darwin.rename(tempURL.path, destinationURL.path) != 0 {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        renamed = true
    }
}
