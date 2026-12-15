import Foundation

/// Abstraction over fetching UTF-8 text payloads from remote URLs (e.g., Russia Pack `.lst` files).
public protocol RemoteTextFetcher: Sendable {
    func fetchText(from url: URL) async throws -> String
}

/// Errors emitted while loading, parsing, validating, or updating Russia Pack rule-set files.
public enum RussiaPackError: Error, LocalizedError, Equatable, Sendable {
    case missingEmbeddedResource(String)
    case emptyDomainList
    case invalidDomain(String)
    case invalidRuleSetJSON(String)
    case payloadTooLarge(bytes: Int, limit: Int)

    public var errorDescription: String? {
        switch self {
        case .missingEmbeddedResource(let name):
            return "Отсутствует встроенный ресурс Russia Pack: \(name)."
        case .emptyDomainList:
            return "Список доменов Russia Pack пуст после фильтрации."
        case .invalidDomain(let domain):
            return "Некорректный домен в списке Russia Pack: \(domain)."
        case .invalidRuleSetJSON(let fileName):
            return "Некорректная структура файла \(fileName)."
        case .payloadTooLarge(let bytes, let limit):
            return "Размер списка Russia Pack (\(bytes) байт) превышает лимит \(limit) байт."
        }
    }
}

/// Manages embedded and remotely updated `inside.json` and `outside.json` rule-sets (`docs/02` §6).
public struct RussiaPackManager: Sendable {
    public static let insideRemoteURL = URL(
        string: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Russia/inside-raw.lst"
    )!
    public static let outsideRemoteURL = URL(
        string: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Russia/outside-raw.lst"
    )!
    public static let insideFileName = "inside.json"
    public static let outsideFileName = "outside.json"
    public static let maxDownloadBytes: Int = 32 * 1024 * 1024

    private struct RuleSetSourceDocument: Codable {
        struct Rule: Codable {
            let domainSuffix: [String]

            enum CodingKeys: String, CodingKey {
                case domainSuffix = "domain_suffix"
            }
        }

        let version: Int
        let rules: [Rule]
    }

    private final class BundleToken {}

    private let explicitBundleURL: URL?
    private let explicitResourceURL: URL?
    private let explicitExecutableURL: URL?
    private let additionalSearchDirectories: [URL]
    private let useDefaultSearchLocations: Bool

    public init(
        bundleURL: URL? = nil,
        resourceURL: URL? = nil,
        executableURL: URL? = nil,
        additionalSearchDirectories: [URL] = [],
        useDefaultSearchLocations: Bool = true
    ) {
        self.explicitBundleURL = bundleURL
        self.explicitResourceURL = resourceURL
        self.explicitExecutableURL = executableURL
        self.additionalSearchDirectories = additionalSearchDirectories
        self.useDefaultSearchLocations = useDefaultSearchLocations
    }

    public init(
        bundle: Bundle,
        additionalSearchDirectories: [URL] = [],
        useDefaultSearchLocations: Bool = true
    ) {
        self.init(
            bundleURL: bundle.bundleURL,
            resourceURL: bundle.resourceURL,
            executableURL: bundle.executableURL,
            additionalSearchDirectories: additionalSearchDirectories,
            useDefaultSearchLocations: useDefaultSearchLocations
        )
    }

    /// Validates a domain entry per `docs/02` §6: total length 1...253, each `.`-separated label 1...63 of `[a-zA-Z0-9_-]`.
    public static func isValidDomain(_ domain: String) -> Bool {
        let utf8Count = domain.utf8.count
        guard (1...253).contains(utf8Count) else {
            return false
        }

        let labels = domain.split(separator: ".", omittingEmptySubsequences: false)
        for label in labels {
            let labelCount = label.utf8.count
            guard (1...63).contains(labelCount) else {
                return false
            }
            guard label.unicodeScalars.allSatisfy(isValidDomainLabelScalar) else {
                return false
            }
        }
        return true
    }

    /// Parses a `.lst` payload: trims lines, drops blanks and `#` comments, filters `.ua`, and validates every remaining domain.
    public func parseList(_ raw: String) throws -> [String] {
        var domains: [String] = []

        for line in raw.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty || trimmed.hasPrefix("#") {
                continue
            }

            let lowercased = trimmed.lowercased()
            if lowercased.hasSuffix(".ua") || lowercased == "ua" {
                continue
            }

            guard Self.isValidDomain(trimmed) else {
                throw RussiaPackError.invalidDomain(trimmed)
            }
            domains.append(trimmed)
        }

        guard !domains.isEmpty else {
            throw RussiaPackError.emptyDomainList
        }
        return domains
    }

    /// Loads and structurally validates `inside.json` or `outside.json` (`version == 1`, `rules.count == 1`, non-empty valid `domain_suffix`).
    public func loadDomains(from jsonURL: URL) throws -> [String] {
        let data: Data
        do {
            data = try Data(contentsOf: jsonURL)
        } catch {
            throw RussiaPackError.invalidRuleSetJSON(jsonURL.lastPathComponent)
        }

        let document: RuleSetSourceDocument
        do {
            document = try JSONDecoder().decode(RuleSetSourceDocument.self, from: data)
        } catch {
            throw RussiaPackError.invalidRuleSetJSON(jsonURL.lastPathComponent)
        }

        guard document.version == 1,
              document.rules.count == 1,
              let domains = document.rules.first?.domainSuffix,
              !domains.isEmpty,
              domains.allSatisfy(Self.isValidDomain) else {
            throw RussiaPackError.invalidRuleSetJSON(jsonURL.lastPathComponent)
        }

        return domains
    }

    /// Ensures `inside.json` and `outside.json` exist and are valid in `dataDir`, regenerating missing/corrupt files from embedded `.lst` assets.
    public func ensureBase(in dataDir: URL) throws {
        try FileManager.default.createDirectory(at: dataDir, withIntermediateDirectories: true)
        try ensureSingleBase(resourceName: "inside_base", fileName: Self.insideFileName, in: dataDir)
        try ensureSingleBase(resourceName: "outside_base", fileName: Self.outsideFileName, in: dataDir)
    }

    /// Downloads remote `inside-raw.lst` and `outside-raw.lst`, validates both in memory, merges with embedded bases, and atomically writes JSON files.
    public func updateFromRemote(
        in dataDir: URL,
        fetcher: any RemoteTextFetcher = URLSessionRemoteFetcher()
    ) async throws {
        let insideBase = try loadEmbeddedBaseDomains(resourceName: "inside_base")
        let outsideBase = try loadEmbeddedBaseDomains(resourceName: "outside_base")

        async let insideRawTask = fetcher.fetchText(from: Self.insideRemoteURL)
        async let outsideRawTask = fetcher.fetchText(from: Self.outsideRemoteURL)

        let (insideRaw, outsideRaw) = try await (insideRawTask, outsideRawTask)

        try validatePayloadSize(insideRaw)
        try validatePayloadSize(outsideRaw)

        let remoteInside = try parseList(insideRaw)
        let remoteOutside = try parseList(outsideRaw)

        let mergedInside = Array(Set(insideBase).union(remoteInside)).sorted()
        let mergedOutside = Array(Set(outsideBase).union(remoteOutside)).sorted()

        let insideData = try encodeRuleSetJSON(domains: mergedInside)
        let outsideData = try encodeRuleSetJSON(domains: mergedOutside)

        try FileManager.default.createDirectory(at: dataDir, withIntermediateDirectories: true)
        try AtomicFileWriter.writeAtomically(insideData, to: dataDir.appendingPathComponent(Self.insideFileName))
        try AtomicFileWriter.writeAtomically(outsideData, to: dataDir.appendingPathComponent(Self.outsideFileName))
    }

    private func ensureSingleBase(resourceName: String, fileName: String, in dataDir: URL) throws {
        let destinationURL = dataDir.appendingPathComponent(fileName, isDirectory: false)
        if (try? loadDomains(from: destinationURL)) != nil {
            return
        }

        let baseDomains = try loadEmbeddedBaseDomains(resourceName: resourceName)
        let sortedDomains = Array(Set(baseDomains)).sorted()
        let jsonData = try encodeRuleSetJSON(domains: sortedDomains)
        try AtomicFileWriter.writeAtomically(jsonData, to: destinationURL)
    }

    private func loadEmbeddedBaseDomains(resourceName: String) throws -> [String] {
        guard let url = resolveEmbeddedResourceURL(resourceName: resourceName, withExtension: "lst") else {
            throw RussiaPackError.missingEmbeddedResource("\(resourceName).lst")
        }
        let raw = try String(contentsOf: url, encoding: .utf8)
        return try parseList(raw)
    }

    private func resolveEmbeddedResourceURL(resourceName: String, withExtension ext: String) -> URL? {
        let fileName = "\(resourceName).\(ext)"
        let resourceBundleName = "mavlessok_MavlessokCore.bundle"

        func isRegularFile(_ url: URL) -> Bool {
            var isDirectory: ObjCBool = false
            return FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory) && !isDirectory.boolValue
        }

        func candidates(insideDirectory dir: URL) -> [URL] {
            [
                dir.appendingPathComponent(fileName, isDirectory: false),
                dir.appendingPathComponent("\(resourceBundleName)/Contents/Resources/\(fileName)", isDirectory: false),
                dir.appendingPathComponent("\(resourceBundleName)/\(fileName)", isDirectory: false)
            ]
        }

        func firstMatch(in urls: [URL]) -> URL? {
            for candidate in urls where isRegularFile(candidate) {
                return candidate
            }
            return nil
        }

        // 1. Caller-supplied search directories (e.g., helper --cores-dir or unit tests).
        for directory in additionalSearchDirectories {
            if let match = firstMatch(in: candidates(insideDirectory: directory)) {
                return match
            }
        }

        // 2. Explicit bundle / resource / executable URLs (used for packaged layout testing or custom bundles).
        if let explicitResourceURL {
            if let match = firstMatch(in: candidates(insideDirectory: explicitResourceURL)) {
                return match
            }
        }
        if let explicitBundleURL {
            if let bundle = Bundle(url: explicitBundleURL),
               let url = bundle.url(forResource: resourceName, withExtension: ext),
               isRegularFile(url)
            {
                return url
            }
            let explicitCandidates = [
                explicitBundleURL.appendingPathComponent("Contents/Resources/\(fileName)", isDirectory: false),
                explicitBundleURL.appendingPathComponent("Contents/Resources/\(resourceBundleName)/Contents/Resources/\(fileName)", isDirectory: false),
                explicitBundleURL.appendingPathComponent("Contents/Resources/\(resourceBundleName)/\(fileName)", isDirectory: false)
            ] + candidates(insideDirectory: explicitBundleURL)
            if let match = firstMatch(in: explicitCandidates) {
                return match
            }
        }
        if let explicitExecutableURL {
            let execDir = explicitExecutableURL.deletingLastPathComponent()
            let siblingResources = execDir.appendingPathComponent("../Resources/\(fileName)", isDirectory: false).standardizedFileURL
            if let match = firstMatch(in: [siblingResources] + candidates(insideDirectory: execDir)) {
                return match
            }
        }

        guard useDefaultSearchLocations else {
            return nil
        }

        // 3. Packaged app Bundle.main Resources & Contents/Resources/mavlessok_MavlessokCore.bundle.
        if let mainDirectURL = Bundle.main.url(forResource: resourceName, withExtension: ext),
           isRegularFile(mainDirectURL)
        {
            return mainDirectURL
        }
        if let mainResourceURL = Bundle.main.resourceURL {
            if let match = firstMatch(in: candidates(insideDirectory: mainResourceURL)) {
                return match
            }
        }
        let mainBundleURL = Bundle.main.bundleURL
        let mainBundleCandidates = [
            mainBundleURL.appendingPathComponent("Contents/Resources/\(fileName)", isDirectory: false),
            mainBundleURL.appendingPathComponent("Contents/Resources/\(resourceBundleName)/Contents/Resources/\(fileName)", isDirectory: false),
            mainBundleURL.appendingPathComponent("Contents/Resources/\(resourceBundleName)/\(fileName)", isDirectory: false)
        ] + candidates(insideDirectory: mainBundleURL)
        if let match = firstMatch(in: mainBundleCandidates) {
            return match
        }

        // 4. Executable sibling directories, ../Resources, helper --cores-dir CLI flag, and standard helper bin.
        var executableDirs: [URL] = []
        if let mainExecDir = Bundle.main.executableURL?.deletingLastPathComponent() {
            executableDirs.append(mainExecDir)
        }
        if let argv0 = CommandLine.arguments.first, !argv0.isEmpty {
            let resolvedExecDir = URL(fileURLWithPath: argv0).resolvingSymlinksInPath().deletingLastPathComponent()
            executableDirs.append(resolvedExecDir)
        }
        for execDir in executableDirs {
            let parentResources = execDir.appendingPathComponent("../Resources/\(fileName)", isDirectory: false).standardizedFileURL
            if let match = firstMatch(in: [parentResources] + candidates(insideDirectory: execDir)) {
                return match
            }
        }

        if let coresDirArg = commandLineOptionValue(named: "--cores-dir") {
            let coresDirURL = URL(fileURLWithPath: coresDirArg, isDirectory: true)
            if let match = firstMatch(in: candidates(insideDirectory: coresDirURL)) {
                return match
            }
        }

        let standardHelperBin = URL(
            fileURLWithPath: "/Library/Application Support/com.mavlessok.helper/bin",
            isDirectory: true
        )
        if let match = firstMatch(in: candidates(insideDirectory: standardHelperBin)) {
            return match
        }

        // 5. Loaded bundles (including .xctest / swiftpm test bundles sitting beside mavlessok_MavlessokCore.bundle).
        let loadedBundles = [Bundle(for: BundleToken.self)] + Bundle.allBundles
        for bundle in loadedBundles {
            if let url = bundle.url(forResource: resourceName, withExtension: ext),
               isRegularFile(url)
            {
                return url
            }
            var bundleDirCandidates: [URL] = []
            if let resourceURL = bundle.resourceURL {
                bundleDirCandidates.append(contentsOf: candidates(insideDirectory: resourceURL))
            }
            bundleDirCandidates.append(contentsOf: candidates(insideDirectory: bundle.bundleURL))
            bundleDirCandidates.append(
                contentsOf: candidates(insideDirectory: bundle.bundleURL.deletingLastPathComponent())
            )
            if let match = firstMatch(in: bundleDirCandidates) {
                return match
            }
        }

        // 6. Only invoke SwiftPM's Bundle.module accessor when the bundle actually exists at Bundle.main root,
        // so packaged .app bundles and /Library/PrivilegedHelperTools binaries NEVER hit Bundle.module's fatalError.
        let mainRootBundlePath = mainBundleURL.appendingPathComponent(resourceBundleName, isDirectory: true).path
        if FileManager.default.fileExists(atPath: mainRootBundlePath),
           let moduleURL = Bundle.module.url(forResource: resourceName, withExtension: ext),
           isRegularFile(moduleURL)
        {
            return moduleURL
        }

        return nil
    }

    private func commandLineOptionValue(named flag: String) -> String? {
        let args = CommandLine.arguments
        guard let index = args.firstIndex(of: flag), index + 1 < args.count else {
            return nil
        }
        let value = args[index + 1]
        return value.isEmpty ? nil : value
    }

    private func validatePayloadSize(_ raw: String) throws {
        let byteCount = raw.utf8.count
        guard byteCount <= Self.maxDownloadBytes else {
            throw RussiaPackError.payloadTooLarge(bytes: byteCount, limit: Self.maxDownloadBytes)
        }
    }

    private func encodeRuleSetJSON(domains: [String]) throws -> Data {
        let document = RuleSetSourceDocument(
            version: 1,
            rules: [RuleSetSourceDocument.Rule(domainSuffix: domains)]
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(document)
    }

    private static func isValidDomainLabelScalar(_ scalar: UnicodeScalar) -> Bool {
        switch scalar.value {
        case 0x61...0x7A, // a-z
             0x41...0x5A, // A-Z
             0x30...0x39, // 0-9
             0x5F,        // _
             0x2D:        // -
            return true
        default:
            return false
        }
    }
}
