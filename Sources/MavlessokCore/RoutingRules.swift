import Darwin
import Foundation

/// Validation, normalization, and rule-set registry errors emitted by `RoutingRules` components.
public enum RoutingRuleError: Error, LocalizedError, Equatable, Hashable, Sendable {
    case emptyDomain
    case domainMissingDot(String)
    case invalidDomainCharacters(String)
    case duplicateDomain(String)
    case emptyGeoRule
    case invalidGeoRule(String)
    case duplicateGeoRule(String)
    case emptyProcessName
    case invalidProcessName(String)
    case duplicateProcess(String)
    case ruleSetConflict(tag: String)

    public var errorDescription: String? {
        switch self {
        case .emptyDomain:
            return "Домен не может быть пустым."
        case .domainMissingDot(let value):
            return "Домен должен содержать хотя бы одну точку: \(value)."
        case .invalidDomainCharacters(let value):
            return "Домен содержит недопустимые символы: \(value)."
        case .duplicateDomain(let domain):
            return "Домен уже добавлен: \(domain)."
        case .emptyGeoRule:
            return "Geo-правило не может быть пустым."
        case .invalidGeoRule(let value):
            return "Некорректное Geo-правило: \(value)."
        case .duplicateGeoRule(let rule):
            return "Geo-правило уже добавлено: \(rule)."
        case .emptyProcessName:
            return "Имя процесса не может быть пустым."
        case .invalidProcessName(let value):
            return "Имя процесса содержит недопустимый символ '/' или управляющие символы: \(value)."
        case .duplicateProcess(let process):
            return "Процесс уже добавлен: \(process)."
        case .ruleSetConflict(let tag):
            return "Конфликт конфигурации rule_set для тега '\(tag)'."
        }
    }
}

/// Normalizes and validates user-entered domain rules (`docs/02-routing-and-rule-sets.md` §2).
public enum DomainNormalizer: Sendable {
    private static let strippablePrefixes = ["https://", "http://", "domain:", "full:"]

    /// Applies the 7-step domain normalization algorithm and validates domain characters.
    public static func normalize(_ input: String) throws -> String {
        var value = input.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        // Strip at most one prefix per pass across two passes to handle combinations like `full:https://...`.
        for _ in 0..<2 {
            for prefix in strippablePrefixes where value.hasPrefix(prefix) {
                value.removeFirst(prefix.count)
                break
            }
        }

        if value.hasPrefix("www.") {
            value.removeFirst(4)
        }

        if let cutIndex = value.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) {
            value = String(value[..<cutIndex])
        }

        if let colonIndex = value.firstIndex(of: ":") {
            value = String(value[..<colonIndex])
        }

        guard !value.isEmpty else {
            throw RoutingRuleError.emptyDomain
        }
        guard value.contains(".") else {
            throw RoutingRuleError.domainMissingDot(value)
        }
        guard value.unicodeScalars.allSatisfy(isValidDomainScalar) else {
            throw RoutingRuleError.invalidDomainCharacters(value)
        }

        return value
    }

    private static func isValidDomainScalar(_ scalar: UnicodeScalar) -> Bool {
        switch scalar.value {
        case 0x61...0x7A, // a-z
             0x30...0x39, // 0-9
             0x2D,        // -
             0x2E,        // .
             0x5F:        // _
            return true
        default:
            return false
        }
    }
}

/// Resolved `<kind>:<name>` specification and canonical `sing-box` tag (`<kind>-<name>`).
public struct GeoRuleSetSpec: Equatable, Hashable, Sendable {
    public let kind: String
    public let name: String
    public let tag: String

    public init(kind: String, name: String) {
        self.kind = kind
        self.name = name
        self.tag = "\(kind)-\(name)"
    }

    /// Upstream `.srs` download URL for `sing-box` (`docs/02` §5).
    public var srsURLString: String {
        "https://raw.githubusercontent.com/SagerNet/sing-\(kind)/rule-set/\(tag).srs"
    }

    /// Canonical rule value used in Xray routing rules (e.g., `"geosite:netflix"`, `"geoip:ru"`).
    public var xrayRuleValue: String {
        "\(kind):\(name)"
    }
}

/// Parsed representation of a valid `RoutingRules.geoRules` entry (`docs/02` §4).
public enum ParsedGeoRule: Equatable, Hashable, Sendable {
    case russiaPack
    case telegramCombo
    case discordCombo
    case ruleSet(GeoRuleSetSpec)

    /// Normalized entry persisted in `RoutingRules.geoRules`.
    public var normalizedEntry: String {
        switch self {
        case .russiaPack:
            return GeoRuleValidator.russiaPackKeyword
        case .telegramCombo:
            return GeoRuleValidator.telegramComboKeyword
        case .discordCombo:
            return GeoRuleValidator.discordComboKeyword
        case .ruleSet(let spec):
            return spec.xrayRuleValue
        }
    }

    /// Associated `geosite`/`geoip` rule-set spec (`nil` for `russia_pack`, which uses `inside.json`).
    public var associatedRuleSetSpec: GeoRuleSetSpec? {
        switch self {
        case .russiaPack:
            return nil
        case .telegramCombo:
            return GeoRuleSetSpec(kind: "geosite", name: "telegram")
        case .discordCombo:
            return GeoRuleSetSpec(kind: "geosite", name: "discord")
        case .ruleSet(let spec):
            return spec
        }
    }
}

/// Validates and normalizes `geo_rules` presets and `<kind>:<name>` entries (`docs/02` §4).
public enum GeoRuleValidator: Sendable {
    public static let russiaPackKeyword = "russia_pack"
    public static let telegramComboKeyword = "telegram_combo"
    public static let discordComboKeyword = "discord_combo"

    private static let allowedKinds: Set<String> = ["geosite", "geoip"]

    /// Validates and normalizes an explicit `<kind>:<name>` rule (`geosite:*` or `geoip:*`).
    public static func normalizeAndValidate(_ input: String) throws -> (kind: String, name: String, tag: String) {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else {
            throw RoutingRuleError.emptyGeoRule
        }

        guard let colonIndex = trimmed.firstIndex(of: ":") else {
            throw RoutingRuleError.invalidGeoRule(trimmed)
        }
        let kind = String(trimmed[..<colonIndex])
        let name = String(trimmed[trimmed.index(after: colonIndex)...])

        guard allowedKinds.contains(kind) else {
            throw RoutingRuleError.invalidGeoRule(trimmed)
        }
        let scalars = name.unicodeScalars
        guard (1...80).contains(scalars.count), let firstScalar = scalars.first else {
            throw RoutingRuleError.invalidGeoRule(trimmed)
        }
        guard isASCIIAlphanumeric(firstScalar) else {
            throw RoutingRuleError.invalidGeoRule(trimmed)
        }
        guard scalars.dropFirst().allSatisfy(isValidRemainingNameScalar) else {
            throw RoutingRuleError.invalidGeoRule(trimmed)
        }

        return (kind: kind, name: name, tag: "\(kind)-\(name)")
    }

    /// Convenience alias returning `(kind, name, tag)` for explicit `<kind>:<name>` rules.
    public static func geoRuleSetSpec(for rawRule: String) throws -> (kind: String, name: String, tag: String) {
        try normalizeAndValidate(rawRule)
    }

    /// Parses any valid `geo_rules` entry including preset keywords (`russia_pack`, `telegram_combo`, `discord_combo`) and `<kind>:<name>`.
    public static func parseEntry(_ rawRule: String) throws -> ParsedGeoRule {
        let trimmed = rawRule.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else {
            throw RoutingRuleError.emptyGeoRule
        }

        switch trimmed {
        case russiaPackKeyword:
            return .russiaPack
        case telegramComboKeyword:
            return .telegramCombo
        case discordComboKeyword:
            return .discordCombo
        default:
            let spec = try normalizeAndValidate(trimmed)
            return .ruleSet(GeoRuleSetSpec(kind: spec.kind, name: spec.name))
        }
    }

    /// Normalizes a `geo_rules` entry (preset keyword or `<kind>:<name>`).
    public static func normalizeEntry(_ rawRule: String) throws -> String {
        try parseEntry(rawRule).normalizedEntry
    }

    /// Returns `true` if `rawRule` is a valid preset keyword or `<kind>:<name>` entry.
    public static func isValidGeoRuleEntry(_ rawRule: String) -> Bool {
        (try? parseEntry(rawRule)) != nil
    }

    private static func isASCIIAlphanumeric(_ scalar: UnicodeScalar) -> Bool {
        switch scalar.value {
        case 0x61...0x7A, // a-z
             0x30...0x39: // 0-9
            return true
        default:
            return false
        }
    }

    private static func isValidRemainingNameScalar(_ scalar: UnicodeScalar) -> Bool {
        if isASCIIAlphanumeric(scalar) {
            return true
        }
        switch scalar.value {
        case 0x2D, // -
             0x5F, // _
             0x40, // @
             0x2E: // .
            return true
        default:
            return false
        }
    }
}

/// Entry registered in `sing-box` `route.rule_set` (`docs/02` §4.3).
public struct RuleSetEntry: Equatable, Hashable, Sendable {
    public let tag: String
    public let path: String
    public let format: String

    public init(tag: String, path: String, format: String) {
        self.tag = tag
        self.path = path
        self.format = format
    }
}

/// Tag-indexed registry guaranteeing deduplication and conflict detection for `sing-box` `route.rule_set` (`docs/02` §4.3).
public struct RuleSetRegistry: Equatable, Sendable {
    private var entriesByTag: [String: RuleSetEntry] = [:]

    public init() {}

    /// Registers `entry` idempotently; throws `RoutingRuleError.ruleSetConflict(tag:)` if a different entry shares the same `tag`.
    public mutating func register(_ entry: RuleSetEntry) throws {
        if let existing = entriesByTag[entry.tag] {
            if existing == entry {
                return
            }
            throw RoutingRuleError.ruleSetConflict(tag: entry.tag)
        }
        entriesByTag[entry.tag] = entry
    }

    /// Registered entries sorted deterministically by `tag`.
    public var orderedEntries: [RuleSetEntry] {
        entriesByTag.values.sorted { $0.tag < $1.tag }
    }

    public subscript(tag: String) -> RuleSetEntry? {
        entriesByTag[tag]
    }

    public var isEmpty: Bool {
        entriesByTag.isEmpty
    }

    public var count: Int {
        entriesByTag.count
    }
}

/// Classifies `sing-box` `.srs` rule-set tags into optional vs required (`docs/02` §5).
public enum RuleSetClassification: Sendable {
    public static let optionalTags: Set<String> = [
        "geosite-category-ads-all",
        "geosite-telegram",
        "geosite-discord"
    ]

    /// Returns `true` for optional rule-sets whose missing `.srs` does not block session startup.
    public static func isOptionalTag(_ tag: String) -> Bool {
        optionalTags.contains(tag)
    }
}

/// Validates macOS process rules and expands combo-preset process lists (`docs/02` §7 & Darwin core findings).
public enum ProcessRuleValidator: Sendable {
    public static let telegramComboProcesses = ["Telegram", "Telegram Lite"]
    public static let discordComboProcesses = [
        "Discord",
        "Discord Helper",
        "Discord Helper (Renderer)",
        "Discord Helper (GPU)",
        "Discord Helper (Plugin)"
    ]

    /// Trims whitespace and validates process executable name without `.exe` requirement.
    /// Preserves exact case because Xray 26.11.9 on Darwin performs case-sensitive basename matching.
    public static func normalizeProcess(_ input: String) throws -> String {
        // Reject C0 (0x00...0x1F), DEL (0x7F), and C1 (0x80...0x9F) control scalars before trimming.
        guard !input.unicodeScalars.contains(where: isControlScalar) else {
            throw RoutingRuleError.invalidProcessName(input)
        }
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw RoutingRuleError.emptyProcessName
        }
        guard !trimmed.contains("/") else {
            throw RoutingRuleError.invalidProcessName(trimmed)
        }
        return trimmed
    }

    /// Returns macOS executable names expanded from a combo `geo_rules` preset.
    public static func presetProcesses(for geoRule: String) -> [String] {
        switch geoRule.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case GeoRuleValidator.telegramComboKeyword:
            return telegramComboProcesses
        case GeoRuleValidator.discordComboKeyword:
            return discordComboProcesses
        default:
            return []
        }
    }

    /// Combines validated user process rules and combo-preset processes, deduplicated preserving order and exact case.
    public static func expandedProcesses(for rules: RoutingRules) throws -> [String] {
        var result: [String] = []
        var seen: Set<String> = []

        for rawProcess in rules.processes {
            let normalized = try normalizeProcess(rawProcess)
            if seen.insert(normalized).inserted {
                result.append(normalized)
            }
        }
        for rawGeoRule in rules.geoRules {
            for process in presetProcesses(for: rawGeoRule) where seen.insert(process).inserted {
                result.append(process)
            }
        }
        return result
    }

    private static func isControlScalar(_ scalar: UnicodeScalar) -> Bool {
        scalar.value <= 0x1F || scalar.value == 0x7F || (0x80...0x9F).contains(scalar.value)
    }
}

extension RoutingRules {
    /// Returns a copy with all domains, geo rules, and process names validated, normalized, and deduplicated in order.
    public func validated() throws -> RoutingRules {
        let normalizedDomains = try deduplicatePreservingOrder(domains.map(DomainNormalizer.normalize))
        let normalizedGeoRules = try deduplicatePreservingOrder(geoRules.map(GeoRuleValidator.normalizeEntry))
        let normalizedProcesses = try deduplicatePreservingOrder(processes.map(ProcessRuleValidator.normalizeProcess))

        return RoutingRules(
            routingMode: routingMode,
            domains: normalizedDomains,
            geoRules: normalizedGeoRules,
            processes: normalizedProcesses
        )
    }

    /// Normalizes and appends a domain rule, throwing `RoutingRuleError.duplicateDomain` if already present.
    public mutating func addDomain(_ raw: String) throws {
        try Self.appendNormalized(
            raw,
            to: &domains,
            normalize: DomainNormalizer.normalize,
            duplicateError: RoutingRuleError.duplicateDomain
        )
    }

    /// Normalizes and appends a geo rule, throwing `RoutingRuleError.duplicateGeoRule` if already present.
    public mutating func addGeoRule(_ raw: String) throws {
        try Self.appendNormalized(
            raw,
            to: &geoRules,
            normalize: GeoRuleValidator.normalizeEntry,
            duplicateError: RoutingRuleError.duplicateGeoRule
        )
    }

    /// Trims and appends a process name preserving exact case; throws `RoutingRuleError.duplicateProcess` on exact duplicate.
    public mutating func addProcess(_ raw: String) throws {
        try Self.appendNormalized(
            raw,
            to: &processes,
            normalize: ProcessRuleValidator.normalizeProcess,
            duplicateError: RoutingRuleError.duplicateProcess
        )
    }

    private static func appendNormalized(
        _ raw: String,
        to list: inout [String],
        normalize: (String) throws -> String,
        duplicateError: (String) -> RoutingRuleError
    ) throws {
        let normalized = try normalize(raw)
        if list.contains(where: { $0 == normalized || (try? normalize($0)) == normalized }) {
            throw duplicateError(normalized)
        }
        list.append(normalized)
    }

    private func deduplicatePreservingOrder(_ items: [String]) -> [String] {
        var seen: Set<String> = []
        var result: [String] = []
        result.reserveCapacity(items.count)
        for item in items where seen.insert(item).inserted {
            result.append(item)
        }
        return result
    }
}

/// Persists `RoutingRules` to `routing.json` with `fsync`, `.bak` recovery/backup, and atomic `rename` (`docs/02` §1.2).
public final class RoutingRulesStore: Sendable {
    public init() {}

    /// Backup path (`<fileURL>.bak`) used for previous versions and corrupted files.
    public static func backupURL(for fileURL: URL) -> URL {
        fileURL.appendingPathExtension("bak")
    }

    /// Loads and validates `RoutingRules` from `fileURL`.
    /// Missing files return `.default`; corrupted JSON or invalid rules are copied to `<fileURL>.bak` and return `.default`.
    public func load(from fileURL: URL) -> RoutingRules {
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            return .default
        }

        let data: Data
        do {
            data = try Data(contentsOf: fileURL)
        } catch {
            return .default
        }

        do {
            let decoded = try JSONDecoder().decode(RoutingRules.self, from: data)
            return try decoded.validated()
        } catch {
            try? Self.writeAtomically(data, to: Self.backupURL(for: fileURL))
            return .default
        }
    }

    /// Validates, serializes as pretty JSON, flushes to a same-directory temp file, backs up existing file to `.bak`, and atomically renames.
    public func save(_ rules: RoutingRules, to fileURL: URL) throws {
        let validated = try rules.validated()
        let directoryURL = fileURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directoryURL, withIntermediateDirectories: true)

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(validated)

        try Self.writeAtomically(data, to: fileURL) {
            if FileManager.default.fileExists(atPath: fileURL.path) {
                let previousData = try Data(contentsOf: fileURL)
                try Self.writeAtomically(previousData, to: Self.backupURL(for: fileURL))
            }
        }
    }

    private static func writeAtomically(
        _ data: Data,
        to destinationURL: URL,
        beforeRename: (() throws -> Void)? = nil
    ) throws {
        let tempURL = try writeTempFile(data: data, nextTo: destinationURL)
        var renamed = false
        defer {
            if !renamed {
                try? FileManager.default.removeItem(at: tempURL)
            }
        }
        try beforeRename?()
        if Darwin.rename(tempURL.path, destinationURL.path) != 0 {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        renamed = true
    }

    private static func writeTempFile(data: Data, nextTo destinationURL: URL) throws -> URL {
        let directoryURL = destinationURL.deletingLastPathComponent()
        let tempURL = directoryURL.appendingPathComponent(".\(destinationURL.lastPathComponent).tmp.\(UUID().uuidString)")
        let fd = Darwin.open(tempURL.path, O_WRONLY | O_CREAT | O_EXCL, 0o644)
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
}
