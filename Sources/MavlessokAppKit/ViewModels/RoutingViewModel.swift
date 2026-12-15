import Foundation
import MavlessokCore
import Observation

/// Predefined Geo routing presets exposed in the Split Tunneling Geo tab (`docs/02` §4.1, `docs/04` §2.3).
public enum GeoPreset: String, CaseIterable, Identifiable, Sendable {
    case russiaPack = "russia_pack"
    case telegramCombo = "telegram_combo"
    case discordCombo = "discord_combo"
    case google = "geosite:google"

    public var id: String { rawValue }

    /// Display label matching `docs/04` §2.3.
    public var title: String {
        switch self {
        case .russiaPack:
            return "Russia Pack (inside-raw.lst) — обход блокировок РФ"
        case .telegramCombo:
            return "Telegram (домены и приложение)"
        case .discordCombo:
            return "Discord (домены и приложение)"
        case .google:
            return "Все сервисы Google (geosite:google)"
        }
    }
}

/// Summary of a single-entry or multiline bulk rule addition attempt.
public struct RoutingBulkAddResult: Equatable, Sendable {
    public let added: [String]
    public let skippedDuplicates: [String]
    public let errors: [String]
    public let saveFailed: Bool

    public init(
        added: [String] = [],
        skippedDuplicates: [String] = [],
        errors: [String] = [],
        saveFailed: Bool = false
    ) {
        self.added = added
        self.skippedDuplicates = skippedDuplicates
        self.errors = errors
        self.saveFailed = saveFailed
    }

    public var didModifyRules: Bool {
        !added.isEmpty && !saveFailed
    }
}

/// Observable Split Tunneling ViewModel managing `routing.json` atomic persistence,
/// 50-step Undo/Redo history, multiline rule parsing, 4 Geo presets, and process picker discovery
/// (`docs/02`, `docs/04` §2.3).
@Observable
@MainActor
public final class RoutingViewModel {
    public static let maxUndoHistory = 50

    public private(set) var rules: RoutingRules
    public private(set) var undoStack: [RoutingRules] = []
    public private(set) var redoStack: [RoutingRules] = []
    public private(set) var lastError: String?
    public private(set) var discoveredProcesses: [DiscoveredProcess] = []
    public private(set) var isLoadingProcesses: Bool = false
    public var processSearchQuery: String = ""

    @ObservationIgnored public let rulesFileURL: URL
    @ObservationIgnored private let processDiscovery: any ProcessDiscovering
    @ObservationIgnored private let saveHandler: @Sendable (RoutingRules, URL) throws -> Void
    @ObservationIgnored public var onRulesChanged: ((RoutingRules) -> Void)?

    public init(
        rulesFileURL: URL = RoutingViewModel.defaultRulesFileURL(),
        store: RoutingRulesStore = RoutingRulesStore(),
        processDiscovery: any ProcessDiscovering = ProcessDiscoveryService(),
        onRulesChanged: ((RoutingRules) -> Void)? = nil,
        saveHandler: (@Sendable (RoutingRules, URL) throws -> Void)? = nil
    ) {
        self.rulesFileURL = rulesFileURL
        self.processDiscovery = processDiscovery
        self.onRulesChanged = onRulesChanged
        self.saveHandler = saveHandler ?? { rules, url in
            try store.save(rules, to: url)
        }
        self.rules = store.load(from: rulesFileURL)
    }

    /// Default path: `~/Library/Application Support/mavlessok/routing.json` (`docs/02` §1.2).
    public static func defaultRulesFileURL() -> URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
        return appSupport
            .appendingPathComponent("mavlessok", isDirectory: true)
            .appendingPathComponent("routing.json", isDirectory: false)
    }

    // MARK: - Computed Properties

    public var routingMode: RoutingMode {
        rules.routingMode
    }

    public var canUndo: Bool {
        !undoStack.isEmpty
    }

    public var canRedo: Bool {
        !redoStack.isEmpty
    }

    public var undoCount: Int {
        undoStack.count
    }

    public var redoCount: Int {
        redoStack.count
    }

    /// True when `routingMode == .rule` and domains, geo rules, and processes are all empty (`docs/04` §2.3).
    public var isRuleModeWithoutEntries: Bool {
        rules.routingMode == .rule
            && rules.domains.isEmpty
            && rules.geoRules.isEmpty
            && rules.processes.isEmpty
    }

    public var russiaPackEnabled: Bool {
        get { isPresetEnabled(.russiaPack) }
        set { setPreset(.russiaPack, enabled: newValue) }
    }

    public var availableRegularProcesses: [DiscoveredProcess] {
        filteredAvailableProcesses(isRegularApp: true)
    }

    public var availableBackgroundProcesses: [DiscoveredProcess] {
        filteredAvailableProcesses(isRegularApp: false)
    }

    // MARK: - Mode & Presets

    @discardableResult
    public func setRoutingMode(_ mode: RoutingMode) -> Bool {
        guard rules.routingMode != mode else { return true }
        return commitMutation { candidate in
            candidate.routingMode = mode
        }
    }

    public func isPresetEnabled(_ preset: GeoPreset) -> Bool {
        rules.geoRules.contains(preset.rawValue)
    }

    @discardableResult
    public func setPreset(_ preset: GeoPreset, enabled: Bool) -> Bool {
        let currentlyEnabled = isPresetEnabled(preset)
        guard currentlyEnabled != enabled else { return true }

        return commitMutation { candidate in
            if enabled {
                try candidate.addGeoRule(preset.rawValue)
            } else {
                candidate.geoRules.removeAll { $0 == preset.rawValue }
            }
        }
    }

    @discardableResult
    public func togglePreset(_ preset: GeoPreset) -> Bool {
        setPreset(preset, enabled: !isPresetEnabled(preset))
    }

    // MARK: - Domains

    @discardableResult
    public func addDomain(_ raw: String) -> RoutingBulkAddResult {
        addDomains(fromMultilineText: raw)
    }

    @discardableResult
    public func addDomains(fromMultilineText raw: String) -> RoutingBulkAddResult {
        addEntries(
            fromMultilineText: raw,
            emptyError: RoutingRuleError.emptyDomain
        ) { candidate, line in
            let beforeCount = candidate.domains.count
            try candidate.addDomain(line)
            return candidate.domains.count > beforeCount ? candidate.domains.last : nil
        } duplicateEntry: { error in
            if case .duplicateDomain(let item) = error as? RoutingRuleError {
                return item
            }
            return nil
        }
    }

    @discardableResult
    public func removeDomain(_ domain: String) -> Bool {
        guard rules.domains.contains(domain) else { return false }
        return commitMutation { candidate in
            candidate.domains.removeAll { $0 == domain }
        }
    }

    @discardableResult
    public func clearDomains() -> Bool {
        guard !rules.domains.isEmpty else { return true }
        return commitMutation { candidate in
            candidate.domains.removeAll()
        }
    }

    // MARK: - Geo Rules

    @discardableResult
    public func addGeoRule(_ raw: String) -> RoutingBulkAddResult {
        addGeoRules(fromMultilineText: raw)
    }

    @discardableResult
    public func addGeoRules(fromMultilineText raw: String) -> RoutingBulkAddResult {
        addEntries(
            fromMultilineText: raw,
            emptyError: RoutingRuleError.emptyGeoRule
        ) { candidate, line in
            let beforeCount = candidate.geoRules.count
            try candidate.addGeoRule(line)
            return candidate.geoRules.count > beforeCount ? candidate.geoRules.last : nil
        } duplicateEntry: { error in
            if case .duplicateGeoRule(let item) = error as? RoutingRuleError {
                return item
            }
            return nil
        }
    }

    @discardableResult
    public func removeGeoRule(_ rule: String) -> Bool {
        guard rules.geoRules.contains(rule) else { return false }
        return commitMutation { candidate in
            candidate.geoRules.removeAll { $0 == rule }
        }
    }

    @discardableResult
    public func clearGeoRules() -> Bool {
        guard !rules.geoRules.isEmpty else { return true }
        return commitMutation { candidate in
            candidate.geoRules.removeAll()
        }
    }

    // MARK: - Processes (Case-Sensitive on Darwin)

    @discardableResult
    public func addProcess(_ raw: String) -> RoutingBulkAddResult {
        addProcesses(fromMultilineText: raw)
    }

    @discardableResult
    public func addProcesses(fromMultilineText raw: String) -> RoutingBulkAddResult {
        addEntries(
            fromMultilineText: raw,
            emptyError: RoutingRuleError.emptyProcessName
        ) { candidate, line in
            let beforeCount = candidate.processes.count
            try candidate.addProcess(line)
            return candidate.processes.count > beforeCount ? candidate.processes.last : nil
        } duplicateEntry: { error in
            if case .duplicateProcess(let item) = error as? RoutingRuleError {
                return item
            }
            return nil
        }
    }

    @discardableResult
    public func removeProcess(_ process: String) -> Bool {
        guard rules.processes.contains(process) else { return false }
        return commitMutation { candidate in
            candidate.processes.removeAll { $0 == process }
        }
    }

    @discardableResult
    public func clearProcesses() -> Bool {
        guard !rules.processes.isEmpty else { return true }
        return commitMutation { candidate in
            candidate.processes.removeAll()
        }
    }

    public func refreshProcesses() async {
        isLoadingProcesses = true
        defer { isLoadingProcesses = false }
        discoveredProcesses = await processDiscovery.listProcesses()
    }

    @discardableResult
    public func addDiscoveredProcess(_ process: DiscoveredProcess) -> RoutingBulkAddResult {
        addProcess(process.id)
    }

    // MARK: - Undo / Redo (50-Step History)

    @discardableResult
    public func undo() -> Bool {
        applyHistoryStep(popFrom: \.undoStack, pushTo: \.redoStack)
    }

    @discardableResult
    public func redo() -> Bool {
        applyHistoryStep(popFrom: \.redoStack, pushTo: \.undoStack)
    }

    public func clearError() {
        lastError = nil
    }

    // MARK: - Internal Helpers

    private func filteredAvailableProcesses(isRegularApp: Bool) -> [DiscoveredProcess] {
        let added = Set(rules.processes)
        let query = processSearchQuery.trimmingCharacters(in: .whitespacesAndNewlines)

        return discoveredProcesses.filter { process in
            guard process.isRegularApp == isRegularApp, !added.contains(process.id) else {
                return false
            }
            if query.isEmpty {
                return true
            }
            return process.name.localizedCaseInsensitiveContains(query)
                || process.id.localizedCaseInsensitiveContains(query)
        }
    }

    private func addEntries(
        fromMultilineText raw: String,
        emptyError: RoutingRuleError,
        appendEntry: (inout RoutingRules, String) throws -> String?,
        duplicateEntry: (Error) -> String?
    ) -> RoutingBulkAddResult {
        let lines = raw
            .split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        guard !lines.isEmpty else {
            let message = emptyError.localizedDescription
            lastError = message
            return RoutingBulkAddResult(errors: [message])
        }

        var candidate = rules
        var added: [String] = []
        var skippedDuplicates: [String] = []
        var errors: [String] = []

        for line in lines {
            do {
                if let entry = try appendEntry(&candidate, line) {
                    added.append(entry)
                }
            } catch {
                if let duplicate = duplicateEntry(error) {
                    skippedDuplicates.append(duplicate)
                } else {
                    errors.append(error.localizedDescription)
                }
            }
        }

        guard !added.isEmpty else {
            if !errors.isEmpty {
                lastError = errors.joined(separator: "\n")
            } else if !skippedDuplicates.isEmpty {
                lastError = "Уже добавлено: \(skippedDuplicates.joined(separator: ", "))"
            }
            return RoutingBulkAddResult(
                added: [],
                skippedDuplicates: skippedDuplicates,
                errors: errors,
                saveFailed: false
            )
        }

        guard commitCandidate(candidate) else {
            let saveMessage = lastError ?? "Не удалось сохранить правила маршрутизации."
            return RoutingBulkAddResult(
                added: [],
                skippedDuplicates: skippedDuplicates,
                errors: errors + [saveMessage],
                saveFailed: true
            )
        }

        if !errors.isEmpty {
            lastError = errors.joined(separator: "\n")
        } else {
            lastError = nil
        }

        return RoutingBulkAddResult(
            added: added,
            skippedDuplicates: skippedDuplicates,
            errors: errors,
            saveFailed: false
        )
    }

    private func commitMutation(_ mutate: (inout RoutingRules) throws -> Void) -> Bool {
        var candidate = rules
        do {
            try mutate(&candidate)
        } catch {
            lastError = error.localizedDescription
            return false
        }
        let succeeded = commitCandidate(candidate)
        if succeeded {
            lastError = nil
        }
        return succeeded
    }

    private func commitCandidate(_ candidate: RoutingRules) -> Bool {
        let validated: RoutingRules
        do {
            validated = try candidate.validated()
        } catch {
            lastError = error.localizedDescription
            return false
        }

        guard validated != rules else {
            return true
        }

        // Persist atomically BEFORE mutating observable state or undo/redo history (`docs/02` §1.2, `docs/03` §7 #8).
        do {
            try saveHandler(validated, rulesFileURL)
        } catch {
            lastError = error.localizedDescription
            return false
        }

        undoStack.append(rules)
        if undoStack.count > Self.maxUndoHistory {
            undoStack.removeFirst(undoStack.count - Self.maxUndoHistory)
        }
        redoStack.removeAll()
        rules = validated
        onRulesChanged?(validated)
        return true
    }

    private func applyHistoryStep(
        popFrom sourceKeyPath: ReferenceWritableKeyPath<RoutingViewModel, [RoutingRules]>,
        pushTo destinationKeyPath: ReferenceWritableKeyPath<RoutingViewModel, [RoutingRules]>
    ) -> Bool {
        guard let target = self[keyPath: sourceKeyPath].last else {
            return false
        }

        let validatedTarget: RoutingRules
        do {
            validatedTarget = try target.validated()
            try saveHandler(validatedTarget, rulesFileURL)
        } catch {
            lastError = error.localizedDescription
            return false
        }

        _ = self[keyPath: sourceKeyPath].popLast()
        self[keyPath: destinationKeyPath].append(rules)
        if self[keyPath: destinationKeyPath].count > Self.maxUndoHistory {
            self[keyPath: destinationKeyPath].removeFirst(
                self[keyPath: destinationKeyPath].count - Self.maxUndoHistory
            )
        }
        rules = validatedTarget
        lastError = nil
        onRulesChanged?(validatedTarget)
        return true
    }
}
