import Darwin
import Foundation
import MavlessokCore
import os

/// Abstraction over macOS network CLI execution for unit-test injection.
public protocol CommandExecutor: Sendable {
    func run(_ executable: String, arguments: [String]) async throws -> (exitCode: Int32, stdout: String, stderr: String)
}

/// Strategy controlling how `MacNetworkManager.applyTunDNS` handles `sing-box` DNS configuration (`docs/05` §4.2).
public enum SingBoxDNSStrategy: String, Equatable, Hashable, Sendable {
    /// Inspect `networksetup -getdnsservers` and `scutil --dns` first; apply `networksetup -setdnsservers`
    /// only if `sing-box auto_route` has not already configured a matching or `utun` resolver.
    case automatic
    /// Always apply `networksetup -setdnsservers <service> <dnsIP>` for `sing-box`.
    case alwaysSetViaNetworksetup
    /// Record original DNS in `dns-restore.json` without running `networksetup -setdnsservers`.
    case recordOnly
}

/// Interface for helper-owned `utun` discovery, MTU detection, and crash-safe system DNS management.
public protocol NetworkControlling: Sendable {
    func pickFreeUtun() async throws -> String
    func utunExists(_ name: String) async -> Bool
    func detectPhysicalMTU(excludingUtun: String?) async -> Int
    func applyTunDNS(_ dnsIP: String, core: CoreKind) async throws -> [DnsRestoreEntry]
    func restoreDNSFromJournal() async throws
    func flushDNSCache() async throws
    func recoverCorruptJournalIfPresent() async -> Bool
    func clearOrphanedTunDNSIfJournalEmpty(dnsIP: String) async
}

public extension NetworkControlling {
    func recoverCorruptJournalIfPresent() async -> Bool { false }
    func clearOrphanedTunDNSIfJournalEmpty(dnsIP: String) async {}
}

/// Typed errors emitted by `MacNetworkManager` and `ProcessCommandExecutor` (`docs/03` §7.4).
public enum MacNetworkError: Error, Equatable, Sendable, LocalizedError {
    case invalidUtunName(String)
    case invalidDNSAddress(String)
    case noFreeUtunAvailable
    case physicalInterfaceNotFound
    case networkServiceNotFound(interface: String)
    case commandLaunchFailed(executable: String, detail: String)
    case commandTimedOut(executable: String, arguments: [String])
    case commandFailed(executable: String, arguments: [String], exitCode: Int32, stderr: String)
    case dnsRestoreFailed(services: [String], detail: String)
    case dnsCacheFlushFailed(stage: String, detail: String)

    public var errorDescription: String? {
        switch self {
        case .invalidUtunName(let name):
            return "Invalid utun interface name '\(name)'."
        case .invalidDNSAddress(let address):
            return "Invalid TUN DNS IP address '\(address)'."
        case .noFreeUtunAvailable:
            return "No free utun interface was found in the configured range."
        case .physicalInterfaceNotFound:
            return "Could not determine an active physical default-route interface."
        case .networkServiceNotFound(let interface):
            return "Could not map BSD interface '\(interface)' to an enabled macOS network service."
        case .commandLaunchFailed(let executable, let detail):
            return "Failed to launch '\(executable)': \(detail)"
        case .commandTimedOut(let executable, let arguments):
            return "Command '\(executable) \(arguments.joined(separator: " "))' timed out."
        case .commandFailed(let executable, let arguments, let exitCode, let stderr):
            let suffix = stderr.isEmpty ? "" : ": \(stderr)"
            return "Command '\(executable) \(arguments.joined(separator: " "))' failed with exit code \(exitCode)\(suffix)."
        case .dnsRestoreFailed(let services, let detail):
            return "Failed to restore DNS for service(s) [\(services.joined(separator: ", "))]: \(detail)"
        case .dnsCacheFlushFailed(let stage, let detail):
            return "Failed to flush macOS DNS cache during '\(stage)': \(detail)"
        }
    }
}

/// Live `CommandExecutor` running system binaries via `ProcessCommandRunner`,
/// draining stdout and stderr concurrently without pipe deadlocks or blocking threads.
public struct ProcessCommandExecutor: CommandExecutor, Sendable {
    public let timeout: Duration

    public init(timeout: Duration = .seconds(15)) {
        self.timeout = timeout
    }

    public func run(_ executable: String, arguments: [String]) async throws -> (exitCode: Int32, stdout: String, stderr: String) {
        try Task.checkCancellation()
        do {
            let output = try await ProcessCommandRunner.run(executable, arguments: arguments, timeout: timeout)
            return (exitCode: output.exitCode, stdout: output.stdout, stderr: output.stderr)
        } catch let error as ProcessCommandError {
            switch error {
            case .invalidExecutablePath(let path):
                throw MacNetworkError.commandLaunchFailed(
                    executable: path,
                    detail: "Executable path must be absolute."
                )
            case .launchFailed(let exec, let detail):
                throw MacNetworkError.commandLaunchFailed(executable: exec, detail: detail)
            case .timedOut(let exec, let args):
                throw MacNetworkError.commandTimedOut(executable: exec, arguments: args)
            }
        }
    }
}

/// Manages macOS `utun<N>` interface selection, physical interface MTU detection,
/// crash-safe system DNS mutation (`dns-restore.json`), and DNS cache flushing (`docs/03` §3, `docs/05` §3–4).
public final class MacNetworkManager: NetworkControlling {
    private static let ifconfigPath = "/sbin/ifconfig"
    private static let routePath = "/sbin/route"
    private static let netstatPath = "/usr/sbin/netstat"
    private static let networksetupPath = "/usr/sbin/networksetup"
    private static let scutilPath = "/usr/sbin/scutil"
    private static let dscacheutilPath = "/usr/bin/dscacheutil"
    private static let killallPath = "/usr/bin/killall"

    private let journal: DnsRestoreJournal
    private let executor: any CommandExecutor
    private let singBoxDNSStrategy: SingBoxDNSStrategy
    private let utunSearchRange: ClosedRange<Int>

    public init(
        journal: DnsRestoreJournal,
        executor: any CommandExecutor = ProcessCommandExecutor(),
        singBoxDNSStrategy: SingBoxDNSStrategy = .automatic,
        utunSearchRange: ClosedRange<Int> = 99...199
    ) {
        self.journal = journal
        self.executor = executor
        self.singBoxDNSStrategy = singBoxDNSStrategy
        self.utunSearchRange = utunSearchRange
    }

    /// Selects the lowest unused `utun<N>` interface name in `utunSearchRange` (`docs/05` §4.1).
    public func pickFreeUtun() async throws -> String {
        let result = try await runChecked(Self.ifconfigPath, arguments: ["-l"])
        guard let candidate = SystemNetworkParsers.pickFreeUtunName(
            ifconfigListOutput: result.stdout,
            range: utunSearchRange
        ) else {
            throw MacNetworkError.noFreeUtunAvailable
        }
        return candidate
    }

    /// Verifies via `/sbin/ifconfig -l` whether a `utun<N>` interface currently exists in the kernel.
    public func utunExists(_ name: String) async -> Bool {
        guard Self.isValidUtunName(name) else {
            return false
        }
        guard let result = try? await executor.run(Self.ifconfigPath, arguments: ["-l"]),
              result.exitCode == 0
        else {
            return false
        }
        return result.stdout
            .split(whereSeparator: \.isWhitespace)
            .contains { $0 == name }
    }

    /// Detects the active physical default-route interface MTU (bypassing `utun*`) and returns
    /// the clamped TUN MTU (`docs/03` §3.1 #8), falling back to `1400` if detection fails.
    public func detectPhysicalMTU(excludingUtun: String?) async -> Int {
        guard let iface = await resolvePrimaryPhysicalInterface(excludingUtun: excludingUtun),
              Self.isValidInterfaceName(iface),
              let result = try? await executor.run(Self.ifconfigPath, arguments: [iface]),
              result.exitCode == 0
        else {
            return SystemNetworkParsers.defaultTunMTU
        }

        let parsed = SystemNetworkParsers.parseIfconfigInterface(result.stdout)
        return SystemNetworkParsers.computeTunMTU(physicalMTU: parsed.mtu)
    }

    /// Records the primary physical service's original DNS servers into `dns-restore.json` **before**
    /// applying TUN DNS (`docs/03` §3.1 #10, `docs/05` §4.2).
    @discardableResult
    public func applyTunDNS(_ dnsIP: String, core: CoreKind) async throws -> [DnsRestoreEntry] {
        guard Self.isValidIPAddress(dnsIP) else {
            throw MacNetworkError.invalidDNSAddress(dnsIP)
        }

        guard let physicalInterface = await resolvePrimaryPhysicalInterface(excludingUtun: nil) else {
            throw MacNetworkError.physicalInterfaceNotFound
        }

        let orderResult = try await runChecked(Self.networksetupPath, arguments: ["-listnetworkserviceorder"])
        let serviceMap = SystemNetworkParsers.parseNetworkServiceOrder(orderResult.stdout)
        guard let serviceName = serviceMap[physicalInterface] else {
            throw MacNetworkError.networkServiceNotFound(interface: physicalInterface)
        }

        let getDNSResult = try await runChecked(Self.networksetupPath, arguments: ["-getdnsservers", serviceName])
        let currentServers = SystemNetworkParsers.parseNetworksetupDNSServers(getDNSResult.stdout)
        // Strip TUN DNS IPs so crashing without a journal never self-poisons dns-restore.json.
        let sanitizedOriginalServers = currentServers.filter {
            $0 != dnsIP && $0 != SessionActorConfiguration.defaultTunDNSIP
        }

        let existingEntries = try await journal.loadEntries()
        let existingByService = Dictionary(
            existingEntries.map { ($0.serviceName, $0) },
            uniquingKeysWith: { first, _ in first }
        )
        let entry = existingByService[serviceName] ?? DnsRestoreEntry(
            serviceName: serviceName,
            originalServers: sanitizedOriginalServers
        )
        var mergedEntries = existingEntries.filter { $0.serviceName != serviceName }
        mergedEntries.append(entry)

        // Write rollback intention with fsync/F_FULLFSYNC strictly before mutating system DNS.
        try await journal.record(mergedEntries)

        let shouldSetViaNetworksetup: Bool
        switch core {
        case .xray:
            shouldSetViaNetworksetup = true
        case .singBox:
            shouldSetViaNetworksetup = await shouldApplyNetworksetupDNSForSingBox(
                dnsIP: dnsIP,
                currentServiceServers: currentServers
            )
        }

        if shouldSetViaNetworksetup {
            _ = try await runChecked(Self.networksetupPath, arguments: ["-setdnsservers", serviceName, dnsIP])
        }

        return mergedEntries
    }

    /// Restores DNS entries from `dns-restore.json` in reverse order, pruning only recovered services
    /// and throwing `MacNetworkError.dnsRestoreFailed` if any service could not be restored (`docs/03` §3.2 #5).
    public func restoreDNSFromJournal() async throws {
        let entries = try await journal.loadEntries()
        guard !entries.isEmpty else { return }

        var recoveredServices = Set<String>()
        var failures: [(service: String, detail: String)] = []

        for entry in entries.reversed() {
            let arguments = entry.originalServers.isEmpty
                ? ["-setdnsservers", entry.serviceName, "Empty"]
                : ["-setdnsservers", entry.serviceName] + entry.originalServers

            do {
                let result = try await executor.run(Self.networksetupPath, arguments: arguments)
                if result.exitCode == 0 {
                    recoveredServices.insert(entry.serviceName)
                } else if result.stderr.localizedCaseInsensitiveContains("is not a recognized network service") {
                    // Deleted/unregistered service must be pruned so it does not brick future connections forever.
                    recoveredServices.insert(entry.serviceName)
                } else {
                    failures.append((
                        service: entry.serviceName,
                        detail: Self.formatFailure(
                            executable: Self.networksetupPath,
                            arguments: arguments,
                            exitCode: result.exitCode,
                            stderr: result.stderr
                        )
                    ))
                }
            } catch {
                failures.append((service: entry.serviceName, detail: error.localizedDescription))
            }
        }

        if !recoveredServices.isEmpty {
            try await journal.removeRecovered(services: recoveredServices)
        }

        if failures.isEmpty {
            try await flushDNSCache()
            return
        }

        var flushErrorDetail: String?
        if !recoveredServices.isEmpty {
            do {
                try await flushDNSCache()
            } catch {
                flushErrorDetail = error.localizedDescription
            }
        }

        var details = failures.map { "\($0.service): \($0.detail)" }
        if let flushErrorDetail {
            details.append("flushDNSCache: \(flushErrorDetail)")
        }

        throw MacNetworkError.dnsRestoreFailed(
            services: failures.map(\.service),
            detail: details.joined(separator: "; ")
        )
    }

    /// Flushes macOS DNS caches (`dscacheutil -flushcache` + `killall -HUP mDNSResponder`),
    /// checking both commands and reporting any failed stage (`docs/03` §7.4).
    public func flushDNSCache() async throws {
        let steps: [(stage: String, executable: String, arguments: [String])] = [
            ("dscacheutil", Self.dscacheutilPath, ["-flushcache"]),
            ("mDNSResponder", Self.killallPath, ["-HUP", "mDNSResponder"])
        ]

        var failedStages: [String] = []
        var details: [String] = []

        for step in steps {
            do {
                let result = try await executor.run(step.executable, arguments: step.arguments)
                if result.exitCode != 0 {
                    failedStages.append(step.stage)
                    details.append(Self.formatFailure(
                        executable: step.executable,
                        arguments: step.arguments,
                        exitCode: result.exitCode,
                        stderr: result.stderr
                    ))
                }
            } catch {
                failedStages.append(step.stage)
                details.append("\(step.stage): \(error.localizedDescription)")
            }
        }

        if !failedStages.isEmpty {
            throw MacNetworkError.dnsCacheFlushFailed(
                stage: failedStages.joined(separator: ", "),
                detail: details.joined(separator: "; ")
            )
        }
    }

    public func recoverCorruptJournalIfPresent() async -> Bool {
        do {
            _ = try await journal.loadEntries()
            return false
        } catch {
            do {
                try await journal.quarantineCorruptJournalIfPresent()
                return true
            } catch {
                return false
            }
        }
    }

    public func clearOrphanedTunDNSIfJournalEmpty(dnsIP: String) async {
        guard let entries = try? await journal.loadEntries(), entries.isEmpty else {
            return
        }
        guard let orderResult = try? await executor.run(Self.networksetupPath, arguments: ["-listnetworkserviceorder"]),
              orderResult.exitCode == 0
        else {
            return
        }

        let serviceMap = SystemNetworkParsers.parseNetworkServiceOrder(orderResult.stdout)
        var seenServices: Set<String> = []
        var modified = false

        for serviceName in serviceMap.values where seenServices.insert(serviceName).inserted {
            guard let dnsResult = try? await executor.run(Self.networksetupPath, arguments: ["-getdnsservers", serviceName]),
                  dnsResult.exitCode == 0
            else {
                continue
            }
            let currentServers = SystemNetworkParsers.parseNetworksetupDNSServers(dnsResult.stdout)
            guard currentServers.contains(where: { $0 == dnsIP || $0 == SessionActorConfiguration.defaultTunDNSIP }) else {
                continue
            }
            let remaining = currentServers.filter { $0 != dnsIP && $0 != SessionActorConfiguration.defaultTunDNSIP }
            let args = remaining.isEmpty
                ? ["-setdnsservers", serviceName, "Empty"]
                : ["-setdnsservers", serviceName] + remaining
            if let setResult = try? await executor.run(Self.networksetupPath, arguments: args),
               setResult.exitCode == 0
            {
                modified = true
            }
        }

        if modified {
            try? await flushDNSCache()
        }
    }

    // MARK: - Helpers

    private func shouldApplyNetworksetupDNSForSingBox(
        dnsIP: String,
        currentServiceServers: [String]
    ) async -> Bool {
        switch singBoxDNSStrategy {
        case .alwaysSetViaNetworksetup:
            return true
        case .recordOnly:
            return false
        case .automatic:
            if currentServiceServers == [dnsIP] {
                return false
            }
            guard let scutilResult = try? await executor.run(Self.scutilPath, arguments: ["--dns"]),
                  scutilResult.exitCode == 0
            else {
                return true
            }
            return !Self.scutilHasConfiguredTunDNS(scutilResult.stdout, dnsIP: dnsIP)
        }
    }

    private func resolvePrimaryPhysicalInterface(excludingUtun: String?) async -> String? {
        if let routeResult = try? await executor.run(Self.routePath, arguments: ["-n", "get", "default"]),
           routeResult.exitCode == 0,
           let routeIface = SystemNetworkParsers.parseRouteGetDefault(routeResult.stdout, ignoreUtun: true),
           routeIface != "lo0",
           routeIface != excludingUtun
        {
            return routeIface
        }

        if let netstatResult = try? await executor.run(Self.netstatPath, arguments: ["-rn", "-f", "inet"]),
           netstatResult.exitCode == 0,
           let netstatIface = SystemNetworkParsers.parseNetstatPrimaryPhysicalInterface(
               netstatResult.stdout,
               excludingUtun: excludingUtun
           ),
           netstatIface != "lo0"
        {
            return netstatIface
        }

        return nil
    }

    private func runChecked(
        _ executable: String,
        arguments: [String]
    ) async throws -> (exitCode: Int32, stdout: String, stderr: String) {
        let result = try await executor.run(executable, arguments: arguments)
        guard result.exitCode == 0 else {
            throw MacNetworkError.commandFailed(
                executable: executable,
                arguments: arguments,
                exitCode: result.exitCode,
                stderr: result.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            )
        }
        return result
    }

    /// Parses `scutil --dns` output to detect whether an unscoped global resolver in
    /// `DNS configuration` already points to `dnsIP` (ignoring `Scoped`, mDNS, and split-domain resolvers).
    internal static func scutilHasConfiguredTunDNS(_ output: String, dnsIP: String) -> Bool {
        struct ResolverBlock {
            var domain: String?
            var options: String?
            var flags: String?
            var nameservers: [String] = []

            var isUnscopedGlobalResolver: Bool {
                if let options, options.lowercased().contains("mdns") {
                    return false
                }
                if let flags, flags.lowercased().contains("scoped") {
                    return false
                }
                if let domain, !domain.isEmpty, domain != "." {
                    return false
                }
                return true
            }

            func hasOnlyTunDNS(_ targetDNSIP: String) -> Bool {
                !nameservers.isEmpty && nameservers.allSatisfy { $0 == targetDNSIP }
            }

            func hasNonTunDNS(_ targetDNSIP: String) -> Bool {
                nameservers.contains { $0 != targetDNSIP }
            }
        }

        var inScopedSection = false
        var current: ResolverBlock?
        var activeUnscopedBlocks: [ResolverBlock] = []

        func commitCurrent() {
            defer { current = nil }
            guard !inScopedSection, let block = current, block.isUnscopedGlobalResolver else {
                return
            }
            activeUnscopedBlocks.append(block)
        }

        for rawLine in output.split(whereSeparator: \.isNewline) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("DNS configuration") {
                commitCurrent()
                inScopedSection = (trimmed != "DNS configuration")
                continue
            }

            if trimmed.hasPrefix("resolver #") {
                commitCurrent()
                if !inScopedSection {
                    current = ResolverBlock()
                }
                continue
            }

            guard !inScopedSection, current != nil, let colonIndex = trimmed.firstIndex(of: ":") else {
                continue
            }

            let key = trimmed[..<colonIndex]
                .trimmingCharacters(in: .whitespaces)
                .lowercased()
            let value = trimmed[trimmed.index(after: colonIndex)...]
                .trimmingCharacters(in: .whitespaces)

            if key == "domain" {
                current?.domain = value
            } else if key == "options" {
                current?.options = value
            } else if key == "flags" {
                current?.flags = value
            } else if key.hasPrefix("nameserver[") {
                if !value.isEmpty {
                    current?.nameservers.append(value)
                }
            }
        }

        commitCurrent()
        let hasExactTunResolver = activeUnscopedBlocks.contains { $0.hasOnlyTunDNS(dnsIP) }
        let hasLeakyUnscopedResolver = activeUnscopedBlocks.contains { $0.hasNonTunDNS(dnsIP) }
        return hasExactTunResolver && !hasLeakyUnscopedResolver
    }

    internal static func isValidUtunName(_ name: String) -> Bool {
        guard name.hasPrefix("utun") else { return false }
        let suffix = name.dropFirst(4)
        return !suffix.isEmpty && suffix.unicodeScalars.allSatisfy { $0.isASCII && CharacterSet.decimalDigits.contains($0) }
    }

    private static func isValidInterfaceName(_ name: String) -> Bool {
        guard !name.isEmpty, !name.hasPrefix("-"), name.count <= 32 else { return false }
        return name.unicodeScalars.allSatisfy { scalar in
            scalar.isASCII && (CharacterSet.alphanumerics.contains(scalar) || scalar == "_" || scalar == ".")
        }
    }

    private static func isValidIPAddress(_ candidate: String) -> Bool {
        guard !candidate.isEmpty, !candidate.utf8.contains(0) else { return false }
        var addr4 = in_addr()
        if candidate.withCString({ inet_pton(AF_INET, $0, &addr4) }) == 1 {
            return true
        }
        var addr6 = in6_addr()
        return candidate.withCString({ inet_pton(AF_INET6, $0, &addr6) }) == 1
    }

    private static func formatFailure(
        executable: String,
        arguments: [String],
        exitCode: Int32,
        stderr: String
    ) -> String {
        let trimmedStderr = stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        let cmd = "\(executable) \(arguments.joined(separator: " "))"
        if trimmedStderr.isEmpty {
            return "\(cmd) exited with code \(exitCode)"
        }
        return "\(cmd) exited with code \(exitCode): \(trimmedStderr)"
    }
}
