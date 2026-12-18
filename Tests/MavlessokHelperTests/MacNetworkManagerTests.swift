import Darwin
import Foundation
import MavlessokCore
@testable import MavlessokHelperKit
import os
import Testing

private actor MockCommandExecutor: CommandExecutor {
    struct Invocation: Equatable, Sendable {
        let executable: String
        let arguments: [String]
    }

    typealias Handler = @Sendable (String, [String], [Invocation]) async throws -> (exitCode: Int32, stdout: String, stderr: String)

    private var invocations: [Invocation] = []
    private let handler: Handler

    init(handler: @escaping Handler) {
        self.handler = handler
    }

    func run(_ executable: String, arguments: [String]) async throws -> (exitCode: Int32, stdout: String, stderr: String) {
        let invocation = Invocation(executable: executable, arguments: arguments)
        invocations.append(invocation)
        return try await handler(executable, arguments, invocations)
    }

    func recordedInvocations() -> [Invocation] {
        invocations
    }
}

@Suite("MacNetworkManager")
struct MacNetworkManagerTests {
    private func makeTempDirectory() throws -> URL {
        let base = FileManager.default.temporaryDirectory
        let dir = base.appendingPathComponent("mavlessok-network-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    // MARK: - DnsRestoreJournal

    @Test("DnsRestoreJournal persists atomically with fsync, F_FULLFSYNC, 0600 permissions, and round-trips entries")
    func journalPersistsAtomicallyWithFsyncAndFullFsync() async throws {
        let dir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }

        let journalURL = dir.appendingPathComponent("nested/dns-restore.json")
        let eventsLock = OSAllocatedUnfairLock<[String]>(initialState: [])

        let observedSyncOps = FileSyncOperations(
            fsyncFile: { fd in
                let destinationExistsAtSync = FileManager.default.fileExists(atPath: journalURL.path)
                eventsLock.withLock {
                    $0.append("fsync:\(fd >= 0):destExists=\(destinationExistsAtSync)")
                }
                return FileSyncOperations.live.fsyncFile(fd)
            },
            fullFsyncFile: { fd in
                let destinationExistsAtSync = FileManager.default.fileExists(atPath: journalURL.path)
                eventsLock.withLock {
                    $0.append("F_FULLFSYNC:\(fd >= 0):destExists=\(destinationExistsAtSync)")
                }
                return FileSyncOperations.live.fullFsyncFile(fd)
            }
        )

        let entries = [
            DnsRestoreEntry(serviceName: "Wi-Fi", originalServers: ["1.1.1.1", "8.8.8.8"]),
            DnsRestoreEntry(serviceName: "USB 10/100/1000 LAN", originalServers: [])
        ]

        let journal = DnsRestoreJournal(fileURL: journalURL, syncOps: observedSyncOps)
        try await journal.record(entries)

        let events = eventsLock.withLock { $0 }
        #expect(events == [
            "fsync:true:destExists=false",
            "F_FULLFSYNC:true:destExists=false"
        ])

        let attrs = try FileManager.default.attributesOfItem(atPath: journalURL.path)
        let posixPermissions = (attrs[.posixPermissions] as? NSNumber)?.intValue
        #expect(posixPermissions == 0o600)

        let parentEntries = try FileManager.default.contentsOfDirectory(
            at: journalURL.deletingLastPathComponent(),
            includingPropertiesForKeys: nil
        )
        #expect(parentEntries.map(\.lastPathComponent) == ["dns-restore.json"])

        let reloadedJournal = DnsRestoreJournal(fileURL: journalURL)
        let loaded = try await reloadedJournal.loadEntries()
        #expect(loaded == entries)
    }

    @Test("DnsRestoreJournal preserves existing journal and leaves no temp file when fsync fails")
    func journalPreservesPriorFileWhenFsyncFails() async throws {
        let dir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }

        let journalURL = dir.appendingPathComponent("dns-restore.json")
        let initial = [DnsRestoreEntry(serviceName: "Wi-Fi", originalServers: ["1.1.1.1"])]
        let liveJournal = DnsRestoreJournal(fileURL: journalURL)
        try await liveJournal.record(initial)

        let failingSyncOps = FileSyncOperations(
            fsyncFile: { _ in
                errno = EIO
                return -1
            },
            fullFsyncFile: { fd in
                FileSyncOperations.live.fullFsyncFile(fd)
            }
        )
        let failingJournal = DnsRestoreJournal(fileURL: journalURL, syncOps: failingSyncOps)

        await #expect(throws: DnsRestoreJournalError.self) {
            try await failingJournal.record([
                DnsRestoreEntry(serviceName: "Wi-Fi", originalServers: ["9.9.9.9"])
            ])
        }

        #expect(try await liveJournal.loadEntries() == initial)
        let dirContents = try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
        #expect(dirContents.map(\.lastPathComponent) == ["dns-restore.json"])
    }

    // MARK: - Restore & Flush

    @Test("partial restore keeps failed service in dns-restore.json, removes recovered one, and throws explicit error")
    func partialRestoreKeepsFailedServiceAndThrows() async throws {
        let dir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }

        let journalURL = dir.appendingPathComponent("dns-restore.json")
        let journal = DnsRestoreJournal(fileURL: journalURL)
        let wifi = DnsRestoreEntry(serviceName: "Wi-Fi", originalServers: ["1.1.1.1", "8.8.8.8"])
        let usbLan = DnsRestoreEntry(serviceName: "USB LAN", originalServers: ["9.9.9.9"])
        try await journal.record([usbLan, wifi])

        let shouldFailUSBLock = OSAllocatedUnfairLock<Bool>(initialState: true)
        let executor = MockCommandExecutor { executable, arguments, _ in
            if executable == "/usr/sbin/networksetup" && arguments.first == "-setdnsservers" {
                let service = arguments.dropFirst().first
                if service == "USB LAN", shouldFailUSBLock.withLock({ $0 }) {
                    return (1, "", "USB LAN is not currently available.")
                }
                return (0, "", "")
            }
            if executable == "/usr/bin/dscacheutil" || executable == "/usr/bin/killall" {
                return (0, "", "")
            }
            return (1, "", "unexpected command: \(executable) \(arguments)")
        }

        let manager = MacNetworkManager(journal: journal, executor: executor)

        do {
            try await manager.restoreDNSFromJournal()
            Issue.record("Expected restoreDNSFromJournal to throw MacNetworkError.dnsRestoreFailed")
        } catch let error as MacNetworkError {
            guard case .dnsRestoreFailed(let services, let detail) = error else {
                Issue.record("Unexpected MacNetworkError: \(error)")
                return
            }
            #expect(services == ["USB LAN"])
            #expect(detail.contains("USB LAN"))
        }

        // Wi-Fi succeeded so it must be removed; USB LAN failed so it must remain.
        let remaining = try await journal.loadEntries()
        #expect(remaining == [usbLan])

        let calls = await executor.recordedInvocations()
        #expect(calls == [
            .init(executable: "/usr/sbin/networksetup", arguments: ["-setdnsservers", "Wi-Fi", "1.1.1.1", "8.8.8.8"]),
            .init(executable: "/usr/sbin/networksetup", arguments: ["-setdnsservers", "USB LAN", "9.9.9.9"]),
            .init(executable: "/usr/bin/dscacheutil", arguments: ["-flushcache"]),
            .init(executable: "/usr/bin/killall", arguments: ["-HUP", "mDNSResponder"])
        ])

        // Next recovery attempt after cable reconnection succeeds and deletes the journal.
        shouldFailUSBLock.withLock { $0 = false }
        try await manager.restoreDNSFromJournal()
        #expect(try await journal.loadEntries().isEmpty)
        #expect(!FileManager.default.fileExists(atPath: journalURL.path))
    }

    @Test("restoreDNSFromJournal uses Empty for DHCP, passes original IPs, flushes cache, and surfaces flush failure")
    func restoreUsesEmptyAndOriginalIPsAndFlushesDNSCache() async throws {
        let dir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }

        let journalURL = dir.appendingPathComponent("dns-restore.json")
        let journal = DnsRestoreJournal(fileURL: journalURL)
        try await journal.record([
            DnsRestoreEntry(serviceName: "Wi-Fi", originalServers: []),
            DnsRestoreEntry(serviceName: "Thunderbolt Ethernet", originalServers: ["1.1.1.1", "2606:4700:4700::1111"])
        ])

        let executor = MockCommandExecutor { executable, arguments, _ in
            switch (executable, arguments) {
            case ("/usr/sbin/networksetup", ["-setdnsservers", "Thunderbolt Ethernet", "1.1.1.1", "2606:4700:4700::1111"]),
                 ("/usr/sbin/networksetup", ["-setdnsservers", "Wi-Fi", "Empty"]),
                 ("/usr/bin/dscacheutil", ["-flushcache"]),
                 ("/usr/bin/killall", ["-HUP", "mDNSResponder"]):
                return (0, "", "")
            default:
                return (1, "", "unexpected command")
            }
        }

        let manager = MacNetworkManager(journal: journal, executor: executor)
        try await manager.restoreDNSFromJournal()

        #expect(!FileManager.default.fileExists(atPath: journalURL.path))
        let calls = await executor.recordedInvocations()
        #expect(calls == [
            .init(executable: "/usr/sbin/networksetup", arguments: ["-setdnsservers", "Thunderbolt Ethernet", "1.1.1.1", "2606:4700:4700::1111"]),
            .init(executable: "/usr/sbin/networksetup", arguments: ["-setdnsservers", "Wi-Fi", "Empty"]),
            .init(executable: "/usr/bin/dscacheutil", arguments: ["-flushcache"]),
            .init(executable: "/usr/bin/killall", arguments: ["-HUP", "mDNSResponder"])
        ])

        // Explicit flush error must not report false success.
        let failingFlushExecutor = MockCommandExecutor { executable, _, _ in
            if executable == "/usr/bin/killall" {
                return (1, "", "No matching processes belonging to you were found")
            }
            return (0, "", "")
        }
        let failingManager = MacNetworkManager(journal: journal, executor: failingFlushExecutor)
        await #expect(throws: MacNetworkError.self) {
            try await failingManager.flushDNSCache()
        }
    }

    // MARK: - utun & Physical MTU

    @Test("picks lowest free utun skipping utun99, validates utunExists, and detects physical MTU bypassing utun*")
    func picksFreeUtunAndDetectsPhysicalMTUBypassingUtun() async throws {
        let dir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }

        let journal = DnsRestoreJournal(fileURL: dir.appendingPathComponent("dns-restore.json"))
        let executor = MockCommandExecutor { executable, arguments, _ in
            switch (executable, arguments) {
            case ("/sbin/ifconfig", ["-l"]):
                return (0, "lo0 gif0 en0 en5 utun0 utun1 utun99\n", "")
            case ("/sbin/route", ["-n", "get", "default"]):
                return (0, """
                   route to: default
                destination: default
                       mask: default
                    gateway: link#24
                  interface: utun99
                """, "")
            case ("/usr/sbin/netstat", ["-rn", "-f", "inet"]):
                return (0, """
                Routing tables

                Internet:
                Destination        Gateway            Flags               Netif Expire
                default            link#20            UCSg               utun0
                default            link#24            UCSg              utun99
                default            10.0.0.1           UGScIg                en5   1198
                """, "")
            case ("/sbin/ifconfig", ["en5"]):
                return (0, """
                en5: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1492
                \tinet 10.0.0.23 netmask 0xffffff00 broadcast 10.0.0.255
                """, "")
            default:
                return (1, "", "unexpected")
            }
        }

        let manager = MacNetworkManager(journal: journal, executor: executor)
        let picked = try await manager.pickFreeUtun()
        #expect(picked == "utun100")

        #expect(await manager.utunExists("utun99") == true)
        #expect(await manager.utunExists("utun100") == false)
        #expect(await manager.utunExists("en0") == false)
        #expect(await manager.utunExists("utun99;rm") == false)

        let mtu = await manager.detectPhysicalMTU(excludingUtun: "utun99")
        #expect(mtu == 1392)
    }

    // MARK: - applyTunDNS (xray vs sing-box)

    @Test("applyTunDNS for xray writes dns-restore.json before mutating DNS and preserves it if setdnsservers fails")
    func applyTunDNSForXrayWritesJournalBeforeMutatingDNS() async throws {
        let dir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }

        let journalURL = dir.appendingPathComponent("dns-restore.json")
        let journal = DnsRestoreJournal(fileURL: journalURL)
        let snapshotAtMutation = OSAllocatedUnfairLock<[DnsRestoreEntry]?>(initialState: nil)
        let failSetDNS = OSAllocatedUnfairLock<Bool>(initialState: false)

        let executor = MockCommandExecutor { executable, arguments, _ in
            switch (executable, arguments) {
            case ("/sbin/route", ["-n", "get", "default"]):
                return (0, "  interface: en0\n", "")
            case ("/usr/sbin/networksetup", ["-listnetworkserviceorder"]):
                return (0, """
                (1) Wi-Fi
                (Hardware Port: Wi-Fi, Device: en0)
                """, "")
            case ("/usr/sbin/networksetup", ["-getdnsservers", "Wi-Fi"]):
                return (0, "There aren't any DNS Servers set on Wi-Fi.\n", "")
            case ("/usr/sbin/networksetup", ["-setdnsservers", "Wi-Fi", "172.28.240.2"]):
                if let data = try? Data(contentsOf: journalURL),
                   let entries = try? JSONDecoder().decode([DnsRestoreEntry].self, from: data)
                {
                    snapshotAtMutation.withLock { $0 = entries }
                }
                if failSetDNS.withLock({ $0 }) {
                    return (1, "", "permission denied")
                }
                return (0, "", "")
            default:
                return (1, "", "unexpected command")
            }
        }

        let manager = MacNetworkManager(journal: journal, executor: executor)
        let recorded = try await manager.applyTunDNS("172.28.240.2", core: .xray)

        let expected = [DnsRestoreEntry(serviceName: "Wi-Fi", originalServers: [])]
        #expect(recorded == expected)
        #expect(snapshotAtMutation.withLock { $0 } == expected)
        #expect(try await journal.loadEntries() == expected)

        // When -setdnsservers fails, the journal entry must remain intact for rollback.
        let dirFail = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dirFail) }
        let failJournalURL = dirFail.appendingPathComponent("dns-restore.json")
        let failJournal = DnsRestoreJournal(fileURL: failJournalURL)
        failSetDNS.withLock { $0 = true }

        let failingExecutor = MockCommandExecutor { executable, arguments, _ in
            switch (executable, arguments) {
            case ("/sbin/route", ["-n", "get", "default"]):
                return (0, "  interface: en0\n", "")
            case ("/usr/sbin/networksetup", ["-listnetworkserviceorder"]):
                return (0, "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", "")
            case ("/usr/sbin/networksetup", ["-getdnsservers", "Wi-Fi"]):
                return (0, "1.1.1.1\n", "")
            case ("/usr/sbin/networksetup", ["-setdnsservers", "Wi-Fi", "172.28.240.2"]):
                return (1, "", "failed to write preferences")
            default:
                return (1, "", "unexpected")
            }
        }
        let failingManager = MacNetworkManager(journal: failJournal, executor: failingExecutor)
        await #expect(throws: MacNetworkError.self) {
            try await failingManager.applyTunDNS("172.28.240.2", core: .xray)
        }
        #expect(try await failJournal.loadEntries() == [
            DnsRestoreEntry(serviceName: "Wi-Fi", originalServers: ["1.1.1.1"])
        ])
    }

    @Test("applyTunDNS for sing-box checks unscoped scutil --dns, rejects unrelated utun or Scoped-only resolvers, and respects strategy override")
    func applyTunDNSForSingBoxDifferentiatesScutilStateAndStrategy() async throws {
        // Case 1: unscoped DNS configuration resolver already uses 172.28.240.2 -> records original DNS, skips -setdnsservers.
        do {
            let dir = try makeTempDirectory()
            defer { try? FileManager.default.removeItem(at: dir) }
            let journal = DnsRestoreJournal(fileURL: dir.appendingPathComponent("dns-restore.json"))

            let executor = MockCommandExecutor { executable, arguments, _ in
                switch (executable, arguments) {
                case ("/sbin/route", ["-n", "get", "default"]):
                    return (0, "  interface: utun99\n", "")
                case ("/usr/sbin/netstat", ["-rn", "-f", "inet"]):
                    return (0, """
                    Internet:
                    Destination        Gateway            Flags               Netif Expire
                    default            link#24            UCSg              utun99
                    default            192.168.1.1        UGScg                 en0
                    """, "")
                case ("/usr/sbin/networksetup", ["-listnetworkserviceorder"]):
                    return (0, "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", "")
                case ("/usr/sbin/networksetup", ["-getdnsservers", "Wi-Fi"]):
                    return (0, "1.0.0.1\n", "")
                case ("/usr/sbin/scutil", ["--dns"]):
                    return (0, """
                    DNS configuration

                    resolver #1
                      nameserver[0] : 172.28.240.2
                      if_index : 24 (utun99)
                      flags    : Request A records

                    DNS configuration (for scoped queries)

                    resolver #1
                      nameserver[0] : 192.168.1.1
                      if_index : 11 (en0)
                      flags    : Scoped, Request A records
                    """, "")
                default:
                    return (1, "", "unexpected")
                }
            }

            let manager = MacNetworkManager(journal: journal, executor: executor, singBoxDNSStrategy: .automatic)
            let recorded = try await manager.applyTunDNS("172.28.240.2", core: .singBox)
            #expect(recorded == [DnsRestoreEntry(serviceName: "Wi-Fi", originalServers: ["1.0.0.1"])])
            #expect(try await journal.loadEntries() == recorded)

            let calls = await executor.recordedInvocations()
            #expect(!calls.contains { $0.executable == "/usr/sbin/networksetup" && $0.arguments.first == "-setdnsservers" })
        }

        // Case 2: scutil --dns only shows en0 resolver -> must apply networksetup -setdnsservers.
        do {
            let dir = try makeTempDirectory()
            defer { try? FileManager.default.removeItem(at: dir) }
            let journal = DnsRestoreJournal(fileURL: dir.appendingPathComponent("dns-restore.json"))

            let executor = MockCommandExecutor { executable, arguments, _ in
                switch (executable, arguments) {
                case ("/sbin/route", ["-n", "get", "default"]):
                    return (0, "  interface: en0\n", "")
                case ("/usr/sbin/networksetup", ["-listnetworkserviceorder"]):
                    return (0, "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", "")
                case ("/usr/sbin/networksetup", ["-getdnsservers", "Wi-Fi"]):
                    return (0, "1.0.0.1\n", "")
                case ("/usr/sbin/scutil", ["--dns"]):
                    return (0, """
                    DNS configuration

                    resolver #1
                      nameserver[0] : 192.168.1.1
                      if_index : 11 (en0)
                      flags    : Request A records
                    """, "")
                case ("/usr/sbin/networksetup", ["-setdnsservers", "Wi-Fi", "172.28.240.2"]):
                    return (0, "", "")
                default:
                    return (1, "", "unexpected")
                }
            }

            let manager = MacNetworkManager(journal: journal, executor: executor, singBoxDNSStrategy: .automatic)
            _ = try await manager.applyTunDNS("172.28.240.2", core: .singBox)

            let calls = await executor.recordedInvocations()
            #expect(calls.contains(.init(
                executable: "/usr/sbin/networksetup",
                arguments: ["-setdnsservers", "Wi-Fi", "172.28.240.2"]
            )))
        }

        // Case 3: unrelated utun3 (e.g. Tailscale 100.100.100.100) in DNS configuration must NOT suppress -setdnsservers.
        do {
            let dir = try makeTempDirectory()
            defer { try? FileManager.default.removeItem(at: dir) }
            let journal = DnsRestoreJournal(fileURL: dir.appendingPathComponent("dns-restore.json"))

            let executor = MockCommandExecutor { executable, arguments, _ in
                switch (executable, arguments) {
                case ("/sbin/route", ["-n", "get", "default"]):
                    return (0, "  interface: utun99\n", "")
                case ("/usr/sbin/netstat", ["-rn", "-f", "inet"]):
                    return (0, """
                    Internet:
                    Destination        Gateway            Flags               Netif Expire
                    default            link#24            UCSg              utun99
                    default            192.168.1.1        UGScg                 en0
                    """, "")
                case ("/usr/sbin/networksetup", ["-listnetworkserviceorder"]):
                    return (0, "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", "")
                case ("/usr/sbin/networksetup", ["-getdnsservers", "Wi-Fi"]):
                    return (0, "1.0.0.1\n", "")
                case ("/usr/sbin/scutil", ["--dns"]):
                    return (0, """
                    DNS configuration

                    resolver #1
                      nameserver[0] : 100.100.100.100
                      if_index : 12 (utun3)
                      flags    : Request A records
                    """, "")
                case ("/usr/sbin/networksetup", ["-setdnsservers", "Wi-Fi", "172.28.240.2"]):
                    return (0, "", "")
                default:
                    return (1, "", "unexpected")
                }
            }

            let manager = MacNetworkManager(journal: journal, executor: executor, singBoxDNSStrategy: .automatic)
            _ = try await manager.applyTunDNS("172.28.240.2", core: .singBox)

            let calls = await executor.recordedInvocations()
            #expect(calls.contains(.init(
                executable: "/usr/sbin/networksetup",
                arguments: ["-setdnsservers", "Wi-Fi", "172.28.240.2"]
            )))
        }

        // Case 4: Scoped-only utun99 resolver with global resolver #1 still on en0 (192.168.1.1) MUST trigger -setdnsservers.
        do {
            let dir = try makeTempDirectory()
            defer { try? FileManager.default.removeItem(at: dir) }
            let journal = DnsRestoreJournal(fileURL: dir.appendingPathComponent("dns-restore.json"))

            let executor = MockCommandExecutor { executable, arguments, _ in
                switch (executable, arguments) {
                case ("/sbin/route", ["-n", "get", "default"]):
                    return (0, "  interface: utun99\n", "")
                case ("/usr/sbin/netstat", ["-rn", "-f", "inet"]):
                    return (0, """
                    Internet:
                    Destination        Gateway            Flags               Netif Expire
                    default            link#24            UCSg              utun99
                    default            192.168.1.1        UGScg                 en0
                    """, "")
                case ("/usr/sbin/networksetup", ["-listnetworkserviceorder"]):
                    return (0, "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", "")
                case ("/usr/sbin/networksetup", ["-getdnsservers", "Wi-Fi"]):
                    return (0, "1.0.0.1\n", "")
                case ("/usr/sbin/scutil", ["--dns"]):
                    return (0, """
                    DNS configuration

                    resolver #1
                      nameserver[0] : 192.168.1.1
                      if_index : 11 (en0)
                      flags    : Request A records

                    DNS configuration (for scoped queries)

                    resolver #1
                      nameserver[0] : 172.28.240.2
                      if_index : 24 (utun99)
                      flags    : Scoped, Request A records
                    """, "")
                case ("/usr/sbin/networksetup", ["-setdnsservers", "Wi-Fi", "172.28.240.2"]):
                    return (0, "", "")
                default:
                    return (1, "", "unexpected")
                }
            }

            let manager = MacNetworkManager(journal: journal, executor: executor, singBoxDNSStrategy: .automatic)
            _ = try await manager.applyTunDNS("172.28.240.2", core: .singBox)

            let calls = await executor.recordedInvocations()
            #expect(calls.contains(.init(
                executable: "/usr/sbin/networksetup",
                arguments: ["-setdnsservers", "Wi-Fi", "172.28.240.2"]
            )))
        }

        // Case 5: .alwaysSetViaNetworksetup overrides scutil --dns check and still calls -setdnsservers.
        do {
            let dir = try makeTempDirectory()
            defer { try? FileManager.default.removeItem(at: dir) }
            let journal = DnsRestoreJournal(fileURL: dir.appendingPathComponent("dns-restore.json"))

            let executor = MockCommandExecutor { executable, arguments, _ in
                switch (executable, arguments) {
                case ("/sbin/route", ["-n", "get", "default"]):
                    return (0, "  interface: en0\n", "")
                case ("/usr/sbin/networksetup", ["-listnetworkserviceorder"]):
                    return (0, "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", "")
                case ("/usr/sbin/networksetup", ["-getdnsservers", "Wi-Fi"]):
                    return (0, "There aren't any DNS Servers set on Wi-Fi.\n", "")
                case ("/usr/sbin/networksetup", ["-setdnsservers", "Wi-Fi", "172.28.240.2"]):
                    return (0, "", "")
                default:
                    return (1, "", "unexpected")
                }
            }

            let manager = MacNetworkManager(
                journal: journal,
                executor: executor,
                singBoxDNSStrategy: .alwaysSetViaNetworksetup
            )
            _ = try await manager.applyTunDNS("172.28.240.2", core: .singBox)

            let calls = await executor.recordedInvocations()
            #expect(calls.contains(.init(
                executable: "/usr/sbin/networksetup",
                arguments: ["-setdnsservers", "Wi-Fi", "172.28.240.2"]
            )))
            #expect(!calls.contains { $0.executable == "/usr/sbin/scutil" })
        }
    }

    @Test("applyTunDNS preserves unrecovered journal entries, ignores split-DNS utun resolvers, and validates inputs/errors")
    func applyTunDNSPreservesJournalIgnoresSplitDNSAndValidatesErrors() async throws {
        // 1. Existing unrecovered entries must not be overwritten with TUN DNS, and unrelated entries stay intact.
        do {
            let dir = try makeTempDirectory()
            defer { try? FileManager.default.removeItem(at: dir) }
            let journal = DnsRestoreJournal(fileURL: dir.appendingPathComponent("dns-restore.json"))
            let oldLAN = DnsRestoreEntry(serviceName: "USB LAN", originalServers: ["8.8.4.4"])
            let oldWiFi = DnsRestoreEntry(serviceName: "Wi-Fi", originalServers: ["9.9.9.9"])
            try await journal.record([oldLAN, oldWiFi])

            let executor = MockCommandExecutor { executable, arguments, _ in
                switch (executable, arguments) {
                case ("/sbin/route", ["-n", "get", "default"]):
                    return (0, "  interface: en0\n", "")
                case ("/usr/sbin/networksetup", ["-listnetworkserviceorder"]):
                    return (0, "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", "")
                case ("/usr/sbin/networksetup", ["-getdnsservers", "Wi-Fi"]):
                    return (0, "172.28.240.2\n8.8.8.8\n", "")
                case ("/usr/sbin/scutil", ["--dns"]):
                    // Split-DNS corporate utun resolver with a specific domain must NOT bypass TUN DNS setup.
                    return (0, """
                    DNS configuration

                    resolver #1
                      nameserver[0] : 192.168.1.1
                      if_index : 11 (en0)

                    resolver #2
                      domain   : corp.internal
                      nameserver[0] : 172.28.240.2
                      if_index : 12 (utun3)
                    """, "")
                case ("/usr/sbin/networksetup", ["-setdnsservers", "Wi-Fi", "172.28.240.2"]):
                    return (0, "", "")
                default:
                    return (1, "", "unexpected")
                }
            }

            let manager = MacNetworkManager(journal: journal, executor: executor, singBoxDNSStrategy: .automatic)
            let recorded = try await manager.applyTunDNS("172.28.240.2", core: .singBox)
            #expect(recorded == [oldLAN, oldWiFi])
            #expect(try await journal.loadEntries() == [oldLAN, oldWiFi])

            let calls = await executor.recordedInvocations()
            #expect(calls.contains(.init(
                executable: "/usr/sbin/networksetup",
                arguments: ["-setdnsservers", "Wi-Fi", "172.28.240.2"]
            )))
        }

        // 2. Empty/missing journal restore runs zero commands and succeeds.
        do {
            let dir = try makeTempDirectory()
            defer { try? FileManager.default.removeItem(at: dir) }
            let journal = DnsRestoreJournal(fileURL: dir.appendingPathComponent("dns-restore.json"))
            let executor = MockCommandExecutor { _, _, _ in (1, "", "should not run") }
            let manager = MacNetworkManager(journal: journal, executor: executor)
            try await manager.restoreDNSFromJournal()
            #expect(await executor.recordedInvocations().isEmpty)
        }

        // 3. Input and error edge cases: invalid DNS, exhausted utun range, unmapped service, MTU fallback.
        do {
            let dir = try makeTempDirectory()
            defer { try? FileManager.default.removeItem(at: dir) }
            let journal = DnsRestoreJournal(fileURL: dir.appendingPathComponent("dns-restore.json"))
            let fullUtuns = (99...101).map { "utun\($0)" }.joined(separator: " ")

            let executor = MockCommandExecutor { executable, arguments, _ in
                switch (executable, arguments) {
                case ("/sbin/ifconfig", ["-l"]):
                    return (0, "lo0 en0 \(fullUtuns)\n", "")
                case ("/sbin/route", ["-n", "get", "default"]):
                    return (0, "  interface: en9\n", "")
                case ("/usr/sbin/networksetup", ["-listnetworkserviceorder"]):
                    return (0, "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", "")
                case ("/sbin/ifconfig", ["en9"]):
                    return (1, "", "ifconfig: interface en9 does not exist")
                default:
                    return (1, "", "unexpected")
                }
            }

            let manager = MacNetworkManager(
                journal: journal,
                executor: executor,
                utunSearchRange: 99...101
            )

            await #expect(throws: MacNetworkError.invalidDNSAddress("not-an-ip")) {
                _ = try await manager.applyTunDNS("not-an-ip", core: .xray)
            }
            await #expect(throws: MacNetworkError.noFreeUtunAvailable) {
                _ = try await manager.pickFreeUtun()
            }
            await #expect(throws: MacNetworkError.networkServiceNotFound(interface: "en9")) {
                _ = try await manager.applyTunDNS("172.28.240.2", core: .xray)
            }
            #expect(await manager.detectPhysicalMTU(excludingUtun: nil) == 1400)
        }

        // 4. Direct boundary checks for scutilHasConfiguredTunDNS.
        #expect(!MacNetworkManager.scutilHasConfiguredTunDNS("""
        DNS configuration

        resolver #1
          nameserver[0] : 172.28.240.2
          flags    : Scoped, Request A records
        """, dnsIP: "172.28.240.2"))

        #expect(!MacNetworkManager.scutilHasConfiguredTunDNS("""
        DNS configuration (for scoped queries)

        resolver #1
          nameserver[0] : 172.28.240.2
          if_index : 24 (utun99)
        """, dnsIP: "172.28.240.2"))

        #expect(!MacNetworkManager.scutilHasConfiguredTunDNS("""
        DNS configuration

        resolver #1
          options  : mdns
          nameserver[0] : 172.28.240.2
        """, dnsIP: "172.28.240.2"))

        // Multi-resolver scutil output containing a non-TUN global resolver must be rejected.
        #expect(!MacNetworkManager.scutilHasConfiguredTunDNS("""
        DNS configuration

        resolver #1
          nameserver[0] : 172.28.240.2

        resolver #2
          nameserver[0] : 8.8.8.8
        """, dnsIP: "172.28.240.2"))
    }

    @Test("Round 3: applyTunDNS strips self-poisoned TUN DNS, restore prunes removed services, and corrupt journal quarantines")
    func round3DnsSanitizationPruneAndCorruptQuarantine() async throws {
        // 1. applyTunDNS filters 172.28.240.2 out of originalServers saved into dns-restore.json.
        do {
            let dir = try makeTempDirectory()
            defer { try? FileManager.default.removeItem(at: dir) }
            let journal = DnsRestoreJournal(fileURL: dir.appendingPathComponent("dns-restore.json"))

            let executor = MockCommandExecutor { executable, arguments, _ in
                switch (executable, arguments) {
                case ("/sbin/route", ["-n", "get", "default"]):
                    return (0, "  interface: en0\n", "")
                case ("/usr/sbin/networksetup", ["-listnetworkserviceorder"]):
                    return (0, "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", "")
                case ("/usr/sbin/networksetup", ["-getdnsservers", "Wi-Fi"]):
                    return (0, "172.28.240.2\n1.1.1.1\n", "")
                case ("/usr/sbin/networksetup", ["-setdnsservers", "Wi-Fi", "172.28.240.2"]):
                    return (0, "", "")
                case ("/usr/bin/dscacheutil", ["-flushcache"]),
                     ("/usr/bin/killall", ["-HUP", "mDNSResponder"]):
                    return (0, "", "")
                default:
                    return (1, "", "unexpected")
                }
            }

            let manager = MacNetworkManager(journal: journal, executor: executor)
            let entries = try await manager.applyTunDNS("172.28.240.2", core: .xray)
            #expect(entries == [DnsRestoreEntry(serviceName: "Wi-Fi", originalServers: ["1.1.1.1"])])
            let persisted = try await journal.loadEntries()
            #expect(persisted == [DnsRestoreEntry(serviceName: "Wi-Fi", originalServers: ["1.1.1.1"])])
        }

        // 2. restoreDNSFromJournal prunes deleted/unrecognized services instead of wedging recovery.
        do {
            let dir = try makeTempDirectory()
            defer { try? FileManager.default.removeItem(at: dir) }
            let journal = DnsRestoreJournal(fileURL: dir.appendingPathComponent("dns-restore.json"))
            try await journal.record([DnsRestoreEntry(serviceName: "RemovedUSB", originalServers: ["1.1.1.1"])])

            let executor = MockCommandExecutor { executable, arguments, _ in
                switch (executable, arguments) {
                case ("/usr/sbin/networksetup", ["-setdnsservers", "RemovedUSB", "1.1.1.1"]):
                    return (4, "", "RemovedUSB is not a recognized network service.")
                case ("/usr/bin/dscacheutil", ["-flushcache"]),
                     ("/usr/bin/killall", ["-HUP", "mDNSResponder"]):
                    return (0, "", "")
                default:
                    return (1, "", "unexpected")
                }
            }

            let manager = MacNetworkManager(journal: journal, executor: executor)
            try await manager.restoreDNSFromJournal()
            let remaining = try await journal.loadEntries()
            #expect(remaining.isEmpty)
        }

        // 3. DnsRestoreJournal.quarantineCorruptJournalIfPresent moves corrupt JSON aside.
        do {
            let dir = try makeTempDirectory()
            defer { try? FileManager.default.removeItem(at: dir) }
            let journalURL = dir.appendingPathComponent("dns-restore.json")
            try Data("{corrupt".utf8).write(to: journalURL)
            let journal = DnsRestoreJournal(fileURL: journalURL)
            try await journal.quarantineCorruptJournalIfPresent()
            #expect(!FileManager.default.fileExists(atPath: journalURL.path))
            let remaining = try await journal.loadEntries()
            #expect(remaining.isEmpty)
        }
    }

    // MARK: - ProcessCommandExecutor

    @Test("ProcessCommandExecutor drains concurrent high-volume stdout/stderr without deadlock and enforces timeout")
    func processCommandExecutorDrainsHighVolumeAndEnforcesTimeout() async throws {
        let executor = ProcessCommandExecutor(timeout: .seconds(5))
        let script = """
        python3 -c 'import sys
        sys.stdout.write("O" * 131072 + "\\n")
        sys.stderr.write("E" * 131072 + "\\n")'
        """
        let result = try await executor.run("/bin/sh", arguments: ["-c", script])
        #expect(result.exitCode == 0)
        #expect(result.stdout.count == 131_073)
        #expect(result.stderr.count == 131_073)

        let shortExecutor = ProcessCommandExecutor(timeout: .milliseconds(150))
        await #expect(throws: MacNetworkError.self) {
            _ = try await shortExecutor.run("/bin/sh", arguments: ["-c", "sleep 10"])
        }
    }
}
