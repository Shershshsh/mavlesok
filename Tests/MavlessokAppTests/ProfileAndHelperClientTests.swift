import Darwin
import Foundation
@testable import MavlessokAppKit
import MavlessokCore
@testable import MavlessokHelperKit
import os
import Security
import Testing

// MARK: - SecretStore Test Doubles

private final class InMemorySecretStore: SecretStore, @unchecked Sendable {
    struct State: Sendable {
        var storage: [UUID: String] = [:]
        var saveError: Error?
        var loadErrorByID: [UUID: Error] = [:]
        var deleteError: Error?
        var saveCalls: Int = 0
        var deleteCalls: Int = 0
    }

    private let lock = OSAllocatedUnfairLock<State>(initialState: State())

    func setSaveError(_ error: Error?) {
        lock.withLock { $0.saveError = error }
    }

    func setLoadError(_ error: Error?, for id: UUID) {
        lock.withLock { $0.loadErrorByID[id] = error }
    }

    func setDeleteError(_ error: Error?) {
        lock.withLock { $0.deleteError = error }
    }

    func removeStoredValueDirectly(for id: UUID) {
        _ = lock.withLock { $0.storage.removeValue(forKey: id) }
    }

    var allStoredIDs: Set<UUID> {
        lock.withLock { Set($0.storage.keys) }
    }

    var saveCallCount: Int {
        lock.withLock { $0.saveCalls }
    }

    var deleteCallCount: Int {
        lock.withLock { $0.deleteCalls }
    }

    func saveURL(_ url: String, for id: UUID) throws {
        try lock.withLock { state in
            state.saveCalls += 1
            if let error = state.saveError {
                throw error
            }
            state.storage[id] = url
        }
    }

    func loadURL(for id: UUID) throws -> String? {
        try lock.withLock { state in
            if let error = state.loadErrorByID[id] {
                throw error
            }
            return state.storage[id]
        }
    }

    func deleteURL(for id: UUID) throws {
        try lock.withLock { state in
            state.deleteCalls += 1
            if let error = state.deleteError {
                throw error
            }
            state.storage.removeValue(forKey: id)
        }
    }
}

// MARK: - Helper Server Test Doubles

private actor TestNetworkController: NetworkControlling {
    private let utunState: OSAllocatedUnfairLock<Bool>

    init(utunState: OSAllocatedUnfairLock<Bool>) {
        self.utunState = utunState
    }

    func pickFreeUtun() async throws -> String { "utun99" }
    func utunExists(_ name: String) async -> Bool { utunState.withLock { $0 } }
    func detectPhysicalMTU(excludingUtun: String?) async -> Int { 1400 }
    func applyTunDNS(_ dnsIP: String, core: CoreKind) async throws -> [DnsRestoreEntry] {
        [DnsRestoreEntry(serviceName: "Wi-Fi", originalServers: ["1.1.1.1"])]
    }
    func restoreDNSFromJournal() async throws {}
    func flushDNSCache() async throws {}
}

private actor TestDnsProbe: DnsProbeTransport {
    func sendQuery(_ packet: Data, port: UInt16, timeoutSeconds: TimeInterval) async throws -> Data {
        guard packet.count >= 12 else { return Data() }
        var response = Data()
        response.append(packet[packet.startIndex])
        response.append(packet[packet.startIndex + 1])
        response.append(contentsOf: [0x81, 0x80])
        response.append(contentsOf: [0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00])
        response.append(packet.dropFirst(12))
        response.append(contentsOf: [0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 93, 184, 216, 34])
        return response
    }
}

private final class TestPortAllocator: PortAllocating, @unchecked Sendable {
    private let lock = OSAllocatedUnfairLock<(udp: UInt16, tcp: UInt16)>(initialState: (58_000, 59_000))

    func allocateUDPPort() throws -> UInt16 {
        lock.withLock {
            $0.udp += 1
            return $0.udp
        }
    }

    func allocateTCPPort() throws -> UInt16 {
        lock.withLock {
            $0.tcp += 1
            return $0.tcp
        }
    }
}

private actor TestRuleSetManager: RuleSetManaging {
    func resolveRuleSets(rules: RoutingRules, dataDir: URL, now: Date) async -> RuleSetResolution {
        let geoDir = RuleSetManager.cacheDirectory(in: dataDir)
        return RuleSetResolution(
            readyPaths: [RuleSetManager.adsRuleSetTag: geoDir.appendingPathComponent("\(RuleSetManager.adsRuleSetTag).srs").path],
            missingRequired: [],
            missingOptional: [],
            staleTags: []
        )
    }

    func downloadAndVerify(tags: [String], dataDir: URL, singBoxPath: String) async -> [String: Result<URL, Error>] {
        [:]
    }
}

private final class TestCoreProcess: CoreProcessProtocol, Sendable {
    private let state = OSAllocatedUnfairLock<(running: Bool, signals: CoreSignalState)>(
        initialState: (false, CoreSignalState(ready: false))
    )
    private let utunState: OSAllocatedUnfairLock<Bool>

    init(utunState: OSAllocatedUnfairLock<Bool>) {
        self.utunState = utunState
    }

    func start() throws {
        utunState.withLock { $0 = true }
        state.withLock {
            $0.running = true
            $0.signals = CoreSignalState(ready: true)
        }
    }

    func isRunning() -> Bool {
        state.withLock { $0.running }
    }

    func exitCode() -> Int32? {
        state.withLock { $0.running ? nil : 0 }
    }

    func stop() async {
        utunState.withLock { $0 = false }
        state.withLock {
            $0.running = false
            $0.signals = CoreSignalState(ready: false)
        }
    }

    func currentSignals() -> CoreSignalState {
        state.withLock { $0.signals }
    }

    func xrayConnectionsSnapshot() -> [ConnectionSnapshot] { [] }
}

// MARK: - Suite

@Suite("KeychainStore, ProfileStore, and HelperClient")
struct ProfileAndHelperClientTests {
    private static let sampleVLESSURL = "vless://11111111-1111-1111-1111-111111111111@secret.vpn.example.com:443?security=tls&type=ws#My%20Server"
    private static let sampleHy2URL = "hy2://s3cr3tPass@[2001:db8::1]:443,20000-30000?sni=edge.example.com"

    private func makeTempRoot() throws -> URL {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("mavlessok-apptest-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        return root
    }

    private func makeTestSocketPath() -> String {
        "/tmp/mavlessok-app-test-\(getpid())-\(UUID().uuidString.prefix(8)).sock"
    }

    private func makeServerContext(root: URL) throws -> (
        session: SessionActor,
        logger: RollingLogger,
        dataDir: URL,
        logsDir: URL
    ) {
        let dataDir = root.appendingPathComponent("data", isDirectory: true)
        let configDir = root.appendingPathComponent("tmpcfg", isDirectory: true)
        let logsDir = root.appendingPathComponent("logs", isDirectory: true)
        try FileManager.default.createDirectory(at: dataDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: configDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: logsDir, withIntermediateDirectories: true)
        _ = Darwin.chmod(root.path, 0o755)
        _ = Darwin.chmod(dataDir.path, 0o755)

        let logger = RollingLogger(logsDirectory: logsDir)
        let utunState = OSAllocatedUnfairLock<Bool>(initialState: false)
        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/usr/bin/true",
            xrayBinaryPath: "/usr/bin/true",
            tempConfigDirectory: configDir,
            tunActivationTimeout: .seconds(2),
            tunPollInterval: .milliseconds(10),
            tickInterval: .milliseconds(25),
            healthProbeInterval: 10.0,
            quickRetryInterval: 1.0,
            dnsProbeTimeoutSeconds: 1.0,
            utunTeardownPollAttempts: 2,
            utunTeardownPollInterval: .milliseconds(10)
        )
        let session = SessionActor(
            configuration: config,
            network: TestNetworkController(utunState: utunState),
            logger: logger,
            dnsProbe: TestDnsProbe(),
            portAllocator: TestPortAllocator(),
            ruleSetManager: TestRuleSetManager(),
            coreFactory: { _, _, _, _, _ in
                TestCoreProcess(utunState: utunState)
            }
        )
        return (session, logger, dataDir, logsDir)
    }

    // MARK: - KeychainStore & ProfileStore

    @Test("KeychainStore uses legacy generic password attributes without data protection keychain")
    func keychainStoreQueryOmitsDataProtection() {
        #expect(KeychainStore.defaultService == "com.mavlessok.profiles")
        let store = KeychainStore()
        let id = UUID()
        let query = store.baseQuery(for: id)

        #expect(query[kSecClass as String] as? String == (kSecClassGenericPassword as String))
        #expect(query[kSecAttrService as String] as? String == "com.mavlessok.profiles")
        #expect(query[kSecAttrAccount as String] as? String == id.uuidString)
        #expect(query[kSecUseDataProtectionKeychain as String] == nil)
    }

    @Test("ProfileStore auto-fills #remark, falls back to display host, and omits secret URLs from profiles-meta.json")
    func profileStoreAutoFillsRemarkAndOmitsURLsOnDisk() throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let metadataURL = root.appendingPathComponent("profiles-meta.json", isDirectory: false)
        let secretStore = InMemorySecretStore()
        let store = ProfileStore(metadataURL: metadataURL, secretStore: secretStore)

        let addedWithRemark = try store.addProfile(name: "   ", url: Self.sampleVLESSURL)
        #expect(addedWithRemark.name == "My Server")
        #expect(addedWithRemark.url == Self.sampleVLESSURL)
        #expect(store.selectedProfileID == addedWithRemark.id)

        let addedWithoutRemark = try store.addProfile(name: "", url: Self.sampleHy2URL)
        #expect(addedWithoutRemark.name == "[2001:db8::1]")
        #expect(store.profiles.count == 2)
        // First profile remains selected until explicitly changed
        #expect(store.selectedProfileID == addedWithRemark.id)

        // Inspect raw metadata file on disk: must NOT contain URLs, UUIDs, passwords, query params, or a "url" key
        let diskData = try Data(contentsOf: metadataURL)
        let diskJSON = try #require(String(data: diskData, encoding: .utf8))
        #expect(!diskJSON.contains("vless://"))
        #expect(!diskJSON.contains("hy2://"))
        #expect(!diskJSON.contains("11111111-1111-1111-1111-111111111111"))
        #expect(!diskJSON.contains("s3cr3tPass"))
        #expect(!diskJSON.contains("secret.vpn.example.com"))
        #expect(!diskJSON.contains("edge.example.com"))
        #expect(!diskJSON.contains("20000-30000"))
        #expect(diskJSON.contains("My Server"))

        let topObject = try #require(JSONSerialization.jsonObject(with: diskData) as? [String: Any])
        let profileDicts = try #require(topObject["profiles"] as? [[String: Any]])
        #expect(profileDicts.count == 2)
        for dict in profileDicts {
            #expect(Set(dict.keys) == Set(["id", "name"]))
        }

        // Verify a fresh ProfileStore hydrates full URLs from SecretStore
        let reloadedStore = ProfileStore(metadataURL: metadataURL, secretStore: secretStore)
        let loaded = reloadedStore.loadProfiles()
        #expect(loaded == [addedWithRemark, addedWithoutRemark])
        #expect(reloadedStore.selectedProfileID == addedWithRemark.id)
        #expect(reloadedStore.loadIssues.isEmpty)
    }

    @Test("ProfileStore rejects invalid URLs before mutating metadata or SecretStore")
    func profileStoreRejectsInvalidURLsCleanly() throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let metadataURL = root.appendingPathComponent("profiles-meta.json", isDirectory: false)
        let secretStore = InMemorySecretStore()
        let store = ProfileStore(metadataURL: metadataURL, secretStore: secretStore)

        #expect(throws: ProfileParseError.self) {
            _ = try store.addProfile(name: "Broken", url: "https://example.com")
        }
        #expect(throws: ProfileParseError.self) {
            _ = try store.addProfile(name: "Bad UUID", url: "vless://not-a-uuid@example.com:443?security=tls")
        }

        #expect(store.profiles.isEmpty)
        #expect(store.selectedProfileID == nil)
        #expect(secretStore.saveCallCount == 0)
        #expect(secretStore.allStoredIDs.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: metadataURL.path))
    }

    @Test("ProfileStore rolls back SecretStore write if metadata persistence fails, and supports update/delete/select")
    func profileStoreRollbackAndCRUD() throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        // 1. Metadata save failure rolls back SecretStore entry on addProfile
        let blockedParent = root.appendingPathComponent("not-a-directory", isDirectory: false)
        try Data("block".utf8).write(to: blockedParent)
        let unreachableMetaURL = blockedParent.appendingPathComponent("profiles-meta.json", isDirectory: false)
        let rollbackSecrets = InMemorySecretStore()
        let failingStore = ProfileStore(metadataURL: unreachableMetaURL, secretStore: rollbackSecrets)

        #expect(throws: (any Error).self) {
            _ = try failingStore.addProfile(name: "Test", url: Self.sampleVLESSURL)
        }
        #expect(failingStore.profiles.isEmpty)
        #expect(rollbackSecrets.allStoredIDs.isEmpty)
        #expect(rollbackSecrets.deleteCallCount == 1)

        // 2. Full update / select / delete lifecycle
        let metadataURL = root.appendingPathComponent("profiles-meta.json", isDirectory: false)
        let secretStore = InMemorySecretStore()
        let store = ProfileStore(metadataURL: metadataURL, secretStore: secretStore)

        let p1 = try store.addProfile(name: "First", url: Self.sampleVLESSURL)
        let p2 = try store.addProfile(name: "Second", url: Self.sampleHy2URL)
        try store.selectProfile(id: p2.id)
        #expect(store.selectedProfileID == p2.id)

        let updatedURL = "vless://22222222-2222-2222-2222-222222222222@new.example.com:8443?security=tls#Renamed%20Node"
        let updated = try store.updateProfile(id: p1.id, name: "", url: updatedURL)
        #expect(updated.name == "Renamed Node")
        #expect(updated.url == updatedURL)
        #expect(try secretStore.loadURL(for: p1.id) == updatedURL)

        // Delete currently selected profile -> selection shifts to remaining profile
        try store.deleteProfile(id: p2.id)
        #expect(store.profiles == [updated])
        #expect(store.selectedProfileID == p1.id)
        #expect(try secretStore.loadURL(for: p2.id) == nil)

        let reloaded = ProfileStore(metadataURL: metadataURL, secretStore: secretStore)
        #expect(reloaded.loadProfiles() == [updated])
        #expect(reloaded.selectedProfileID == p1.id)
    }

    @Test("ProfileStore loadProfiles handles missing/auth-failed secrets and corrupted metadata without crashing")
    func profileStoreLoadResilience() throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let metadataURL = root.appendingPathComponent("profiles-meta.json", isDirectory: false)
        let secretStore = InMemorySecretStore()
        let store = ProfileStore(metadataURL: metadataURL, secretStore: secretStore)

        let p1 = try store.addProfile(name: "Missing Secret", url: Self.sampleVLESSURL)
        let p2 = try store.addProfile(name: "Locked Secret", url: Self.sampleHy2URL)

        secretStore.removeStoredValueDirectly(for: p1.id)
        secretStore.setLoadError(
            KeychainStoreError.keychainError(
                operation: "SecItemCopyMatching",
                status: errSecAuthFailed,
                message: "User interaction is not allowed."
            ),
            for: p2.id
        )

        let reloaded = ProfileStore(metadataURL: metadataURL, secretStore: secretStore)
        let items = reloaded.loadProfiles()
        #expect(items.count == 2)
        #expect(items[0].url.isEmpty)
        #expect(items[1].url.isEmpty)
        #expect(reloaded.loadIssues.count == 2)
        #expect(reloaded.secretError(for: p1.id) != nil)
        #expect(reloaded.secretError(for: p2.id) != nil)

        // Corrupted metadata file backs up to .bak and resets cleanly
        try Data("{corrupt-json".utf8).write(to: metadataURL)
        let corruptedStore = ProfileStore(metadataURL: metadataURL, secretStore: secretStore)
        let recovered = corruptedStore.loadProfiles()
        #expect(recovered.isEmpty)
        #expect(corruptedStore.selectedProfileID == nil)
        #expect(!corruptedStore.loadIssues.isEmpty)
        let backupURL = metadataURL.appendingPathExtension("bak")
        #expect(FileManager.default.fileExists(atPath: backupURL.path))
    }

    // MARK: - HelperClient vs Real UnixSocketServer

    @Test("HelperClient handles hello, status, session_status pushes, IPCErrorPayload, and reconnect after server restart")
    func helperClientLifecycleErrorsAndReconnect() async throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let socketPath = makeTestSocketPath()
        defer { _ = Darwin.unlink(socketPath) }

        let context1 = try makeServerContext(root: root)
        let server1 = UnixSocketServer(
            socketPath: socketPath,
            allowedUID: getuid(),
            sessionActor: context1.session,
            logger: context1.logger,
            helperVersion: "1.0.0",
            coresVersionProvider: { CoreVersions(singBox: "1.13.21", xray: "26.11.9") }
        )
        try await server1.start()

        let client = HelperClient(
            configuration: HelperClientConfiguration(
                socketPath: socketPath,
                requestTimeout: 5.0,
                reconnectEnabled: true,
                reconnectInitialDelay: .milliseconds(30),
                reconnectMaxDelay: .milliseconds(150)
            )
        )

        let pushStream = client.statusStream
        let collectorTask = Task<[HelperPushEvent], Never> {
            var collected: [HelperPushEvent] = []
            for await event in pushStream {
                collected.append(event)
            }
            return collected
        }

        try await client.connectSocket()

        // 1. hello & status
        let hello = try await client.hello(appVersion: "1.0.0")
        #expect(hello.helperVersion == "1.0.0")
        #expect(hello.protocolVersion == IPCProtocolConstants.protocolVersion)
        #expect(hello.coreVersions == CoreVersions(singBox: "1.13.21", xray: "26.11.9"))
        #expect(hello.status == .initial)

        let status = try await client.fetchStatus()
        #expect(status == .initial)

        // 2. IPCErrorPayload propagation from UnixSocketServer (relative path rejected by PathSecurity)
        do {
            _ = try await client.connectSession(
                url: Self.sampleVLESSURL,
                rules: .default,
                dataDir: "relative/bad-dir",
                replace: false
            )
            Issue.record("Expected HelperClientError.serverError for invalid relative dataDir")
        } catch let error as HelperClientError {
            guard case .serverError(let payload) = error else {
                Issue.record("Expected .serverError, got \(error)")
                throw error
            }
            #expect(payload.code == "invalid_path")
        }

        // 3. Valid connectSession -> push session_status reaches .ready / .verifiedDNS, then refresh/connections/diagnostics/notify/debug/reset/disconnect
        let connectResult = try await client.connectSession(
            url: Self.sampleVLESSURL,
            rules: .default,
            dataDir: context1.dataDir.path,
            replace: false
        )
        #expect(connectResult.ok)

        let refreshResult = try await client.refreshSession(rules: .default, dataDir: context1.dataDir.path)
        #expect(refreshResult.ok)

        let connections = try await client.fetchConnections()
        #expect(connections.isEmpty)

        await client.notifyNetworkChange(.wake)

        let diagnostics = try await client.fetchDiagnostics(appVersion: "1.0.0")
        #expect(diagnostics.appVersion == "1.0.0")
        #expect(diagnostics.events.contains { $0.kind == "wake" })

        let debugOn = try await client.setDebugLogging(true)
        #expect(debugOn.ok)
        let markerURL = context1.logsDir.appendingPathComponent("debug.enabled")
        #expect(FileManager.default.fileExists(atPath: markerURL.path))
        let debugOff = try await client.setDebugLogging(false)
        #expect(debugOff.ok)
        #expect(!FileManager.default.fileExists(atPath: markerURL.path))

        let disconnectResult = try await client.disconnectSession()
        #expect(disconnectResult.ok)
        #expect(disconnectResult.status.phase == .disconnected)

        let resetResult = try await client.resetNetwork()
        #expect(resetResult.ok)

        // 4. Restart server on the exact same socketPath -> verify automatic background reconnect + push + commands
        await server1.stop()
        await context1.session.shutdown()

        let root2 = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root2) }
        let context2 = try makeServerContext(root: root2)
        let server2 = UnixSocketServer(
            socketPath: socketPath,
            allowedUID: getuid(),
            sessionActor: context2.session,
            logger: context2.logger,
            helperVersion: "2.0.0",
            coresVersionProvider: { CoreVersions(singBox: "1.13.21", xray: "26.11.9") }
        )
        try await server2.start()

        // Wait up to 3s for background auto-reconnect without calling connectSocket() manually
        var reconnected = false
        for _ in 0..<60 {
            if client.isConnected {
                reconnected = true
                break
            }
            try await Task.sleep(for: .milliseconds(50))
        }
        #expect(reconnected)

        let hello2 = try await client.hello(appVersion: "1.0.0")
        #expect(hello2.helperVersion == "2.0.0")

        let status2 = try await client.fetchStatus()
        #expect(status2 == .initial)

        // 5. Explicit disconnectSocket stops reconnection and subsequent commands throw .notConnected
        await client.disconnectSocket()
        #expect(!client.isConnected)
        await #expect(throws: HelperClientError.notConnected) {
            _ = try await client.fetchStatus()
        }

        await server2.stop()
        await context2.session.shutdown()
        client.finishStreams()
        let observedEvents = await collectorTask.value

        let sawInitialPush = observedEvents.contains {
            if case .sessionStatus(let s) = $0 { return s == .initial }
            return false
        }
        let sawReadyPush = observedEvents.contains {
            if case .sessionStatus(let s) = $0 { return s.phase == .ready && s.stage == .verifiedDNS }
            return false
        }
        #expect(sawInitialPush)
        #expect(sawReadyPush)
    }

    @Test("HelperClient throws socketUnavailable when socket path does not exist")
    func helperClientSocketUnavailable() async throws {
        let missingPath = makeTestSocketPath()
        let client = HelperClient(
            configuration: HelperClientConfiguration(
                socketPath: missingPath,
                requestTimeout: 1.0,
                reconnectEnabled: false
            )
        )

        do {
            try await client.connectSocket()
            Issue.record("Expected HelperClientError.socketUnavailable")
        } catch let error as HelperClientError {
            guard case .socketUnavailable(let path, _, _) = error else {
                Issue.record("Expected .socketUnavailable, got \(error)")
                return
            }
            #expect(path == missingPath)
        }
    }

    @Test("HelperClient reconnects immediately on command after server restart even while backoff is sleeping")
    func helperClientReconnectOnCommandAndExplicitReconnect() async throws {
        let root1 = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root1) }

        let socketPath = makeTestSocketPath()
        defer { _ = Darwin.unlink(socketPath) }

        let context1 = try makeServerContext(root: root1)
        let server1 = UnixSocketServer(
            socketPath: socketPath,
            allowedUID: getuid(),
            sessionActor: context1.session,
            logger: context1.logger,
            helperVersion: "1.1.0"
        )
        try await server1.start()

        // Long initial reconnect delay (30s) ensures background timer will NOT finish during test,
        // specifically exercising immediate reconnect-on-command and explicit reconnect().
        let client = HelperClient(
            configuration: HelperClientConfiguration(
                socketPath: socketPath,
                requestTimeout: 5.0,
                reconnectEnabled: true,
                reconnectInitialDelay: .seconds(30),
                reconnectMaxDelay: .seconds(30)
            )
        )

        try await client.connectSocket()
        let firstHello = try await client.hello(appVersion: "1.0.0")
        #expect(firstHello.helperVersion == "1.1.0")

        await server1.stop()
        await context1.session.shutdown()

        let root2 = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root2) }
        let context2 = try makeServerContext(root: root2)
        let server2 = UnixSocketServer(
            socketPath: socketPath,
            allowedUID: getuid(),
            sessionActor: context2.session,
            logger: context2.logger,
            helperVersion: "1.2.0"
        )
        try await server2.start()

        // Immediate command cancels sleeping backoff and connects right away
        let secondHello = try await client.hello(appVersion: "1.0.0")
        #expect(secondHello.helperVersion == "1.2.0")

        // Explicit reconnect works cleanly
        try await client.reconnect()
        let status = try await client.fetchStatus()
        #expect(status == .initial)

        await client.disconnectSocket()
        await server2.stop()
        await context2.session.shutdown()
    }

    @Test("HelperClient enforces requestTimeout when peer does not respond")
    func helperClientEnforcesRequestTimeout() async throws {
        let socketPath = makeTestSocketPath()
        defer { _ = Darwin.unlink(socketPath) }

        let listenFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        #expect(listenFD >= 0)
        defer { _ = Darwin.close(listenFD) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8CString)
        withUnsafeMutableBytes(of: &addr.sun_path) { rawPtr in
            rawPtr.copyBytes(from: pathBytes.map { UInt8(bitPattern: $0) })
        }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let bindOK = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(listenFD, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size)) == 0
            }
        }
        #expect(bindOK)
        #expect(Darwin.listen(listenFD, 4) == 0)

        let client = HelperClient(
            configuration: HelperClientConfiguration(
                socketPath: socketPath,
                requestTimeout: 0.15,
                reconnectEnabled: false
            )
        )
        try await client.connectSocket()

        let acceptedFD = Darwin.accept(listenFD, nil, nil)
        #expect(acceptedFD >= 0)
        defer {
            if acceptedFD >= 0 {
                _ = Darwin.close(acceptedFD)
            }
        }

        await #expect(throws: HelperClientError.timedOut(command: "status")) {
            _ = try await client.fetchStatus()
        }

        await client.disconnectSocket()
    }

    @Test("Command failing during reconnect backoff re-arms background auto-reconnect and resumes push delivery")
    func commandFailureDuringBackoffRearmsAutoReconnect() async throws {
        let root1 = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root1) }

        let socketPath = makeTestSocketPath()
        defer { _ = Darwin.unlink(socketPath) }

        let context1 = try makeServerContext(root: root1)
        let server1 = UnixSocketServer(
            socketPath: socketPath,
            allowedUID: getuid(),
            sessionActor: context1.session,
            logger: context1.logger,
            helperVersion: "1.0.0"
        )
        try await server1.start()

        let client = HelperClient(
            configuration: HelperClientConfiguration(
                socketPath: socketPath,
                requestTimeout: 2.0,
                reconnectEnabled: true,
                reconnectInitialDelay: .milliseconds(250),
                reconnectMaxDelay: .milliseconds(250)
            )
        )

        let pushStream = client.statusStream
        let collectorTask = Task<[HelperPushEvent], Never> {
            var events: [HelperPushEvent] = []
            for await event in pushStream {
                events.append(event)
            }
            return events
        }

        // First verify an initial connect failure when socket is missing does NOT arm background auto-reconnect
        let missingClient = HelperClient(
            configuration: HelperClientConfiguration(
                socketPath: socketPath + ".missing",
                requestTimeout: 0.5,
                reconnectEnabled: true,
                reconnectInitialDelay: .milliseconds(30),
                reconnectMaxDelay: .milliseconds(60)
            )
        )
        await #expect(throws: HelperClientError.self) {
            try await missingClient.connectSocket()
        }
        await #expect(throws: HelperClientError.notConnected) {
            _ = try await missingClient.fetchStatus()
        }

        // Connect primary client to server1
        try await client.connectSocket()
        #expect(try await client.hello(appVersion: "1.0.0").helperVersion == "1.0.0")

        // Stop server1 and wait until client detects disconnection and enters reconnect backoff
        await server1.stop()
        await context1.session.shutdown()

        var dropped = false
        for _ in 0..<40 {
            if !client.isConnected {
                dropped = true
                break
            }
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(dropped)

        // Issue a command while server is still down and backoff is sleeping:
        // this cancels sleeping reconnectTask, fails with socketUnavailable, and MUST re-arm reconnectTask!
        do {
            _ = try await client.fetchStatus()
            Issue.record("Expected socketUnavailable while server is stopped")
        } catch let error as HelperClientError {
            guard case .socketUnavailable = error else {
                Issue.record("Expected .socketUnavailable, got \(error)")
                throw error
            }
        }

        // Start server2 later -> re-armed background reconnectTask must connect automatically and emit push events
        let root2 = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root2) }
        let context2 = try makeServerContext(root: root2)
        await context2.session.recordStartupDNSRestoreFailure("restarted-push-marker")
        let server2 = UnixSocketServer(
            socketPath: socketPath,
            allowedUID: getuid(),
            sessionActor: context2.session,
            logger: context2.logger,
            helperVersion: "2.1.0"
        )
        try await server2.start()

        var reconnected = false
        for _ in 0..<60 {
            if client.isConnected {
                reconnected = true
                break
            }
            try await Task.sleep(for: .milliseconds(50))
        }
        #expect(reconnected)
        #expect(try await client.hello(appVersion: "1.0.0").helperVersion == "2.1.0")

        await client.disconnectSocket()
        await server2.stop()
        await context2.session.shutdown()
        client.finishStreams()

        let events = await collectorTask.value
        let sawRestartPush = events.contains { event in
            if case .sessionStatus(let status) = event {
                return status.phase == .failed && status.stage == .dnsRestore && status.detail == "restarted-push-marker"
            }
            return false
        }
        #expect(sawRestartPush)
    }

    private static func configureNoSigPipe(_ fds: [Int32]) {
        for fd in fds where fd >= 0 {
            var noSigPipe: Int32 = 1
            _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        }
    }

    @Test("Pre-send closing SocketSession retries transparently and concurrent send+close does not crash or touch closed FDs")
    func preSendRetryAndConcurrentSendCloseSafety() async throws {
        // 1. Direct SocketSession test: sendRequest on already-shutting-down session throws .writeFailedBeforeSend
        var pair: [Int32] = [-1, -1]
        #expect(Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        Self.configureNoSigPipe(pair)
        var stopPipe: [Int32] = [-1, -1]
        #expect(Darwin.pipe(&stopPipe) == 0)
        defer { _ = Darwin.close(pair[1]) }

        let directSession = SocketSession(
            fd: pair[0],
            stopReadFD: stopPipe[0],
            stopWriteFD: stopPipe[1],
            maxFrameBytes: 4096
        )
        directSession.start(onPush: { _ in }, onClosed: { _, _ in })
        await directSession.shutdownAndWait(explicit: false, reason: "simulated drop")

        let wire = try IPCEnvelope(id: 1, message: .status).encodeNDJSONLine()
        do {
            _ = try await directSession.sendRequest(id: 1, wireData: wire, timeoutSeconds: 1.0, commandName: "status")
            Issue.record("Expected SocketSendError.writeFailedBeforeSend")
        } catch let error as SocketSendError {
            guard case .writeFailedBeforeSend = error else {
                Issue.record("Expected .writeFailedBeforeSend, got \(error)")
                return
            }
        }

        // 2. HelperClient transparent pre-send retry + concurrent send/close stress test against real UnixSocketServer
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let socketPath = makeTestSocketPath()
        defer { _ = Darwin.unlink(socketPath) }

        let context = try makeServerContext(root: root)
        let server = UnixSocketServer(
            socketPath: socketPath,
            allowedUID: getuid(),
            sessionActor: context.session,
            logger: context.logger,
            helperVersion: "1.0.0"
        )
        try await server.start()

        let client = HelperClient(
            configuration: HelperClientConfiguration(
                socketPath: socketPath,
                requestTimeout: 2.0,
                reconnectEnabled: true,
                reconnectInitialDelay: .milliseconds(20),
                reconnectMaxDelay: .milliseconds(80)
            )
        )
        try await client.connectSocket()

        // Force unexpected shutdown on active session right before issuing command -> transparent reconnect-and-retry succeeds
        client.initiateActiveSessionShutdownForTesting(explicit: false, reason: "simulated pre-send close")
        let recoveredHello = try await client.hello(appVersion: "1.0.0")
        #expect(recoveredHello.helperVersion == "1.0.0")

        // Concurrent send vs disconnectSocket stress loop
        for _ in 0..<25 {
            try await client.connectSocket()
            await withTaskGroup(of: Void.self) { group in
                for _ in 0..<4 {
                    group.addTask {
                        do {
                            _ = try await client.fetchStatus()
                        } catch let error as HelperClientError {
                            switch error {
                            case .disconnected, .notConnected, .timedOut:
                                break
                            default:
                                Issue.record("Unexpected HelperClientError during concurrent send+close: \(error)")
                            }
                        } catch is CancellationError {
                        } catch {
                            Issue.record("Unexpected error during concurrent send+close: \(error)")
                        }
                    }
                }
                group.addTask {
                    await client.disconnectSocket()
                }
            }
        }

        await client.disconnectSocket()
        await server.stop()
        await context.session.shutdown()
    }

    @Test("Superseded connect task cannot clear wantsConnection for subsequent connectSocket or reconnect")
    func supersededConnectTaskPreservesNewConnectAndReconnect() async throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let socketPath = makeTestSocketPath()
        defer { _ = Darwin.unlink(socketPath) }

        let context = try makeServerContext(root: root)
        let server = UnixSocketServer(
            socketPath: socketPath,
            allowedUID: getuid(),
            sessionActor: context.session,
            logger: context.logger,
            helperVersion: "1.0.0"
        )
        try await server.start()

        // Case A: Superseded T1 succeeds socket open (hits L563 guard with Task.isCancelled) while T2 is active via connectSocket()
        do {
            let client = HelperClient(
                configuration: HelperClientConfiguration(
                    socketPath: socketPath,
                    requestTimeout: 2.0,
                    reconnectEnabled: false
                )
            )
            let gate = DispatchSemaphore(value: 0)
            let attemptCount = OSAllocatedUnfairLock<Int>(initialState: 0)
            let (enteredStream, enteredContinuation) = AsyncStream<Void>.makeStream()

            client.setBeforeConnectHookForTesting {
                let attempt = attemptCount.withLock { count -> Int in
                    count += 1
                    return count
                }
                if attempt == 1 {
                    enteredContinuation.yield()
                    gate.wait()
                }
            }

            let t1 = Task {
                try? await client.connectSocket()
            }
            for await _ in enteredStream { break }
            let t1ID = try #require(client.inFlightConnectIDForTesting)

            await client.disconnectSocket()
            let t2 = Task {
                try await client.connectSocket()
            }
            while client.inFlightConnectIDForTesting == nil || client.inFlightConnectIDForTesting == t1ID {
                await Task.yield()
            }

            gate.signal()
            await t1.value
            try await t2.value

            #expect(client.isConnected)
            #expect(try await client.hello(appVersion: "1.0.0").helperVersion == "1.0.0")
            await client.disconnectSocket()
        }

        // Case B: Superseded T1 throws from openConnectedSocket (hits L594 catch) while T2 is active via reconnect()
        do {
            let client = HelperClient(
                configuration: HelperClientConfiguration(
                    socketPath: socketPath,
                    requestTimeout: 2.0,
                    reconnectEnabled: false
                )
            )
            let gate = DispatchSemaphore(value: 0)
            let attemptCount = OSAllocatedUnfairLock<Int>(initialState: 0)
            let (enteredStream, enteredContinuation) = AsyncStream<Void>.makeStream()

            client.setBeforeConnectHookForTesting {
                let attempt = attemptCount.withLock { count -> Int in
                    count += 1
                    return count
                }
                if attempt == 1 {
                    enteredContinuation.yield()
                    gate.wait()
                    throw HelperClientError.socketUnavailable(
                        path: socketPath,
                        errno: ECONNREFUSED,
                        message: "Injected T1 failure"
                    )
                }
            }

            let t1 = Task {
                try? await client.connectSocket()
            }
            for await _ in enteredStream { break }
            let t1ID = try #require(client.inFlightConnectIDForTesting)

            let reconnectTask = Task {
                try await client.reconnect()
            }
            while client.inFlightConnectIDForTesting == nil || client.inFlightConnectIDForTesting == t1ID {
                await Task.yield()
            }

            gate.signal()
            await t1.value
            try await reconnectTask.value

            #expect(client.isConnected)
            #expect(try await client.hello(appVersion: "1.0.0").helperVersion == "1.0.0")
            await client.disconnectSocket()
        }

        await server.stop()
        await context.session.shutdown()
    }

    @Test("ProfileStore selectProfile(id: nil) preserves nil selectedProfile and writes 0600 metadata")
    func profileStoreSelectNilPreservesNilAndWrites0600() throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let metadataURL = root.appendingPathComponent("profiles-meta.json", isDirectory: false)
        let store = ProfileStore(metadataURL: metadataURL, secretStore: InMemorySecretStore())
        _ = try store.addProfile(name: "One", url: Self.sampleVLESSURL)
        #expect(store.selectedProfile != nil)

        try store.selectProfile(id: nil)
        #expect(store.selectedProfileID == nil)
        #expect(store.selectedProfile == nil)

        var st = stat()
        #expect(Darwin.lstat(metadataURL.path, &st) == 0)
        #expect((st.st_mode & 0o777) == 0o600)
    }

    @Test("SocketSession.enqueueWrite does not write bytes after request is cancelled before write dequeue")
    func socketSessionCancelledRequestDoesNotWriteBytes() async throws {
        var fds: [Int32] = [-1, -1]
        #expect(Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0)
        Self.configureNoSigPipe(fds)
        var stopFDs: [Int32] = [-1, -1]
        #expect(Darwin.pipe(&stopFDs) == 0)

        let peerFD = fds[1]
        var peerClosed = false
        defer {
            if !peerClosed {
                _ = Darwin.close(peerFD)
            }
        }

        let session = SocketSession(
            fd: fds[0],
            stopReadFD: stopFDs[0],
            stopWriteFD: stopFDs[1],
            maxFrameBytes: 1024 * 1024
        )
        session.start(onPush: { _ in }, onClosed: { _, _ in })

        // Saturate the Unix stream buffer with request 1 so writeQueue blocks inside writeAll(request 1).
        let bigPayload = Data(repeating: 0x41, count: 512 * 1024)
        let markerPayload = Data("CANCELLED_MARKER_REQUEST\n".utf8)

        let task1 = Task {
            try await session.sendRequest(id: 1, wireData: bigPayload, timeoutSeconds: 15.0, commandName: "big")
        }

        // Wait until peerFD sees POLLIN (proving writeQueue started writeAll for request 1 without draining it).
        var pfd = pollfd(fd: peerFD, events: Int16(POLLIN), revents: 0)
        let pollReady = Darwin.poll(&pfd, 1, 2_000)
        #expect(pollReady > 0)

        // Enqueue request 2 behind blocked write #1, then cancel request 2 before draining peerFD.
        let task2 = Task {
            try await session.sendRequest(id: 2, wireData: markerPayload, timeoutSeconds: 5.0, commandName: "cancelled")
        }
        try await Task.sleep(for: .milliseconds(30))
        task2.cancel()

        await #expect(throws: CancellationError.self) {
            _ = try await task2.value
        }

        // Now close peerFD (or drain it cleanly) and capture everything written by SocketSession.
        // Better: drain peerFD concurrently while closing session cleanly after request 1 finishes writing.
        let readerTask = Task.detached { () -> Data in
            var received = Data()
            var buf = [UInt8](repeating: 0, count: 65_536)
            // Drain bigPayload bytes (and verify no extra marker bytes follow).
            while received.count < bigPayload.count {
                let n = Darwin.read(peerFD, &buf, buf.count)
                if n > 0 {
                    received.append(contentsOf: buf.prefix(n))
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    break
                }
            }
            // Send reply for request 1 so task1 resolves cleanly, then read until EOF after shutdown.
            let reply1 = try? IPCEnvelope(id: 1, message: .statusReply(.initial)).encodeNDJSONLine()
            if let reply1 {
                _ = reply1.withUnsafeBytes { raw in
                    Darwin.write(peerFD, raw.baseAddress!, raw.count)
                }
            }
            var extraPoll = pollfd(fd: peerFD, events: Int16(POLLIN), revents: 0)
            while Darwin.poll(&extraPoll, 1, 80) > 0 {
                let n = Darwin.read(peerFD, &buf, buf.count)
                if n > 0 {
                    received.append(contentsOf: buf.prefix(n))
                } else {
                    break
                }
            }
            return received
        }

        _ = try? await task1.value
        await session.shutdownAndWait(explicit: true, reason: "test done")
        let capturedBytes = await readerTask.value
        _ = Darwin.close(peerFD)
        peerClosed = true

        #expect(capturedBytes == bigPayload)
        #expect(capturedBytes.range(of: markerPayload) == nil)
    }
}
