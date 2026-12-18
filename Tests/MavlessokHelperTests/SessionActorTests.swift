import Darwin
import Foundation
import MavlessokCore
@testable import MavlessokHelperKit
import os
import Testing

// MARK: - Test Doubles

private final class TestClock: @unchecked Sendable {
    private let lock: OSAllocatedUnfairLock<Date>

    init(initialDate: Date = Date(timeIntervalSince1970: 1_700_000_000)) {
        self.lock = OSAllocatedUnfairLock(initialState: initialDate)
    }

    var now: Date {
        lock.withLock { $0 }
    }

    func advance(by interval: TimeInterval) {
        lock.withLock { $0 = $0.addingTimeInterval(interval) }
    }
}

private actor MockNetworkController: NetworkControlling {
    var freeUtunName: String = "utun99"
    var physicalMTU: Int = 1400
    var utunExistsHandler: @Sendable (String) async -> Bool = { _ in true }
    var applyTunDNSError: Error?
    var restoreError: Error?
    var flushError: Error?

    private var applyTunDNSGate: CheckedContinuation<Void, Never>?
    private var pauseNextApplyTunDNSFlag = false
    private(set) var applyTunDNSStartedCount = 0

    private(set) var pickFreeUtunCalls = 0
    private(set) var utunExistsCalls: [String] = []
    private(set) var applyTunDNSCalls: [(dnsIP: String, core: CoreKind)] = []
    private(set) var restoreCalls = 0
    private(set) var flushCalls = 0
    var recoverCorruptResult = false
    private(set) var recoverCorruptCalls = 0
    private(set) var clearOrphanedTunDNSCalls: [String] = []

    func pauseNextApplyTunDNS() {
        pauseNextApplyTunDNSFlag = true
    }

    func resumePausedApplyTunDNS() {
        applyTunDNSGate?.resume()
        applyTunDNSGate = nil
    }

    func setUtunExists(_ exists: Bool) {
        utunExistsHandler = { _ in exists }
    }

    func setUtunExistsHandler(_ handler: @escaping @Sendable (String) async -> Bool) {
        utunExistsHandler = handler
    }

    func setRestoreError(_ error: Error?) {
        restoreError = error
    }

    func setFlushError(_ error: Error?) {
        flushError = error
    }

    func setApplyTunDNSError(_ error: Error?) {
        applyTunDNSError = error
    }

    func pickFreeUtun() async throws -> String {
        pickFreeUtunCalls += 1
        return freeUtunName
    }

    func utunExists(_ name: String) async -> Bool {
        utunExistsCalls.append(name)
        return await utunExistsHandler(name)
    }

    func detectPhysicalMTU(excludingUtun: String?) async -> Int {
        physicalMTU
    }

    func applyTunDNS(_ dnsIP: String, core: CoreKind) async throws -> [DnsRestoreEntry] {
        applyTunDNSStartedCount += 1
        if pauseNextApplyTunDNSFlag {
            pauseNextApplyTunDNSFlag = false
            await withCheckedContinuation { continuation in
                applyTunDNSGate = continuation
            }
        }
        applyTunDNSCalls.append((dnsIP, core))
        if let applyTunDNSError {
            throw applyTunDNSError
        }
        return [DnsRestoreEntry(serviceName: "Wi-Fi", originalServers: ["1.1.1.1"])]
    }

    func restoreDNSFromJournal() async throws {
        restoreCalls += 1
        if let restoreError {
            throw restoreError
        }
    }

    func flushDNSCache() async throws {
        flushCalls += 1
        if let flushError {
            throw flushError
        }
    }

    func setRecoverCorruptResult(_ result: Bool) {
        recoverCorruptResult = result
    }

    func recoverCorruptJournalIfPresent() async -> Bool {
        recoverCorruptCalls += 1
        if recoverCorruptResult {
            restoreError = nil
        }
        return recoverCorruptResult
    }

    func clearOrphanedTunDNSIfJournalEmpty(dnsIP: String) async {
        clearOrphanedTunDNSCalls.append(dnsIP)
    }
}

private actor MockDnsProbeTransport: DnsProbeTransport {
    struct RecordedQuery: Sendable {
        let packet: Data
        let port: UInt16
        let timeoutSeconds: TimeInterval
        let transactionID: UInt16
    }

    private var handler: @Sendable (Data, UInt16, TimeInterval) async throws -> Data
    private(set) var queries: [RecordedQuery] = []

    init(
        handler: @escaping @Sendable (Data, UInt16, TimeInterval) async throws -> Data = { packet, _, _ in
            MockDnsProbeTransport.makeValidResponse(matching: packet)
        }
    ) {
        self.handler = handler
    }

    func setSucceeding() {
        handler = { packet, _, _ in
            Self.makeValidResponse(matching: packet)
        }
    }

    func setFailing(_ error: Error = DnsProbeError.timedOut) {
        handler = { _, _, _ in
            throw error
        }
    }

    func setHandler(_ newHandler: @escaping @Sendable (Data, UInt16, TimeInterval) async throws -> Data) {
        handler = newHandler
    }

    func sendQuery(_ packet: Data, port: UInt16, timeoutSeconds: TimeInterval) async throws -> Data {
        let txID: UInt16 = packet.count >= 2 ? ((UInt16(packet[0]) << 8) | UInt16(packet[1])) : 0
        queries.append(RecordedQuery(packet: packet, port: port, timeoutSeconds: timeoutSeconds, transactionID: txID))
        return try await handler(packet, port, timeoutSeconds)
    }

    func queryCount() -> Int {
        queries.count
    }

    static func makeValidResponse(matching query: Data) -> Data {
        guard query.count >= 12 else { return Data() }
        var response = Data()
        // Copy transaction ID
        response.append(query[query.startIndex])
        response.append(query[query.startIndex + 1])
        // Flags: QR=1, RD=1, RA=1, RCODE=0
        response.append(contentsOf: [0x81, 0x80])
        // QDCOUNT=1, ANCOUNT=1, NSCOUNT=0, ARCOUNT=0
        response.append(contentsOf: [0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00])
        // Copy question section
        response.append(query.dropFirst(12))
        // Answer RR: pointer 0xC00C, Type A (1), Class IN (1), TTL 60, RDLENGTH 4, 93.184.216.34
        response.append(contentsOf: [
            0xC0, 0x0C,
            0x00, 0x01,
            0x00, 0x01,
            0x00, 0x00, 0x00, 0x3C,
            0x00, 0x04,
            93, 184, 216, 34
        ])
        return response
    }
}

private actor MockClashAPIClient: ClashAPIFetching {
    private var nextSnapshots: [ConnectionSnapshot] = []
    private(set) var calls: [(port: UInt16, secret: String)] = []

    func setSnapshots(_ snapshots: [ConnectionSnapshot]) {
        nextSnapshots = snapshots
    }

    func fetchConnections(port: UInt16, secret: String) async throws -> [ConnectionSnapshot] {
        calls.append((port, secret))
        return nextSnapshots
    }
}

private final class MockPortAllocator: PortAllocating, @unchecked Sendable {
    private let lock = OSAllocatedUnfairLock<(udp: UInt16, tcp: UInt16)>(initialState: (54_000, 55_000))

    func allocateUDPPort() throws -> UInt16 {
        lock.withLock { state in
            state.udp += 1
            return state.udp
        }
    }

    func allocateTCPPort() throws -> UInt16 {
        lock.withLock { state in
            state.tcp += 1
            return state.tcp
        }
    }
}

private actor MockRuleSetManager: RuleSetManaging {
    private var availableTags: Set<String>
    private var downloadContinuations: [CheckedContinuation<[String: Result<URL, Error>], Never>] = []
    private var resolveGate: CheckedContinuation<Void, Never>?
    private var pauseNextResolve = false
    private(set) var resolveStartedCount = 0
    private(set) var downloadInvocations: [[String]] = []
    var autoCompleteDownloads = false

    init(initialTags: Set<String> = ["geosite-category-ads-all"]) {
        self.availableTags = initialTags
    }

    func markAvailable(_ tags: [String]) {
        for tag in tags {
            availableTags.insert(tag)
        }
    }

    func pauseNextResolveCall() {
        pauseNextResolve = true
    }

    func resumePausedResolve() {
        resolveGate?.resume()
        resolveGate = nil
    }

    func resolveRuleSets(rules: RoutingRules, dataDir: URL, now: Date) async -> RuleSetResolution {
        if pauseNextResolve {
            pauseNextResolve = false
            resolveStartedCount += 1
            await withCheckedContinuation { continuation in
                resolveGate = continuation
            }
        }
        let adsTag = RuleSetManager.adsRuleSetTag
        var requiredTags: [String] = []
        var optionalTags: [String] = [adsTag]

        if rules.routingMode == .rule {
            for raw in rules.geoRules {
                guard let parsed = try? GeoRuleValidator.parseEntry(raw),
                      let spec = parsed.associatedRuleSetSpec else {
                    continue
                }
                if RuleSetClassification.isOptionalTag(spec.tag) {
                    if !optionalTags.contains(spec.tag) {
                        optionalTags.append(spec.tag)
                    }
                } else {
                    if !requiredTags.contains(spec.tag) {
                        requiredTags.append(spec.tag)
                    }
                }
            }
        }

        let geoDir = RuleSetManager.cacheDirectory(in: dataDir)
        var readyPaths: [String: String] = [:]
        var missingRequired: [String] = []
        var missingOptional: [String] = []

        for tag in optionalTags {
            if availableTags.contains(tag) {
                readyPaths[tag] = geoDir.appendingPathComponent("\(tag).srs").path
            } else {
                missingOptional.append(tag)
            }
        }
        for tag in requiredTags {
            if availableTags.contains(tag) {
                readyPaths[tag] = geoDir.appendingPathComponent("\(tag).srs").path
            } else {
                missingRequired.append(tag)
            }
        }

        return RuleSetResolution(
            readyPaths: readyPaths,
            missingRequired: missingRequired,
            missingOptional: missingOptional,
            staleTags: []
        )
    }

    func downloadAndVerify(tags: [String], dataDir: URL, singBoxPath: String) async -> [String: Result<URL, Error>] {
        downloadInvocations.append(tags)
        let geoDir = RuleSetManager.cacheDirectory(in: dataDir)
        if autoCompleteDownloads {
            for tag in tags {
                availableTags.insert(tag)
            }
            return Dictionary(uniqueKeysWithValues: tags.map {
                ($0, .success(geoDir.appendingPathComponent("\($0).srs")))
            })
        }

        return await withCheckedContinuation { continuation in
            downloadContinuations.append(continuation)
        }
    }

    func completePendingDownloads(dataDir: URL, succeed: Bool = true) {
        let geoDir = RuleSetManager.cacheDirectory(in: dataDir)
        let pending = downloadContinuations
        downloadContinuations.removeAll()
        let tags = downloadInvocations.last ?? []
        if succeed {
            for tag in tags {
                availableTags.insert(tag)
            }
        }
        let resultMap: [String: Result<URL, Error>] = Dictionary(uniqueKeysWithValues: tags.map { tag in
            if succeed {
                return (tag, .success(geoDir.appendingPathComponent("\(tag).srs")))
            }
            return (tag, .failure(RuleSetError.emptyPayload(tag: tag)))
        })
        for continuation in pending {
            continuation.resume(returning: resultMap)
        }
    }

    func downloadCount() -> Int {
        downloadInvocations.count
    }
}

private final class StubURLProtocol: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var requestHandler: ((URLRequest) throws -> (HTTPURLResponse, Data))?

    override class func canInit(with request: URLRequest) -> Bool {
        true
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        guard let handler = Self.requestHandler else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        do {
            let (response, data) = try handler(request)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

private final class StubCoreProcess: CoreProcessProtocol, Sendable {
    private struct State: Sendable {
        var running = false
        var exitCode: Int32?
        var signals = CoreSignalState(ready: false)
        var pauseNextStop = false
        var stopEntered = false
        var stopResumedBeforeStore = false
        var stopContinuation: CheckedContinuation<Void, Never>?
    }

    private let state = OSAllocatedUnfairLock<State>(initialState: State())

    var hasEnteredStop: Bool {
        state.withLock { $0.stopEntered }
    }

    func setPauseNextStop(_ pause: Bool) {
        state.withLock {
            $0.pauseNextStop = pause
            $0.stopResumedBeforeStore = false
        }
    }

    func crash(fatal: String?, exitCode: Int32) {
        state.withLock {
            $0.running = false
            $0.exitCode = exitCode
            $0.signals.fatal = fatal
        }
    }

    func resumeStop() {
        let continuation = state.withLock { s -> CheckedContinuation<Void, Never>? in
            s.running = false
            if let c = s.stopContinuation {
                s.stopContinuation = nil
                return c
            }
            s.stopResumedBeforeStore = true
            return nil
        }
        continuation?.resume()
    }

    func start() throws {
        state.withLock {
            $0.running = true
            $0.signals.ready = true
        }
    }

    func isRunning() -> Bool {
        state.withLock { $0.running }
    }

    func exitCode() -> Int32? {
        state.withLock { $0.exitCode }
    }

    func stop() async {
        let shouldPause = state.withLock { s -> Bool in
            s.stopEntered = true
            if s.pauseNextStop {
                s.pauseNextStop = false
                return true
            }
            s.running = false
            return false
        }
        if shouldPause {
            await withCheckedContinuation { continuation in
                let shouldResumeImmediately = state.withLock { s -> Bool in
                    if s.stopResumedBeforeStore {
                        s.stopResumedBeforeStore = false
                        s.running = false
                        return true
                    }
                    s.stopContinuation = continuation
                    return false
                }
                if shouldResumeImmediately {
                    continuation.resume()
                }
            }
        }
    }

    func currentSignals() -> CoreSignalState {
        state.withLock { $0.signals }
    }

    func xrayConnectionsSnapshot() -> [ConnectionSnapshot] {
        []
    }
}

// MARK: - Test Suite

@Suite("SessionActor, DnsProbeClient & ClashAPIClient")
struct SessionActorTests {
    private let singBoxURL = "vless://11111111-2222-3333-4444-555555555555@ws.example.com:443?type=ws&security=tls&sni=ws.example.com&host=cdn.ws.example.com&path=%2Fws"
    private let xrayURL = "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443?type=tcp&security=reality&flow=xtls-rprx-vision&sni=www.microsoft.com&pbk=publicKey123&sid=a1b2"

    private func makeTempDirectories() throws -> (root: URL, dataDir: URL, configDir: URL, logsDir: URL) {
        let root = FileManager.default.temporaryDirectory
            .resolvingSymlinksInPath()
            .appendingPathComponent("mavlessok-session-tests-\(UUID().uuidString)", isDirectory: true)
        let dataDir = root.appendingPathComponent("data", isDirectory: true)
        let configDir = root.appendingPathComponent("configs", isDirectory: true)
        let logsDir = root.appendingPathComponent("logs", isDirectory: true)
        try FileManager.default.createDirectory(at: dataDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: configDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: logsDir, withIntermediateDirectories: true)
        _ = Darwin.chmod(root.path, 0o755)
        _ = Darwin.chmod(dataDir.path, 0o755)
        return (root, dataDir, configDir, logsDir)
    }

    private func jsonFiles(in directory: URL) throws -> [URL] {
        try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "json" }
    }

    private func waitUntil(
        timeout: Duration = .seconds(5),
        pollInterval: Duration = .milliseconds(15),
        condition: @Sendable () async -> Bool
    ) async -> Bool {
        let clock = ContinuousClock()
        let deadline = clock.now + timeout
        while clock.now < deadline {
            if await condition() {
                return true
            }
            try? await Task.sleep(for: pollInterval)
        }
        return await condition()
    }

    private func makeShellCoreFactory(
        scripts: @escaping @Sendable (_ attempt: Int, _ core: CoreKind, _ configData: Data) -> String,
        recordedStarts: OSAllocatedUnfairLock<[CoreKind]>? = nil,
        recordedConfigs: OSAllocatedUnfairLock<[Data]>? = nil,
        latestCoreLock: OSAllocatedUnfairLock<(any CoreProcessProtocol)?>? = nil
    ) -> CoreProcessFactory {
        let attemptCounter = OSAllocatedUnfairLock<Int>(initialState: 0)
        return { core, _, configData, tempConfigDir, onLine in
            let attempt = attemptCounter.withLock { count -> Int in
                count += 1
                return count
            }
            recordedStarts?.withLock { $0.append(core) }
            recordedConfigs?.withLock { $0.append(configData) }
            let script = scripts(attempt, core, configData)
            let process = PosixCoreProcess(
                core: core,
                binaryPath: "/bin/sh",
                configData: configData,
                tempConfigDirectory: tempConfigDir,
                gracefulTimeout: .milliseconds(300),
                argumentsBuilder: { configPath in
                    ["-c", script, "sh", configPath]
                },
                onLine: onLine
            )
            latestCoreLock?.withLock { $0 = process }
            return process
        }
    }

    private func bindUtunLifetime(
        network: MockNetworkController,
        to latestCoreLock: OSAllocatedUnfairLock<(any CoreProcessProtocol)?>
    ) async {
        await network.setUtunExistsHandler { _ in
            latestCoreLock.withLock { $0?.isRunning() ?? false }
        }
    }

    // MARK: - 1. delayed_tun_failure_never_changes_dns_and_retry_activates_once

    @Test("delayed_tun_failure_never_changes_dns_and_retry_activates_once")
    func delayed_tun_failure_never_changes_dns_and_retry_activates_once() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        let probe = MockDnsProbeTransport()
        let logger = RollingLogger(logsDirectory: dirs.logsDir)
        let ruleSets = MockRuleSetManager()
        let recordedConfigs = OSAllocatedUnfairLock<[Data]>(initialState: [])
        let latestCoreLock = OSAllocatedUnfairLock<(any CoreProcessProtocol)?>(initialState: nil)
        await bindUtunLifetime(network: network, to: latestCoreLock)

        let coreFactory = makeShellCoreFactory(
            scripts: { attempt, _, _ in
                if attempt == 1 {
                    return """
                    sleep 0.3
                    printf 'FATAL configure tun interface\\n' >&2
                    exit 1
                    """
                }
                return """
                trap 'kill $child 2>/dev/null; exit 0' TERM
                printf '+0400 2026-12-11 00:33:24 INFO sing-box started (0.02s)\\n' >&2
                sleep 30 &
                child=$!
                wait $child
                """
            },
            recordedConfigs: recordedConfigs,
            latestCoreLock: latestCoreLock
        )

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(5),
            tunPollInterval: .milliseconds(20),
            tickInterval: .milliseconds(50)
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: probe,
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: ruleSets,
            coreFactory: coreFactory
        )

        let pushEventsLock = OSAllocatedUnfairLock<[HelperPushEvent]>(initialState: [])
        let stream = await session.subscribePushEvents()
        let listenerTask = Task {
            for await event in stream {
                pushEventsLock.withLock { $0.append(event) }
            }
        }
        defer { listenerTask.cancel() }

        // First attempt fails after 300ms with FATAL
        let firstResult = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(!firstResult.ok)
        #expect(firstResult.status.phase == .failed)
        #expect(firstResult.status.detail.contains("FATAL configure tun interface"))
        #expect(await network.applyTunDNSCalls.count == 0)
        #expect(try jsonFiles(in: dirs.configDir).isEmpty)

        // Second attempt succeeds and activates DNS exactly once
        let secondResult = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(secondResult.ok)
        #expect(secondResult.status.phase == .ready)
        #expect(secondResult.status.stage == .verifiedDNS)
        #expect(await network.applyTunDNSCalls.count == 1)
        #expect(await probe.queryCount() >= 1)

        // Verify emitted status sequence for second attempt
        let settled = await waitUntil {
            pushEventsLock.withLock { events in
                events.contains {
                    if case .sessionStatus(let s) = $0 {
                        return s.sessionID == 2 && s.phase == .ready && s.stage == .verifiedDNS
                    }
                    return false
                }
            }
        }
        #expect(settled)

        let secondStatuses = pushEventsLock.withLock { events in
            events.compactMap { event -> SessionStatus? in
                guard case .sessionStatus(let status) = event, status.sessionID == 2 else { return nil }
                return status
            }
        }
        let stagePairs = secondStatuses.map { "\($0.phase.rawValue)/\($0.stage.rawValue)" }
        #expect(stagePairs == [
            "starting/configuration",
            "starting/singbox_tun",
            "starting/dns_apply",
            "ready/verified_dns"
        ])

        await session.shutdown()
        #expect(try jsonFiles(in: dirs.configDir).isEmpty)
    }

    // MARK: - 2. cancelled_start_never_confirms_tun

    @Test("cancelled_start_never_confirms_tun")
    func cancelled_start_never_confirms_tun() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        let probe = MockDnsProbeTransport()
        let logger = RollingLogger(logsDirectory: dirs.logsDir)
        let startedFlag = OSAllocatedUnfairLock<Bool>(initialState: false)

        let coreFactory: CoreProcessFactory = { core, _, configData, tempConfigDir, onLine in
            startedFlag.withLock { $0 = true }
            let script = """
            trap 'kill $child 2>/dev/null; exit 0' TERM
            sleep 2 &
            child=$!
            wait $child
            printf '+0400 2026-12-11 00:33:24 INFO sing-box started (2.00s)\\n' >&2
            sleep 30 &
            wait
            """
            return PosixCoreProcess(
                core: core,
                binaryPath: "/bin/sh",
                configData: configData,
                tempConfigDirectory: tempConfigDir,
                gracefulTimeout: .milliseconds(300),
                argumentsBuilder: { configPath in
                    ["-c", script, "sh", configPath]
                },
                onLine: onLine
            )
        }

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(10),
            tunPollInterval: .milliseconds(20),
            tickInterval: .milliseconds(50)
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: probe,
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: MockRuleSetManager(),
            coreFactory: coreFactory
        )

        let initialEpoch = await session.currentEpochForTesting
        let connectTask = Task {
            await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        }

        let processSpawned = await waitUntil {
            startedFlag.withLock { $0 } && (try? jsonFiles(in: dirs.configDir).isEmpty == false) ?? false
        }
        #expect(processSpawned)

        try await Task.sleep(for: .milliseconds(100))
        let disconnectResult = await session.disconnect()
        let connectResult = await connectTask.value

        #expect(await session.currentEpochForTesting > initialEpoch)
        #expect(!connectResult.ok)
        #expect(connectResult.message == "START_CANCELLED")
        #expect(disconnectResult.ok)

        let finalStatus = await session.currentStatus()
        #expect(finalStatus.phase == .disconnected)
        #expect(finalStatus.stage == .cancelled)

        // utunExists and applyTunDNS must never have been called for the cancelled start
        #expect(await network.utunExistsCalls.isEmpty)
        #expect(await network.applyTunDNSCalls.isEmpty)
        #expect(try jsonFiles(in: dirs.configDir).isEmpty)

        await session.shutdown()
    }

    // MARK: - 3. dns_probe_hysteresis_and_single_recovery_restart

    @Test("dns_probe_hysteresis_and_single_recovery_restart")
    func dns_probe_hysteresis_and_single_recovery_restart() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let clock = TestClock()
        let network = MockNetworkController()
        let probe = MockDnsProbeTransport()
        let logger = RollingLogger(logsDirectory: dirs.logsDir)
        let diagnosticBuffer = DiagnosticBuffer()
        let startCount = OSAllocatedUnfairLock<Int>(initialState: 0)
        let latestCoreLock = OSAllocatedUnfairLock<(any CoreProcessProtocol)?>(initialState: nil)
        await bindUtunLifetime(network: network, to: latestCoreLock)

        let coreFactory = makeShellCoreFactory(
            scripts: { _, _, _ in
                startCount.withLock { $0 += 1 }
                return """
                trap 'kill $child 2>/dev/null; exit 0' TERM
                printf '+0400 2026-12-11 00:33:24 INFO sing-box started (0.01s)\\n' >&2
                sleep 30 &
                child=$!
                wait $child
                """
            },
            latestCoreLock: latestCoreLock
        )

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            environment: ["MAVLESSOK_DNS_PROBE_NAME": "probe.example.org"],
            tunActivationTimeout: .seconds(5),
            tunPollInterval: .milliseconds(15),
            tickInterval: .milliseconds(25),
            healthProbeInterval: 10.0,
            quickRetryInterval: 3.0,
            dnsProbeTimeoutSeconds: 1.0,
            stallThresholdSeconds: 15.0,
            now: { clock.now }
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: probe,
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: MockRuleSetManager(),
            diagnosticBuffer: diagnosticBuffer,
            coreFactory: coreFactory
        )

        // Connect cleanly with succeeding probe
        let connectResult = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(connectResult.ok)
        #expect(connectResult.status.phase == .ready)
        #expect(startCount.withLock { $0 } == 1)
        let queriesAfterConnect = await probe.queryCount()
        #expect(queriesAfterConnect == 1)

        // Verify MAVLESSOK_DNS_PROBE_NAME was encoded into probe packet
        let firstQuery = try #require(await probe.queries.first)
        let expectedProbeQuery = try DnsProbePacket.buildAQuery(domain: "probe.example.org", id: firstQuery.transactionID)
        #expect(firstQuery.packet == expectedProbeQuery)

        // Steady network: 1st probe failure does NOT transition to degraded, schedules retry in +3s
        await probe.setFailing()
        clock.advance(by: 10.0)
        let expectedRetryAt = clock.now.addingTimeInterval(3.0)
        let firstFailureRan = await waitUntil {
            guard await probe.queryCount() == queriesAfterConnect + 1 else {
                return false
            }
            let nextProbeAt = await session.nextProbeDateForTesting
            return abs(nextProbeAt.timeIntervalSince(expectedRetryAt)) < 0.001
        }
        #expect(firstFailureRan)

        let statusAfterOneFailure = await session.currentStatus()
        #expect(statusAfterOneFailure.phase == .ready)
        let nextProbeAt = await session.nextProbeDateForTesting
        #expect(abs(nextProbeAt.timeIntervalSince(expectedRetryAt)) < 0.001)

        // Before 3s elapses, no retry is triggered
        clock.advance(by: 2.5)
        try await Task.sleep(for: .milliseconds(70))
        #expect(await probe.queryCount() == queriesAfterConnect + 1)

        // Recover once to verify steady-state resets cleanly
        await probe.setSucceeding()
        clock.advance(by: 0.5)
        let expectedSteadyNextAt = clock.now.addingTimeInterval(10.0)
        let recovered = await waitUntil {
            guard await probe.queryCount() == queriesAfterConnect + 2 else {
                return false
            }
            let nextProbeAt = await session.nextProbeDateForTesting
            return abs(nextProbeAt.timeIntervalSince(expectedSteadyNextAt)) < 0.001
        }
        #expect(recovered)
        #expect(await session.currentStatus().phase == .ready)

        // Route change (.wake) + 2 probe failures -> exactly 1 recovery_restart
        await probe.setFailing()
        await session.notifyNetworkChange(reason: .wake)
        // notifyNetworkChange triggers immediate failure #1 -> degraded/dns_probe
        #expect(await session.currentStatus().phase == .degraded)
        #expect(await session.currentStatus().stage == .dnsProbe)
        #expect(startCount.withLock { $0 } == 1)

        // Failure #2 -> triggers 1 recovery_restart (startCount becomes 2; initial probe also fails)
        clock.advance(by: 3.0)
        let restartSettled = await waitUntil {
            let startedSecond = startCount.withLock { $0 } == 2
            let status = await session.currentStatus()
            let events = await session.diagnostics(appVersion: "1.0.0").events
            let expectedNext = clock.now.addingTimeInterval(10.0)
            let nextProbeAt = await session.nextProbeDateForTesting
            return startedSecond
                && status.phase == .degraded
                && status.stage == .dnsProbe
                && events.contains { $0.kind == "recovery_restart" }
                && abs(nextProbeAt.timeIntervalSince(expectedNext)) < 0.001
        }
        #expect(restartSettled)

        // Subsequent 2 failures must NOT trigger a second recovery_restart; stays degraded/dns_probe
        let countBeforeExtraFailures = await probe.queryCount()
        clock.advance(by: 10.0)
        let expectedExtra1At = clock.now.addingTimeInterval(10.0)
        let extraFailure1 = await waitUntil {
            guard await probe.queryCount() == countBeforeExtraFailures + 1 else {
                return false
            }
            let nextProbeAt = await session.nextProbeDateForTesting
            return abs(nextProbeAt.timeIntervalSince(expectedExtra1At)) < 0.001
        }
        #expect(extraFailure1)

        clock.advance(by: 10.0)
        let expectedExtra2At = clock.now.addingTimeInterval(10.0)
        let extraFailure2 = await waitUntil {
            guard await probe.queryCount() == countBeforeExtraFailures + 2 else {
                return false
            }
            let nextProbeAt = await session.nextProbeDateForTesting
            return abs(nextProbeAt.timeIntervalSince(expectedExtra2At)) < 0.001
        }
        #expect(extraFailure2)

        try await Task.sleep(for: .milliseconds(80))
        #expect(startCount.withLock { $0 } == 2)
        let degradedStatus = await session.currentStatus()
        #expect(degradedStatus.phase == .degraded)
        #expect(degradedStatus.stage == .dnsProbe)

        let events = await session.diagnostics(appVersion: "1.0.0").events
        #expect(events.filter { $0.kind == "recovery_restart" }.count == 1)

        // Also verify >= 15s tick gap records resume_or_stall
        clock.advance(by: 16.0)
        let stallRecorded = await waitUntil {
            await session.diagnostics(appVersion: "1.0.0").events.contains { $0.kind == "resume_or_stall" }
        }
        #expect(stallRecorded)

        await session.shutdown()
    }

    // MARK: - 4. pending_rules_do_not_drop_active_session

    @Test("pending_rules_do_not_drop_active_session")
    func pending_rules_do_not_drop_active_session() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        let probe = MockDnsProbeTransport()
        let logger = RollingLogger(logsDirectory: dirs.logsDir)
        let ruleSets = MockRuleSetManager()
        let startCount = OSAllocatedUnfairLock<Int>(initialState: 0)
        let capturedConfigs = OSAllocatedUnfairLock<[Data]>(initialState: [])
        let latestCoreLock = OSAllocatedUnfairLock<(any CoreProcessProtocol)?>(initialState: nil)
        await bindUtunLifetime(network: network, to: latestCoreLock)

        let coreFactory = makeShellCoreFactory(
            scripts: { _, _, _ in
                startCount.withLock { $0 += 1 }
                return """
                trap 'kill $child 2>/dev/null; exit 0' TERM
                printf '+0400 2026-12-11 00:33:24 INFO sing-box started (0.01s)\\n' >&2
                sleep 30 &
                child=$!
                wait $child
                """
            },
            recordedConfigs: capturedConfigs,
            latestCoreLock: latestCoreLock
        )

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(5),
            tunPollInterval: .milliseconds(15),
            tickInterval: .milliseconds(40)
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: probe,
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: ruleSets,
            coreFactory: coreFactory
        )

        let pushEventsLock = OSAllocatedUnfairLock<[HelperPushEvent]>(initialState: [])
        let stream = await session.subscribePushEvents()
        let listenerTask = Task {
            for await event in stream {
                pushEventsLock.withLock { $0.append(event) }
            }
        }
        defer { listenerTask.cancel() }

        let connectResult = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(connectResult.ok)
        #expect(connectResult.status.phase == .ready)
        #expect(startCount.withLock { $0 } == 1)

        // Refresh with missing required geosite:netflix while active
        let updatedRules = RoutingRules(
            routingMode: .rule,
            domains: ["example.org"],
            geoRules: ["russia_pack", "geosite:netflix"],
            processes: []
        )
        let refreshResult = await session.refresh(rules: updatedRules, dataDir: dirs.dataDir)
        #expect(refreshResult.ok)
        // Active session must remain ready and NOT restarted yet
        #expect(await session.currentStatus().phase == .ready)
        #expect(startCount.withLock { $0 } == 1)
        #expect(await session.hasPendingRulesForTesting)

        let gotWaitingMessage = await waitUntil {
            pushEventsLock.withLock { events in
                events.contains {
                    if case .sessionMessage(let msg) = $0 {
                        return msg.contains("Новые правила ожидают списки") && msg.contains("geosite-netflix")
                    }
                    return false
                }
            }
        }
        #expect(gotWaitingMessage)
        #expect(await ruleSets.downloadCount() == 1)

        // Complete background download -> session automatically restarts and applies new rules
        await ruleSets.completePendingDownloads(dataDir: dirs.dataDir, succeed: true)

        let applied = await waitUntil {
            let pending = await session.hasPendingRulesForTesting
            let status = await session.currentStatus()
            return startCount.withLock { $0 } == 2
                && !pending
                && status.phase == .ready
                && status.stage == .verifiedDNS
        }
        #expect(applied)
        #expect(await session.currentStatus().phase == .ready)
        #expect(await session.currentStatus().stage == .verifiedDNS)

        let lastConfig = try #require(capturedConfigs.withLock { $0.last })
        let configText = String(decoding: lastConfig, as: UTF8.self)
        #expect(configText.contains("geosite-netflix"))
        #expect(configText.contains("example.org"))

        await session.shutdown()
    }

    // MARK: - 5. auto_stop_seconds_triggers_clean_cleanup

    @Test("auto_stop_seconds_triggers_clean_cleanup")
    func auto_stop_seconds_triggers_clean_cleanup() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        let probe = MockDnsProbeTransport()
        let logger = RollingLogger(logsDirectory: dirs.logsDir)
        let latestCoreLock = OSAllocatedUnfairLock<(any CoreProcessProtocol)?>(initialState: nil)
        await bindUtunLifetime(network: network, to: latestCoreLock)

        let coreFactory = makeShellCoreFactory(
            scripts: { _, _, _ in
                """
                trap 'kill $child 2>/dev/null; exit 0' TERM
                printf '+0400 2026-12-11 00:33:24 INFO sing-box started (0.01s)\\n' >&2
                sleep 30 &
                child=$!
                wait $child
                """
            },
            latestCoreLock: latestCoreLock
        )

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(5),
            tunPollInterval: .milliseconds(15),
            tickInterval: .milliseconds(30),
            autoStopSeconds: 0.2
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: probe,
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: MockRuleSetManager(),
            coreFactory: coreFactory
        )

        let result = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(result.ok)
        #expect(result.status.phase == .ready)

        let disconnected = await waitUntil(timeout: .seconds(3)) {
            await session.currentStatus().phase == .disconnected
        }
        #expect(disconnected)
        let finalStatus = await session.currentStatus()
        #expect(finalStatus.phase == .disconnected)
        #expect(finalStatus.stage == .idle)
        #expect(await network.restoreCalls >= 2) // 1 pre-launch journal check + 1 cleanup rollback
        #expect(try jsonFiles(in: dirs.configDir).isEmpty)

        await session.shutdown()
    }

    // MARK: - 6. Additional SessionActor Invariants

    @Test("missing required rule-set on initial connect blocks core spawn and starts background download")
    func missingRequiredRuleSetBlocksInitialConnect() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        let probe = MockDnsProbeTransport()
        let logger = RollingLogger(logsDirectory: dirs.logsDir)
        let ruleSets = MockRuleSetManager()
        await ruleSets.markAvailable([]) // nothing cached yet, including optional ads
        let startCount = OSAllocatedUnfairLock<Int>(initialState: 0)

        let coreFactory = makeShellCoreFactory(
            scripts: { _, _, _ in
                startCount.withLock { $0 += 1 }
                return "exit 0"
            }
        )

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(2),
            tunPollInterval: .milliseconds(15)
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: probe,
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: ruleSets,
            coreFactory: coreFactory
        )

        let rules = RoutingRules(routingMode: .rule, domains: [], geoRules: ["geosite:netflix"], processes: [])
        let result = await session.connect(url: singBoxURL, rules: rules, dataDir: dirs.dataDir, replace: false)
        #expect(!result.ok)
        #expect(result.status.phase == .failed)
        #expect(result.status.stage == .configuration)
        #expect(result.status.detail.contains("geosite-netflix"))
        #expect(startCount.withLock { $0 } == 0)
        #expect(await network.applyTunDNSCalls.isEmpty)

        let downloaded = await waitUntil { await ruleSets.downloadCount() == 1 }
        #expect(downloaded)
        await ruleSets.completePendingDownloads(dataDir: dirs.dataDir, succeed: true)

        await session.shutdown()
    }

    @Test("missing utun after core ready signal never mutates DNS, cleans up config, and fails")
    func missingUtunNeverMutatesDNS() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        await network.setUtunExists(false)
        let probe = MockDnsProbeTransport()
        let logger = RollingLogger(logsDirectory: dirs.logsDir)

        let coreFactory = makeShellCoreFactory(
            scripts: { _, _, _ in
                """
                trap 'kill $child 2>/dev/null; exit 0' TERM
                printf '+0400 2026-12-11 00:33:24 INFO sing-box started (0.01s)\\n' >&2
                sleep 30 &
                child=$!
                wait $child
                """
            }
        )

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(2),
            tunPollInterval: .milliseconds(15)
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: probe,
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: MockRuleSetManager(),
            coreFactory: coreFactory
        )

        let result = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(!result.ok)
        #expect(result.status.phase == .failed)
        #expect(await network.utunExistsCalls == ["utun99"])
        #expect(await network.applyTunDNSCalls.isEmpty)
        #expect(try jsonFiles(in: dirs.configDir).isEmpty)

        await session.shutdown()
    }

    @Test("unexpected runtime core exit publishes failed/core_exit, restores DNS, and surfaces flush failure on resetNetwork")
    func coreExitAndResetNetworkErrorPropagation() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        let probe = MockDnsProbeTransport()
        let logger = RollingLogger(logsDirectory: dirs.logsDir)
        let latestCoreLock = OSAllocatedUnfairLock<(any CoreProcessProtocol)?>(initialState: nil)
        await bindUtunLifetime(network: network, to: latestCoreLock)

        let coreFactory = makeShellCoreFactory(
            scripts: { _, _, _ in
                """
                printf '[Warning] core: Xray 26.11.9 started\\n'
                sleep 0.25
                printf 'FATAL runtime crash\\n' >&2
                exit 2
                """
            },
            latestCoreLock: latestCoreLock
        )

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(2),
            tunPollInterval: .milliseconds(15),
            tickInterval: .milliseconds(30)
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: probe,
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: MockRuleSetManager(),
            coreFactory: coreFactory
        )

        let connectResult = await session.connect(url: xrayURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(connectResult.ok)
        #expect(connectResult.status.phase == .ready)

        let failed = await waitUntil(timeout: .seconds(3)) {
            await session.currentStatus().phase == .failed
        }
        #expect(failed)
        let status = await session.currentStatus()
        #expect(status.phase == .failed)
        #expect(status.stage == .coreExit)
        #expect(await network.restoreCalls >= 2)
        #expect(try jsonFiles(in: dirs.configDir).isEmpty)

        // Diagnostics must remain anonymized (no profile URL, UUID, server IP)
        let exportData = try JSONEncoder().encode(await session.diagnostics(appVersion: "1.2.9"))
        let exportJSON = String(decoding: exportData, as: UTF8.self)
        #expect(!exportJSON.contains("198.51.100.10"))
        #expect(!exportJSON.contains("11111111-2222-3333-4444-555555555555"))
        #expect(!exportJSON.contains("vless://"))

        // resetNetwork must surface flushDNSCache failure instead of returning false success
        await network.setFlushError(MacNetworkError.dnsCacheFlushFailed(stage: "mDNSResponder", detail: "killed"))
        let resetFail = await session.resetNetwork()
        #expect(!resetFail.ok)
        #expect(resetFail.status.phase == .failed)
        #expect(resetFail.message?.contains("mDNSResponder") == true)

        await network.setFlushError(nil)
        let resetOk = await session.resetNetwork()
        #expect(resetOk.ok)
        #expect(resetOk.status.phase == .disconnected)
        #expect(resetOk.status.stage == .idle)

        await session.shutdown()
    }

    // MARK: - 7. ClashAPIClient Mock Tests

    @Test("ClashAPIClient clears proxy dictionary, sends Bearer auth, and parses connections JSON")
    func clashAPIClientConfigAndParsing() async throws {
        let defaultConfig = ClashAPIClient.makeSessionConfiguration(timeoutSeconds: 2.0)
        #expect(defaultConfig.connectionProxyDictionary != nil)
        #expect(defaultConfig.connectionProxyDictionary?.isEmpty == true)
        #expect(defaultConfig.urlCache == nil)
        #expect(defaultConfig.timeoutIntervalForRequest == 2.0)
        #expect(defaultConfig.timeoutIntervalForResource == 2.0)

        let capturedRequest = OSAllocatedUnfairLock<URLRequest?>(initialState: nil)
        let responseMode = OSAllocatedUnfairLock<Int>(initialState: 0)

        StubURLProtocol.requestHandler = { request in
            capturedRequest.withLock { $0 = request }
            let mode = responseMode.withLock { $0 }
            let url = request.url!

            if mode == 1 {
                let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (response, Data(#"{"connections":null}"#.utf8))
            }
            if mode == 2 {
                let response = HTTPURLResponse(url: url, statusCode: 401, httpVersion: nil, headerFields: nil)!
                return (response, Data(#"{"message":"unauthorized"}"#.utf8))
            }

            let json = #"""
            {
              "downloadTotal": 4096,
              "uploadTotal": 1024,
              "connections": [
                {
                  "id": "conn-1",
                  "metadata": {
                    "network": "tcp",
                    "type": "TUN",
                    "sourceIP": "172.28.240.1",
                    "destinationIP": "93.184.216.34",
                    "sourcePort": "52001",
                    "destinationPort": "443",
                    "host": "example.com",
                    "dnsMode": "normal",
                    "processPath": "/usr/bin/curl"
                  },
                  "upload": 128,
                  "download": 512,
                  "start": "2026-12-11T10:00:00.123456789Z",
                  "chains": ["proxy"],
                  "rule": "DomainSuffix",
                  "rulePayload": "example.com"
                }
              ]
            }
            """#
            let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (response, Data(json.utf8))
        }
        defer { StubURLProtocol.requestHandler = nil }

        let client = ClashAPIClient(timeoutSeconds: 2.0) {
            let cfg = ClashAPIClient.makeSessionConfiguration(timeoutSeconds: 2.0)
            cfg.protocolClasses = [StubURLProtocol.self]
            return cfg
        }

        let snapshots = try await client.fetchConnections(port: 9090, secret: "deadbeef")
        #expect(snapshots.count == 1)
        let first = try #require(snapshots.first)
        #expect(first.id == "conn-1")
        #expect(first.upload == 128)
        #expect(first.download == 512)
        #expect(first.chains == ["proxy"])
        #expect(first.rule == "DomainSuffix")
        #expect(first.metadata.network == "tcp")
        #expect(first.metadata.host == "example.com")
        #expect(first.metadata.destinationIP == "93.184.216.34")
        #expect(first.metadata.destinationPort == 443)
        #expect(first.metadata.processPath == "/usr/bin/curl")
        #expect(first.startDate != nil)

        let req = try #require(capturedRequest.withLock { $0 })
        #expect(req.httpMethod == "GET")
        #expect(req.url?.absoluteString == "http://127.0.0.1:9090/connections")
        #expect(req.value(forHTTPHeaderField: "Authorization") == "Bearer deadbeef")

        // Null connections list in Go JSON decodes cleanly to []
        responseMode.withLock { $0 = 1 }
        let emptySnapshots = try await client.fetchConnections(port: 9090, secret: "deadbeef")
        #expect(emptySnapshots.isEmpty)

        // HTTP 401 surfaces explicit error
        responseMode.withLock { $0 = 2 }
        await #expect(throws: ClashAPIError.httpStatus(401)) {
            try await client.fetchConnections(port: 9090, secret: "wrong")
        }

        // Port 0 validation
        await #expect(throws: ClashAPIError.invalidPort(0)) {
            try await client.fetchConnections(port: 0, secret: "deadbeef")
        }
    }

    // MARK: - 8. DnsProbeClient & EphemeralPortAllocator Tests

    @Test("DnsProbeClient validates inputs, handles timeout/refused, and exchanges loopback UDP packets")
    func dnsProbeClientAndPortAllocator() async throws {
        let client = DnsProbeClient()
        let query = try DnsProbePacket.buildAQuery(domain: "example.com", id: 0x4242)

        await #expect(throws: DnsProbeError.invalidPort(0)) {
            try await client.sendQuery(query, port: 0, timeoutSeconds: 1.0)
        }
        await #expect(throws: DnsProbeError.emptyPacket) {
            try await client.sendQuery(Data(), port: 5353, timeoutSeconds: 1.0)
        }

        // Ephemeral UDP + TCP allocation returns valid non-zero ports
        let allocator = EphemeralPortAllocator()
        let tcpPort = try allocator.allocateTCPPort()
        let udpPort = try allocator.allocateUDPPort()
        #expect(tcpPort > 0)
        #expect(udpPort > 0)

        // Bind a real loopback UDP socket to test live round-trip and timeout
        let serverFD = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        #expect(serverFD >= 0)
        defer { if serverFD >= 0 { _ = Darwin.close(serverFD) } }

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")

        let bindResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(serverFD, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        #expect(bindResult == 0)

        var boundAddr = sockaddr_in()
        var addrLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let getsockResult = withUnsafeMutablePointer(to: &boundAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.getsockname(serverFD, sockPtr, &addrLen)
            }
        }
        #expect(getsockResult == 0)
        let serverPort = UInt16(bigEndian: boundAddr.sin_port)
        #expect(serverPort > 0)

        // 1. Timeout when server receives query but does not reply
        await #expect(throws: DnsProbeError.timedOut) {
            try await client.sendQuery(query, port: serverPort, timeoutSeconds: 0.15)
        }

        // Drain the timed-out query from serverFD
        var drainBuf = [UInt8](repeating: 0, count: 512)
        _ = Darwin.recv(serverFD, &drainBuf, drainBuf.count, 0)

        // 2. Round-trip when server responds with valid DNS answer
        let serverTask = Task.detached {
            var reqBuf = [UInt8](repeating: 0, count: 512)
            var peer = sockaddr_in()
            var peerLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = withUnsafeMutablePointer(to: &peer) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.recvfrom(serverFD, &reqBuf, reqBuf.count, 0, sockPtr, &peerLen)
                }
            }
            guard n > 0 else { return }
            let receivedQuery = Data(reqBuf[0..<n])
            let reply = MockDnsProbeTransport.makeValidResponse(matching: receivedQuery)
            _ = reply.withUnsafeBytes { raw in
                withUnsafePointer(to: &peer) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                        Darwin.sendto(serverFD, raw.baseAddress, reply.count, 0, sockPtr, peerLen)
                    }
                }
            }
        }

        let response = try await client.sendQuery(query, port: serverPort, timeoutSeconds: 2.0)
        await serverTask.value
        #expect(DnsProbePacket.isValidResponse(response, expectedID: 0x4242, requestLength: query.count))

        // 3. Cancellation wakes poll() immediately instead of waiting 5 seconds
        let cancelClock = ContinuousClock()
        let cancelStart = cancelClock.now
        let cancelTask = Task {
            try await client.sendQuery(query, port: serverPort, timeoutSeconds: 5.0)
        }
        try await Task.sleep(for: .milliseconds(30))
        cancelTask.cancel()
        do {
            _ = try await cancelTask.value
            Issue.record("Expected CancellationError")
        } catch is CancellationError {
            // Expected
        }
        #expect((cancelClock.now - cancelStart) < .seconds(1))

        // Drain cancelled query and verify closed loopback port triggers ECONNREFUSED socket error
        _ = Darwin.recv(serverFD, &drainBuf, drainBuf.count, 0)
        _ = Darwin.close(serverFD)
        do {
            _ = try await client.sendQuery(query, port: serverPort, timeoutSeconds: 2.0)
            Issue.record("Expected socket error on closed UDP port")
        } catch let error as DnsProbeError {
            guard case .socketFailed = error else {
                Issue.record("Expected DnsProbeError.socketFailed, got \(error)")
                return
            }
        }
    }

    @Test("optional rule-sets emit status without blocking, replace switches cores, and connections routes to ClashAPI vs Xray")
    func optionalRuleSetsReplaceAndConnections() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        let probe = MockDnsProbeTransport()
        let clashAPI = MockClashAPIClient()
        let logger = RollingLogger(logsDirectory: dirs.logsDir)
        let ruleSets = MockRuleSetManager(initialTags: []) // missing optional ads + telegram
        let latestCoreLock = OSAllocatedUnfairLock<(any CoreProcessProtocol)?>(initialState: nil)
        await bindUtunLifetime(network: network, to: latestCoreLock)

        let coreFactory = makeShellCoreFactory(
            scripts: { _, core, _ in
                if core == .singBox {
                    return """
                    trap 'kill $child 2>/dev/null; exit 0' TERM
                    printf '+0400 2026-12-11 00:33:24 INFO sing-box started (0.01s)\\n' >&2
                    sleep 30 &
                    child=$!
                    wait $child
                    """
                }
                return """
                trap 'kill $child 2>/dev/null; exit 0' TERM
                printf '2026/12/11 10:00:00.100000 from 172.28.240.1:50000 accepted tcp:example.org:443 [tun-in -> proxy]\\n'
                printf '[Warning] core: Xray 26.11.9 started\\n'
                sleep 30 &
                child=$!
                wait $child
                """
            },
            latestCoreLock: latestCoreLock
        )

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(5),
            tunPollInterval: .milliseconds(15),
            tickInterval: .milliseconds(50)
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: probe,
            clashAPI: clashAPI,
            portAllocator: MockPortAllocator(),
            ruleSetManager: ruleSets,
            coreFactory: coreFactory
        )

        let pushEventsLock = OSAllocatedUnfairLock<[HelperPushEvent]>(initialState: [])
        let stream = await session.subscribePushEvents()
        let listenerTask = Task {
            for await event in stream {
                pushEventsLock.withLock { $0.append(event) }
            }
        }
        defer { listenerTask.cancel() }

        let optionalRules = RoutingRules(
            routingMode: .rule,
            domains: [],
            geoRules: ["russia_pack", "telegram_combo"],
            processes: []
        )
        let sbResult = await session.connect(url: singBoxURL, rules: optionalRules, dataDir: dirs.dataDir, replace: false)
        #expect(sbResult.ok)
        #expect(sbResult.status.phase == .ready)

        let sawOptionalStage = pushEventsLock.withLock { events in
            events.contains {
                if case .sessionStatus(let status) = $0 {
                    return status.phase == .starting
                        && status.stage == .optionalRuleSets
                        && status.detail.contains("geosite-category-ads-all")
                        && status.detail.contains("geosite-telegram")
                }
                return false
            }
        }
        #expect(sawOptionalStage)
        await ruleSets.completePendingDownloads(dataDir: dirs.dataDir, succeed: true)

        // connections() uses ClashAPI for sing-box with non-empty 64-hex secret
        let expectedClash = ConnectionSnapshot(
            id: "sb-1",
            start: "2026-12-11T10:00:00Z",
            upload: 10,
            download: 20,
            chains: ["proxy"],
            rule: "rule",
            metadata: ConnectionMetadata(network: "tcp", host: "example.com", destinationPort: 443)
        )
        await clashAPI.setSnapshots([expectedClash])
        let sbConnections = await session.connections()
        #expect(sbConnections == [expectedClash])
        let clashCall = try #require(await clashAPI.calls.first)
        #expect(clashCall.port > 0)
        #expect(clashCall.secret.count == 64)

        // Non-replace connect while operational is rejected without interrupting active session
        let rejected = await session.connect(url: xrayURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(!rejected.ok)
        #expect(await session.currentStatus().phase == .ready)

        // Replace connect switches cleanly to xray and connections() reads XrayAccessLogParser
        let xrayResult = await session.connect(url: xrayURL, rules: .default, dataDir: dirs.dataDir, replace: true)
        #expect(xrayResult.ok)
        #expect(xrayResult.status.phase == .ready)
        let xrayConns = await session.connections()
        #expect(xrayConns.count == 1)
        #expect(xrayConns.first?.metadata.host == "example.org")

        await session.shutdown()
    }

    @Test("pre-launch dns_restore error fails immediately and failed pending download keeps active session running")
    func preLaunchDnsRestoreErrorAndFailedPendingDownload() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        await network.setRestoreError(MacNetworkError.dnsRestoreFailed(services: ["Wi-Fi"], detail: "locked"))
        let probe = MockDnsProbeTransport()
        let logger = RollingLogger(logsDirectory: dirs.logsDir)
        let ruleSets = MockRuleSetManager()
        let latestCoreLock = OSAllocatedUnfairLock<(any CoreProcessProtocol)?>(initialState: nil)
        let startCount = OSAllocatedUnfairLock<Int>(initialState: 0)

        let coreFactory = makeShellCoreFactory(
            scripts: { _, _, _ in
                startCount.withLock { $0 += 1 }
                return """
                trap 'kill $child 2>/dev/null; exit 0' TERM
                printf '+0400 2026-12-11 00:33:24 INFO sing-box started (0.01s)\\n' >&2
                sleep 30 &
                child=$!
                wait $child
                """
            },
            latestCoreLock: latestCoreLock
        )

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(5),
            tunPollInterval: .milliseconds(15),
            tickInterval: .milliseconds(30)
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: probe,
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: ruleSets,
            coreFactory: coreFactory
        )

        let failRestore = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(!failRestore.ok)
        #expect(failRestore.status.phase == .failed)
        #expect(failRestore.status.stage == .dnsRestore)
        #expect(startCount.withLock { $0 } == 0)

        // Clear restore error, connect, then trigger a failing pending_rules download
        await network.setRestoreError(nil)
        await bindUtunLifetime(network: network, to: latestCoreLock)

        let okConnect = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(okConnect.ok)
        #expect(startCount.withLock { $0 } == 1)

        let pushEventsLock = OSAllocatedUnfairLock<[HelperPushEvent]>(initialState: [])
        let stream = await session.subscribePushEvents()
        let listenerTask = Task {
            for await event in stream {
                pushEventsLock.withLock { $0.append(event) }
            }
        }
        defer { listenerTask.cancel() }

        let missingRules = RoutingRules(routingMode: .rule, domains: [], geoRules: ["geosite:hulu"], processes: [])
        _ = await session.refresh(rules: missingRules, dataDir: dirs.dataDir)
        let downloadStarted = await waitUntil { await ruleSets.downloadCount() == 1 }
        #expect(downloadStarted)

        await ruleSets.completePendingDownloads(dataDir: dirs.dataDir, succeed: false)
        let sawFailureMessage = await waitUntil {
            pushEventsLock.withLock { events in
                events.contains {
                    if case .sessionMessage(let msg) = $0 {
                        return msg.contains("Не удалось загрузить списки rule-set") && msg.contains("geosite-hulu")
                    }
                    return false
                }
            }
        }
        #expect(sawFailureMessage)
        #expect(await session.currentStatus().phase == .ready)
        #expect(startCount.withLock { $0 } == 1)
        #expect(!(await session.hasPendingRulesForTesting))

        await session.shutdown()
    }

    @Test("same-profile replace keeps tick loop alive and core route_lost pauses DNS probes until route returns")
    func sameProfileReplaceAndCoreRouteLost() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let clock = TestClock()
        let network = MockNetworkController()
        let probe = MockDnsProbeTransport()
        let logger = RollingLogger(logsDirectory: dirs.logsDir)
        let latestCoreLock = OSAllocatedUnfairLock<(any CoreProcessProtocol)?>(initialState: nil)
        await bindUtunLifetime(network: network, to: latestCoreLock)

        let coreFactory = makeShellCoreFactory(
            scripts: { _, _, _ in
                """
                trap 'kill $child 2>/dev/null; exit 0' TERM
                printf '+0400 2026-12-11 00:33:24 INFO sing-box started (0.01s)\\n' >&2
                sleep 0.2
                printf '+0400 2026-12-11 00:33:24 WARN missing default interface\\n' >&2
                sleep 0.25
                printf '+0400 2026-12-11 00:33:25 INFO updated default interface en0\\n' >&2
                sleep 30 &
                child=$!
                wait $child
                """
            },
            latestCoreLock: latestCoreLock
        )

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(5),
            tunPollInterval: .milliseconds(15),
            tickInterval: .milliseconds(25),
            healthProbeInterval: 10.0,
            now: { clock.now }
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: probe,
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: MockRuleSetManager(),
            coreFactory: coreFactory
        )

        let initialResult = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(initialResult.ok)
        #expect(initialResult.status.phase == .ready)

        // Wait for core to emit "missing default interface" -> degraded / route_lost
        let sawRouteLost = await waitUntil(timeout: .seconds(3)) {
            let status = await session.currentStatus()
            return status.phase == .degraded && status.stage == .routeLost
        }
        #expect(sawRouteLost)

        // Advance clock while route is lost: DNS probe must NOT be sent
        let countDuringRouteLost = await probe.queryCount()
        clock.advance(by: 12.0)
        try await Task.sleep(for: .milliseconds(70))
        #expect(await probe.queryCount() == countDuringRouteLost)

        // Wait for core to emit "updated default interface" -> immediate probe -> ready / verified_dns
        let recovered = await waitUntil(timeout: .seconds(3)) {
            let status = await session.currentStatus()
            return status.phase == .ready && status.stage == .verifiedDNS
        }
        #expect(recovered)
        #expect(await probe.queryCount() > countDuringRouteLost)

        // Same-config replace: true returns ok without dropping and keeps tick loop probing
        let sameReplace = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: true)
        #expect(sameReplace.ok)
        let probesBeforeAdvance = await probe.queryCount()
        clock.advance(by: 11.0)
        let tickStillAlive = await waitUntil {
            await probe.queryCount() > probesBeforeAdvance
        }
        #expect(tickStillAlive)

        await session.shutdown()
    }

    // MARK: - 9. Round 1 Fix Regression Tests

    @Test("initial-probe cancellation surfaces teardown failure on both connect and disconnect without overwriting status")
    func initialProbeCancellationSurfacesTeardownFailure() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        // utun99 appears and stays active even after core stops, causing teardown failure while DNS restores cleanly.
        await network.setUtunExists(true)
        let probeStarted = OSAllocatedUnfairLock<Bool>(initialState: false)
        let probe = MockDnsProbeTransport { _, _, _ in
            probeStarted.withLock { $0 = true }
            try await Task.sleep(for: .seconds(10))
            return Data()
        }
        let logger = RollingLogger(logsDirectory: dirs.logsDir)

        let coreFactory = makeShellCoreFactory(
            scripts: { _, _, _ in
                """
                trap 'kill $child 2>/dev/null; exit 0' TERM
                printf '+0400 2026-12-11 00:33:24 INFO sing-box started (0.01s)\\n' >&2
                sleep 30 &
                child=$!
                wait $child
                """
            }
        )

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(5),
            tunPollInterval: .milliseconds(15),
            tickInterval: .milliseconds(40),
            utunTeardownPollAttempts: 2,
            utunTeardownPollInterval: .milliseconds(5)
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: probe,
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: MockRuleSetManager(),
            coreFactory: coreFactory
        )

        let connectTask = Task {
            await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        }

        let reachedInitialProbe = await waitUntil {
            probeStarted.withLock { $0 }
        }
        #expect(reachedInitialProbe)

        let disconnectResult = await session.disconnect()
        let connectResult = await connectTask.value

        #expect(!connectResult.ok)
        #expect(connectResult.status.phase == .failed)
        #expect(connectResult.status.stage == .cleanup)
        #expect(connectResult.message?.contains("utun99") == true)

        #expect(!disconnectResult.ok)
        #expect(disconnectResult.status.phase == .failed)
        #expect(disconnectResult.status.stage == .cleanup)
        #expect(disconnectResult.message?.contains("utun99") == true)

        let currentStatus = await session.currentStatus()
        #expect(currentStatus.phase == .failed)
        #expect(currentStatus.stage == .cleanup)

        await network.setUtunExists(false)
        await session.shutdown()
    }

    @Test("auto-stop timer from prior session does not cancel concurrent connect(replace: true)")
    func autoStopTimerDoesNotCancelConcurrentReplace() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        let probe = MockDnsProbeTransport()
        let logger = RollingLogger(logsDirectory: dirs.logsDir)
        let ruleSets = MockRuleSetManager()
        let latestCoreLock = OSAllocatedUnfairLock<(any CoreProcessProtocol)?>(initialState: nil)
        await bindUtunLifetime(network: network, to: latestCoreLock)

        let coreFactory = makeShellCoreFactory(
            scripts: { _, core, _ in
                if core == .singBox {
                    return """
                    trap 'kill $child 2>/dev/null; exit 0' TERM
                    printf '+0400 2026-12-11 00:33:24 INFO sing-box started (0.01s)\\n' >&2
                    sleep 30 &
                    child=$!
                    wait $child
                    """
                }
                return """
                trap 'kill $child 2>/dev/null; exit 0' TERM
                printf '[Warning] core: Xray 26.11.9 started\\n'
                sleep 30 &
                child=$!
                wait $child
                """
            },
            latestCoreLock: latestCoreLock
        )

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(5),
            tunPollInterval: .milliseconds(15),
            tickInterval: .milliseconds(30),
            autoStopSeconds: 0.12
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: probe,
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: ruleSets,
            coreFactory: coreFactory
        )

        // Start Session 1 (sing-box) with 120ms auto-stop timer
        let firstResult = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(firstResult.ok)
        #expect(firstResult.status.phase == .ready)

        // Block FIFO queue in refresh->resolveRuleSets, then enqueue replace: true before auto-stop fires
        await ruleSets.pauseNextResolveCall()
        let refreshTask = Task {
            await session.refresh(rules: .default, dataDir: dirs.dataDir)
        }
        let resolvePaused = await waitUntil { await ruleSets.resolveStartedCount == 1 }
        #expect(resolvePaused)

        let replaceTask = Task {
            await session.connect(url: xrayURL, rules: .default, dataDir: dirs.dataDir, replace: true)
        }

        // Wait past Session 1's 120ms auto-stop deadline while replace is queued behind refresh
        try await Task.sleep(for: .milliseconds(200))
        await ruleSets.resumePausedResolve()

        _ = await refreshTask.value
        let replaceResult = await replaceTask.value
        #expect(replaceResult.ok)
        #expect(replaceResult.message != "START_CANCELLED")
        #expect(replaceResult.status.phase == .ready)
        #expect(replaceResult.status.stage == .verifiedDNS)

        await session.shutdown()
    }

    @Test("same-profile replace cancels stale pendingRules and invalid replace preserves active session")
    func sameProfileReplaceCancelsPendingRulesAndInvalidReplacePreservesActiveSession() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let clock = TestClock()
        let network = MockNetworkController()
        let probe = MockDnsProbeTransport()
        let logger = RollingLogger(logsDirectory: dirs.logsDir)
        let ruleSets = MockRuleSetManager()
        let startCount = OSAllocatedUnfairLock<Int>(initialState: 0)
        let latestCoreLock = OSAllocatedUnfairLock<(any CoreProcessProtocol)?>(initialState: nil)
        await bindUtunLifetime(network: network, to: latestCoreLock)

        let coreFactory = makeShellCoreFactory(
            scripts: { _, _, _ in
                startCount.withLock { $0 += 1 }
                return """
                trap 'kill $child 2>/dev/null; exit 0' TERM
                printf '+0400 2026-12-11 00:33:24 INFO sing-box started (0.01s)\\n' >&2
                sleep 30 &
                child=$!
                wait $child
                """
            },
            latestCoreLock: latestCoreLock
        )

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(5),
            tunPollInterval: .milliseconds(15),
            tickInterval: .milliseconds(30),
            healthProbeInterval: 10.0,
            now: { clock.now }
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: probe,
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: ruleSets,
            coreFactory: coreFactory
        )

        let initialConnect = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(initialConnect.ok)
        #expect(startCount.withLock { $0 } == 1)

        // Queue pendingRules via refresh with missing required geosite:netflix
        let pendingRules = RoutingRules(routingMode: .rule, domains: [], geoRules: ["russia_pack", "geosite:netflix"], processes: [])
        let refreshResult = await session.refresh(rules: pendingRules, dataDir: dirs.dataDir)
        #expect(refreshResult.ok)
        #expect(await session.hasPendingRulesForTesting)
        let downloadStarted = await waitUntil { await ruleSets.downloadCount() == 1 }
        #expect(downloadStarted)

        // Invalid rules or invalid URL with replace: true must NOT drop the active session
        let invalidRules = RoutingRules(routingMode: .rule, domains: ["localhost"], geoRules: [], processes: [])
        let invalidRulesReplace = await session.connect(url: xrayURL, rules: invalidRules, dataDir: dirs.dataDir, replace: true)
        #expect(!invalidRulesReplace.ok)
        #expect(await session.currentStatus().phase == .ready)
        #expect(startCount.withLock { $0 } == 1)

        let invalidURLReplace = await session.connect(url: "not-a-valid-url", rules: .default, dataDir: dirs.dataDir, replace: true)
        #expect(!invalidURLReplace.ok)
        #expect(await session.currentStatus().phase == .ready)
        #expect(startCount.withLock { $0 } == 1)

        // Same-profile replace: true must cancel stale pendingRules while keeping active session & tick loop alive
        let sameReplace = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: true)
        #expect(sameReplace.ok)
        #expect(!(await session.hasPendingRulesForTesting))

        // Completing the cancelled pending download must NOT restart the session
        await ruleSets.completePendingDownloads(dataDir: dirs.dataDir, succeed: true)
        try await Task.sleep(for: .milliseconds(80))
        #expect(startCount.withLock { $0 } == 1)
        #expect(await session.currentStatus().phase == .ready)

        // Confirm tick loop is still running after same-profile replace
        let probeCountBefore = await probe.queryCount()
        clock.advance(by: 11.0)
        let probeFired = await waitUntil { await probe.queryCount() > probeCountBefore }
        #expect(probeFired)

        await session.shutdown()
    }

    // MARK: - 10. Round 2 Fix Regression Tests

    @Test("auto-stop timer queued while handleUnexpectedCoreExit is stopping core does not overwrite failed/core_exit")
    func autoStopTimerQueuedDuringCoreExitPreservesFailedStatus() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        let probe = MockDnsProbeTransport()
        let logger = RollingLogger(logsDirectory: dirs.logsDir)
        let stubCore = StubCoreProcess()
        await network.setUtunExistsHandler { _ in stubCore.isRunning() }

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(5),
            tunPollInterval: .milliseconds(10),
            tickInterval: .milliseconds(20),
            autoStopSeconds: 0.12
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: probe,
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: MockRuleSetManager(),
            coreFactory: { _, _, _, _, _ in stubCore }
        )

        let pushEventsLock = OSAllocatedUnfairLock<[HelperPushEvent]>(initialState: [])
        let stream = await session.subscribePushEvents()
        let listenerTask = Task {
            for await event in stream {
                pushEventsLock.withLock { $0.append(event) }
            }
        }
        defer { listenerTask.cancel() }

        let connectResult = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(connectResult.ok)
        #expect(connectResult.status.phase == .ready)
        let epochAfterConnect = await session.currentEpochForTesting

        // Pause inside core.stop() during handleUnexpectedCoreExit so auto-stop timer queues behind it.
        stubCore.setPauseNextStop(true)
        stubCore.crash(fatal: "FATAL crash before auto-stop", exitCode: 2)

        let enteredCoreStop = await waitUntil { stubCore.hasEnteredStop }
        #expect(enteredCoreStop)

        // Epoch increments when handleAutoStopTimer passes its pre-enqueue guard and queues performDisconnect.
        let autoStopEnqueued = await waitUntil(timeout: .seconds(3)) {
            await session.currentEpochForTesting > epochAfterConnect
        }
        #expect(autoStopEnqueued)

        // Release handleUnexpectedCoreExit and flush queueTail so the queued auto-stop closure runs.
        stubCore.resumeStop()
        _ = await session.refresh(rules: .default, dataDir: dirs.dataDir)

        let finalStatus = await session.currentStatus()
        #expect(finalStatus.phase == .failed)
        #expect(finalStatus.stage == .coreExit)
        #expect(finalStatus.detail.contains("FATAL crash before auto-stop"))

        let disconnectedAfterFailure = pushEventsLock.withLock { events in
            let statuses = events.compactMap { event -> SessionStatus? in
                guard case .sessionStatus(let s) = event else { return nil }
                return s
            }
            guard let failedIndex = statuses.firstIndex(where: { $0.phase == .failed && $0.stage == .coreExit }) else {
                return true
            }
            return statuses[failedIndex...].contains { $0.phase == .disconnected }
        }
        #expect(!disconnectedAfterFailure)

        await session.shutdown()
    }

    @Test("auto-stop timer queued before connect(replace: true) does not bypass cleanup failure abort")
    func autoStopTimerQueuedBeforeReplacePreservesCleanupFailure() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        let probe = MockDnsProbeTransport()
        let logger = RollingLogger(logsDirectory: dirs.logsDir)
        let ruleSets = MockRuleSetManager()
        let startCount = OSAllocatedUnfairLock<Int>(initialState: 0)
        let latestCoreLock = OSAllocatedUnfairLock<(any CoreProcessProtocol)?>(initialState: nil)
        await bindUtunLifetime(network: network, to: latestCoreLock)

        let coreFactory = makeShellCoreFactory(
            scripts: { _, core, _ in
                startCount.withLock { $0 += 1 }
                if core == .singBox {
                    return """
                    trap 'kill $child 2>/dev/null; exit 0' TERM
                    printf '+0400 2026-12-11 00:33:24 INFO sing-box started (0.01s)\\n' >&2
                    sleep 30 &
                    child=$!
                    wait $child
                    """
                }
                return """
                trap 'kill $child 2>/dev/null; exit 0' TERM
                printf '[Warning] core: Xray 26.11.9 started\\n'
                sleep 30 &
                child=$!
                wait $child
                """
            },
            latestCoreLock: latestCoreLock
        )

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(5),
            tunPollInterval: .milliseconds(15),
            tickInterval: .milliseconds(30),
            autoStopSeconds: 0.12,
            utunTeardownPollAttempts: 2,
            utunTeardownPollInterval: .milliseconds(5)
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: probe,
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: ruleSets,
            coreFactory: coreFactory
        )

        let initialConnect = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(initialConnect.ok)
        let epochAfterConnect = await session.currentEpochForTesting

        // Pause FIFO queue in refresh->resolveRuleSets until auto-stop timer queues behind it.
        await ruleSets.pauseNextResolveCall()
        let refreshTask = Task {
            await session.refresh(rules: .default, dataDir: dirs.dataDir)
        }
        let resolvePaused = await waitUntil { await ruleSets.resolveStartedCount == 1 }
        #expect(resolvePaused)

        let autoStopEnqueued = await waitUntil(timeout: .seconds(3)) {
            await session.currentEpochForTesting > epochAfterConnect
        }
        #expect(autoStopEnqueued)

        // Make utun teardown fail, then enqueue replace: true behind the already-queued auto-stop closure.
        await network.setUtunExists(true)
        let replaceTask = Task {
            await session.connect(url: xrayURL, rules: .default, dataDir: dirs.dataDir, replace: true)
        }
        let replaceEpochBumped = await waitUntil {
            await session.currentEpochForTesting > epochAfterConnect + 1
        }
        #expect(replaceEpochBumped)

        await ruleSets.resumePausedResolve()
        _ = await refreshTask.value
        let replaceResult = await replaceTask.value

        #expect(!replaceResult.ok)
        #expect(replaceResult.status.phase == .failed)
        #expect(replaceResult.status.stage == .cleanup)
        #expect(replaceResult.message?.contains("utun99") == true)
        #expect(startCount.withLock { $0 } == 1)
        #expect(await session.currentStatus().phase == .failed)

        await network.setUtunExists(false)
        await session.shutdown()
    }

    @Test("concurrent second disconnect during rollbackFailedAttempt preserves failed/cleanup and blocks replace")
    func concurrentDisconnectDuringRollbackFailedAttemptPreservesFailedCleanup() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        await network.setUtunExists(true)
        let probe = MockDnsProbeTransport()
        let logger = RollingLogger(logsDirectory: dirs.logsDir)
        let stubCore = StubCoreProcess()
        let spawnCount = OSAllocatedUnfairLock<Int>(initialState: 0)

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(5),
            tunPollInterval: .milliseconds(10),
            tickInterval: .milliseconds(30),
            utunTeardownPollAttempts: 2,
            utunTeardownPollInterval: .milliseconds(5)
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: probe,
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: MockRuleSetManager(),
            coreFactory: { _, _, _, _, _ in
                spawnCount.withLock { $0 += 1 }
                return stubCore
            }
        )

        // Pause inside applyTunDNS so attemptOutcome.appliedDNS is true before operational becomes true.
        await network.pauseNextApplyTunDNS()
        let connectTask = Task {
            await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        }
        let reachedApplyDNS = await waitUntil { await network.applyTunDNSStartedCount == 1 }
        #expect(reachedApplyDNS)

        // Cancel launch with first disconnect, then pause inside rollbackFailedAttempt->core.stop().
        stubCore.setPauseNextStop(true)
        let disconnect1Task = Task { await session.disconnect() }
        let epoch1Reached = await waitUntil { await session.currentEpochForTesting == 1 }
        #expect(epoch1Reached)

        await network.resumePausedApplyTunDNS()
        let enteredRollbackStop = await waitUntil { stubCore.hasEnteredStop }
        #expect(enteredRollbackStop)

        // Second concurrent disconnect arrives while rollbackFailedAttempt is suspended, bumping epoch to 2.
        let disconnect2Task = Task { await session.disconnect() }
        let epoch2Reached = await waitUntil { await session.currentEpochForTesting == 2 }
        #expect(epoch2Reached)

        stubCore.resumeStop()

        let connectResult = await connectTask.value
        let disconnect1Result = await disconnect1Task.value
        let disconnect2Result = await disconnect2Task.value

        #expect(!connectResult.ok)
        #expect(connectResult.status.phase == .failed)
        #expect(connectResult.status.stage == .cleanup)
        #expect(connectResult.message?.contains("utun99") == true)

        #expect(!disconnect1Result.ok)
        #expect(disconnect1Result.status.phase == .failed)
        #expect(disconnect1Result.status.stage == .cleanup)
        #expect(disconnect1Result.message?.contains("utun99") == true)

        #expect(!disconnect2Result.ok)
        #expect(disconnect2Result.status.phase == .failed)
        #expect(disconnect2Result.status.stage == .cleanup)
        #expect(disconnect2Result.message?.contains("utun99") == true)

        let currentStatus = await session.currentStatus()
        #expect(currentStatus.phase == .failed)
        #expect(currentStatus.stage == .cleanup)

        // replace: true must not blindly launch over an unresolved teardown failure.
        let blockedReplace = await session.connect(url: xrayURL, rules: .default, dataDir: dirs.dataDir, replace: true)
        #expect(!blockedReplace.ok)
        #expect(blockedReplace.status.phase == .failed)
        #expect(blockedReplace.status.stage == .cleanup)
        #expect(spawnCount.withLock { $0 } == 1)

        // Explicit connect(replace: false) while utun99 is still active must also fail on the leftover utun check.
        let blockedRetry = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(!blockedRetry.ok)
        #expect(blockedRetry.status.phase == .failed)
        #expect(blockedRetry.status.stage == .cleanup)
        #expect(spawnCount.withLock { $0 } == 1)

        // Resetting network after utun clears recovers cleanly.
        await network.setUtunExists(false)
        let resetResult = await session.resetNetwork()
        #expect(resetResult.ok)
        #expect(resetResult.status.phase == .disconnected)
        #expect(resetResult.status.stage == .idle)

        await session.shutdown()
    }

    @Test("concurrent disconnect and replace during initial-probe cleanup failure preserve failed/cleanup")
    func concurrentDisconnectAndReplaceDuringInitialProbeCleanupFailure() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        await network.setUtunExists(true)
        let probeStarted = OSAllocatedUnfairLock<Bool>(initialState: false)
        let probe = MockDnsProbeTransport { _, _, _ in
            probeStarted.withLock { $0 = true }
            try await Task.sleep(for: .seconds(10))
            return Data()
        }
        let logger = RollingLogger(logsDirectory: dirs.logsDir)
        let stubCore = StubCoreProcess()
        let spawnCount = OSAllocatedUnfairLock<Int>(initialState: 0)

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(5),
            tunPollInterval: .milliseconds(10),
            tickInterval: .milliseconds(30),
            utunTeardownPollAttempts: 2,
            utunTeardownPollInterval: .milliseconds(5)
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: probe,
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: MockRuleSetManager(),
            coreFactory: { _, _, _, _, _ in
                spawnCount.withLock { $0 += 1 }
                return stubCore
            }
        )

        let connectTask = Task {
            await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        }
        let reachedInitialProbe = await waitUntil { probeStarted.withLock { $0 } }
        #expect(reachedInitialProbe)

        // Pause inside performCleanup(origin: .internalRestart) -> core.stop(), then cancel via replace: true.
        stubCore.setPauseNextStop(true)
        let replaceTask = Task {
            await session.connect(url: xrayURL, rules: .default, dataDir: dirs.dataDir, replace: true)
        }
        let enteredCleanupStop = await waitUntil { stubCore.hasEnteredStop }
        #expect(enteredCleanupStop)

        // Concurrent disconnect arrives while initial-probe cleanup is suspended, bumping epoch again.
        let disconnectTask = Task { await session.disconnect() }
        let epoch2Reached = await waitUntil { await session.currentEpochForTesting == 2 }
        #expect(epoch2Reached)

        stubCore.resumeStop()

        let connectResult = await connectTask.value
        let replaceResult = await replaceTask.value
        let disconnectResult = await disconnectTask.value

        #expect(!connectResult.ok)
        #expect(connectResult.status.phase == .failed)
        #expect(connectResult.status.stage == .cleanup)

        #expect(!replaceResult.ok)
        #expect(replaceResult.status.phase == .failed)
        #expect(replaceResult.status.stage == .cleanup)

        #expect(!disconnectResult.ok)
        #expect(disconnectResult.status.phase == .failed)
        #expect(disconnectResult.status.stage == .cleanup)
        #expect(spawnCount.withLock { $0 } == 1)

        await network.setUtunExists(false)
        await session.shutdown()
    }

    @Test("rollbackFailedAttempt keeps appliedDNS on DNS restore failure so disconnect retries restore and retry connect recovers")
    func rollbackFailedAttemptPreservesAppliedDNSOnRestoreFailure() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        let stubCores = OSAllocatedUnfairLock<[StubCoreProcess]>(initialState: [])
        await network.setUtunExistsHandler { _ in
            stubCores.withLock { $0.last?.isRunning() ?? false }
        }
        let probe = MockDnsProbeTransport()
        let logger = RollingLogger(logsDirectory: dirs.logsDir)

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(5),
            tunPollInterval: .milliseconds(10),
            tickInterval: .milliseconds(30),
            utunTeardownPollAttempts: 2,
            utunTeardownPollInterval: .milliseconds(5)
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: probe,
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: MockRuleSetManager(),
            coreFactory: { _, _, _, _, _ in
                let core = StubCoreProcess()
                stubCores.withLock { $0.append(core) }
                return core
            }
        )

        await network.pauseNextApplyTunDNS()
        let connectTask = Task {
            await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        }
        let reachedApplyDNS = await waitUntil { await network.applyTunDNSStartedCount == 1 }
        #expect(reachedApplyDNS)

        await network.setRestoreError(MacNetworkError.dnsRestoreFailed(services: ["Wi-Fi"], detail: "busy"))
        let disconnect1Task = Task { await session.disconnect() }
        let epoch1Reached = await waitUntil { await session.currentEpochForTesting == 1 }
        #expect(epoch1Reached)

        await network.resumePausedApplyTunDNS()
        let connectResult = await connectTask.value
        let disconnect1Result = await disconnect1Task.value

        #expect(!connectResult.ok)
        #expect(connectResult.status.phase == .failed)
        #expect(connectResult.status.stage == .cleanup)
        #expect(!disconnect1Result.ok)
        #expect(disconnect1Result.status.phase == .failed)
        let restoreCountAfterFirstDisconnect = await network.restoreCalls
        #expect(restoreCountAfterFirstDisconnect >= 3) // pre-launch + rollbackFailedAttempt + disconnect retry

        // Clear restoreError and retry explicit connect(replace: false) -> pre-launch restore passes and launches cleanly.
        await network.setRestoreError(nil)
        let retryConnect = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(retryConnect.ok)
        #expect(retryConnect.status.phase == .ready)
        #expect(retryConnect.status.stage == .verifiedDNS)

        await session.shutdown()
    }

    // MARK: - 11. Round 3 Fix Regression Tests

    @Test("disconnect after transient rollbackFailedAttempt DNS failure clears flag and allows subsequent connect(replace: true)")
    func disconnectAfterTransientRollbackDnsFailureClearsFlagAndAllowsReplace() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        let stubCores = OSAllocatedUnfairLock<[StubCoreProcess]>(initialState: [])
        await network.setUtunExistsHandler { _ in
            stubCores.withLock { $0.last?.isRunning() ?? false }
        }
        let probe = MockDnsProbeTransport()
        let logger = RollingLogger(logsDirectory: dirs.logsDir)

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(5),
            tunPollInterval: .milliseconds(10),
            tickInterval: .milliseconds(30),
            utunTeardownPollAttempts: 2,
            utunTeardownPollInterval: .milliseconds(5)
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: probe,
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: MockRuleSetManager(),
            coreFactory: { _, _, _, _, _ in
                let core = StubCoreProcess()
                stubCores.withLock { $0.append(core) }
                return core
            }
        )

        await network.pauseNextApplyTunDNS()
        let connectTask = Task {
            await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        }
        let reachedApplyDNS = await waitUntil { await network.applyTunDNSStartedCount == 1 }
        #expect(reachedApplyDNS)

        await network.setRestoreError(MacNetworkError.dnsRestoreFailed(services: ["Wi-Fi"], detail: "transient"))
        let disconnect1Task = Task { await session.disconnect() }
        let epoch1Reached = await waitUntil { await session.currentEpochForTesting == 1 }
        #expect(epoch1Reached)

        await network.resumePausedApplyTunDNS()
        let connectResult = await connectTask.value
        let disconnect1Result = await disconnect1Task.value
        #expect(!connectResult.ok)
        #expect(connectResult.status.phase == .failed)
        #expect(!disconnect1Result.ok)
        #expect(disconnect1Result.status.phase == .failed)

        // Once DNS restore error clears, disconnect() must restore DNS, clear the failure flag, and return ok: true (disconnected/idle).
        await network.setRestoreError(nil)
        let disconnect2Result = await session.disconnect()
        #expect(disconnect2Result.ok)
        #expect(disconnect2Result.status.phase == .disconnected)
        #expect(disconnect2Result.status.stage == .idle)
        #expect(await session.currentStatus().phase == .disconnected)

        // Subsequent connect(replace: true) must succeed rather than staying blocked.
        let replaceConnect = await session.connect(url: xrayURL, rules: .default, dataDir: dirs.dataDir, replace: true)
        #expect(replaceConnect.ok)
        #expect(replaceConnect.status.phase == .ready)
        #expect(replaceConnect.status.stage == .verifiedDNS)

        await session.shutdown()
    }

    @Test("resetNetwork fails while leaked utun still exists and succeeds once utun is gone")
    func resetNetworkChecksLeakedUtunBeforeClearingFailure() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        await network.setUtunExists(true)
        let probeStarted = OSAllocatedUnfairLock<Bool>(initialState: false)
        let probe = MockDnsProbeTransport { _, _, _ in
            probeStarted.withLock { $0 = true }
            try await Task.sleep(for: .seconds(10))
            return Data()
        }
        let logger = RollingLogger(logsDirectory: dirs.logsDir)
        let stubCore = StubCoreProcess()

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(5),
            tunPollInterval: .milliseconds(10),
            tickInterval: .milliseconds(30),
            utunTeardownPollAttempts: 2,
            utunTeardownPollInterval: .milliseconds(5)
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: probe,
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: MockRuleSetManager(),
            coreFactory: { _, _, _, _, _ in stubCore }
        )

        let connectTask = Task {
            await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        }
        let reachedInitialProbe = await waitUntil { probeStarted.withLock { $0 } }
        #expect(reachedInitialProbe)

        let initialDisconnect = await session.disconnect()
        let connectResult = await connectTask.value
        #expect(!connectResult.ok)
        #expect(!initialDisconnect.ok)
        #expect(initialDisconnect.status.phase == .failed)
        #expect(initialDisconnect.status.stage == .cleanup)

        // resetNetwork while utun99 is still active must fail and preserve unresolved failure state.
        let resetWhileUtunActive = await session.resetNetwork()
        #expect(!resetWhileUtunActive.ok)
        #expect(resetWhileUtunActive.status.phase == .failed)
        #expect(resetWhileUtunActive.status.stage == .cleanup)
        #expect(resetWhileUtunActive.message?.contains("utun99") == true)

        let disconnectStillFails = await session.disconnect()
        #expect(!disconnectStillFails.ok)
        #expect(disconnectStillFails.status.phase == .failed)
        #expect(disconnectStillFails.status.stage == .cleanup)

        // Once leaked utun disappears, resetNetwork succeeds cleanly.
        await network.setUtunExists(false)
        let resetRecovered = await session.resetNetwork()
        #expect(resetRecovered.ok)
        #expect(resetRecovered.status.phase == .disconnected)
        #expect(resetRecovered.status.stage == .idle)

        await session.shutdown()
    }

    @Test("connect(replace: true) succeeds after resetNetwork flush failure and after transient leaked utun clears")
    func connectReplaceRecoversAfterFlushFailureAndTransientUtun() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        let stubCores = OSAllocatedUnfairLock<[StubCoreProcess]>(initialState: [])
        let forceUtunStuck = OSAllocatedUnfairLock<Bool>(initialState: false)
        await network.setUtunExistsHandler { _ in
            forceUtunStuck.withLock { $0 } || (stubCores.withLock { $0.last?.isRunning() ?? false })
        }
        let probe = MockDnsProbeTransport()
        let logger = RollingLogger(logsDirectory: dirs.logsDir)

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(5),
            tunPollInterval: .milliseconds(10),
            tickInterval: .milliseconds(30),
            utunTeardownPollAttempts: 2,
            utunTeardownPollInterval: .milliseconds(5)
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: probe,
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: MockRuleSetManager(),
            coreFactory: { _, _, _, _, _ in
                let core = StubCoreProcess()
                stubCores.withLock { $0.append(core) }
                return core
            }
        )

        // Part A: resetNetwork fails only on flushDNSCache -> connect(replace: true) must recover and succeed.
        let connect1 = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(connect1.ok)

        await network.setFlushError(MacNetworkError.dnsCacheFlushFailed(stage: "mDNSResponder", detail: "busy"))
        let resetFail = await session.resetNetwork()
        #expect(!resetFail.ok)
        #expect(resetFail.status.phase == .failed)
        #expect(resetFail.status.stage == .cleanup)

        await network.setFlushError(nil)
        let replaceAfterFlushFail = await session.connect(url: xrayURL, rules: .default, dataDir: dirs.dataDir, replace: true)
        #expect(replaceAfterFlushFail.ok)
        #expect(replaceAfterFlushFail.status.phase == .ready)
        #expect(replaceAfterFlushFail.status.stage == .verifiedDNS)

        // Part B: transient utun failure during disconnect clears later -> connect(replace: true) verifies and succeeds.
        forceUtunStuck.withLock { $0 = true }
        let disconnectFail = await session.disconnect()
        #expect(!disconnectFail.ok)
        #expect(disconnectFail.status.phase == .failed)
        #expect(disconnectFail.status.stage == .cleanup)

        forceUtunStuck.withLock { $0 = false }
        let replaceAfterUtunCleared = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: true)
        #expect(replaceAfterUtunCleared.ok)
        #expect(replaceAfterUtunCleared.status.phase == .ready)
        #expect(replaceAfterUtunCleared.status.stage == .verifiedDNS)

        await session.shutdown()
    }

    // MARK: - 12. Cache Directory Staging & Startup DNS Restore Failure Tests

    @Test("cacheDirectory stages valid newer user files without ever writing to read-only dataDir")
    func cacheDirectoryStagesReadOnlyUserDataDir() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let cacheDir = dirs.root.appendingPathComponent("helper-cache", isDirectory: true)
        try FileManager.default.createDirectory(at: cacheDir, withIntermediateDirectories: true)

        actor StagingRuleSetAdapter: RuleSetManaging {
            private let realManager = RuleSetManager()
            private(set) var resolveDirs: [URL] = []
            private(set) var downloadDirs: [URL] = []
            var autoCompleteDownloads = true

            func resolveRuleSets(rules: RoutingRules, dataDir: URL, now: Date) async -> RuleSetResolution {
                resolveDirs.append(dataDir)
                return await realManager.resolveRuleSets(rules: rules, dataDir: dataDir, now: now)
            }

            func downloadAndVerify(tags: [String], dataDir: URL, singBoxPath: String) async -> [String: Result<URL, Error>] {
                downloadDirs.append(dataDir)
                guard autoCompleteDownloads else { return [:] }
                let geoDir = RuleSetManager.cacheDirectory(in: dataDir)
                try? FileManager.default.createDirectory(at: geoDir, withIntermediateDirectories: true)
                var results: [String: Result<URL, Error>] = [:]
                for tag in tags {
                    let fileURL = geoDir.appendingPathComponent("\(tag).srs", isDirectory: false)
                    try? Data("downloaded-\(tag)".utf8).write(to: fileURL)
                    results[tag] = .success(fileURL)
                }
                return results
            }
        }

        let network = MockNetworkController()
        let stubCores = OSAllocatedUnfairLock<[StubCoreProcess]>(initialState: [])
        await network.setUtunExistsHandler { _ in
            stubCores.withLock { $0.last?.isRunning() ?? false }
        }
        let recordedConfigs = OSAllocatedUnfairLock<[Data]>(initialState: [])
        let ruleSetAdapter = StagingRuleSetAdapter()
        let logger = RollingLogger(logsDirectory: dirs.logsDir)

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            cacheDirectory: cacheDir,
            tunActivationTimeout: .seconds(5),
            tunPollInterval: .milliseconds(10),
            tickInterval: .milliseconds(30),
            utunTeardownPollAttempts: 2,
            utunTeardownPollInterval: .milliseconds(5)
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: MockDnsProbeTransport(),
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: ruleSetAdapter,
            coreFactory: { _, _, configData, _, _ in
                recordedConfigs.withLock { $0.append(configData) }
                let core = StubCoreProcess()
                stubCores.withLock { $0.append(core) }
                return core
            }
        )

        // 1. Connect with empty user dataDir -> all writes go strictly to cacheDir; dataDir remains untouched.
        let connectResult = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(connectResult.ok)
        #expect(connectResult.status.phase == .ready)

        let userEntriesAfterConnect = try FileManager.default.contentsOfDirectory(atPath: dirs.dataDir.path)
        #expect(userEntriesAfterConnect.isEmpty)

        #expect(FileManager.default.fileExists(atPath: cacheDir.appendingPathComponent("inside.json").path))
        #expect(FileManager.default.fileExists(atPath: cacheDir.appendingPathComponent("outside.json").path))

        let configText = String(decoding: try #require(recordedConfigs.withLock { $0.last }), as: UTF8.self)
        #expect(configText.contains(cacheDir.path))
        #expect(!configText.contains(dirs.dataDir.path))

        let resolveDirs = await ruleSetAdapter.resolveDirs
        #expect(!resolveDirs.isEmpty)
        #expect(resolveDirs.allSatisfy { $0 == cacheDir })

        // 2. Refresh with missing required geosite:telegram -> downloads strictly into cacheDir; dataDir stays untouched.
        let telegramRules = RoutingRules(
            routingMode: .rule,
            domains: [],
            geoRules: ["geosite:telegram"],
            processes: []
        )
        let refreshMissing = await session.refresh(rules: telegramRules, dataDir: dirs.dataDir)
        #expect(refreshMissing.ok)

        let relaunchedWithTelegram = await waitUntil {
            FileManager.default.fileExists(
                atPath: RuleSetManager.cacheDirectory(in: cacheDir).appendingPathComponent("geosite-telegram.srs").path
            ) && recordedConfigs.withLock { $0.count >= 2 }
        }
        #expect(relaunchedWithTelegram)
        #expect(try FileManager.default.contentsOfDirectory(atPath: dirs.dataDir.path).isEmpty)
        let downloadDirs = await ruleSetAdapter.downloadDirs
        #expect(!downloadDirs.isEmpty)
        #expect(downloadDirs.allSatisfy { $0 == cacheDir })

        // 3. User updates inside.json and adds a newer .srs in dataDir -> refresh stages them into cacheDir.
        let customInside = """
        {
          "version": 1,
          "rules": [
            {
              "domain_suffix": [
                "staged-custom.example"
              ]
            }
          ]
        }
        """
        let userInsideURL = dirs.dataDir.appendingPathComponent("inside.json")
        let futureDate = Date().addingTimeInterval(60)
        try Data(customInside.utf8).write(to: userInsideURL)
        try FileManager.default.setAttributes([.modificationDate: futureDate], ofItemAtPath: userInsideURL.path)

        let userGeoDir = RuleSetManager.cacheDirectory(in: dirs.dataDir)
        try FileManager.default.createDirectory(at: userGeoDir, withIntermediateDirectories: true)
        let userYoutubeSRS = userGeoDir.appendingPathComponent("geosite-youtube.srs")
        try Data("user-youtube-srs".utf8).write(to: userYoutubeSRS)
        try FileManager.default.setAttributes([.modificationDate: futureDate], ofItemAtPath: userYoutubeSRS.path)

        let youtubeRules = RoutingRules(
            routingMode: .rule,
            domains: [],
            geoRules: ["russia_pack", "geosite:youtube"],
            processes: []
        )
        let refreshStaged = await session.refresh(rules: youtubeRules, dataDir: dirs.dataDir)
        #expect(refreshStaged.ok)
        #expect(refreshStaged.status.phase == .ready)

        let cachedInside = try String(contentsOf: cacheDir.appendingPathComponent("inside.json"), encoding: .utf8)
        #expect(cachedInside.contains("staged-custom.example"))
        let cachedYoutube = try Data(
            contentsOf: RuleSetManager.cacheDirectory(in: cacheDir).appendingPathComponent("geosite-youtube.srs")
        )
        #expect(cachedYoutube == Data("user-youtube-srs".utf8))
        #expect(!FileManager.default.fileExists(atPath: dirs.dataDir.appendingPathComponent("outside.json").path))
        #expect(!FileManager.default.fileExists(atPath: userGeoDir.appendingPathComponent("geosite-telegram.srs").path))

        // 4. Older user file must NOT overwrite a newer cached copy in cacheDir.
        let cachedYoutubeURL = RuleSetManager.cacheDirectory(in: cacheDir).appendingPathComponent("geosite-youtube.srs")
        try Data("newer-cache-youtube-srs".utf8).write(to: cachedYoutubeURL)
        try FileManager.default.setAttributes(
            [.modificationDate: futureDate.addingTimeInterval(120)],
            ofItemAtPath: cachedYoutubeURL.path
        )
        let refreshPreserveNewer = await session.refresh(rules: youtubeRules, dataDir: dirs.dataDir)
        #expect(refreshPreserveNewer.ok)
        #expect(try Data(contentsOf: cachedYoutubeURL) == Data("newer-cache-youtube-srs".utf8))

        // 5. Xray profile also reads Russia Pack from cacheDir without touching user dataDir.
        let xrayConnect = await session.connect(url: xrayURL, rules: .default, dataDir: dirs.dataDir, replace: true)
        #expect(xrayConnect.ok)
        #expect(xrayConnect.status.phase == .ready)
        #expect(!FileManager.default.fileExists(atPath: dirs.dataDir.appendingPathComponent("outside.json").path))

        await session.shutdown()
    }

    @Test("recordStartupDNSRestoreFailure surfaces failed/dns_restore status and recovers on disconnect or replace")
    func recordStartupDNSRestoreFailureSurfacesAndRecovers() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        let stubCores = OSAllocatedUnfairLock<[StubCoreProcess]>(initialState: [])
        await network.setUtunExistsHandler { _ in
            stubCores.withLock { $0.last?.isRunning() ?? false }
        }
        let diagnosticBuffer = DiagnosticBuffer()
        let logger = RollingLogger(logsDirectory: dirs.logsDir)

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(5),
            tunPollInterval: .milliseconds(10),
            tickInterval: .milliseconds(30),
            utunTeardownPollAttempts: 2,
            utunTeardownPollInterval: .milliseconds(5)
        )

        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: MockDnsProbeTransport(),
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: MockRuleSetManager(),
            diagnosticBuffer: diagnosticBuffer,
            coreFactory: { _, _, _, _, _ in
                let core = StubCoreProcess()
                stubCores.withLock { $0.append(core) }
                return core
            }
        )

        await session.recordStartupDNSRestoreFailure("journal corrupted")

        let initialStatus = await session.currentStatus()
        #expect(initialStatus.sessionID == 0)
        #expect(initialStatus.revision == 1)
        #expect(initialStatus.phase == .failed)
        #expect(initialStatus.stage == .dnsRestore)
        #expect(initialStatus.detail == "journal corrupted")

        let export = await session.diagnostics(appVersion: "1.2.9")
        #expect(export.events.contains { $0.sessionID == 0 && $0.kind == "dns_restore" })

        // Disconnect while restore is still failing -> retries restore and preserves failed/dns_restore.
        await network.setRestoreError(MacNetworkError.dnsRestoreFailed(services: ["Wi-Fi"], detail: "still locked"))
        let failedDisconnect = await session.disconnect()
        #expect(!failedDisconnect.ok)
        #expect(failedDisconnect.status.phase == .failed)
        #expect(failedDisconnect.status.stage == .dnsRestore)
        #expect(await network.restoreCalls == 1)

        // Once restore clears, disconnect succeeds and clears failure state.
        await network.setRestoreError(nil)
        let recoveredDisconnect = await session.disconnect()
        #expect(recoveredDisconnect.ok)
        #expect(recoveredDisconnect.status.phase == .disconnected)
        #expect(recoveredDisconnect.status.stage == .idle)
        #expect(await network.restoreCalls == 2)

        // Second startup DNS failure can also recover directly via connect(replace: true).
        await session.recordStartupDNSRestoreFailure("journal locked")
        let replaceConnect = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: true)
        #expect(replaceConnect.ok)
        #expect(replaceConnect.status.phase == .ready)
        #expect(replaceConnect.status.stage == .verifiedDNS)

        await session.shutdown()
    }

    @Test("idle resetNetwork DNS failure persists across idle disconnect until restore succeeds")
    func idleResetNetworkDNSFailurePersistsAcrossDisconnectUntilRecovered() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        let logger = RollingLogger(logsDirectory: dirs.logsDir)
        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(2),
            tunPollInterval: .milliseconds(10),
            tickInterval: .milliseconds(30),
            utunTeardownPollAttempts: 2,
            utunTeardownPollInterval: .milliseconds(5)
        )
        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: MockDnsProbeTransport(),
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: MockRuleSetManager()
        )

        // 1. Call resetNetwork() while idle when restoreDNSFromJournal fails.
        await network.setRestoreError(MacNetworkError.dnsRestoreFailed(services: ["Wi-Fi"], detail: "journal locked"))
        let failedReset = await session.resetNetwork()
        #expect(!failedReset.ok)
        #expect(failedReset.status.phase == .failed)
        #expect(failedReset.status.stage == .cleanup)
        #expect(await network.restoreCalls == 1)

        // 2. Subsequent idle disconnect() MUST retry restoreDNSFromJournal() and remain failed while error persists.
        let stillFailedDisconnect = await session.disconnect()
        #expect(!stillFailedDisconnect.ok)
        #expect(stillFailedDisconnect.status.phase == .failed)
        #expect(stillFailedDisconnect.status.stage == .cleanup)
        #expect(await network.restoreCalls == 2)

        // 3. Once restore clears, idle disconnect() succeeds and transitions cleanly to disconnected/idle.
        await network.setRestoreError(nil)
        let recoveredDisconnect = await session.disconnect()
        #expect(recoveredDisconnect.ok)
        #expect(recoveredDisconnect.status.phase == .disconnected)
        #expect(recoveredDisconnect.status.stage == .idle)
        #expect(await network.restoreCalls == 3)

        await session.shutdown()
    }

    @Test("stageDataDirectoryIfNeeded opens entries non-blocking (FIFO) and rejects group-writable permissions")
    func stageEntryRejectsFIFOAndGroupWritablePermissions() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let cacheDir = dirs.root.appendingPathComponent("cache", isDirectory: true)
        let logger = RollingLogger(logsDirectory: dirs.logsDir)
        let network = MockNetworkController()
        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            cacheDirectory: cacheDir,
            tunActivationTimeout: .seconds(2),
            tunPollInterval: .milliseconds(10),
            tickInterval: .milliseconds(30),
            utunTeardownPollAttempts: 2,
            utunTeardownPollInterval: .milliseconds(5)
        )
        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: MockDnsProbeTransport(),
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: MockRuleSetManager()
        )

        // 1. Named pipe (FIFO) at inside.json in user dataDir must fail immediately via O_NONBLOCK without hanging.
        let insideURL = dirs.dataDir.appendingPathComponent(RussiaPackManager.insideFileName)
        #expect(Darwin.mkfifo(insideURL.path, 0o644) == 0)
        _ = Darwin.chmod(insideURL.path, 0o644)

        let fifoResult = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(!fifoResult.ok)
        #expect(fifoResult.status.phase == .failed)
        #expect(fifoResult.status.stage == .configuration)
        try FileManager.default.removeItem(at: insideURL)

        // 2. Group-writable (0o664) inside.json is rejected.
        try Data("{}".utf8).write(to: insideURL)
        #expect(Darwin.chmod(insideURL.path, 0o664) == 0)
        let groupWritableFileResult = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(!groupWritableFileResult.ok)
        #expect(groupWritableFileResult.status.phase == .failed)
        try FileManager.default.removeItem(at: insideURL)

        // 3. Group-writable (0o775) user dataDir is rejected.
        #expect(Darwin.chmod(dirs.dataDir.path, 0o775) == 0)
        let groupWritableDirResult = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(!groupWritableDirResult.ok)
        #expect(groupWritableDirResult.status.phase == .failed)

        await session.shutdown()
    }

    @Test("oversized finite autoStopSeconds and DnsProbeClient timeoutSeconds clamp cleanly without Int64 overflow trap")
    func oversizedFiniteDurationsClampWithoutTrap() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        let stubCores = OSAllocatedUnfairLock<[StubCoreProcess]>(initialState: [])
        await network.setUtunExistsHandler { _ in
            stubCores.withLock { $0.last?.isRunning() ?? false }
        }
        let logger = RollingLogger(logsDirectory: dirs.logsDir)

        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(2),
            tunPollInterval: .milliseconds(10),
            tickInterval: .milliseconds(50),
            autoStopSeconds: 1e20,
            utunTeardownPollAttempts: 2,
            utunTeardownPollInterval: .milliseconds(5)
        )
        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: MockDnsProbeTransport(),
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: MockRuleSetManager(),
            coreFactory: { _, _, _, _, _ in
                let core = StubCoreProcess()
                stubCores.withLock { $0.append(core) }
                return core
            }
        )

        let connectRes = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(connectRes.ok)
        #expect(connectRes.status.phase == .ready)
        let disconnectRes = await session.disconnect()
        #expect(disconnectRes.ok)
        await session.shutdown()

        // Also verify DnsProbeClient clamps huge timeoutSeconds (1e20) cleanly on cancellation.
        let sockFD = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        #expect(sockFD >= 0)
        defer { _ = Darwin.close(sockFD) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = UInt32(INADDR_LOOPBACK).bigEndian
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(sockFD, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0
            }
        }
        #expect(bound)
        var actualAddr = sockaddr_in()
        var actualLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &actualAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(sockFD, $0, &actualLen)
            }
        }
        let port = UInt16(bigEndian: actualAddr.sin_port)
        let probeClient = DnsProbeClient()
        let packet = try DnsProbePacket.buildAQuery(domain: "example.com", id: 0x1234)
        let probeTask = Task {
            try await probeClient.sendQuery(packet, port: port, timeoutSeconds: 1e20)
        }
        try await Task.sleep(for: .milliseconds(40))
        probeTask.cancel()
        await #expect(throws: CancellationError.self) {
            _ = try await probeTask.value
        }
    }

    @Test("Round 3: invalid replace connect preserves active session and resetNetwork quarantines corrupt journal + clears orphaned TUN DNS")
    func round3InvalidReplacePreservesActiveSessionAndResetRecovery() async throws {
        let dirs = try makeTempDirectories()
        defer { try? FileManager.default.removeItem(at: dirs.root) }

        let network = MockNetworkController()
        let stubCores = OSAllocatedUnfairLock<[StubCoreProcess]>(initialState: [])
        await network.setUtunExistsHandler { _ in
            stubCores.withLock { $0.last?.isRunning() ?? false }
        }
        let logger = RollingLogger(logsDirectory: dirs.logsDir)
        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/bin/sh",
            xrayBinaryPath: "/bin/sh",
            tempConfigDirectory: dirs.configDir,
            tunActivationTimeout: .seconds(2),
            tunPollInterval: .milliseconds(10),
            tickInterval: .milliseconds(50),
            utunTeardownPollAttempts: 2,
            utunTeardownPollInterval: .milliseconds(5)
        )
        let session = SessionActor(
            configuration: config,
            network: network,
            logger: logger,
            dnsProbe: MockDnsProbeTransport(),
            clashAPI: MockClashAPIClient(),
            portAllocator: MockPortAllocator(),
            ruleSetManager: MockRuleSetManager(),
            coreFactory: { _, _, _, _, _ in
                let core = StubCoreProcess()
                stubCores.withLock { $0.append(core) }
                return core
            }
        )

        let readyRes = await session.connect(url: singBoxURL, rules: .default, dataDir: dirs.dataDir, replace: false)
        #expect(readyRes.ok)
        #expect(readyRes.status.phase == .ready)
        let initialSessionID = readyRes.status.sessionID

        // Invalid replace request must fail without tearing down or changing active session.
        let invalidReplace = await session.connect(url: "not-a-valid-profile", rules: .default, dataDir: dirs.dataDir, replace: true)
        #expect(!invalidReplace.ok)
        #expect(stubCores.withLock { $0.first?.isRunning() == true })
        let afterInvalidStatus = await session.currentStatus()
        #expect(afterInvalidStatus.phase == .ready)
        #expect(afterInvalidStatus.sessionID == initialSessionID)

        _ = await session.disconnect()
        await network.setRecoverCorruptResult(true)
        await network.setRestoreError(MacNetworkError.dnsRestoreFailed(services: ["Wi-Fi"], detail: "corrupt journal"))
        await session.recordStartupDNSRestoreFailure("corrupt")
        let resetRes = await session.resetNetwork()
        #expect(resetRes.ok)
        #expect(await network.recoverCorruptCalls == 1)
        #expect(await network.clearOrphanedTunDNSCalls.contains(config.tunDNSIP))

        await session.shutdown()
    }
}
