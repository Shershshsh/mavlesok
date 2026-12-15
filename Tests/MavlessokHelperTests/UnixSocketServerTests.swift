import Darwin
import Foundation
import MavlessokCore
@testable import MavlessokHelperKit
import os
import Testing

// MARK: - Local Test Doubles

private actor StubNetworkController: NetworkControlling {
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

private actor SucceedingDnsProbe: DnsProbeTransport {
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

private final class StubPortAllocator: PortAllocating, @unchecked Sendable {
    private let lock = OSAllocatedUnfairLock<(udp: UInt16, tcp: UInt16)>(initialState: (56_000, 57_000))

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

private actor StubRuleSetManager: RuleSetManaging {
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

private final class StubCoreProcess: CoreProcessProtocol, Sendable {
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

// MARK: - Raw Unix Socket Client Helper

private final class TestUnixSocketClient {
    private let fd: Int32
    private var readBuffer = Data()

    init(socketPath: String) throws {
        let sock = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard sock >= 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        var one: Int32 = 1
        _ = Darwin.setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

        var timeout = timeval(tv_sec: 5, tv_usec: 0)
        _ = Darwin.setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(socketPath.utf8CString)
        guard bytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else {
            _ = Darwin.close(sock)
            throw POSIXError(.ENAMETOOLONG)
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { rawPtr in
            rawPtr.copyBytes(from: bytes.map { UInt8(bitPattern: $0) })
        }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)

        let connectResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(sock, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connectResult == 0 else {
            let code = errno
            _ = Darwin.close(sock)
            throw POSIXError(POSIXErrorCode(rawValue: code) ?? .ECONNREFUSED)
        }
        self.fd = sock
    }

    deinit {
        _ = Darwin.close(fd)
    }

    func send(_ envelope: IPCEnvelope) throws {
        let data = try envelope.encodeNDJSONLine()
        try sendRaw(data)
    }

    func sendRaw(_ data: Data) throws {
        try data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var offset = 0
            while offset < rawBuf.count {
                let written = Darwin.write(fd, base.advanced(by: offset), rawBuf.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EPIPE)
                }
                if written == 0 {
                    throw POSIXError(.EPIPE)
                }
                offset += written
            }
        }
    }

    func readEnvelope(timeoutSeconds: TimeInterval = 5.0) throws -> IPCEnvelope? {
        guard let lineData = try readLineData(timeoutSeconds: timeoutSeconds) else {
            return nil
        }
        return try IPCEnvelope.decodeNDJSONLine(lineData)
    }

    func readLineData(timeoutSeconds: TimeInterval = 5.0) throws -> Data? {
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while true {
            if let nlIndex = readBuffer.firstIndex(of: 0x0A) {
                let endIndex = readBuffer.index(after: nlIndex)
                let line = Data(readBuffer[..<endIndex])
                readBuffer.removeSubrange(..<endIndex)
                return line
            }

            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 {
                throw POSIXError(.ETIMEDOUT)
            }

            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let pollMs = Int32(max(1, min(remaining * 1000, 60_000)))
            let ready = Darwin.poll(&pfd, 1, pollMs)
            if ready < 0 {
                if errno == EINTR { continue }
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
            if ready == 0 {
                throw POSIXError(.ETIMEDOUT)
            }

            var chunk = [UInt8](repeating: 0, count: 4096)
            let n = Darwin.read(fd, &chunk, chunk.count)
            if n < 0 {
                if errno == EINTR { continue }
                let code = errno
                if code == ECONNRESET || code == EPIPE {
                    return nil
                }
                throw POSIXError(POSIXErrorCode(rawValue: code) ?? .EIO)
            }
            if n == 0 {
                return nil
            }
            readBuffer.append(contentsOf: chunk.prefix(n))
        }
    }
}

// MARK: - Suite

@Suite("PathSecurity, UnixSocketServer, and HelperConfiguration")
struct UnixSocketServerTests {
    private static let sampleVLESSURL = "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&type=ws"

    private func makeTempRoot() throws -> URL {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("mavlessok-socktest-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        return root
    }

    private func makeTestSocketPath() -> String {
        "/tmp/mavlessok-test-\(getpid())-\(UUID().uuidString.prefix(8)).sock"
    }

    private func makeSessionContext(
        root: URL,
        useCacheDirectory: Bool = false,
        diagnosticBuffer: DiagnosticBuffer = DiagnosticBuffer()
    ) throws -> (
        session: SessionActor,
        logger: RollingLogger,
        dataDir: URL,
        cacheDir: URL?,
        logsDir: URL,
        coreStartCount: OSAllocatedUnfairLock<Int>
    ) {
        let dataDir = root.appendingPathComponent("data", isDirectory: true)
        let configDir = root.appendingPathComponent("tmpcfg", isDirectory: true)
        let logsDir = root.appendingPathComponent("logs", isDirectory: true)
        try FileManager.default.createDirectory(at: dataDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: configDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: logsDir, withIntermediateDirectories: true)
        _ = Darwin.chmod(root.path, 0o755)
        _ = Darwin.chmod(dataDir.path, 0o755)

        var cacheDir: URL?
        if useCacheDirectory {
            let dir = root.appendingPathComponent("cache", isDirectory: true)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            cacheDir = dir
        }

        let logger = RollingLogger(logsDirectory: logsDir)
        let startCount = OSAllocatedUnfairLock<Int>(initialState: 0)
        let utunState = OSAllocatedUnfairLock<Bool>(initialState: false)
        let config = SessionActorConfiguration(
            singBoxBinaryPath: "/usr/bin/true",
            xrayBinaryPath: "/usr/bin/true",
            tempConfigDirectory: configDir,
            cacheDirectory: cacheDir,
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
            network: StubNetworkController(utunState: utunState),
            logger: logger,
            dnsProbe: SucceedingDnsProbe(),
            portAllocator: StubPortAllocator(),
            ruleSetManager: StubRuleSetManager(),
            diagnosticBuffer: diagnosticBuffer,
            coreFactory: { _, _, _, _, _ in
                startCount.withLock { $0 += 1 }
                return StubCoreProcess(utunState: utunState)
            }
        )
        return (session, logger, dataDir, cacheDir, logsDir, startCount)
    }

    // MARK: - PathSecurity

    @Test("PathSecurity rejects empty, relative, NUL, traversal, symlink, wrong-UID, and world-writable paths")
    func pathSecurityRejectsUnsafePaths() throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let validDir = root.appendingPathComponent("valid-data", isDirectory: true)
        try FileManager.default.createDirectory(at: validDir, withIntermediateDirectories: true)
        #expect(Darwin.chmod(validDir.path, 0o755) == 0)
        let uid = getuid()

        let resolved = try PathSecurity.validateDataDirectory(validDir.path, expectedOwnerUID: uid)
        let realPtr = Darwin.realpath(validDir.path, nil)
        #expect(realPtr != nil)
        if let realPtr {
            defer { Darwin.free(realPtr) }
            #expect(resolved.path == String(cString: realPtr))
        }

        // Empty, relative, NUL, and traversal
        #expect(throws: PathSecurityError.self) {
            _ = try PathSecurity.validateDataDirectory("", expectedOwnerUID: uid)
        }
        #expect(throws: PathSecurityError.self) {
            _ = try PathSecurity.validateDataDirectory("relative/data", expectedOwnerUID: uid)
        }
        #expect(throws: PathSecurityError.self) {
            _ = try PathSecurity.validateDataDirectory("./data", expectedOwnerUID: uid)
        }
        #expect(throws: PathSecurityError.self) {
            _ = try PathSecurity.validateDataDirectory("/tmp/bad\0path", expectedOwnerUID: uid)
        }
        #expect(throws: PathSecurityError.self) {
            _ = try PathSecurity.validateDataDirectory("\(validDir.path)/../valid-data", expectedOwnerUID: uid)
        }
        #expect(throws: PathSecurityError.self) {
            _ = try PathSecurity.validateDataDirectory("\(validDir.path)/./nested", expectedOwnerUID: uid)
        }
        #expect(throws: PathSecurityError.self) {
            _ = try PathSecurity.validateDataDirectory(root.appendingPathComponent("missing").path, expectedOwnerUID: uid)
        }

        // Regular file is rejected as dataDir
        let fileAsDir = root.appendingPathComponent("regular.txt", isDirectory: false)
        try Data("x".utf8).write(to: fileAsDir)
        #expect(throws: PathSecurityError.self) {
            _ = try PathSecurity.validateDataDirectory(fileAsDir.path, expectedOwnerUID: uid)
        }

        // Symlink dataDir pointing outside (even owned by same UID) is rejected
        let outsideDir = root.appendingPathComponent("outside-dir", isDirectory: true)
        try FileManager.default.createDirectory(at: outsideDir, withIntermediateDirectories: true)
        let symlinkDir = root.appendingPathComponent("symlink-dir", isDirectory: false)
        try FileManager.default.createSymbolicLink(at: symlinkDir, withDestinationURL: outsideDir)
        #expect(throws: PathSecurityError.self) {
            _ = try PathSecurity.validateDataDirectory(symlinkDir.path, expectedOwnerUID: uid)
        }

        // Wrong owner UID is rejected
        #expect(throws: PathSecurityError.self) {
            _ = try PathSecurity.validateDataDirectory(validDir.path, expectedOwnerUID: uid &+ 1)
        }

        // World-writable directory is rejected
        let writableDir = root.appendingPathComponent("world-writable", isDirectory: true)
        try FileManager.default.createDirectory(at: writableDir, withIntermediateDirectories: true)
        #expect(Darwin.chmod(writableDir.path, 0o777) == 0)
        #expect(throws: PathSecurityError.self) {
            _ = try PathSecurity.validateDataDirectory(writableDir.path, expectedOwnerUID: uid)
        }

        // Group-writable directory (0o775) is rejected
        let groupWritableDir = root.appendingPathComponent("group-writable", isDirectory: true)
        try FileManager.default.createDirectory(at: groupWritableDir, withIntermediateDirectories: true)
        #expect(Darwin.chmod(groupWritableDir.path, 0o775) == 0)
        #expect(throws: PathSecurityError.self) {
            _ = try PathSecurity.validateDataDirectory(groupWritableDir.path, expectedOwnerUID: uid)
        }
    }

    @Test("PathSecurity validates internal data files and rejects symlink escapes inside dataDir")
    func pathSecurityRejectsSymlinkEscapesInsideDataDir() throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let uid = getuid()
        let dataDir = root.appendingPathComponent("data", isDirectory: true)
        let geoDir = RuleSetManager.cacheDirectory(in: dataDir)
        try FileManager.default.createDirectory(at: geoDir, withIntermediateDirectories: true)
        #expect(Darwin.chmod(dataDir.path, 0o755) == 0)
        #expect(Darwin.chmod(geoDir.path, 0o755) == 0)

        let outsideSecret = root.appendingPathComponent("secret.json", isDirectory: false)
        try Data("{}".utf8).write(to: outsideSecret)

        let insideURL = dataDir.appendingPathComponent("inside.json")
        let outsideURL = dataDir.appendingPathComponent("outside.json")
        let srsURL = geoDir.appendingPathComponent("geosite-telegram.srs")

        // Valid regular files pass
        try Data("{}".utf8).write(to: insideURL)
        try Data("{}".utf8).write(to: outsideURL)
        try Data([0x01, 0x02]).write(to: srsURL)
        #expect(Darwin.chmod(insideURL.path, 0o644) == 0)
        #expect(Darwin.chmod(outsideURL.path, 0o644) == 0)
        #expect(Darwin.chmod(srsURL.path, 0o644) == 0)
        let rules = RoutingRules(routingMode: .rule, domains: [], geoRules: ["russia_pack", "geosite:telegram"], processes: [])
        try PathSecurity.validateDataFilesIfPresent(in: dataDir, rules: rules, expectedOwnerUID: uid)

        // Symlink inside.json pointing outside dataDir is rejected
        try FileManager.default.removeItem(at: insideURL)
        try FileManager.default.createSymbolicLink(at: insideURL, withDestinationURL: outsideSecret)
        #expect(throws: PathSecurityError.self) {
            try PathSecurity.validateDataFilesIfPresent(in: dataDir, rules: rules, expectedOwnerUID: uid)
        }

        // Restore inside.json, replace .srs with dangling symlink -> rejected
        try FileManager.default.removeItem(at: insideURL)
        try Data("{}".utf8).write(to: insideURL)
        #expect(Darwin.chmod(insideURL.path, 0o644) == 0)
        try FileManager.default.removeItem(at: srsURL)
        try FileManager.default.createSymbolicLink(atPath: srsURL.path, withDestinationPath: "/nonexistent/outside.srs")
        #expect(throws: PathSecurityError.self) {
            try PathSecurity.validateDataFilesIfPresent(in: dataDir, rules: rules, expectedOwnerUID: uid)
        }

        // Restore .srs as world-writable file -> rejected
        try FileManager.default.removeItem(at: srsURL)
        try Data([0x01, 0x02]).write(to: srsURL)
        #expect(Darwin.chmod(srsURL.path, 0o666) == 0)
        #expect(throws: PathSecurityError.self) {
            try PathSecurity.validateDataFilesIfPresent(in: dataDir, rules: rules, expectedOwnerUID: uid)
        }

        // Group-writable .srs (0o664) -> rejected
        #expect(Darwin.chmod(srsURL.path, 0o664) == 0)
        #expect(throws: PathSecurityError.self) {
            try PathSecurity.validateDataFilesIfPresent(in: dataDir, rules: rules, expectedOwnerUID: uid)
        }
        #expect(Darwin.chmod(srsURL.path, 0o644) == 0)

        // Group-writable geo-v1.13 directory (0o775) -> rejected
        #expect(Darwin.chmod(geoDir.path, 0o775) == 0)
        #expect(throws: PathSecurityError.self) {
            try PathSecurity.validateDataFilesIfPresent(in: dataDir, rules: rules, expectedOwnerUID: uid)
        }
        #expect(Darwin.chmod(geoDir.path, 0o755) == 0)

        // Replace geo-v1.13 with a symlink pointing outside -> rejected
        try FileManager.default.removeItem(at: geoDir)
        try FileManager.default.createSymbolicLink(at: geoDir, withDestinationURL: root)
        #expect(throws: PathSecurityError.self) {
            try PathSecurity.validateDataFilesIfPresent(in: dataDir, rules: rules, expectedOwnerUID: uid)
        }
    }

    // MARK: - UnixSocketServer Happy Path, Push Events, and Shutdown

    @Test("UnixSocketServer handles hello, status, set_debug_logging, connect/disconnect, and session_status pushes")
    func unixSocketServerCommandsAndPushEvents() async throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let context = try makeSessionContext(root: root)
        let socketPath = makeTestSocketPath()
        defer { _ = Darwin.unlink(socketPath) }

        let server = UnixSocketServer(
            socketPath: socketPath,
            allowedUID: getuid(),
            sessionActor: context.session,
            logger: context.logger,
            helperVersion: "1.2.9",
            coresVersionProvider: { CoreVersions(singBox: "1.13.21", xray: "26.11.9") }
        )

        try await server.start()

        // Verify socket file permissions are 0666
        var st = stat()
        #expect(Darwin.lstat(socketPath, &st) == 0)
        #expect((st.st_mode & 0o777) == 0o666)

        let client = try TestUnixSocketClient(socketPath: socketPath)

        // Initial replayed session_status push upon connect
        let initialPush = try #require(try client.readEnvelope())
        #expect(initialPush.id == 0)
        #expect(initialPush.message == .sessionStatus(.initial))

        // hello
        try client.send(IPCEnvelope(id: 1, message: .hello(HelperHelloPayload(appVersion: "1.2.9", protocolVersion: 1))))
        let helloEnvelope = try #require(try client.readEnvelope())
        #expect(helloEnvelope.id == 1)
        guard case .helloReply(let reply) = helloEnvelope.message else {
            Issue.record("Expected hello_reply, got \(helloEnvelope.message)")
            await server.stop()
            await context.session.shutdown()
            return
        }
        #expect(reply.helperVersion == "1.2.9")
        #expect(reply.protocolVersion == IPCProtocolConstants.protocolVersion)
        #expect(reply.coreVersions == CoreVersions(singBox: "1.13.21", xray: "26.11.9"))
        #expect(reply.status == .initial)

        // status
        try client.send(IPCEnvelope(id: 2, message: .status))
        let statusEnvelope = try #require(try client.readEnvelope())
        #expect(statusEnvelope == IPCEnvelope(id: 2, message: .statusReply(.initial)))

        // set_debug_logging true & false
        let markerURL = context.logsDir.appendingPathComponent("debug.enabled")
        try client.send(IPCEnvelope(id: 3, message: .setDebugLogging(SetDebugLoggingPayload(enabled: true))))
        let debugOnReply = try #require(try client.readEnvelope())
        #expect(debugOnReply.id == 3)
        guard case .commandResult(let debugOnResult) = debugOnReply.message else {
            Issue.record("Expected command_result for set_debug_logging(true)")
            await server.stop()
            await context.session.shutdown()
            return
        }
        #expect(debugOnResult.ok)
        #expect(FileManager.default.fileExists(atPath: markerURL.path))

        try client.send(IPCEnvelope(id: 4, message: .setDebugLogging(SetDebugLoggingPayload(enabled: false))))
        let debugOffReply = try #require(try client.readEnvelope())
        #expect(debugOffReply.id == 4)
        #expect(!FileManager.default.fileExists(atPath: markerURL.path))

        // connect -> triggers push events culminating in ready/verified_dns
        try client.send(
            IPCEnvelope(
                id: 5,
                message: .connect(
                    ConnectPayload(
                        url: Self.sampleVLESSURL,
                        rules: .default,
                        dataDir: context.dataDir.path,
                        replace: false
                    )
                )
            )
        )

        var sawReadyPush = false
        var connectReplyReceived = false
        for _ in 0..<20 {
            let envelope = try #require(try client.readEnvelope())
            if envelope.id == 5, case .commandResult(let result) = envelope.message {
                #expect(result.ok)
                connectReplyReceived = true
            } else if envelope.id == 0, case .sessionStatus(let status) = envelope.message {
                if status.phase == .ready && status.stage == .verifiedDNS {
                    sawReadyPush = true
                }
            }
            if connectReplyReceived && sawReadyPush {
                break
            }
        }
        #expect(connectReplyReceived)
        #expect(sawReadyPush)

        // connections, diagnostics, and notify_network_change
        try client.send(IPCEnvelope(id: 101, message: .connections))
        var sawConnectionsReply = false
        for _ in 0..<10 {
            let envelope = try #require(try client.readEnvelope())
            if envelope.id == 101, case .connectionsReply(let snapshots) = envelope.message {
                #expect(snapshots.isEmpty)
                sawConnectionsReply = true
                break
            }
        }
        #expect(sawConnectionsReply)

        try client.send(IPCEnvelope(id: 102, message: .notifyNetworkChange(NotifyNetworkChangePayload(reason: .wake))))
        var sawNotifyReply = false
        for _ in 0..<10 {
            let envelope = try #require(try client.readEnvelope())
            if envelope.id == 102, case .commandResult(let result) = envelope.message {
                #expect(result.ok)
                sawNotifyReply = true
                break
            }
        }
        #expect(sawNotifyReply)

        try client.send(IPCEnvelope(id: 103, message: .diagnostics(DiagnosticsPayload(appVersion: "1.2.9"))))
        var sawDiagnosticsReply = false
        for _ in 0..<10 {
            let envelope = try #require(try client.readEnvelope())
            if envelope.id == 103, case .diagnosticsReply(let export) = envelope.message {
                #expect(export.appVersion == "1.2.9")
                #expect(export.events.contains { $0.kind == "wake" })
                sawDiagnosticsReply = true
                break
            }
        }
        #expect(sawDiagnosticsReply)

        // disconnect
        try client.send(IPCEnvelope(id: 6, message: .disconnect))
        var sawDisconnectedPush = false
        var disconnectReplyReceived = false
        for _ in 0..<20 {
            let envelope = try #require(try client.readEnvelope())
            if envelope.id == 6, case .commandResult(let result) = envelope.message {
                #expect(result.ok)
                disconnectReplyReceived = true
            } else if envelope.id == 0, case .sessionStatus(let status) = envelope.message {
                if status.phase == .disconnected && status.stage == .idle {
                    sawDisconnectedPush = true
                }
            }
            if disconnectReplyReceived && sawDisconnectedPush {
                break
            }
        }
        #expect(disconnectReplyReceived)
        #expect(sawDisconnectedPush)

        await server.stop()
        await context.session.shutdown()

        #expect(!FileManager.default.fileExists(atPath: socketPath))
    }

    // MARK: - Path Validation Over IPC

    @Test("UnixSocketServer rejects unsafe data_dir paths on connect and refresh before calling SessionActor")
    func unixSocketServerRejectsInvalidDataDirOnConnectAndRefresh() async throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let context = try makeSessionContext(root: root)
        let socketPath = makeTestSocketPath()
        defer { _ = Darwin.unlink(socketPath) }

        let server = UnixSocketServer(
            socketPath: socketPath,
            allowedUID: getuid(),
            sessionActor: context.session,
            logger: context.logger
        )
        try await server.start()

        let client = try TestUnixSocketClient(socketPath: socketPath)
        _ = try client.readEnvelope() // initial session_status

        // 1. Relative dataDir on connect
        try client.send(
            IPCEnvelope(
                id: 10,
                message: .connect(
                    ConnectPayload(
                        url: Self.sampleVLESSURL,
                        rules: .default,
                        dataDir: "relative/dir",
                        replace: false
                    )
                )
            )
        )
        let err1 = try #require(try client.readEnvelope())
        #expect(err1.id == 10)
        guard case .error(let payload1) = err1.message else {
            Issue.record("Expected .error for relative data_dir, got \(err1.message)")
            await server.stop()
            await context.session.shutdown()
            return
        }
        #expect(payload1.code == "invalid_path")

        // 2. Traversal dataDir on refresh
        try client.send(
            IPCEnvelope(
                id: 11,
                message: .refresh(
                    RefreshPayload(
                        rules: .default,
                        dataDir: "\(context.dataDir.path)/../data"
                    )
                )
            )
        )
        let err2 = try #require(try client.readEnvelope())
        #expect(err2.id == 11)
        guard case .error(let payload2) = err2.message else {
            Issue.record("Expected .error for traversal data_dir on refresh")
            await server.stop()
            await context.session.shutdown()
            return
        }
        #expect(payload2.code == "invalid_path")

        // 3. Symlink inside.json inside valid dataDir
        let outsideFile = root.appendingPathComponent("outside.json")
        try Data("{}".utf8).write(to: outsideFile)
        try FileManager.default.createSymbolicLink(
            at: context.dataDir.appendingPathComponent("inside.json"),
            withDestinationURL: outsideFile
        )
        try client.send(
            IPCEnvelope(
                id: 12,
                message: .connect(
                    ConnectPayload(
                        url: Self.sampleVLESSURL,
                        rules: .default,
                        dataDir: context.dataDir.path,
                        replace: false
                    )
                )
            )
        )
        let err3 = try #require(try client.readEnvelope())
        #expect(err3.id == 12)
        guard case .error(let payload3) = err3.message else {
            Issue.record("Expected .error for symlinked inside.json")
            await server.stop()
            await context.session.shutdown()
            return
        }
        #expect(payload3.code == "invalid_path")
        #expect(context.coreStartCount.withLock { $0 } == 0)

        await server.stop()
        await context.session.shutdown()
    }

    // MARK: - LOCAL_PEERCRED & LOCAL_PEERPID Authorization

    @Test("UnixSocketServer immediately disconnects unauthorized UID via LOCAL_PEERCRED")
    func unixSocketServerRejectsUnauthorizedUID() async throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let context = try makeSessionContext(root: root)
        let socketPath = makeTestSocketPath()
        defer { _ = Darwin.unlink(socketPath) }

        let server = UnixSocketServer(
            socketPath: socketPath,
            allowedUID: getuid() &+ 1,
            sessionActor: context.session,
            logger: context.logger
        )
        try await server.start()

        let client = try TestUnixSocketClient(socketPath: socketPath)
        // Server must close immediately without sending initial session_status or any hello_reply
        try? client.send(IPCEnvelope(id: 1, message: .hello(HelperHelloPayload(appVersion: "1.0.0"))))
        let response = try client.readEnvelope(timeoutSeconds: 2.0)
        #expect(response == nil)

        await server.stop()
        await context.session.shutdown()
    }

    @Test("UnixSocketServer rejects client whose executable path fails allowedClientExecutablePrefixes")
    func unixSocketServerRejectsUnexpectedExecutablePrefix() async throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let context = try makeSessionContext(root: root)
        let socketPath = makeTestSocketPath()
        defer { _ = Darwin.unlink(socketPath) }

        let server = UnixSocketServer(
            socketPath: socketPath,
            allowedUID: getuid(),
            sessionActor: context.session,
            logger: context.logger,
            allowedClientExecutablePrefixes: ["/Applications/Mavlessok.app/"]
        )
        try await server.start()

        let client = try TestUnixSocketClient(socketPath: socketPath)
        try? client.send(IPCEnvelope(id: 1, message: .status))
        let response = try client.readEnvelope(timeoutSeconds: 2.0)
        #expect(response == nil)

        await server.stop()
        await context.session.shutdown()
    }

    // MARK: - Malformed & Oversized Frame Handling

    @Test("UnixSocketServer returns invalid_frame for malformed JSON and frame_too_large for oversized frames")
    func unixSocketServerMalformedAndOversizedFrames() async throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let context = try makeSessionContext(root: root)
        let socketPath = makeTestSocketPath()
        defer { _ = Darwin.unlink(socketPath) }

        let server = UnixSocketServer(
            socketPath: socketPath,
            allowedUID: getuid(),
            sessionActor: context.session,
            logger: context.logger
        )
        try await server.start()

        // 1. Short malformed JSON returns invalid_frame and keeps connection alive
        let client1 = try TestUnixSocketClient(socketPath: socketPath)
        _ = try client1.readEnvelope() // initial session_status

        try client1.sendRaw(Data("{not-valid-json\n".utf8))
        let errEnvelope = try #require(try client1.readEnvelope())
        #expect(errEnvelope.id == 0)
        guard case .error(let invalidPayload) = errEnvelope.message else {
            Issue.record("Expected invalid_frame error, got \(errEnvelope.message)")
            await server.stop()
            await context.session.shutdown()
            return
        }
        #expect(invalidPayload.code == "invalid_frame")

        try client1.send(IPCEnvelope(id: 42, message: .status))
        let statusReply = try #require(try client1.readEnvelope())
        #expect(statusReply == IPCEnvelope(id: 42, message: .statusReply(.initial)))

        // 2. Oversized payload (> 1 MiB) triggers frame_too_large and closes connection
        let client2 = try TestUnixSocketClient(socketPath: socketPath)
        _ = try client2.readEnvelope() // initial session_status

        let oversized = Data(repeating: UInt8(ascii: "a"), count: 1_100_000) + Data([0x0A])
        try? client2.sendRaw(oversized)
        let oversizedReply = try #require(try client2.readEnvelope())
        guard case .error(let tooLargePayload) = oversizedReply.message else {
            Issue.record("Expected frame_too_large error, got \(oversizedReply.message)")
            await server.stop()
            await context.session.shutdown()
            return
        }
        #expect(tooLargePayload.code == "frame_too_large")
        #expect(try client2.readEnvelope(timeoutSeconds: 2.0) == nil)

        await server.stop()
        await context.session.shutdown()
    }

    // MARK: - CLI Flag Parsing & Core Version Parsing

    @Test("HelperConfiguration parses CLI flags, defaults, dynamic console policy, and ignores UID 0 console owner")
    func helperConfigurationParsing() throws {
        // Non-root defaults
        let nonRoot = try HelperConfiguration.parse(
            arguments: ["MavlessokHelper"],
            effectiveUID: 501,
            processUID: 501
        )
        #expect(nonRoot.socketPath == IPCProtocolConstants.socketPath)
        #expect(nonRoot.peerUIDPolicy == .pinned(501))
        #expect(nonRoot.allowedUID == 501)
        #expect(nonRoot.coresDirectory.path == HelperConfiguration.defaultCoresDirectoryPath)
        #expect(nonRoot.stateDirectory.path == HelperConfiguration.defaultStateDirectoryPath)
        #expect(nonRoot.logsDirectory.path == HelperConfiguration.defaultLogsDirectoryPath)
        #expect(nonRoot.autoStopSeconds == nil)
        #expect(!nonRoot.printVersionAndExit)
        #expect(!nonRoot.printHelpAndExit)

        // Root without --allowed-uid uses dynamic activeConsoleUser policy instead of pinning UID 0
        let asRoot = try HelperConfiguration.parse(
            arguments: ["MavlessokHelper"],
            effectiveUID: 0,
            processUID: 0
        )
        #expect(asRoot.peerUIDPolicy == .activeConsoleUser)
        #expect(asRoot.allowedUID == nil)

        // readConsoleOwnerUID returns nil for UID 0 (login window / root-owned paths like /dev/null)
        #expect(HelperConfiguration.readConsoleOwnerUID(at: "/dev/null") == nil)
        if getuid() != 0 {
            let userFileRoot = try makeTempRoot()
            defer { try? FileManager.default.removeItem(at: userFileRoot) }
            let userFile = userFileRoot.appendingPathComponent("console-sim", isDirectory: false)
            try Data("x".utf8).write(to: userFile)
            #expect(HelperConfiguration.readConsoleOwnerUID(at: userFile.path) == getuid())
        }

        // Explicit --allowed-uid pins that exact UID even when effectiveUID == 0
        let custom = try HelperConfiguration.parse(
            arguments: [
                "MavlessokHelper",
                "--socket-path", "/tmp/custom.sock",
                "--allowed-uid", "505",
                "--cores-dir", "/tmp/cores",
                "--state-dir", "/tmp/state",
                "--logs-dir", "/tmp/logs",
                "--auto-stop-seconds", "30",
                "--helper-version", "2.0.1"
            ],
            effectiveUID: 0,
            processUID: 0
        )
        #expect(custom.socketPath == "/tmp/custom.sock")
        #expect(custom.peerUIDPolicy == .pinned(505))
        #expect(custom.allowedUID == 505)
        #expect(custom.coresDirectory.path == "/tmp/cores")
        #expect(custom.stateDirectory.path == "/tmp/state")
        #expect(custom.logsDirectory.path == "/tmp/logs")
        #expect(custom.autoStopSeconds == 30)
        #expect(custom.helperVersion == "2.0.1")

        // Explicit --allowed-uid 0 is honored when explicitly specified
        let explicitRootUID = try HelperConfiguration.parse(
            arguments: ["MavlessokHelper", "--allowed-uid", "0"],
            effectiveUID: 0,
            processUID: 0
        )
        #expect(explicitRootUID.peerUIDPolicy == .pinned(0))
        #expect(explicitRootUID.allowedUID == 0)

        // --version and --help
        let versionOnly = try HelperConfiguration.parse(arguments: ["MavlessokHelper", "--version"])
        #expect(versionOnly.printVersionAndExit)
        let helpOnly = try HelperConfiguration.parse(arguments: ["MavlessokHelper", "--help"])
        #expect(helpOnly.printHelpAndExit)

        // Invalid flags
        #expect(throws: HelperCLIError.self) {
            _ = try HelperConfiguration.parse(arguments: ["MavlessokHelper", "--unknown-flag"])
        }
        #expect(throws: HelperCLIError.self) {
            _ = try HelperConfiguration.parse(arguments: ["MavlessokHelper", "--socket-path"])
        }
        #expect(throws: HelperCLIError.self) {
            _ = try HelperConfiguration.parse(arguments: ["MavlessokHelper", "--allowed-uid", "abc"])
        }
        #expect(throws: HelperCLIError.self) {
            _ = try HelperConfiguration.parse(arguments: ["MavlessokHelper", "--auto-stop-seconds", "0"])
        }
        #expect(throws: HelperCLIError.self) {
            _ = try HelperConfiguration.parse(arguments: ["MavlessokHelper", "--socket-path", "relative.sock"])
        }
    }

    @Test("CoreVersionParser extracts exact sing-box and xray version numbers")
    func coreVersionParsing() {
        let singBoxOutput = """
        sing-box version 1.13.21

        Environment: go1.26.5 darwin/arm64
        Tags: with_gvisor,with_quic,with_clash_api
        """
        #expect(CoreVersionParser.parseSingBoxVersion(singBoxOutput) == "1.13.21")
        #expect(CoreVersionParser.parseSingBoxVersion("") == nil)

        let xrayOutput = """
        Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.3 darwin/arm64)
        A unified platform for anti-censorship.
        """
        #expect(CoreVersionParser.parseXrayVersion(xrayOutput) == "26.11.9")
        #expect(CoreVersionParser.parseXrayVersion("   \n") == nil)
    }

    @Test("CoreVersionProber executes version commands and degrades gracefully when binaries are missing")
    func coreVersionProberWithExecutableStubs() async throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let singBoxStub = root.appendingPathComponent("sing-box")
        let xrayStub = root.appendingPathComponent("xray")

        try Data("#!/bin/sh\necho 'sing-box version 1.13.21'\n".utf8).write(to: singBoxStub)
        try Data("#!/bin/sh\necho 'Xray 26.11.9 (Xray, Penetrates Everything.)'\n".utf8).write(to: xrayStub)
        #expect(Darwin.chmod(singBoxStub.path, 0o755) == 0)
        #expect(Darwin.chmod(xrayStub.path, 0o755) == 0)

        let probed = await CoreVersionProber.probe(singBoxPath: singBoxStub.path, xrayPath: xrayStub.path)
        #expect(probed == CoreVersions(singBox: "1.13.21", xray: "26.11.9"))

        let missing = await CoreVersionProber.probe(
            singBoxPath: root.appendingPathComponent("missing-sing-box").path,
            xrayPath: root.appendingPathComponent("missing-xray").path
        )
        #expect(missing == CoreVersions(singBox: nil, xray: nil))
    }

    @Test("UnixSocketServer serializes concurrent command replies and push events without line interleaving")
    func unixSocketServerConcurrentWritesNeverInterleave() async throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let context = try makeSessionContext(root: root)
        let socketPath = makeTestSocketPath()
        defer { _ = Darwin.unlink(socketPath) }

        let server = UnixSocketServer(
            socketPath: socketPath,
            allowedUID: getuid(),
            sessionActor: context.session,
            logger: context.logger
        )
        try await server.start()

        let client = try TestUnixSocketClient(socketPath: socketPath)
        _ = try client.readEnvelope() // initial session_status

        // Interleave rapid status queries alongside connect/disconnect transitions
        try client.send(
            IPCEnvelope(
                id: 1,
                message: .connect(
                    ConnectPayload(url: Self.sampleVLESSURL, rules: .default, dataDir: context.dataDir.path, replace: false)
                )
            )
        )
        for requestID in UInt64(2)...UInt64(15) {
            try client.send(IPCEnvelope(id: requestID, message: .status))
        }
        try client.send(IPCEnvelope(id: 16, message: .disconnect))

        var receivedIDs = Set<UInt64>()
        for _ in 0..<60 {
            guard let envelope = try client.readEnvelope(timeoutSeconds: 3.0) else {
                break
            }
            if envelope.id > 0 {
                receivedIDs.insert(envelope.id)
            }
            if receivedIDs.count == 16 {
                break
            }
        }
        #expect(receivedIDs == Set(UInt64(1)...UInt64(16)))

        await server.stop()
        await context.session.shutdown()
    }

    @Test("MavlessokHelper binary runs --version, serves IPC over socket, and cleans up on SIGTERM")
    func liveHelperBinaryLifecycle() async throws {
        final class BundleMarker {}
        let buildDir = Bundle(for: BundleMarker.self).bundleURL.deletingLastPathComponent()
        let helperURL = buildDir.appendingPathComponent("MavlessokHelper")
        #expect(FileManager.default.isExecutableFile(atPath: helperURL.path))

        // 1. --version exits 0 and prints version string
        let versionProc = Process()
        versionProc.executableURL = helperURL
        versionProc.arguments = ["--version"]
        let versionOut = Pipe()
        versionProc.standardInput = FileHandle.nullDevice
        versionProc.standardOutput = versionOut
        versionProc.standardError = FileHandle.nullDevice
        try versionProc.run()
        versionProc.waitUntilExit()
        #expect(versionProc.terminationStatus == 0)
        let versionText = String(decoding: versionOut.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        #expect(versionText.contains("MavlessokHelper"))

        // 2. Live daemon process with temp state/logs/cores/socket + SIGTERM clean shutdown
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let coresDir = root.appendingPathComponent("cores", isDirectory: true)
        let stateDir = root.appendingPathComponent("state", isDirectory: true)
        let logsDir = root.appendingPathComponent("logs", isDirectory: true)
        try FileManager.default.createDirectory(at: coresDir, withIntermediateDirectories: true)

        let singBoxStub = coresDir.appendingPathComponent("sing-box")
        try Data("#!/bin/sh\necho 'sing-box version 1.13.21'\n".utf8).write(to: singBoxStub)
        #expect(Darwin.chmod(singBoxStub.path, 0o755) == 0)

        let socketPath = makeTestSocketPath()
        defer { _ = Darwin.unlink(socketPath) }

        let daemon = Process()
        daemon.executableURL = helperURL
        daemon.arguments = [
            "--socket-path", socketPath,
            "--allowed-uid", String(getuid()),
            "--cores-dir", coresDir.path,
            "--state-dir", stateDir.path,
            "--logs-dir", logsDir.path,
            "--auto-stop-seconds", "30",
            "--helper-version", "1.2.9-test"
        ]
        daemon.standardInput = FileHandle.nullDevice
        daemon.standardOutput = FileHandle.nullDevice
        daemon.standardError = FileHandle.nullDevice
        try daemon.run()
        defer {
            if daemon.isRunning {
                daemon.terminate()
                daemon.waitUntilExit()
            }
        }

        // Wait up to 3s for socket file to appear and accept connection
        var connectedClient: TestUnixSocketClient?
        let deadline = Date().addingTimeInterval(3.0)
        while Date() < deadline {
            if let client = try? TestUnixSocketClient(socketPath: socketPath) {
                connectedClient = client
                break
            }
            try await Task.sleep(for: .milliseconds(25))
        }

        let client = try #require(connectedClient)
        let initialStatus = try #require(try client.readEnvelope())
        #expect(initialStatus == IPCEnvelope(id: 0, message: .sessionStatus(.initial)))

        try client.send(IPCEnvelope(id: 1, message: .hello(HelperHelloPayload(appVersion: "1.2.9"))))
        let helloReply = try #require(try client.readEnvelope())
        #expect(helloReply.id == 1)
        guard case .helloReply(let reply) = helloReply.message else {
            Issue.record("Expected hello_reply from live MavlessokHelper, got \(helloReply.message)")
            return
        }
        #expect(reply.helperVersion == "1.2.9-test")
        #expect(reply.coreVersions == CoreVersions(singBox: "1.13.21", xray: nil))

        // Send SIGTERM and verify clean exit code 0 + socket cleanup
        daemon.terminate()
        let exitDeadline = Date().addingTimeInterval(3.0)
        while daemon.isRunning && Date() < exitDeadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        #expect(!daemon.isRunning)
        #expect(daemon.terminationStatus == 0)
        #expect(!FileManager.default.fileExists(atPath: socketPath))
        #expect(FileManager.default.fileExists(atPath: logsDir.appendingPathComponent("mavlessok-helper_latest.log").path))
    }

    // MARK: - Round 1 Regression Tests

    @Test("UnixSocketServer.stop() interrupts stalled slow-client write immediately without waiting for SO_SNDTIMEO")
    func unixSocketServerStopInterruptsStalledWrite() async throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let diagnosticBuffer = DiagnosticBuffer(capacity: 256)
        for index in 0..<256 {
            diagnosticBuffer.record(
                sessionID: UInt64(index + 1),
                kind: "verified_dns",
                dnsID: UInt16(index + 1),
                outbound: "remote-dns via proxy",
                mode: .rule
            )
        }

        let context = try makeSessionContext(root: root, diagnosticBuffer: diagnosticBuffer)
        let socketPath = makeTestSocketPath()
        defer { _ = Darwin.unlink(socketPath) }

        let server = UnixSocketServer(
            socketPath: socketPath,
            allowedUID: getuid(),
            sessionActor: context.session,
            logger: context.logger
        )
        try await server.start()

        let slowClient = try TestUnixSocketClient(socketPath: socketPath)
        _ = try slowClient.readEnvelope() // initial session_status

        // Send enough large diagnostics queries without draining replies to saturate the Unix socket buffer
        // and block Darwin.write inside ClientConnection.writeQueue.
        for requestID in UInt64(1)...UInt64(40) {
            try slowClient.send(IPCEnvelope(id: requestID, message: .diagnostics(DiagnosticsPayload(appVersion: "1.2.9"))))
        }

        try await Task.sleep(for: .milliseconds(150))

        let clock = ContinuousClock()
        let stopStart = clock.now
        await server.stop()
        let elapsed = clock.now - stopStart

        #expect(elapsed < .seconds(1.5))
        await context.session.shutdown()
    }

    @Test("UnixSocketServer.stop() during .starting awaits settlement and prevents overwriting .stopped with .running")
    func unixSocketServerStartStopRaceAndClientAcceptStress() async throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let context = try makeSessionContext(root: root)
        let socketPath = makeTestSocketPath()
        defer { _ = Darwin.unlink(socketPath) }

        let server = UnixSocketServer(
            socketPath: socketPath,
            allowedUID: getuid(),
            sessionActor: context.session,
            logger: context.logger
        )

        let gateState = OSAllocatedUnfairLock<(
            hookEntered: Bool,
            resumeStart: CheckedContinuation<Void, Never>?,
            resumedEarly: Bool
        )>(initialState: (false, nil, false))

        server.setBeforeListenHookForTesting {
            await withCheckedContinuation { continuation in
                let shouldResumeNow = gateState.withLock { state -> Bool in
                    state.hookEntered = true
                    if state.resumedEarly {
                        return true
                    }
                    state.resumeStart = continuation
                    return false
                }
                if shouldResumeNow {
                    continuation.resume()
                }
            }
        }

        let startTask = Task<Error?, Never> {
            do {
                try await server.start()
                return nil
            } catch {
                return error
            }
        }

        let deadline = ContinuousClock.now + .seconds(2)
        while !gateState.withLock({ $0.hookEntered }) && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(gateState.withLock { $0.hookEntered })
        #expect(FileManager.default.fileExists(atPath: socketPath))

        let stopFinished = OSAllocatedUnfairLock<Bool>(initialState: false)
        let stopTask = Task {
            await server.stop()
            stopFinished.withLock { $0 = true }
        }

        // stop() must wait while start() is still paused in .starting.
        try await Task.sleep(for: .milliseconds(60))
        #expect(!stopFinished.withLock { $0 })

        let resumeContinuation = gateState.withLock { state -> CheckedContinuation<Void, Never>? in
            if let cont = state.resumeStart {
                state.resumeStart = nil
                return cont
            }
            state.resumedEarly = true
            return nil
        }
        resumeContinuation?.resume()

        let startError = await startTask.value
        await stopTask.value
        #expect(stopFinished.withLock { $0 })
        #expect((startError as? UnixSocketServerError) == .cancelledByStop)
        #expect(!FileManager.default.fileExists(atPath: socketPath))

        // Subsequent start() after stop() must remain rejected with .alreadyStarted.
        await #expect(throws: UnixSocketServerError.alreadyStarted) {
            try await server.start()
        }

        // Rapid start/stop cycles with active client connects must not crash or double-close descriptors.
        for _ in 0..<8 {
            let cycleSocket = makeTestSocketPath()
            defer { _ = Darwin.unlink(cycleSocket) }
            let cycleServer = UnixSocketServer(
                socketPath: cycleSocket,
                allowedUID: getuid(),
                sessionActor: context.session,
                logger: context.logger
            )
            try await cycleServer.start()
            let client = try? TestUnixSocketClient(socketPath: cycleSocket)
            _ = try? client?.readEnvelope(timeoutSeconds: 0.2)
            await cycleServer.stop()
        }

        await context.session.shutdown()
    }

    @Test("UnixSocketServer activeConsoleUser policy rejects nil/0/mismatched UID and accepts matching console UID")
    func unixSocketServerDynamicActiveConsoleUserPolicy() async throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let context = try makeSessionContext(root: root, useCacheDirectory: true)
        let socketPath = makeTestSocketPath()
        defer { _ = Darwin.unlink(socketPath) }

        let consoleUID = OSAllocatedUnfairLock<uid_t?>(initialState: nil)
        let server = UnixSocketServer(
            socketPath: socketPath,
            peerUIDPolicy: .activeConsoleUser,
            sessionActor: context.session,
            logger: context.logger,
            consoleUIDProvider: { consoleUID.withLock { $0 } }
        )
        try await server.start()

        // 1. Login window (nil) -> rejected
        let clientNil = try TestUnixSocketClient(socketPath: socketPath)
        #expect(try clientNil.readEnvelope(timeoutSeconds: 2.0) == nil)

        // 2. Console UID 0 -> rejected
        consoleUID.withLock { $0 = 0 }
        let clientZero = try TestUnixSocketClient(socketPath: socketPath)
        #expect(try clientZero.readEnvelope(timeoutSeconds: 2.0) == nil)

        // 3. Different console user -> rejected
        consoleUID.withLock { $0 = getuid() &+ 1 }
        let clientOther = try TestUnixSocketClient(socketPath: socketPath)
        #expect(try clientOther.readEnvelope(timeoutSeconds: 2.0) == nil)

        // 4. Desktop user logs in -> accepted and data_dir validated against live peer UID
        consoleUID.withLock { $0 = getuid() }
        let clientValid = try TestUnixSocketClient(socketPath: socketPath)
        let initialPush = try #require(try clientValid.readEnvelope())
        #expect(initialPush.id == 0)

        try clientValid.send(IPCEnvelope(id: 1, message: .hello(HelperHelloPayload(appVersion: "1.2.9"))))
        let helloReply = try #require(try clientValid.readEnvelope())
        #expect(helloReply.id == 1)

        try clientValid.send(
            IPCEnvelope(
                id: 2,
                message: .connect(
                    ConnectPayload(url: Self.sampleVLESSURL, rules: .default, dataDir: context.dataDir.path, replace: false)
                )
            )
        )
        var connectReply: IPCCommandResult?
        for _ in 0..<20 {
            let envelope = try #require(try clientValid.readEnvelope())
            if envelope.id == 2, case .commandResult(let result) = envelope.message {
                connectReply = result
                break
            }
        }
        #expect(connectReply?.ok == true)

        await server.stop()
        await context.session.shutdown()
    }

    @Test("UnixSocketServer surfaces startup dns_restore failure in initial session_status, hello_reply, and status_reply")
    func unixSocketServerSurfacesStartupDNSRestoreFailure() async throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let context = try makeSessionContext(root: root)
        await context.session.recordStartupDNSRestoreFailure("journal locked on boot")

        let socketPath = makeTestSocketPath()
        defer { _ = Darwin.unlink(socketPath) }

        let server = UnixSocketServer(
            socketPath: socketPath,
            allowedUID: getuid(),
            sessionActor: context.session,
            logger: context.logger
        )
        try await server.start()

        let client = try TestUnixSocketClient(socketPath: socketPath)
        let initialPush = try #require(try client.readEnvelope())
        let expectedStatus = SessionStatus(
            sessionID: 0,
            revision: 1,
            phase: .failed,
            stage: .dnsRestore,
            detail: "journal locked on boot"
        )
        #expect(initialPush == IPCEnvelope(id: 0, message: .sessionStatus(expectedStatus)))

        try client.send(IPCEnvelope(id: 1, message: .hello(HelperHelloPayload(appVersion: "1.2.9"))))
        let helloEnvelope = try #require(try client.readEnvelope())
        guard case .helloReply(let reply) = helloEnvelope.message else {
            Issue.record("Expected hello_reply, got \(helloEnvelope.message)")
            await server.stop()
            await context.session.shutdown()
            return
        }
        #expect(reply.status == expectedStatus)

        try client.send(IPCEnvelope(id: 2, message: .status))
        let statusEnvelope = try #require(try client.readEnvelope())
        #expect(statusEnvelope == IPCEnvelope(id: 2, message: .statusReply(expectedStatus)))

        await server.stop()
        await context.session.shutdown()

        // Also verify the live MavlessokHelper binary surfaces failed/dns_restore when dns-restore.json is corrupt.
        final class BinaryMarker {}
        let buildDir = Bundle(for: BinaryMarker.self).bundleURL.deletingLastPathComponent()
        let helperURL = buildDir.appendingPathComponent("MavlessokHelper")
        let coresDir = root.appendingPathComponent("live-cores", isDirectory: true)
        let stateDir = root.appendingPathComponent("live-state", isDirectory: true)
        let logsDir = root.appendingPathComponent("live-logs", isDirectory: true)
        try FileManager.default.createDirectory(at: coresDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: stateDir, withIntermediateDirectories: true)
        try Data("{corrupt-journal".utf8).write(to: stateDir.appendingPathComponent("dns-restore.json"))

        let liveSocketPath = makeTestSocketPath()
        defer { _ = Darwin.unlink(liveSocketPath) }

        let daemon = Process()
        daemon.executableURL = helperURL
        daemon.arguments = [
            "--socket-path", liveSocketPath,
            "--allowed-uid", String(getuid()),
            "--cores-dir", coresDir.path,
            "--state-dir", stateDir.path,
            "--logs-dir", logsDir.path,
            "--auto-stop-seconds", "30"
        ]
        daemon.standardInput = FileHandle.nullDevice
        daemon.standardOutput = FileHandle.nullDevice
        daemon.standardError = FileHandle.nullDevice
        try daemon.run()
        defer {
            if daemon.isRunning {
                daemon.terminate()
                daemon.waitUntilExit()
            }
        }

        var connectedLiveClient: TestUnixSocketClient?
        let deadline = Date().addingTimeInterval(3.0)
        while Date() < deadline {
            if let liveClient = try? TestUnixSocketClient(socketPath: liveSocketPath) {
                connectedLiveClient = liveClient
                break
            }
            try await Task.sleep(for: .milliseconds(25))
        }

        let liveClient = try #require(connectedLiveClient)
        let livePush = try #require(try liveClient.readEnvelope())
        guard case .sessionStatus(let liveStatus) = livePush.message else {
            Issue.record("Expected session_status push, got \(livePush.message)")
            return
        }
        #expect(liveStatus.sessionID == 0)
        #expect(liveStatus.phase == .failed)
        #expect(liveStatus.stage == .dnsRestore)
        #expect(!liveStatus.detail.isEmpty)

        try liveClient.send(IPCEnvelope(id: 1, message: .hello(HelperHelloPayload(appVersion: "1.2.9"))))
        let liveHello = try #require(try liveClient.readEnvelope())
        guard case .helloReply(let liveReply) = liveHello.message else {
            Issue.record("Expected hello_reply, got \(liveHello.message)")
            return
        }
        #expect(liveReply.status == liveStatus)

        daemon.terminate()
        let exitDeadline = Date().addingTimeInterval(3.0)
        while daemon.isRunning && Date() < exitDeadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        #expect(!daemon.isRunning)
    }

    @Test("prepareSocketParentDirectory rejects leaf symlinks, ancestor symlinks, and world-writable directories")
    func prepareSocketParentDirectoryRejectsSymlinksAndUnsafeDirs() async throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let shortRoot = URL(
            fileURLWithPath: "/private/tmp/mavlessok-dir-\(getpid())-\(UUID().uuidString.prefix(6))",
            isDirectory: true
        )
        try FileManager.default.createDirectory(at: shortRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: shortRoot) }

        let context = try makeSessionContext(root: root)

        let realDir = shortRoot.appendingPathComponent("real", isDirectory: true)
        try FileManager.default.createDirectory(at: realDir, withIntermediateDirectories: true)

        // 1. Leaf socket parent is a symlink -> rejected
        let leafSymlinkDir = shortRoot.appendingPathComponent("leaf-lnk", isDirectory: false)
        try FileManager.default.createSymbolicLink(at: leafSymlinkDir, withDestinationURL: realDir)
        let leafSymlinkServer = UnixSocketServer(
            socketPath: leafSymlinkDir.appendingPathComponent("h.sock").path,
            allowedUID: getuid(),
            sessionActor: context.session,
            logger: context.logger
        )
        do {
            try await leafSymlinkServer.start()
            Issue.record("Expected insecureSocketDirectory for leaf symlink")
        } catch let error as UnixSocketServerError {
            guard case .insecureSocketDirectory = error else {
                Issue.record("Expected insecureSocketDirectory, got \(error)")
                return
            }
        }

        // 2. Ancestor directory is a symlink -> rejected
        let ancestorSubSock = leafSymlinkDir.appendingPathComponent("sub/h.sock").path
        let ancestorSymlinkServer = UnixSocketServer(
            socketPath: ancestorSubSock,
            allowedUID: getuid(),
            sessionActor: context.session,
            logger: context.logger
        )
        do {
            try await ancestorSymlinkServer.start()
            Issue.record("Expected insecureSocketDirectory for ancestor symlink")
        } catch let error as UnixSocketServerError {
            guard case .insecureSocketDirectory = error else {
                Issue.record("Expected insecureSocketDirectory, got \(error)")
                return
            }
        }

        // 3. World-writable without sticky bit -> rejected
        let unsafeDir = shortRoot.appendingPathComponent("unsafe", isDirectory: true)
        try FileManager.default.createDirectory(at: unsafeDir, withIntermediateDirectories: true)
        #expect(Darwin.chmod(unsafeDir.path, 0o777) == 0)
        let unsafeDirServer = UnixSocketServer(
            socketPath: unsafeDir.appendingPathComponent("h.sock").path,
            allowedUID: getuid(),
            sessionActor: context.session,
            logger: context.logger
        )
        do {
            try await unsafeDirServer.start()
            Issue.record("Expected insecureSocketDirectory for world-writable dir")
        } catch let error as UnixSocketServerError {
            guard case .insecureSocketDirectory = error else {
                Issue.record("Expected insecureSocketDirectory, got \(error)")
                return
            }
        }

        // 4. Non-directory file as parent -> rejected
        let regularParent = shortRoot.appendingPathComponent("reg", isDirectory: false)
        try Data("x".utf8).write(to: regularParent)
        let regularParentServer = UnixSocketServer(
            socketPath: regularParent.appendingPathComponent("h.sock").path,
            allowedUID: getuid(),
            sessionActor: context.session,
            logger: context.logger
        )
        do {
            try await regularParentServer.start()
            Issue.record("Expected insecureSocketDirectory for non-directory parent")
        } catch let error as UnixSocketServerError {
            guard case .insecureSocketDirectory = error else {
                Issue.record("Expected insecureSocketDirectory, got \(error)")
                return
            }
        }

        await context.session.shutdown()
    }

    @Test("UnixSocketServer with cacheDirectory never writes into user dataDir across connect and refresh")
    func unixSocketServerWithCacheDirectoryLeavesUserDataDirUntouched() async throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let context = try makeSessionContext(root: root, useCacheDirectory: true)
        let cacheDir = try #require(context.cacheDir)
        let socketPath = makeTestSocketPath()
        defer { _ = Darwin.unlink(socketPath) }

        let server = UnixSocketServer(
            socketPath: socketPath,
            allowedUID: getuid(),
            sessionActor: context.session,
            logger: context.logger
        )
        try await server.start()

        let client = try TestUnixSocketClient(socketPath: socketPath)
        _ = try client.readEnvelope() // initial session_status

        // First connect
        try client.send(
            IPCEnvelope(
                id: 1,
                message: .connect(
                    ConnectPayload(url: Self.sampleVLESSURL, rules: .default, dataDir: context.dataDir.path, replace: false)
                )
            )
        )
        var firstConnectOK = false
        for _ in 0..<20 {
            let envelope = try #require(try client.readEnvelope())
            if envelope.id == 1, case .commandResult(let res) = envelope.message {
                firstConnectOK = res.ok
                break
            }
        }
        #expect(firstConnectOK)
        #expect(try FileManager.default.contentsOfDirectory(atPath: context.dataDir.path).isEmpty)
        #expect(FileManager.default.fileExists(atPath: cacheDir.appendingPathComponent("inside.json").path))

        // Second connect(replace: true) + refresh still pass PathSecurity and keep dataDir clean
        try client.send(
            IPCEnvelope(
                id: 2,
                message: .refresh(RefreshPayload(rules: .default, dataDir: context.dataDir.path))
            )
        )
        var refreshOK = false
        for _ in 0..<20 {
            let envelope = try #require(try client.readEnvelope())
            if envelope.id == 2, case .commandResult(let res) = envelope.message {
                refreshOK = res.ok
                break
            }
        }
        #expect(refreshOK)
        #expect(try FileManager.default.contentsOfDirectory(atPath: context.dataDir.path).isEmpty)

        await server.stop()
        await context.session.shutdown()
    }

    @Test("HelperConfiguration validates CLI directory/prefix flags and UnixSocketServer enforces segment boundaries")
    func cliDirectoryFlagsAndClientPrefixBoundaryEnforcement() async throws {
        // 1. --cores-dir, --state-dir, --logs-dir, --allowed-client-prefix, --socket-path reject relative, root '/', '.', '..', and NUL.
        for flag in ["--cores-dir", "--state-dir", "--logs-dir", "--allowed-client-prefix", "--socket-path"] {
            for badValue in ["relative/path", "/", "/.", "/..", "/tmp/./sub", "/tmp/../etc", "/tmp/bad\0path"] {
                #expect(throws: HelperCLIError.self) {
                    _ = try HelperConfiguration.parse(arguments: ["MavlessokHelper", flag, badValue])
                }
            }
        }

        // 2. Pure segment boundary matching: /tmp/foo MUST NOT match /tmp/foobar/evil.
        #expect(UnixSocketServer.executablePath("/tmp/foo/client", matchesPrefix: "/tmp/foo"))
        #expect(UnixSocketServer.executablePath("/tmp/foo", matchesPrefix: "/tmp/foo"))
        #expect(UnixSocketServer.executablePath("/tmp/foo/client", matchesPrefix: "/tmp/foo/"))
        #expect(!UnixSocketServer.executablePath("/tmp/foobar/evil", matchesPrefix: "/tmp/foo"))
        #expect(!UnixSocketServer.executablePath("/tmp/foobar/evil", matchesPrefix: "/tmp/foo/"))
        #expect(!UnixSocketServer.executablePath("/tmp/foo", matchesPrefix: "/tmp/foo/"))
        #expect(!UnixSocketServer.executablePath("/tmp/foo/client", matchesPrefix: "/"))

        // 3. Live UnixSocketServer peer verification rejects a truncated segment prefix of our own executable path.
        var pathBuffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let pathLen = Darwin.proc_pidpath(getpid(), &pathBuffer, UInt32(pathBuffer.count))
        #expect(pathLen > 0)
        let ownPath = String(decoding: pathBuffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        let partialExecutablePrefix = String(ownPath.dropLast())
        #expect(ownPath.hasPrefix(partialExecutablePrefix))
        #expect(!UnixSocketServer.executablePath(ownPath, matchesPrefix: partialExecutablePrefix))

        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let context = try makeSessionContext(root: root)
        let socketPath = makeTestSocketPath()
        defer { _ = Darwin.unlink(socketPath) }

        let rejectingServer = UnixSocketServer(
            socketPath: socketPath,
            allowedUID: getuid(),
            sessionActor: context.session,
            logger: context.logger,
            allowedClientExecutablePrefixes: [partialExecutablePrefix]
        )
        try await rejectingServer.start()
        let rejectedClient = try TestUnixSocketClient(socketPath: socketPath)
        #expect(try rejectedClient.readEnvelope(timeoutSeconds: 2.0) == nil)
        await rejectingServer.stop()

        let ownDirPrefix = URL(fileURLWithPath: ownPath).deletingLastPathComponent().path
        let acceptingServer = UnixSocketServer(
            socketPath: socketPath,
            allowedUID: getuid(),
            sessionActor: context.session,
            logger: context.logger,
            allowedClientExecutablePrefixes: [ownDirPrefix]
        )
        try await acceptingServer.start()
        let acceptedClient = try TestUnixSocketClient(socketPath: socketPath)
        let initialPush = try #require(try acceptedClient.readEnvelope(timeoutSeconds: 2.0))
        #expect(initialPush.id == 0)
        await acceptingServer.stop()
        await context.session.shutdown()
    }

    @Test("UnixSocketServer executes pipelined mutating commands strictly in wire arrival order and awaits in-flight commands on stop")
    func unixSocketServerPipelinedCommandsPreserveWireOrderAndAwaitStop() async throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let context = try makeSessionContext(root: root)
        let socketPath = makeTestSocketPath()
        defer { _ = Darwin.unlink(socketPath) }

        let server = UnixSocketServer(
            socketPath: socketPath,
            allowedUID: getuid(),
            sessionActor: context.session,
            logger: context.logger
        )
        try await server.start()

        let client = try TestUnixSocketClient(socketPath: socketPath)
        _ = try client.readEnvelope() // initial session_status

        // Pipeline [connect(1), status(2), disconnect(3), status(4)] in a single raw write across repeated cycles.
        for cycle in 0..<6 {
            let baseID = UInt64(cycle * 4 + 1)
            let envelopes = [
                IPCEnvelope(
                    id: baseID,
                    message: .connect(
                        ConnectPayload(url: Self.sampleVLESSURL, rules: .default, dataDir: context.dataDir.path, replace: false)
                    )
                ),
                IPCEnvelope(id: baseID + 1, message: .status),
                IPCEnvelope(id: baseID + 2, message: .disconnect),
                IPCEnvelope(id: baseID + 3, message: .status)
            ]
            var wireBatch = Data()
            for env in envelopes {
                wireBatch.append(try env.encodeNDJSONLine())
            }
            try client.sendRaw(wireBatch)

            var replyByID: [UInt64: IPCMessage] = [:]
            for _ in 0..<40 where replyByID.count < 4 {
                guard let env = try client.readEnvelope(timeoutSeconds: 3.0) else { break }
                if env.id >= baseID && env.id <= baseID + 3 {
                    replyByID[env.id] = env.message
                }
            }
            #expect(replyByID.count == 4)

            guard case .commandResult(let connectRes) = replyByID[baseID],
                  case .statusReply(let midStatus) = replyByID[baseID + 1],
                  case .commandResult(let disconnectRes) = replyByID[baseID + 2],
                  case .statusReply(let finalStatus) = replyByID[baseID + 3]
            else {
                Issue.record("Missing expected replies for cycle \(cycle)")
                break
            }
            #expect(connectRes.ok)
            #expect(connectRes.status.phase == .ready)
            #expect(midStatus.phase == .ready)
            #expect(disconnectRes.ok)
            #expect(disconnectRes.status.phase == .disconnected)
            #expect(finalStatus.phase == .disconnected)
            #expect(await context.session.currentStatus().phase == .disconnected)
        }

        // Verify stop() cancels and awaits any in-flight command consumer cleanly.
        try client.send(
            IPCEnvelope(
                id: 999,
                message: .connect(
                    ConnectPayload(url: Self.sampleVLESSURL, rules: .default, dataDir: context.dataDir.path, replace: false)
                )
            )
        )
        await server.stop()
        await context.session.shutdown()
    }

    @Test("CoreVersionProber completes 50 sequential and 50 concurrent fast-exit subprocess probes cleanly")
    func coreVersionProber50IterationStress() async throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let singBoxStub = root.appendingPathComponent("sing-box")
        let xrayStub = root.appendingPathComponent("xray")
        try Data("#!/bin/sh\necho 'sing-box version 1.13.21'\n".utf8).write(to: singBoxStub)
        try Data("#!/bin/sh\necho 'Xray 26.11.9 (Xray)'\n".utf8).write(to: xrayStub)
        #expect(Darwin.chmod(singBoxStub.path, 0o755) == 0)
        #expect(Darwin.chmod(xrayStub.path, 0o755) == 0)

        for _ in 0..<50 {
            let versions = await CoreVersionProber.probe(singBoxPath: singBoxStub.path, xrayPath: xrayStub.path)
            #expect(versions == CoreVersions(singBox: "1.13.21", xray: "26.11.9"))
        }

        let concurrentResults = await withTaskGroup(of: CoreVersions.self) { group in
            for _ in 0..<50 {
                group.addTask {
                    await CoreVersionProber.probe(singBoxPath: singBoxStub.path, xrayPath: xrayStub.path)
                }
            }
            var all: [CoreVersions] = []
            for await item in group {
                all.append(item)
            }
            return all
        }
        #expect(concurrentResults.count == 50)
        #expect(concurrentResults.allSatisfy { $0 == CoreVersions(singBox: "1.13.21", xray: "26.11.9") })
    }
}
