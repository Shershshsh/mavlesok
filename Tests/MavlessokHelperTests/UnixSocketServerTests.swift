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

    private func makeSessionContext(root: URL) throws -> (
        session: SessionActor,
        logger: RollingLogger,
        dataDir: URL,
        logsDir: URL,
        coreStartCount: OSAllocatedUnfairLock<Int>
    ) {
        let dataDir = root.appendingPathComponent("data", isDirectory: true)
        let configDir = root.appendingPathComponent("tmpcfg", isDirectory: true)
        let logsDir = root.appendingPathComponent("logs", isDirectory: true)
        try FileManager.default.createDirectory(at: dataDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: configDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: logsDir, withIntermediateDirectories: true)

        let logger = RollingLogger(logsDirectory: logsDir)
        let startCount = OSAllocatedUnfairLock<Int>(initialState: 0)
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
            network: StubNetworkController(utunState: utunState),
            logger: logger,
            dnsProbe: SucceedingDnsProbe(),
            portAllocator: StubPortAllocator(),
            ruleSetManager: StubRuleSetManager(),
            coreFactory: { _, _, _, _, _ in
                startCount.withLock { $0 += 1 }
                return StubCoreProcess(utunState: utunState)
            }
        )
        return (session, logger, dataDir, logsDir, startCount)
    }

    // MARK: - PathSecurity

    @Test("PathSecurity rejects empty, relative, NUL, traversal, symlink, wrong-UID, and world-writable paths")
    func pathSecurityRejectsUnsafePaths() throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let validDir = root.appendingPathComponent("valid-data", isDirectory: true)
        try FileManager.default.createDirectory(at: validDir, withIntermediateDirectories: true)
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
    }

    @Test("PathSecurity validates internal data files and rejects symlink escapes inside dataDir")
    func pathSecurityRejectsSymlinkEscapesInsideDataDir() throws {
        let root = try makeTempRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let uid = getuid()
        let dataDir = root.appendingPathComponent("data", isDirectory: true)
        let geoDir = RuleSetManager.cacheDirectory(in: dataDir)
        try FileManager.default.createDirectory(at: geoDir, withIntermediateDirectories: true)

        let outsideSecret = root.appendingPathComponent("secret.json", isDirectory: false)
        try Data("{}".utf8).write(to: outsideSecret)

        let insideURL = dataDir.appendingPathComponent("inside.json")
        let outsideURL = dataDir.appendingPathComponent("outside.json")
        let srsURL = geoDir.appendingPathComponent("geosite-telegram.srs")

        // Valid regular files pass
        try Data("{}".utf8).write(to: insideURL)
        try Data("{}".utf8).write(to: outsideURL)
        try Data([0x01, 0x02]).write(to: srsURL)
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

    @Test("HelperConfiguration parses CLI flags, defaults, root console UID fallback, and rejects invalid arguments")
    func helperConfigurationParsing() throws {
        // Non-root defaults
        let nonRoot = try HelperConfiguration.parse(
            arguments: ["MavlessokHelper"],
            effectiveUID: 501,
            processUID: 501,
            consoleUIDProvider: { 502 }
        )
        #expect(nonRoot.socketPath == IPCProtocolConstants.socketPath)
        #expect(nonRoot.allowedUID == 501)
        #expect(nonRoot.coresDirectory.path == HelperConfiguration.defaultCoresDirectoryPath)
        #expect(nonRoot.stateDirectory.path == HelperConfiguration.defaultStateDirectoryPath)
        #expect(nonRoot.logsDirectory.path == HelperConfiguration.defaultLogsDirectoryPath)
        #expect(nonRoot.autoStopSeconds == nil)
        #expect(!nonRoot.printVersionAndExit)
        #expect(!nonRoot.printHelpAndExit)

        // Root falls back to /dev/console UID
        let asRoot = try HelperConfiguration.parse(
            arguments: ["MavlessokHelper"],
            effectiveUID: 0,
            processUID: 0,
            consoleUIDProvider: { 503 }
        )
        #expect(asRoot.allowedUID == 503)

        // Explicit flags override defaults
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
            processUID: 0,
            consoleUIDProvider: { 501 }
        )
        #expect(custom.socketPath == "/tmp/custom.sock")
        #expect(custom.allowedUID == 505)
        #expect(custom.coresDirectory.path == "/tmp/cores")
        #expect(custom.stateDirectory.path == "/tmp/state")
        #expect(custom.logsDirectory.path == "/tmp/logs")
        #expect(custom.autoStopSeconds == 30)
        #expect(custom.helperVersion == "2.0.1")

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
        versionProc.standardOutput = versionOut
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
}
