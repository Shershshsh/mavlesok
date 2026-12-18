import Darwin
import Foundation
import MavlessokCore
import Testing

@Suite("DnsProbePacket, CoreLogObserver, XrayAccessLogParser & Tier 2 Live Cores")
struct ProbeAndCoreObserverTests {
    // MARK: - DnsProbePacket

    @Test("DnsProbePacket builds valid A query for example.com and validates responses")
    func dnsProbePacketBuildAndValidate() throws {
        let query = try DnsProbePacket.buildAQuery(domain: "example.com", id: 0x1234)

        let expectedQuery = Data([
            0x12, 0x34, // ID
            0x01, 0x00, // Flags: RD=1
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x00, // ANCOUNT = 0
            0x00, 0x00, // NSCOUNT = 0
            0x00, 0x00, // ARCOUNT = 0
            0x07, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, // 7 "example"
            0x03, 0x63, 0x6F, 0x6D, // 3 "com"
            0x00, // Root terminator
            0x00, 0x01, // QTYPE = A
            0x00, 0x01  // QCLASS = IN
        ])
        #expect(query == expectedQuery)

        // Valid response (longer than query, matching ID, QR=1, TC=0, RCODE=0, ANCOUNT=1)
        let validResponse = makeDNSResponse(
            id: 0x1234,
            flagsHigh: 0x81, // QR=1, RD=1
            flagsLow: 0x80,  // RA=1, RCODE=0
            qdCount: 1,
            anCount: 1,
            questionLength: query.count - 12,
            answerPayloadLength: 16
        )
        #expect(DnsProbePacket.isValidResponse(validResponse, expectedID: 0x1234, requestLength: query.count))

        // Valid response when passed as a Data slice with non-zero startIndex
        let prefixed = Data([0xAA, 0xBB]) + validResponse
        let slice = prefixed.dropFirst(2)
        #expect(DnsProbePacket.isValidResponse(slice, expectedID: 0x1234, requestLength: query.count))

        // Wrong transaction ID
        let wrongID = makeDNSResponse(
            id: 0x1235,
            flagsHigh: 0x81,
            flagsLow: 0x80,
            qdCount: 1,
            anCount: 1,
            questionLength: query.count - 12,
            answerPayloadLength: 16
        )
        #expect(!DnsProbePacket.isValidResponse(wrongID, expectedID: 0x1234, requestLength: query.count))

        // QR=0 (query rather than response)
        let qrZero = makeDNSResponse(
            id: 0x1234,
            flagsHigh: 0x01,
            flagsLow: 0x00,
            qdCount: 1,
            anCount: 1,
            questionLength: query.count - 12,
            answerPayloadLength: 16
        )
        #expect(!DnsProbePacket.isValidResponse(qrZero, expectedID: 0x1234, requestLength: query.count))

        // TC=1 (truncated bit set)
        let truncatedBitSet = makeDNSResponse(
            id: 0x1234,
            flagsHigh: 0x83, // QR=1, TC=1, RD=1
            flagsLow: 0x80,
            qdCount: 1,
            anCount: 1,
            questionLength: query.count - 12,
            answerPayloadLength: 16
        )
        #expect(!DnsProbePacket.isValidResponse(truncatedBitSet, expectedID: 0x1234, requestLength: query.count))

        // RCODE != 0 (NXDOMAIN = 3)
        let nonZeroRCode = makeDNSResponse(
            id: 0x1234,
            flagsHigh: 0x81,
            flagsLow: 0x83, // RA=1, RCODE=3
            qdCount: 1,
            anCount: 1,
            questionLength: query.count - 12,
            answerPayloadLength: 16
        )
        #expect(!DnsProbePacket.isValidResponse(nonZeroRCode, expectedID: 0x1234, requestLength: query.count))

        // ANCOUNT == 0
        let zeroAnswers = makeDNSResponse(
            id: 0x1234,
            flagsHigh: 0x81,
            flagsLow: 0x80,
            qdCount: 1,
            anCount: 0,
            questionLength: query.count - 12,
            answerPayloadLength: 16
        )
        #expect(!DnsProbePacket.isValidResponse(zeroAnswers, expectedID: 0x1234, requestLength: query.count))

        // Truncated length <= requestLength
        let equalLength = validResponse.prefix(query.count)
        #expect(!DnsProbePacket.isValidResponse(equalLength, expectedID: 0x1234, requestLength: query.count))

        let shortHeaderOnly = validResponse.prefix(12)
        #expect(!DnsProbePacket.isValidResponse(shortHeaderOnly, expectedID: 0x1234, requestLength: query.count))

        let tooShortForHeader = validResponse.prefix(11)
        #expect(!DnsProbePacket.isValidResponse(tooShortForHeader, expectedID: 0x1234, requestLength: 5))
    }

    @Test("DnsProbePacket validates domain length <= 253, label length 1...63, and rejects empty or invalid labels")
    func dnsProbePacketDomainValidation() throws {
        // Max valid label (63) and max valid domain (253 = 63+1+63+1+63+1+61)
        let label63 = String(repeating: "a", count: 63)
        let label61 = String(repeating: "b", count: 61)
        let maxDomain253 = "\(label63).\(label63).\(label63).\(label61)"
        #expect(maxDomain253.utf8.count == 253)
        let maxPacket = try DnsProbePacket.buildAQuery(domain: maxDomain253, id: 0x0001)
        #expect(maxPacket.count == 12 + 255 + 4)

        let invalidDomains = [
            "",
            ".",
            ".example.com",
            "example.com.",
            "example..com",
            String(repeating: "a", count: 64) + ".com",
            "\(label63).\(label63).\(label63).\(String(repeating: "b", count: 62))", // 254 bytes
            "bad domain.com",
            "https://example.com",
            "пример.рф"
        ]

        for invalid in invalidDomains {
            #expect(throws: Error.self) {
                try DnsProbePacket.buildAQuery(domain: invalid, id: 1)
            }
        }
    }

    // MARK: - CoreLogObserver

    @Test("reads_the_start_signal_with_and_without_terminal_colors")
    func reads_the_start_signal_with_and_without_terminal_colors() {
        // ANSI color with [0001] elapsed tag (timestamp: false)
        var ansiElapsed = CoreLogObserver()
        ansiElapsed.observeLine("\u{1B}[36mINFO\u{1B}[0m[0001] sing-box started (0.02s)", core: .singBox)
        #expect(ansiElapsed.state.ready)
        #expect(ansiElapsed.state.fatal == nil)

        // ANSI color with timestamp: true
        var ansiTimestamped = CoreLogObserver()
        ansiTimestamped.observeLine("+0400 2026-12-11 00:33:24 \u{1B}[36mINFO\u{1B}[0m sing-box started (0.02s)", core: .singBox)
        #expect(ansiTimestamped.state.ready)

        // Plain without colors (timestamp: true and timestamp: false)
        var plainTimestamped = CoreLogObserver()
        plainTimestamped.observeLine("+0400 2026-12-11 00:33:24 INFO sing-box started (0.02s)", core: .singBox)
        #expect(plainTimestamped.state.ready)

        var plainElapsed = CoreLogObserver()
        plainElapsed.observeLine("INFO[0000] sing-box started (0.01s)", core: .singBox)
        #expect(plainElapsed.state.ready)

        // Non-INFO prefixes and unrelated INFO lines must NOT mark ready
        var nonReady = CoreLogObserver()
        nonReady.observeLine("\u{1B}[33mWARN\u{1B}[0m[0001] sing-box started (0.02s)", core: .singBox)
        nonReady.observeLine("+0400 2026-12-11 00:33:24 DEBUG sing-box started (0.02s)", core: .singBox)
        nonReady.observeLine("MYINFO sing-box started (0.02s)", core: .singBox)
        nonReady.observeLine("+0400 2026-12-11 00:33:24 INFO inbound/tun[tun-in]: started", core: .singBox)
        #expect(nonReady.state == CoreSignalState())
    }

    @Test("sing-box CoreLogObserver handles FATAL truncation to 500 chars and idempotent route transitions")
    func singBoxFatalAndRouteSignals() {
        var observer = CoreLogObserver()

        observer.observeLine("+0400 2026-12-11 00:33:24 INFO network: missing default interface", core: .singBox)
        #expect(observer.state.route == false)
        #expect(observer.state.routeGeneration == 1)

        // Repeated missing default interface is idempotent (routeGeneration stays 1)
        observer.observeLine("+0400 2026-12-11 00:33:25 INFO network: missing default interface", core: .singBox)
        #expect(observer.state.route == false)
        #expect(observer.state.routeGeneration == 1)

        // Updated default interface increments generation
        observer.observeLine("+0400 2026-12-11 00:33:26 INFO network: updated default interface en0, index 11", core: .singBox)
        #expect(observer.state.route == true)
        #expect(observer.state.routeGeneration == 2)

        // Subsequent interface switch increments generation again even though route was already true
        observer.observeLine("+0400 2026-12-11 00:33:27 INFO network: updated default interface en7, index 14", core: .singBox)
        #expect(observer.state.route == true)
        #expect(observer.state.routeGeneration == 3)

        // FATAL with ANSI and > 500 chars gets ANSI-stripped and truncated to 500 chars
        let longBody = String(repeating: "x", count: 600)
        observer.observeLine("\u{1B}[31mFATAL\u{1B}[0m[0000] \(longBody)", core: .singBox)
        let fatal = observer.state.fatal
        #expect(fatal != nil)
        #expect(fatal?.count == 500)
        #expect(fatal?.hasPrefix("FATAL[0000] ") == true)
        #expect(fatal?.contains("\u{1B}") == false)
    }

    @Test("reads_start_and_route_signals for Xray")
    func reads_start_and_route_signals() {
        var observer = CoreLogObserver()

        observer.observeLine("2026/12/11 00:33:52.444399 [Info] core: Xray 26.11.9 starting", core: .xray)
        #expect(!observer.state.ready)

        observer.observeLine("2026/12/11 00:33:52.444399 [Warning] core: Xray 26.11.9 started", core: .xray)
        #expect(observer.state.ready)

        observer.observeLine("2026/12/11 00:34:00.000000 [Warning] [tun] failed to update interface: no route", core: .xray)
        #expect(observer.state.route == false)
        #expect(observer.state.routeGeneration == 1)

        // Repeated failure is idempotent
        observer.observeLine("2026/12/11 00:34:01.000000 [Warning] [tun] failed to update interface: still offline", core: .xray)
        #expect(observer.state.route == false)
        #expect(observer.state.routeGeneration == 1)

        // Recovery updates route and increments generation
        observer.observeLine("2026/12/11 00:34:02.000000 [Info] [tun] update interface en0", core: .xray)
        #expect(observer.state.route == true)
        #expect(observer.state.routeGeneration == 2)

        // Failed to start and FATAL truncation
        var failedObserver = CoreLogObserver()
        let longFail = "Failed to start: " + String(repeating: "e", count: 600)
        failedObserver.observeLine(longFail, core: .xray)
        #expect(failedObserver.state.fatal?.count == 500)
        #expect(failedObserver.state.fatal?.hasPrefix("Failed to start: ") == true)

        var fatalObserver = CoreLogObserver()
        fatalObserver.observeLine("FATAL panic in xray core", core: .xray)
        #expect(fatalObserver.state.fatal == "FATAL panic in xray core")
    }

    // MARK: - XrayAccessLogParser

    @Test("parses_tun_access_log_for_monitor filters dns/non-tun, parses arrows & IPv6, and caps ring buffer at 250")
    func parses_tun_access_log_for_monitor() {
        var parser = XrayAccessLogParser()
        let timestamp = Date(timeIntervalSince1970: 1_796_985_232) // 2026-12-11T10:33:52Z
        let expectedStart = ConnectionSnapshot.formatRFC3339UTC(timestamp)

        // Filtered lines
        #expect(parser.observeLine("2026/12/11 00:33:52 from udp:172.28.240.1:51000 accepted udp:1.1.1.1:53 [tun-in -> direct]", now: timestamp) == nil)
        #expect(parser.observeLine("2026/12/11 00:33:52 from tcp:172.28.240.1:51001 accepted tcp:dns.google:853 [tun-in -> dns-out]", now: timestamp) == nil)
        #expect(parser.observeLine("2026/12/11 00:33:52 from tcp:127.0.0.1:51002 accepted tcp:example.com:443 [socks-in -> proxy]", now: timestamp) == nil)
        #expect(parser.observeLine("2026/12/11 00:33:52 from tcp:127.0.0.1:51003 accepted tcp:example.com:443 [tun-in -> ]", now: timestamp) == nil)
        #expect(parser.observeLine("2026/12/11 00:33:52 [Warning] core: Xray 26.11.9 started", now: timestamp) == nil)
        #expect(parser.snapshot().isEmpty)

        // Rule match with ->
        let snap1 = parser.observeLine(
            "2026/12/11 00:33:52.598119 from tcp:172.28.240.1:56424 accepted tcp:youtube.com:443 [tun-in -> proxy]",
            now: timestamp
        )
        #expect(snap1 == ConnectionSnapshot(
            id: "xray-1",
            start: expectedStart,
            upload: 0,
            download: 0,
            chains: ["proxy"],
            rule: "rule",
            metadata: ConnectionMetadata(
                network: "tcp",
                host: "youtube.com",
                destinationIP: "",
                destinationPort: 443,
                processPath: ""
            )
        ))

        // Rule match with ==>
        let snap2 = parser.observeLine(
            "2026/12/11 00:33:53.000000 from tcp:172.28.240.1:56425 accepted tcp:1.1.1.1:443 [tun-in ==> proxy]",
            now: timestamp
        )
        #expect(snap2?.rule == "rule")
        #expect(snap2?.chains == ["proxy"])
        #expect(snap2?.metadata.host == "")
        #expect(snap2?.metadata.destinationIP == "1.1.1.1")
        #expect(snap2?.metadata.destinationPort == 443)

        // Default fallback with >>
        let snap3 = parser.observeLine(
            "2026/12/11 00:34:39.405882 from tcp:172.28.240.1:56478 accepted tcp:example.org:80 [tun-in >> direct]",
            now: timestamp
        )
        #expect(snap3?.rule == "default")
        #expect(snap3?.chains == ["direct"])
        #expect(snap3?.metadata.host == "example.org")
        #expect(snap3?.metadata.destinationIP == "")
        #expect(snap3?.metadata.destinationPort == 80)

        // Bracketed IPv6 UDP destination with tun-in prefix variant and extra trailing fields
        let snap4 = parser.observeLine(
            "2026/12/11 00:34:40.000000 from udp:[fe80::1]:50000 accepted udp:[2606:4700:4700::1111]:443 [tun-in-v6 -> proxy] email: user@local",
            now: timestamp
        )
        #expect(snap4?.metadata.network == "udp")
        #expect(snap4?.metadata.host == "")
        #expect(snap4?.metadata.destinationIP == "2606:4700:4700::1111")
        #expect(snap4?.metadata.destinationPort == 443)
        #expect(snap4?.metadata.processPath == "")
        #expect(snap4?.upload == 0)
        #expect(snap4?.download == 0)
        #expect(parser.snapshot().count == 4)

        // Ring buffer cap at 250
        var ringParser = XrayAccessLogParser()
        for idx in 1...260 {
            let line = "2026/12/11 00:35:00 from tcp:172.28.240.1:\(1000 + idx) accepted tcp:host\(idx).example.com:443 [tun-in -> proxy]"
            let parsed = ringParser.observeLine(line, now: timestamp)
            #expect(parsed != nil)
        }
        let retained = ringParser.snapshot()
        #expect(retained.count == 250)
        #expect(retained.first?.metadata.host == "host11.example.com")
        #expect(retained.last?.metadata.host == "host260.example.com")
    }

    @Test("XrayAccessLogParser correlates sniffed detour hosts onto IP accepted lines and ignores block")
    func xrayAccessLogParserDetourHostCorrelationAndBlockFiltering() {
        var parser = XrayAccessLogParser()
        let base = Date(timeIntervalSince1970: 1_765_400_000)

        // Detour log precedes accepted IP-only log and is consumed once.
        let detourLine = "2026/12/11 00:34:41.000000 [Info] [101] app/dispatcher: taking detour [proxy] for [tcp:cdn.example.com:443]"
        #expect(parser.observeLine(detourLine, now: base) == nil)

        let acceptedIP = "2026/12/11 00:34:41.100000 from tcp:172.28.240.1:50001 accepted tcp:93.184.216.34:443 [tun-in -> proxy]"
        let correlated = parser.observeLine(acceptedIP, now: base.addingTimeInterval(0.1))
        #expect(correlated?.metadata.host == "cdn.example.com")
        #expect(correlated?.metadata.destinationIP == "93.184.216.34")
        #expect(correlated?.chains == ["proxy"])

        // Second matching IP-only line does not reuse consumed detour host.
        let secondIP = parser.observeLine(acceptedIP, now: base.addingTimeInterval(0.2))
        #expect(secondIP?.metadata.host == "")
        #expect(secondIP?.metadata.destinationIP == "93.184.216.34")

        // Expired detour (>5s TTL) is not attached.
        let staleDetour = "2026/12/11 00:34:42.000000 [Info] [102] app/dispatcher: taking detour [proxy] for [tcp:stale.example.com:443]"
        #expect(parser.observeLine(staleDetour, now: base.addingTimeInterval(1.0)) == nil)
        let afterTTL = parser.observeLine(acceptedIP, now: base.addingTimeInterval(7.0))
        #expect(afterTTL?.metadata.host == "")

        // Blocked traffic is dropped from monitor snapshots.
        let blocked = "2026/12/11 00:34:48.000000 from tcp:172.28.240.1:50003 accepted tcp:ads.example.com:443 [tun-in -> block]"
        #expect(parser.observeLine(blocked, now: base.addingTimeInterval(7.5)) == nil)
    }

    // MARK: - Tier 2: Live Non-TUN Core Signals & 220ms TLS Sniff

    @Test("Tier 2: live sing-box non-TUN starts with ready signal < 5s and exits cleanly on SIGTERM")
    func liveSingBoxNonTUNStartupAndShutdown() async throws {
        let coresDir = try #require(findCoresDirectory(), "Expected .cores/sing-box to be present")
        let singBoxBinary = coresDir.appendingPathComponent("sing-box")
        let socksPort = try allocateEphemeralLoopbackPort()

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mavlessok-live-sb-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let configURL = tempDir.appendingPathComponent("singbox.json")

        let config: [String: Any] = [
            "log": [
                "disabled": false,
                "level": "info",
                "timestamp": true
            ],
            "inbounds": [
                [
                    "type": "socks",
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "listen_port": Int(socksPort)
                ]
            ],
            "outbounds": [
                [
                    "type": "direct",
                    "tag": "direct"
                ]
            ],
            "route": [
                "final": "direct"
            ]
        ]
        let configData = try JSONSerialization.data(withJSONObject: config, options: [.prettyPrinted, .sortedKeys])
        try configData.write(to: configURL, options: .atomic)

        let runner = LiveCoreRunner(
            core: .singBox,
            executable: singBoxBinary,
            arguments: ["run", "--disable-color", "-c", configURL.path]
        )
        defer {
            runner.terminateGracefully()
            try? FileManager.default.removeItem(at: tempDir)
        }

        try runner.start()
        let signals = try await runner.waitForReady(timeout: .seconds(5))
        #expect(signals.ready)
        #expect(signals.fatal == nil)

        let exitResult = try #require(runner.terminateGracefully(timeout: .seconds(2.5)))
        #expect(!exitResult.usedSigKill)
        #expect(exitResult.reason == .exit && exitResult.status == 0)
    }

    @Test("Tier 2: live xray non-TUN starts with ready signal < 5s and exits cleanly on SIGTERM")
    func liveXrayNonTUNStartupAndShutdown() async throws {
        let coresDir = try #require(findCoresDirectory(), "Expected .cores/xray to be present")
        let xrayBinary = coresDir.appendingPathComponent("xray")
        let socksPort = try allocateEphemeralLoopbackPort()

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mavlessok-live-xray-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let configURL = tempDir.appendingPathComponent("xray.json")

        let config: [String: Any] = [
            "log": [
                "loglevel": "info"
            ],
            "inbounds": [
                [
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "port": Int(socksPort),
                    "protocol": "socks",
                    "settings": [
                        "udp": false
                    ]
                ]
            ],
            "outbounds": [
                [
                    "tag": "direct",
                    "protocol": "freedom"
                ]
            ]
        ]
        let configData = try JSONSerialization.data(withJSONObject: config, options: [.prettyPrinted, .sortedKeys])
        try configData.write(to: configURL, options: .atomic)

        let runner = LiveCoreRunner(
            core: .xray,
            executable: xrayBinary,
            arguments: ["run", "-c", configURL.path]
        )
        defer {
            runner.terminateGracefully()
            try? FileManager.default.removeItem(at: tempDir)
        }

        try runner.start()
        let signals = try await runner.waitForReady(timeout: .seconds(5))
        #expect(signals.ready)
        #expect(signals.fatal == nil)

        let exitResult = try #require(runner.terminateGracefully(timeout: .seconds(2.5)))
        #expect(!exitResult.usedSigKill)
        let cleanExit = (exitResult.reason == .exit && exitResult.status == 0)
            || (exitResult.reason == .uncaughtSignal && exitResult.status == SIGTERM)
        #expect(cleanExit)
    }

    @Test("Tier 2: waits_for_delayed_https_name_before_routing routes 220ms delayed ClientHello to direct at 100ms and proxy at 500ms")
    func waits_for_delayed_https_name_before_routing() async throws {
        let coresDir = try #require(findCoresDirectory(), "Expected .cores/sing-box to be present")
        let singBoxBinary = coresDir.appendingPathComponent("sing-box")

        // 100ms sniff timeout -> 220ms delayed ClientHello must fall back to "direct"
        let hundredMsOutcome = try await runDelayedSniffRoutingScenario(
            singBoxBinary: singBoxBinary,
            sniffTimeout: "100ms",
            clientHelloDelayMs: 220
        )
        #expect(hundredMsOutcome == .direct)

        // 500ms sniff timeout -> 220ms delayed ClientHello must be sniffed as "delayed.example.com" -> "proxy"
        let fiveHundredMsOutcome = try await runDelayedSniffRoutingScenario(
            singBoxBinary: singBoxBinary,
            sniffTimeout: "500ms",
            clientHelloDelayMs: 220
        )
        #expect(fiveHundredMsOutcome == .proxy)
    }

    @Test("LiveCoreRunner.terminateGracefully does not crash when process was never launched or start() fails")
    func liveCoreRunnerTerminateWithoutLaunchDoesNotCrash() throws {
        let missingBinary = URL(fileURLWithPath: "/nonexistent/mavlessok-missing-core-\(UUID().uuidString)")
        let runner = LiveCoreRunner(
            core: .singBox,
            executable: missingBinary,
            arguments: ["run"]
        )
        defer {
            runner.terminateGracefully()
        }

        // Before start() is called, terminateGracefully must be a safe no-op returning nil.
        #expect(runner.terminateGracefully() == nil)

        // When process.run() throws, deferred terminateGracefully() must not raise NSInvalidArgumentException.
        #expect(throws: Error.self) {
            try runner.start()
        }
        #expect(runner.terminateGracefully() == nil)
    }

    @Test("LoopbackAcceptListener.cancelAccept wakes blocked acceptOnceAndRead promptly before close")
    func loopbackAcceptListenerCancelWakesBlockedAcceptBeforeClose() async throws {
        let listener = try LoopbackAcceptListener()
        defer { listener.close() }

        let clock = ContinuousClock()
        let startTime = clock.now
        let payload: Data? = await withTaskGroup(of: Data?.self) { group in
            group.addTask {
                await withTaskCancellationHandler {
                    await runBlockingNonThrowing {
                        listener.acceptOnceAndRead(timeoutMs: 5_000)
                    }
                } onCancel: {
                    listener.cancelAccept()
                }
            }
            try? await Task.sleep(for: .milliseconds(50))
            group.cancelAll()
            return await group.next() ?? nil
        }
        let elapsed = clock.now - startTime

        #expect(payload == nil)
        #expect(elapsed < .seconds(2))
    }

    // MARK: - Test Helpers

    private enum SniffRouteOutcome: Equatable {
        case proxy
        case direct
    }

    private enum SniffTaskEvent: Sendable {
        case proxy(Data?)
        case direct(Data?)
        case clientSent
    }

    private func runDelayedSniffRoutingScenario(
        singBoxBinary: URL,
        sniffTimeout: String,
        clientHelloDelayMs: UInt64
    ) async throws -> SniffRouteOutcome {
        let socksPort = try allocateEphemeralLoopbackPort()
        let proxyListener = try LoopbackAcceptListener()
        let directListener = try LoopbackAcceptListener()
        defer {
            proxyListener.close()
            directListener.close()
        }

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mavlessok-sniff-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let configURL = tempDir.appendingPathComponent("sniff.json")

        let config: [String: Any] = [
            "log": [
                "disabled": false,
                "level": "info",
                "timestamp": true
            ],
            "inbounds": [
                [
                    "type": "socks",
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "listen_port": Int(socksPort)
                ]
            ],
            "outbounds": [
                [
                    "type": "direct",
                    "tag": "proxy"
                ],
                [
                    "type": "direct",
                    "tag": "direct"
                ]
            ],
            "route": [
                "rules": [
                    [
                        "action": "sniff",
                        "timeout": sniffTimeout
                    ],
                    [
                        "domain": ["delayed.example.com"],
                        "action": "route-options",
                        "override_address": "127.0.0.1",
                        "override_port": Int(proxyListener.port)
                    ],
                    [
                        "domain": ["delayed.example.com"],
                        "outbound": "proxy"
                    ],
                    [
                        "action": "route-options",
                        "override_address": "127.0.0.1",
                        "override_port": Int(directListener.port)
                    ]
                ],
                "final": "direct"
            ]
        ]

        let configData = try JSONSerialization.data(withJSONObject: config, options: [.prettyPrinted, .sortedKeys])
        try configData.write(to: configURL, options: .atomic)

        let runner = LiveCoreRunner(
            core: .singBox,
            executable: singBoxBinary,
            arguments: ["run", "--disable-color", "-c", configURL.path]
        )
        defer {
            runner.terminateGracefully()
            try? FileManager.default.removeItem(at: tempDir)
        }

        try runner.start()
        let signals = try await runner.waitForReady(timeout: .seconds(5))
        #expect(signals.ready)

        let clientHello = makeTLSClientHello(serverName: "delayed.example.com")
        let (proxyPayload, directPayload): (Data?, Data?) = try await withThrowingTaskGroup(of: SniffTaskEvent.self) { group in
            group.addTask {
                await withTaskCancellationHandler {
                    await runBlockingNonThrowing {
                        .proxy(proxyListener.acceptOnceAndRead(timeoutMs: 3_000))
                    }
                } onCancel: {
                    proxyListener.cancelAccept()
                }
            }
            group.addTask {
                await withTaskCancellationHandler {
                    await runBlockingNonThrowing {
                        .direct(directListener.acceptOnceAndRead(timeoutMs: 3_000))
                    }
                } onCancel: {
                    directListener.cancelAccept()
                }
            }
            group.addTask {
                try await runBlocking {
                    try sendDelayedTLSClientHelloViaSOCKS5(
                        socksPort: socksPort,
                        targetIPv4: (198, 51, 100, 1),
                        targetPort: 443,
                        delayMs: clientHelloDelayMs,
                        payload: clientHello
                    )
                    return .clientSent
                }
            }

            var proxyResult: Data?
            var directResult: Data?
            do {
                for try await event in group {
                    switch event {
                    case .proxy(let data):
                        proxyResult = data
                    case .direct(let data):
                        directResult = data
                    case .clientSent:
                        break
                    }
                }
            } catch {
                group.cancelAll()
                proxyListener.cancelAccept()
                directListener.cancelAccept()
                throw error
            }
            return (proxyResult, directResult)
        }

        if let proxyPayload, directPayload == nil {
            #expect(proxyPayload.starts(with: [0x16, 0x03, 0x01]))
            return .proxy
        }
        if let directPayload, proxyPayload == nil {
            #expect(directPayload.starts(with: [0x16, 0x03, 0x01]))
            return .direct
        }

        Issue.record("Unexpected listener results for \(sniffTimeout): proxy=\(proxyPayload?.count ?? -1), direct=\(directPayload?.count ?? -1)")
        throw TestHarnessError.unexpectedRoutingResult
    }

    private func makeDNSResponse(
        id: UInt16,
        flagsHigh: UInt8,
        flagsLow: UInt8,
        qdCount: UInt16,
        anCount: UInt16,
        questionLength: Int,
        answerPayloadLength: Int
    ) -> Data {
        var bytes: [UInt8] = [
            UInt8(id >> 8), UInt8(id & 0xFF),
            flagsHigh, flagsLow,
            UInt8(qdCount >> 8), UInt8(qdCount & 0xFF),
            UInt8(anCount >> 8), UInt8(anCount & 0xFF),
            0x00, 0x00,
            0x00, 0x00
        ]
        bytes.append(contentsOf: repeatElement(0x00, count: max(0, questionLength)))
        bytes.append(contentsOf: repeatElement(0x01, count: max(0, answerPayloadLength)))
        return Data(bytes)
    }

    private func makeTLSClientHello(serverName: String) -> Data {
        let hostBytes = Array(serverName.utf8)
        let serverNameEntryLen = 1 + 2 + hostBytes.count
        let serverNameListLen = serverNameEntryLen
        let sniExtensionDataLen = 2 + serverNameListLen

        var sniExt: [UInt8] = [
            0x00, 0x00, // extension type: server_name
            UInt8(sniExtensionDataLen >> 8), UInt8(sniExtensionDataLen & 0xFF),
            UInt8(serverNameListLen >> 8), UInt8(serverNameListLen & 0xFF),
            0x00, // host_name
            UInt8(hostBytes.count >> 8), UInt8(hostBytes.count & 0xFF)
        ]
        sniExt.append(contentsOf: hostBytes)

        var body: [UInt8] = [
            0x03, 0x03 // TLS 1.2 legacy client_version
        ]
        body.append(contentsOf: repeatElement(0x11, count: 32)) // client random
        body.append(0x00) // session_id length = 0
        body.append(contentsOf: [0x00, 0x02, 0x13, 0x01]) // cipher suites
        body.append(contentsOf: [0x01, 0x00]) // compression methods
        body.append(contentsOf: [UInt8(sniExt.count >> 8), UInt8(sniExt.count & 0xFF)])
        body.append(contentsOf: sniExt)

        var handshake: [UInt8] = [
            0x01, // ClientHello
            UInt8((body.count >> 16) & 0xFF),
            UInt8((body.count >> 8) & 0xFF),
            UInt8(body.count & 0xFF)
        ]
        handshake.append(contentsOf: body)

        var record: [UInt8] = [
            0x16, // Handshake
            0x03, 0x01, // TLS 1.0 record version
            UInt8(handshake.count >> 8), UInt8(handshake.count & 0xFF)
        ]
        record.append(contentsOf: handshake)
        return Data(record)
    }

    private func findCoresDirectory() -> URL? {
        if let envPath = ProcessInfo.processInfo.environment["MAVLESSOK_CORES_DIR"], !envPath.isEmpty {
            let candidate = URL(fileURLWithPath: envPath, isDirectory: true)
            if FileManager.default.isExecutableFile(atPath: candidate.appendingPathComponent("sing-box").path),
               FileManager.default.isExecutableFile(atPath: candidate.appendingPathComponent("xray").path) {
                return candidate
            }
        }

        var current = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let candidate = current.appendingPathComponent(".cores", isDirectory: true)
            if FileManager.default.isExecutableFile(atPath: candidate.appendingPathComponent("sing-box").path),
               FileManager.default.isExecutableFile(atPath: candidate.appendingPathComponent("xray").path) {
                return candidate
            }
            let parent = current.deletingLastPathComponent()
            if parent.path == current.path {
                break
            }
            current = parent
        }
        return nil
    }
}

private enum TestHarnessError: Error {
    case socketFailure(String, Int32)
    case socksFailure(String)
    case coreReadyTimeout(String)
    case unexpectedRoutingResult
}

private func allocateEphemeralLoopbackPort() throws -> UInt16 {
    let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else {
        throw TestHarnessError.socketFailure("socket", errno)
    }
    defer { Darwin.close(fd) }

    var reuse: Int32 = 1
    _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = 0
    addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

    let bindResult = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
            Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard bindResult == 0 else {
        throw TestHarnessError.socketFailure("bind", errno)
    }

    var boundAddr = sockaddr_in()
    var addrLen = socklen_t(MemoryLayout<sockaddr_in>.size)
    let nameResult = withUnsafeMutablePointer(to: &boundAddr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
            Darwin.getsockname(fd, sockPtr, &addrLen)
        }
    }
    guard nameResult == 0 else {
        throw TestHarnessError.socketFailure("getsockname", errno)
    }
    return UInt16(bigEndian: boundAddr.sin_port)
}

private func runBlocking<T: Sendable>(
    _ work: @Sendable @escaping () throws -> T
) async throws -> T {
    try await withCheckedThrowingContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                continuation.resume(returning: try work())
            } catch {
                continuation.resume(throwing: error)
            }
        }
    }
}

private func runBlockingNonThrowing<T: Sendable>(
    _ work: @Sendable @escaping () -> T
) async -> T {
    await withCheckedContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async {
            continuation.resume(returning: work())
        }
    }
}

private final class LoopbackAcceptListener: @unchecked Sendable {
    private let lock = NSLock()
    private var fd: Int32
    private var wakeReadFD: Int32
    private var wakeWriteFD: Int32
    private var cancelled = false
    let port: UInt16

    init() throws {
        let socketFD = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard socketFD >= 0 else {
            throw TestHarnessError.socketFailure("socket", errno)
        }
        _ = Darwin.fcntl(socketFD, F_SETFD, FD_CLOEXEC)

        var reuse: Int32 = 1
        _ = Darwin.setsockopt(socketFD, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(socketFD, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0 else {
            let err = errno
            Darwin.close(socketFD)
            throw TestHarnessError.socketFailure("bind", err)
        }

        guard Darwin.listen(socketFD, 8) == 0 else {
            let err = errno
            Darwin.close(socketFD)
            throw TestHarnessError.socketFailure("listen", err)
        }

        var boundAddr = sockaddr_in()
        var addrLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameRes = withUnsafeMutablePointer(to: &boundAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.getsockname(socketFD, sockPtr, &addrLen)
            }
        }
        guard nameRes == 0 else {
            let err = errno
            Darwin.close(socketFD)
            throw TestHarnessError.socketFailure("getsockname", err)
        }

        var pipeFDs: [Int32] = [-1, -1]
        guard Darwin.pipe(&pipeFDs) == 0 else {
            let err = errno
            Darwin.close(socketFD)
            throw TestHarnessError.socketFailure("pipe", err)
        }
        _ = Darwin.fcntl(pipeFDs[0], F_SETFD, FD_CLOEXEC)
        _ = Darwin.fcntl(pipeFDs[1], F_SETFD, FD_CLOEXEC)

        self.fd = socketFD
        self.wakeReadFD = pipeFDs[0]
        self.wakeWriteFD = pipeFDs[1]
        self.port = UInt16(bigEndian: boundAddr.sin_port)
    }

    func cancelAccept() {
        lock.withLock {
            cancelled = true
            if wakeWriteFD >= 0 {
                // Closing the write end wakes poll() via POLLHUP without risking SIGPIPE against close().
                _ = Darwin.close(wakeWriteFD)
                wakeWriteFD = -1
            }
        }
    }

    func acceptOnceAndRead(timeoutMs: Int32) -> Data? {
        let (listeningFD, wakeFD, wasCancelled) = lock.withLock { (fd, wakeReadFD, cancelled) }
        guard listeningFD >= 0, wakeFD >= 0, !wasCancelled else { return nil }

        var pfds = [
            pollfd(fd: listeningFD, events: Int16(POLLIN), revents: 0),
            pollfd(fd: wakeFD, events: Int16(POLLIN), revents: 0)
        ]
        let pollRes = Darwin.poll(&pfds, 2, timeoutMs)
        guard pollRes > 0 else {
            return nil
        }
        if (pfds[1].revents & Int16(POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0 || lock.withLock({ cancelled }) {
            return nil
        }
        guard (pfds[0].revents & Int16(POLLIN)) != 0 else {
            return nil
        }

        var clientAddr = sockaddr_in()
        var clientLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.accept(listeningFD, sockPtr, &clientLen)
            }
        }
        guard clientFD >= 0 else {
            return nil
        }
        defer { Darwin.close(clientFD) }

        var readPfds = [
            pollfd(fd: clientFD, events: Int16(POLLIN), revents: 0),
            pollfd(fd: wakeFD, events: Int16(POLLIN), revents: 0)
        ]
        let readPoll = Darwin.poll(&readPfds, 2, 1_500)
        guard readPoll > 0,
              (readPfds[1].revents & Int16(POLLIN | POLLHUP | POLLERR | POLLNVAL)) == 0,
              !lock.withLock({ cancelled })
        else {
            return nil
        }

        var buffer = [UInt8](repeating: 0, count: 1024)
        let received = Darwin.recv(clientFD, &buffer, buffer.count, 0)
        if received <= 0 {
            return Data()
        }
        return Data(buffer.prefix(received))
    }

    func close() {
        lock.withLock {
            cancelled = true
            if fd >= 0 {
                Darwin.close(fd)
                fd = -1
            }
            if wakeReadFD >= 0 {
                Darwin.close(wakeReadFD)
                wakeReadFD = -1
            }
            if wakeWriteFD >= 0 {
                Darwin.close(wakeWriteFD)
                wakeWriteFD = -1
            }
        }
    }

    deinit {
        close()
    }
}

private func sendDelayedTLSClientHelloViaSOCKS5(
    socksPort: UInt16,
    targetIPv4: (UInt8, UInt8, UInt8, UInt8),
    targetPort: UInt16,
    delayMs: UInt64,
    payload: Data
) throws {
    let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else {
        throw TestHarnessError.socketFailure("client socket", errno)
    }
    defer { Darwin.close(fd) }

    var noSigPipe: Int32 = 1
    _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = socksPort.bigEndian
    addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

    let connectRes = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
            Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard connectRes == 0 else {
        throw TestHarnessError.socketFailure("connect", errno)
    }

    // SOCKS5 greeting: version 5, 1 auth method, no auth (0x00)
    try writeAll(fd: fd, bytes: [0x05, 0x01, 0x00])
    let methodReply = try readExact(fd: fd, count: 2)
    guard methodReply == [0x05, 0x00] else {
        throw TestHarnessError.socksFailure("Unexpected SOCKS5 method reply: \(methodReply)")
    }

    // SOCKS5 CONNECT to IPv4 (no domain known prior to TLS ClientHello)
    let connectRequest: [UInt8] = [
        0x05, 0x01, 0x00, 0x01,
        targetIPv4.0, targetIPv4.1, targetIPv4.2, targetIPv4.3,
        UInt8(targetPort >> 8), UInt8(targetPort & 0xFF)
    ]
    try writeAll(fd: fd, bytes: connectRequest)

    let connectHeader = try readExact(fd: fd, count: 4)
    guard connectHeader[0] == 0x05, connectHeader[1] == 0x00 else {
        throw TestHarnessError.socksFailure("SOCKS5 CONNECT failed: \(connectHeader)")
    }
    switch connectHeader[3] {
    case 0x01:
        _ = try readExact(fd: fd, count: 6)
    case 0x03:
        let lenByte = try readExact(fd: fd, count: 1)
        _ = try readExact(fd: fd, count: Int(lenByte[0]) + 2)
    case 0x04:
        _ = try readExact(fd: fd, count: 18)
    default:
        throw TestHarnessError.socksFailure("Unsupported ATYP: \(connectHeader[3])")
    }

    // Delay before sending TLS ClientHello so sniff timeout differentiates 100ms vs 500ms
    Darwin.usleep(useconds_t(delayMs * 1_000))
    try writeAll(fd: fd, bytes: Array(payload))
}

private func writeAll(fd: Int32, bytes: [UInt8]) throws {
    var sent = 0
    while sent < bytes.count {
        let count = bytes.withUnsafeBytes { rawBuf in
            Darwin.send(fd, rawBuf.baseAddress!.advanced(by: sent), bytes.count - sent, 0)
        }
        if count <= 0 {
            throw TestHarnessError.socketFailure("send", errno)
        }
        sent += count
    }
}

private func readExact(fd: Int32, count: Int) throws -> [UInt8] {
    var result: [UInt8] = []
    result.reserveCapacity(count)
    var buffer = [UInt8](repeating: 0, count: count)
    while result.count < count {
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        guard Darwin.poll(&pfd, 1, 3_000) > 0 else {
            throw TestHarnessError.socksFailure("Timed out waiting for \(count) SOCKS5 bytes")
        }
        let n = Darwin.recv(fd, &buffer, count - result.count, 0)
        if n <= 0 {
            throw TestHarnessError.socketFailure("recv", errno)
        }
        result.append(contentsOf: buffer.prefix(n))
    }
    return result
}

private final class LiveCoreRunner: @unchecked Sendable {
    private let core: CoreKind
    private let process = Process()
    private let stdoutPipe = Pipe()
    private let stderrPipe = Pipe()
    private let lock = NSLock()
    private var didStart = false
    private var observer = CoreLogObserver()
    private var capturedLines: [String] = []
    private let readersGroup = DispatchGroup()

    init(core: CoreKind, executable: URL, arguments: [String]) {
        self.core = core
        self.process.executableURL = executable
        self.process.arguments = arguments
        self.process.standardOutput = stdoutPipe
        self.process.standardError = stderrPipe
    }

    func start() throws {
        try process.run()
        lock.withLock { didStart = true }
        spawnReader(for: stdoutPipe.fileHandleForReading)
        spawnReader(for: stderrPipe.fileHandleForReading)
    }

    func currentSignals() -> CoreSignalState {
        lock.withLock { observer.state }
    }

    func waitForReady(timeout: Duration) async throws -> CoreSignalState {
        guard lock.withLock({ didStart }) else {
            throw TestHarnessError.coreReadyTimeout("Core process has not been started")
        }
        let clock = ContinuousClock()
        let deadline = clock.now + timeout
        while clock.now < deadline {
            let state = currentSignals()
            if state.ready {
                return state
            }
            if let fatal = state.fatal {
                throw TestHarnessError.coreReadyTimeout("Core reported fatal: \(fatal)")
            }
            if !process.isRunning {
                let logs = lock.withLock { capturedLines.joined(separator: "\n") }
                throw TestHarnessError.coreReadyTimeout("Core exited prematurely (\(process.terminationStatus)): \(logs)")
            }
            try await Task.sleep(for: .milliseconds(20))
        }
        let logs = lock.withLock { capturedLines.joined(separator: "\n") }
        throw TestHarnessError.coreReadyTimeout("Timed out waiting for \(core.rawValue) ready signal. Logs:\n\(logs)")
    }

    @discardableResult
    func terminateGracefully(timeout: Duration = .seconds(2.5)) -> (status: Int32, reason: Process.TerminationReason, usedSigKill: Bool)? {
        guard lock.withLock({ didStart }) else {
            return nil
        }
        var usedSigKill = false
        if process.isRunning {
            _ = Darwin.kill(process.processIdentifier, SIGTERM)
            let clock = ContinuousClock()
            let deadline = clock.now + timeout
            while process.isRunning && clock.now < deadline {
                Darwin.usleep(20_000)
            }
            if process.isRunning {
                usedSigKill = true
                _ = Darwin.kill(process.processIdentifier, SIGKILL)
            }
        }
        process.waitUntilExit()
        readersGroup.wait()
        return (process.terminationStatus, process.terminationReason, usedSigKill)
    }

    private func spawnReader(for handle: FileHandle) {
        readersGroup.enter()
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            defer { readersGroup.leave() }
            var buffer = Data()
            while true {
                let chunk = handle.availableData
                if chunk.isEmpty {
                    break
                }
                buffer.append(chunk)
                while let newlineIndex = buffer.firstIndex(of: 0x0A) {
                    let lineData = buffer[..<newlineIndex]
                    buffer.removeSubrange(...newlineIndex)
                    let line = String(decoding: lineData, as: UTF8.self)
                    feedLine(line)
                }
            }
            if !buffer.isEmpty {
                let line = String(decoding: buffer, as: UTF8.self)
                feedLine(line)
            }
        }
    }

    private func feedLine(_ line: String) {
        lock.withLock {
            capturedLines.append(line)
            observer.observeLine(line, core: core)
        }
    }
}
