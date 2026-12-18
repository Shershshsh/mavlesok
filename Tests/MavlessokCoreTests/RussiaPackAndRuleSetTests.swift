import Darwin
import Foundation
import MavlessokCore
import os
import Testing

private struct MockTextFetcher: RemoteTextFetcher {
    let handler: @Sendable (URL) async throws -> String

    func fetchText(from url: URL) async throws -> String {
        try await handler(url)
    }
}

private struct MockDataFetcher: RemoteDataFetcher {
    let handler: @Sendable (URL) async throws -> Data

    func fetchData(from url: URL) async throws -> Data {
        try await handler(url)
    }
}

private final class MockURLProtocol: URLProtocol, @unchecked Sendable {
    private static let handlerLock = OSAllocatedUnfairLock<(@Sendable (URLRequest) throws -> (HTTPURLResponse, [Data]))?>(initialState: nil)

    static func setHandler(_ handler: (@Sendable (URLRequest) throws -> (HTTPURLResponse, [Data]))?) {
        handlerLock.withLock { $0 = handler }
    }

    override class func canInit(with request: URLRequest) -> Bool {
        true
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        let handler = Self.handlerLock.withLock { $0 }

        guard let handler else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }

        do {
            let (response, chunks) = try handler(request)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            for chunk in chunks {
                client?.urlProtocol(self, didLoad: chunk)
            }
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

@Suite("RussiaPackManager & RuleSetManager", .serialized)
struct RussiaPackAndRuleSetTests {
    private func makeTempDir(prefix: String = "mavlessok-rp-rs") throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func findCoresDirectory() -> URL? {
        if let envPath = ProcessInfo.processInfo.environment["MAVLESSOK_CORES_DIR"], !envPath.isEmpty {
            let candidate = URL(fileURLWithPath: envPath, isDirectory: true)
            if FileManager.default.fileExists(atPath: candidate.appendingPathComponent("sing-box").path) {
                return candidate
            }
        }

        var current = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let candidate = current.appendingPathComponent(".cores", isDirectory: true)
            if FileManager.default.isExecutableFile(atPath: candidate.appendingPathComponent("sing-box").path) {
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

    private func runBinary(
        executable: URL,
        arguments: [String]
    ) throws -> (exitCode: Int32, stdout: String, stderr: String) {
        let process = Process()
        process.executableURL = executable
        process.arguments = arguments

        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        process.standardOutput = stdoutPipe
        process.standardError = stderrPipe

        try process.run()
        let stdoutData = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
        let stderrData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()

        return (
            exitCode: process.terminationStatus,
            stdout: String(decoding: stdoutData, as: UTF8.self),
            stderr: String(decoding: stderrData, as: UTF8.self)
        )
    }

    // MARK: - RussiaPackManager

    @Test("ensureBase creates inside.json (1,165 non-.ua domains) and outside.json (39 domains) valid for sing-box")
    func test_ensure_base_creates_valid_json_and_singbox_accepts_them() throws {
        let tempDir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let manager = RussiaPackManager()
        try manager.ensureBase(in: tempDir)

        let insideURL = tempDir.appendingPathComponent("inside.json")
        let outsideURL = tempDir.appendingPathComponent("outside.json")

        let insideDomains = try manager.loadDomains(from: insideURL)
        let outsideDomains = try manager.loadDomains(from: outsideURL)

        // assets/inside_base.lst has 1,184 lines total: line 1 `.ua` + 18 `*.ua` lines are excluded -> 1,165 valid domains.
        #expect(insideDomains.count == 1165)
        #expect(insideDomains == insideDomains.sorted())
        #expect(Set(insideDomains).count == insideDomains.count)
        #expect(insideDomains.contains("youtube.com"))
        #expect(insideDomains.contains("gemini.google.com"))
        #expect(insideDomains.contains("ukrainer.net"))
        #expect(insideDomains.contains("uaudio.com"))
        #expect(!insideDomains.contains { $0.lowercased().hasSuffix(".ua") || $0.lowercased() == "ua" })

        #expect(outsideDomains.count == 39)
        #expect(outsideDomains == outsideDomains.sorted())
        #expect(outsideDomains.contains("gosuslugi.ru"))
        #expect(outsideDomains.contains("yandex.net"))

        // Tier 2 check: sing-box validates the generated inside.json & outside.json source rule-sets.
        let coresDir = try #require(findCoresDirectory(), "Missing .cores/sing-box binary")
        let singBoxBin = coresDir.appendingPathComponent("sing-box")
        let profile = try ProfileParser.parse(
            "vless://11111111-2222-3333-4444-555555555555@ws.example.com:443?type=ws&security=tls&sni=ws.example.com"
        )
        let runtime = CoreRuntimeConfig(
            tunName: "utun99",
            mtu: 1400,
            sessionDNSPort: 53532,
            cacheDBPath: tempDir.appendingPathComponent("cache.db").path,
            clashAPIPort: 19091
        )
        let cfgData = try SingBoxConfigBuilder.build(
            profile: profile,
            rules: .default,
            attachments: RuleSetAttachments(insidePath: insideURL.path, outsidePath: outsideURL.path),
            runtime: runtime
        )
        let cfgURL = tempDir.appendingPathComponent("sb-check.json")
        try cfgData.write(to: cfgURL)

        let res = try runBinary(executable: singBoxBin, arguments: ["check", "-c", cfgURL.path])
        #expect(res.exitCode == 0, "sing-box check failed: \(res.stderr)")
    }

    @Test("ensureBase regenerates corrupted or structurally invalid JSON files but preserves valid custom JSON")
    func test_ensure_base_regenerates_invalid_and_preserves_valid() throws {
        let tempDir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let manager = RussiaPackManager()
        let insideURL = tempDir.appendingPathComponent("inside.json")
        let outsideURL = tempDir.appendingPathComponent("outside.json")

        let invalidPayloads = [
            "{not valid json",
            #"{"version":2,"rules":[{"domain_suffix":["example.com"]}]}"#,
            #"{"version":1,"rules":[]}"#,
            #"{"version":1,"rules":[{"domain_suffix":["a.com"]},{"domain_suffix":["b.com"]}]}"#,
            #"{"version":1,"rules":[{"domain_suffix":[]}]}"#,
            #"{"version":1,"rules":[{"domain_suffix":["ok.com","bad domain.com"]}]}"#,
            #"{"version":1,"rules":[{"domain_suffix":[".ua"]}]}"#
        ]

        for payload in invalidPayloads {
            try Data(payload.utf8).write(to: insideURL)
            try Data("corrupted".utf8).write(to: outsideURL)

            try manager.ensureBase(in: tempDir)

            let inside = try manager.loadDomains(from: insideURL)
            let outside = try manager.loadDomains(from: outsideURL)
            #expect(inside.count == 1165)
            #expect(outside.count == 39)
        }

        // Valid custom JSON already on disk must NOT be overwritten by ensureBase.
        let customInside = Data(#"{"version":1,"rules":[{"domain_suffix":["custom.example.com"]}]}"#.utf8)
        try customInside.write(to: insideURL)
        try manager.ensureBase(in: tempDir)
        #expect(try manager.loadDomains(from: insideURL) == ["custom.example.com"])
    }

    @Test("parseList strips comments, blanks, and .ua suffix while preserving ua.example.com and ukraine.com")
    func test_parse_list_and_ua_filter() throws {
        let manager = RussiaPackManager()
        let raw = """
        # Comment line
           # Indented comment

          example.com  \r
        .ua
        ua
        UA
        news.ua
        SUB.DOMAIN.UA
        7dniv.rv.ua
        ua.example.com
        ukraine.com
        ua-service.org
        my_sub-1.Example.COM
        """

        let parsed = try manager.parseList(raw)
        #expect(parsed == [
            "example.com",
            "ua.example.com",
            "ukraine.com",
            "ua-service.org",
            "my_sub-1.Example.COM"
        ])
    }

    @Test("parseList rejects empty results and any malformed domain")
    func test_parse_list_rejects_empty_or_invalid() throws {
        let manager = RussiaPackManager()

        let emptyInputs = [
            "",
            "   \n\t\n",
            "# comment only\n.ua\nnews.ua\nUA\n"
        ]
        for input in emptyInputs {
            #expect(throws: RussiaPackError.emptyDomainList) {
                _ = try manager.parseList(input)
            }
        }

        let longLabel = String(repeating: "a", count: 64) + ".com"
        let longDomain = Array(repeating: String(repeating: "a", count: 60), count: 5).joined(separator: ".")
        #expect(longDomain.count > 253)

        let invalidInputs = [
            ".example.com",
            "example.com.",
            "bad..example.com",
            "bad domain.com",
            "пример.рф",
            "foo/bar.com",
            "foo$bar.com",
            longLabel,
            longDomain
        ]
        for bad in invalidInputs {
            #expect(throws: RussiaPackError.invalidDomain(bad)) {
                _ = try manager.parseList("good.example.com\n\(bad)\n")
            }
        }
    }

    @Test("updateFromRemote merges valid remote lists with embedded base and preserves cache on error")
    func test_update_from_remote_merge_and_cache_preservation() async throws {
        let tempDir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let manager = RussiaPackManager()
        try manager.ensureBase(in: tempDir)

        let insideURL = tempDir.appendingPathComponent("inside.json")
        let outsideURL = tempDir.appendingPathComponent("outside.json")
        let baselineInsideData = try Data(contentsOf: insideURL)
        let baselineOutsideData = try Data(contentsOf: outsideURL)

        // 1. Failing inside list (bad domain) must NOT modify inside.json or outside.json.
        let badInsideFetcher = MockTextFetcher { url in
            if url == RussiaPackManager.insideRemoteURL {
                return "valid.example.com\nbad domain.com\n"
            }
            return "ozon.ru\nnew-outside.ru\n"
        }
        await #expect(throws: RussiaPackError.invalidDomain("bad domain.com")) {
            try await manager.updateFromRemote(in: tempDir, fetcher: badInsideFetcher)
        }
        #expect(try Data(contentsOf: insideURL) == baselineInsideData)
        #expect(try Data(contentsOf: outsideURL) == baselineOutsideData)

        // 2. Empty remote list (only comments/.ua) must NOT modify cache.
        let emptyRemoteFetcher = MockTextFetcher { _ in
            "# empty\nonly.ua\n"
        }
        await #expect(throws: RussiaPackError.emptyDomainList) {
            try await manager.updateFromRemote(in: tempDir, fetcher: emptyRemoteFetcher)
        }
        #expect(try Data(contentsOf: insideURL) == baselineInsideData)
        #expect(try Data(contentsOf: outsideURL) == baselineOutsideData)

        // 3. Network failure on outside must NOT modify cache.
        let failingOutsideFetcher = MockTextFetcher { url in
            if url == RussiaPackManager.outsideRemoteURL {
                throw URLError(.timedOut)
            }
            return "new-inside.example.com\n"
        }
        await #expect(throws: URLError.self) {
            try await manager.updateFromRemote(in: tempDir, fetcher: failingOutsideFetcher)
        }
        #expect(try Data(contentsOf: insideURL) == baselineInsideData)
        #expect(try Data(contentsOf: outsideURL) == baselineOutsideData)

        // 4. Valid remote lists merge with embedded base, filter .ua, deduplicate, and sort.
        let goodFetcher = MockTextFetcher { url in
            if url == RussiaPackManager.insideRemoteURL {
                return "# fresh inside\nnew-inside.example.com\nblocked.ua\nukraine.com\nyoutube.com\n"
            }
            if url == RussiaPackManager.outsideRemoteURL {
                return "new-outside.ru\ngosuslugi.ru\n"
            }
            throw URLError(.badURL)
        }
        try await manager.updateFromRemote(in: tempDir, fetcher: goodFetcher)

        let mergedInside = try manager.loadDomains(from: insideURL)
        let mergedOutside = try manager.loadDomains(from: outsideURL)
        #expect(mergedInside.count == 1167)
        #expect(mergedInside.contains("new-inside.example.com"))
        #expect(mergedInside.contains("ukraine.com"))
        #expect(!mergedInside.contains("blocked.ua"))
        #expect(mergedInside == mergedInside.sorted())

        #expect(mergedOutside.count == 40)
        #expect(mergedOutside.contains("new-outside.ru"))
        #expect(mergedOutside.contains("gosuslugi.ru"))
        #expect(mergedOutside == mergedOutside.sorted())

        // 5. Oversized remote payload (> 32 MiB) is rejected defensively without altering disk cache.
        let beforeOversizedInside = try Data(contentsOf: insideURL)
        let oversizedTextFetcher = MockTextFetcher { url in
            if url == RussiaPackManager.insideRemoteURL {
                return String(repeating: "a", count: RussiaPackManager.maxDownloadBytes + 1)
            }
            return "ozon.ru\n"
        }
        await #expect(throws: RussiaPackError.payloadTooLarge(
            bytes: RussiaPackManager.maxDownloadBytes + 1,
            limit: RussiaPackManager.maxDownloadBytes
        )) {
            try await manager.updateFromRemote(in: tempDir, fetcher: oversizedTextFetcher)
        }
        #expect(try Data(contentsOf: insideURL) == beforeOversizedInside)
    }

    // MARK: - RuleSetManager

    @Test("resolveRuleSets classifies optional/required tags, deduplicates, and tracks 24h TTL staleness")
    func test_resolve_rule_sets_optional_required_and_ttl() async throws {
        let tempDir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let manager = RuleSetManager()
        let rules = RoutingRules(
            routingMode: .rule,
            domains: [],
            geoRules: [
                "russia_pack",
                "telegram_combo",
                "geosite:telegram",
                "discord_combo",
                "geosite:category-ads-all",
                "geosite:google",
                "geosite:netflix",
                "geoip:ru"
            ],
            processes: []
        )

        let now = Date(timeIntervalSince1970: 1_800_000_000)

        // Nothing on disk yet.
        let initial = await manager.resolveRuleSets(rules: rules, dataDir: tempDir, now: now)
        #expect(initial.readyPaths.isEmpty)
        #expect(initial.staleTags.isEmpty)
        #expect(Set(initial.missingOptional) == ["geosite-category-ads-all", "geosite-telegram", "geosite-discord"])
        #expect(initial.missingOptional.count == 3)
        #expect(Set(initial.missingRequired) == ["geosite-google", "geosite-netflix", "geoip-ru"])
        #expect(initial.missingRequired.count == 3)

        // Global mode only checks optional ads tag.
        let globalOnly = await manager.resolveRuleSets(
            rules: RoutingRules(routingMode: .global, domains: [], geoRules: ["geosite:netflix"], processes: []),
            dataDir: tempDir,
            now: now
        )
        #expect(globalOnly.missingOptional == ["geosite-category-ads-all"])
        #expect(globalOnly.missingRequired.isEmpty)

        // Create fresh (< 24h) and stale (>= 24h) .srs files on disk.
        let geoDir = RuleSetManager.cacheDirectory(in: tempDir)
        try FileManager.default.createDirectory(at: geoDir, withIntermediateDirectories: true)

        let freshURL = geoDir.appendingPathComponent("geosite-netflix.srs")
        let staleURL = geoDir.appendingPathComponent("geosite-telegram.srs")
        let boundaryStaleURL = geoDir.appendingPathComponent("geoip-ru.srs")
        try Data([0x01, 0x02]).write(to: freshURL)
        try Data([0x03, 0x04]).write(to: staleURL)
        try Data([0x05, 0x06]).write(to: boundaryStaleURL)

        let freshDate = now.addingTimeInterval(-(24 * 3600 - 60))
        let staleDate = now.addingTimeInterval(-(24 * 3600 + 60))
        let exactBoundaryDate = now.addingTimeInterval(-(24 * 3600))

        try FileManager.default.setAttributes([.modificationDate: freshDate], ofItemAtPath: freshURL.path)
        try FileManager.default.setAttributes([.modificationDate: staleDate], ofItemAtPath: staleURL.path)
        try FileManager.default.setAttributes([.modificationDate: exactBoundaryDate], ofItemAtPath: boundaryStaleURL.path)

        let resolved = await manager.resolveRuleSets(rules: rules, dataDir: tempDir, now: now)
        #expect(resolved.readyPaths["geosite-netflix"] == freshURL.path)
        #expect(resolved.readyPaths["geosite-telegram"] == staleURL.path)
        #expect(resolved.readyPaths["geoip-ru"] == boundaryStaleURL.path)
        #expect(Set(resolved.staleTags) == ["geosite-telegram", "geoip-ru"])
        #expect(Set(resolved.missingOptional) == ["geosite-category-ads-all", "geosite-discord"])
        #expect(resolved.missingRequired == ["geosite-google"])
    }

    @Test("Tier 2: downloadAndVerify verifies valid .srs with real sing-box, rejects corrupt/oversized bytes, and preserves valid cache")
    func test_tier2_download_and_verify_with_real_sing_box() async throws {
        let coresDir = try #require(findCoresDirectory(), "Missing .cores/sing-box binary")
        let singBoxBin = coresDir.appendingPathComponent("sing-box")

        let tempDir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: tempDir) }

        // Compile valid .srs fixtures with real sing-box.
        let netflixSrc = tempDir.appendingPathComponent("netflix-src.json")
        let netflixSRS = tempDir.appendingPathComponent("netflix-fixture.srs")
        try Data(#"{"version":1,"rules":[{"domain_suffix":["netflix.com"]}]}"#.utf8).write(to: netflixSrc)
        let compileNetflix = try runBinary(
            executable: singBoxBin,
            arguments: ["rule-set", "compile", netflixSrc.path, "-o", netflixSRS.path]
        )
        #expect(compileNetflix.exitCode == 0, "compile failed: \(compileNetflix.stderr)")
        let validNetflixBytes = try Data(contentsOf: netflixSRS)

        let ruSrc = tempDir.appendingPathComponent("ru-src.json")
        let ruSRS = tempDir.appendingPathComponent("ru-fixture.srs")
        try Data(#"{"version":1,"rules":[{"ip_cidr":["77.88.0.0/18"]}]}"#.utf8).write(to: ruSrc)
        let compileRU = try runBinary(
            executable: singBoxBin,
            arguments: ["rule-set", "compile", ruSrc.path, "-o", ruSRS.path]
        )
        #expect(compileRU.exitCode == 0, "compile failed: \(compileRU.stderr)")
        let validRUBytes = try Data(contentsOf: ruSRS)

        let dataDir = tempDir.appendingPathComponent("app-data", isDirectory: true)
        let manager = RuleSetManager()

        // 1. Valid downloads pass decompile and persist atomically.
        let goodFetcher = MockDataFetcher { url in
            if url.absoluteString == "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-netflix.srs" {
                return validNetflixBytes
            }
            if url.absoluteString == "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs" {
                return validRUBytes
            }
            throw URLError(.badURL)
        }

        let validResults = await manager.downloadAndVerify(
            tags: ["geosite-netflix", "geoip-ru"],
            dataDir: dataDir,
            singBoxPath: singBoxBin.path,
            fetcher: goodFetcher
        )
        let netflixCachedURL = try #require(try validResults["geosite-netflix"]?.get())
        let ruCachedURL = try #require(try validResults["geoip-ru"]?.get())
        #expect(netflixCachedURL == (try RuleSetManager.srsURL(forTag: "geosite-netflix", in: dataDir)))
        #expect(try Data(contentsOf: netflixCachedURL) == validNetflixBytes)
        #expect(try Data(contentsOf: ruCachedURL) == validRUBytes)

        let specResults = await manager.downloadAndVerify(
            specs: [GeoRuleSetSpec(kind: "geosite", name: "netflix")],
            dataDir: dataDir,
            singBoxPath: singBoxBin.path,
            fetcher: goodFetcher
        )
        #expect((try? specResults["geosite-netflix"]?.get()) == netflixCachedURL)

        // 2. Corrupt bytes fail sing-box rule-set decompile and MUST NOT overwrite valid cached .srs.
        let corruptFetcher = MockDataFetcher { _ in
            Data("corrupt-not-an-srs-payload-12345".utf8)
        }
        let corruptResults = await manager.downloadAndVerify(
            tags: ["geosite-netflix", "geosite-ads"],
            dataDir: dataDir,
            singBoxPath: singBoxBin.path,
            fetcher: corruptFetcher
        )
        switch corruptResults["geosite-netflix"] {
        case .failure:
            break
        default:
            Issue.record("Expected corrupt geosite-netflix payload to fail verification")
        }
        switch corruptResults["geosite-ads"] {
        case .failure:
            break
        default:
            Issue.record("Expected corrupt geosite-ads payload to fail verification")
        }

        #expect(try Data(contentsOf: netflixCachedURL) == validNetflixBytes)
        #expect(!FileManager.default.fileExists(
            atPath: RuleSetManager.cacheDirectory(in: dataDir).appendingPathComponent("geosite-ads.srs").path
        ))

        // 3. Oversized payload (> 32 MiB) is rejected defensively by RuleSetManager without overwriting cache.
        let oversizedFetcher = MockDataFetcher { _ in
            Data(count: RuleSetManager.maxDownloadBytes + 1)
        }
        let oversizedResults = await manager.downloadAndVerify(
            tags: ["geosite-netflix"],
            dataDir: dataDir,
            singBoxPath: singBoxBin.path,
            fetcher: oversizedFetcher
        )
        switch oversizedResults["geosite-netflix"] {
        case .failure:
            break
        default:
            Issue.record("Expected oversized payload to fail")
        }
        #expect(try Data(contentsOf: netflixCachedURL) == validNetflixBytes)

        // 4. Invalid / traversal tag is rejected safely.
        let badTagResults = await manager.downloadAndVerify(
            tags: ["../etc/passwd", "invalidtag"],
            dataDir: dataDir,
            singBoxPath: singBoxBin.path,
            fetcher: goodFetcher
        )
        for tag in ["../etc/passwd", "invalidtag"] {
            switch badTagResults[tag] {
            case .failure:
                break
            default:
                Issue.record("Expected invalid tag '\(tag)' to fail")
            }
        }

        // Verify no leftover temporary files remain in geo-v1.13/.
        let geoContents = try FileManager.default.contentsOfDirectory(
            atPath: RuleSetManager.cacheDirectory(in: dataDir).path
        )
        #expect(Set(geoContents) == ["geosite-netflix.srs", "geoip-ru.srs"])
    }

    @Test("URLSessionRemoteFetcher enforces 10s timeout, 32 MiB cap, HTTP status, and chunked streaming limit")
    func test_url_session_remote_fetcher_caps_and_status() async throws {
        let fetcher = URLSessionRemoteFetcher(
            timeoutSeconds: 10,
            maxBytes: 1024,
            configurationFactory: {
                let config = URLSessionConfiguration.ephemeral
                config.protocolClasses = [MockURLProtocol.self]
                return config
            }
        )
        defer { MockURLProtocol.setHandler(nil) }

        let testURL = URL(string: "https://example.com/test.lst")!

        // 1. Valid text download.
        MockURLProtocol.setHandler { request in
            #expect(request.timeoutInterval == 10)
            let response = HTTPURLResponse(
                url: request.url!,
                statusCode: 200,
                httpVersion: "HTTP/1.1",
                headerFields: ["Content-Length": "11"]
            )!
            return (response, [Data("hello ".utf8), Data("world".utf8)])
        }
        let text = try await fetcher.fetchText(from: testURL)
        #expect(text == "hello world")

        // 2. Non-2xx status rejected.
        MockURLProtocol.setHandler { request in
            let response = HTTPURLResponse(
                url: request.url!,
                statusCode: 404,
                httpVersion: "HTTP/1.1",
                headerFields: nil
            )!
            return (response, [Data("not found".utf8)])
        }
        await #expect(throws: RemoteFetchError.httpStatus(404)) {
            _ = try await fetcher.fetchData(from: testURL)
        }

        // 3. Content-Length over cap rejected.
        MockURLProtocol.setHandler { request in
            let response = HTTPURLResponse(
                url: request.url!,
                statusCode: 200,
                httpVersion: "HTTP/1.1",
                headerFields: ["Content-Length": "2048"]
            )!
            return (response, [])
        }
        await #expect(throws: RemoteFetchError.payloadTooLarge(bytes: 2048, limit: 1024)) {
            _ = try await fetcher.fetchData(from: testURL)
        }

        // 4. Chunked response without Content-Length exceeding cap rejected during streaming.
        MockURLProtocol.setHandler { request in
            let response = HTTPURLResponse(
                url: request.url!,
                statusCode: 200,
                httpVersion: "HTTP/1.1",
                headerFields: nil
            )!
            return (response, [Data(repeating: 0x41, count: 600), Data(repeating: 0x42, count: 600)])
        }
        await #expect(throws: RemoteFetchError.payloadTooLarge(bytes: 1200, limit: 1024)) {
            _ = try await fetcher.fetchData(from: testURL)
        }

        // 5. Invalid UTF-8 bytes rejected by fetchText.
        MockURLProtocol.setHandler { request in
            let response = HTTPURLResponse(
                url: request.url!,
                statusCode: 200,
                httpVersion: "HTTP/1.1",
                headerFields: nil
            )!
            return (response, [Data([0xFF, 0xFE, 0xFD])])
        }
        await #expect(throws: RemoteFetchError.invalidUTF8Text) {
            _ = try await fetcher.fetchText(from: testURL)
        }

        #expect(URLSessionRemoteFetcher.defaultTimeoutSeconds == 10)
        #expect(URLSessionRemoteFetcher.defaultMaxBytes == 32 * 1024 * 1024)
    }

    @Test("ProcessCommandRunner handles 50 fast-exit probes, launch failures, timeouts, and cancellation without waitUntilExit")
    func test_process_command_runner_stress_timeout_and_cancellation() async throws {
        // 1. 50 sequential + 50 concurrent fast-exit invocations never hang.
        for index in 0..<50 {
            let result = try await ProcessCommandRunner.run(
                "/bin/echo",
                arguments: ["seq-\(index)"],
                timeout: .seconds(5)
            )
            #expect(result.exitCode == 0)
            #expect(result.stdout == "seq-\(index)\n")
        }

        let concurrentOutputs = try await withThrowingTaskGroup(of: ProcessCommandOutput.self) { group in
            for index in 0..<50 {
                group.addTask {
                    try await ProcessCommandRunner.run(
                        "/bin/sh",
                        arguments: ["-c", "printf 'out-%d' \(index); printf 'err-%d' \(index) >&2"],
                        timeout: .seconds(5)
                    )
                }
            }
            var collected: [ProcessCommandOutput] = []
            for try await output in group {
                collected.append(output)
            }
            return collected
        }
        #expect(concurrentOutputs.count == 50)
        #expect(concurrentOutputs.allSatisfy { $0.exitCode == 0 })

        // 2. Missing executable throws launchFailed cleanly.
        await #expect(throws: ProcessCommandError.self) {
            _ = try await ProcessCommandRunner.run("/nonexistent/mavlessok-missing-bin", arguments: [], timeout: .seconds(2))
        }

        // 3. Relative path throws invalidExecutablePath cleanly.
        await #expect(throws: ProcessCommandError.invalidExecutablePath("relative/bin")) {
            _ = try await ProcessCommandRunner.run("relative/bin", arguments: [], timeout: .seconds(2))
        }

        // 4. Timeout terminates stalled subprocess.
        await #expect(throws: ProcessCommandError.timedOut(executable: "/bin/sleep", arguments: ["10"])) {
            _ = try await ProcessCommandRunner.run("/bin/sleep", arguments: ["10"], timeout: .milliseconds(120))
        }

        // 5. Task cancellation terminates in-flight subprocess.
        let cancelTask = Task {
            try await ProcessCommandRunner.run("/bin/sleep", arguments: ["10"], timeout: .seconds(10))
        }
        try await Task.sleep(for: .milliseconds(50))
        cancelTask.cancel()
        await #expect(throws: CancellationError.self) {
            _ = try await cancelTask.value
        }
    }

    @Test("RuleSetManager decompile enforces timeout and task cancellation and AtomicFileWriter sets exact permissions")
    func test_rule_set_decompile_timeout_cancellation_and_atomic_writer_permissions() async throws {
        let tempDir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let stalledSingBox = tempDir.appendingPathComponent("stalled-sing-box")
        try Data("#!/bin/sh\nsleep 10\n".utf8).write(to: stalledSingBox)
        #expect(Darwin.chmod(stalledSingBox.path, 0o755) == 0)

        let fetcher = MockDataFetcher { _ in Data([0x01, 0x02, 0x03]) }
        let manager = RuleSetManager(decompileTimeout: .milliseconds(120))
        let dataDir = tempDir.appendingPathComponent("data", isDirectory: true)

        let timeoutResults = await manager.downloadAndVerify(
            tags: ["geosite-netflix"],
            dataDir: dataDir,
            singBoxPath: stalledSingBox.path,
            fetcher: fetcher
        )
        switch timeoutResults["geosite-netflix"] {
        case .failure(let error as RuleSetError):
            guard case .verificationFailed(let tag, let exitCode, _) = error else {
                Issue.record("Expected verificationFailed on timeout, got \(error)")
                return
            }
            #expect(tag == "geosite-netflix")
            #expect(exitCode == -1)
        default:
            Issue.record("Expected verificationFailed result on decompile timeout")
        }

        let longManager = RuleSetManager(decompileTimeout: .seconds(10))
        let cancelTask = Task {
            await longManager.downloadAndVerify(
                tags: ["geosite-netflix"],
                dataDir: dataDir,
                singBoxPath: stalledSingBox.path,
                fetcher: fetcher
            )
        }
        try await Task.sleep(for: .milliseconds(60))
        cancelTask.cancel()
        let cancelResults = await cancelTask.value
        switch cancelResults["geosite-netflix"] {
        case .failure(let error):
            #expect(error is CancellationError)
        default:
            Issue.record("Expected CancellationError when downloadAndVerify task is cancelled")
        }

        // AtomicFileWriter sets exact file permissions (0o600 / 0o644) and 0o755 directories.
        let nestedDir = tempDir.appendingPathComponent("nested/perms", isDirectory: true)
        let privateFile = nestedDir.appendingPathComponent("secret.json", isDirectory: false)
        try AtomicFileWriter.writeAtomically(Data("{}".utf8), to: privateFile, permissions: 0o600)

        var dirStat = stat()
        #expect(Darwin.lstat(nestedDir.path, &dirStat) == 0)
        #expect((dirStat.st_mode & 0o777) == 0o755)

        var fileStat = stat()
        #expect(Darwin.lstat(privateFile.path, &fileStat) == 0)
        #expect((fileStat.st_mode & 0o777) == 0o600)
    }

    @Test("resolveRuleSets treats 0-byte cached .srs files as missing")
    func resolveRuleSetsTreatsZeroByteSRSAsMissing() async throws {
        let tempDir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let geoDir = RuleSetManager.cacheDirectory(in: tempDir)
        try FileManager.default.createDirectory(at: geoDir, withIntermediateDirectories: true)
        try Data().write(to: geoDir.appendingPathComponent("geosite-netflix.srs"))
        try Data().write(to: geoDir.appendingPathComponent("geosite-telegram.srs"))

        let manager = RuleSetManager()
        let rules = RoutingRules(
            routingMode: .rule,
            domains: [],
            geoRules: ["geosite:netflix", "geosite:telegram"],
            processes: []
        )
        let resolved = await manager.resolveRuleSets(rules: rules, dataDir: tempDir, now: Date())
        #expect(resolved.readyPaths.isEmpty)
        #expect(resolved.staleTags.isEmpty)
        #expect(resolved.missingRequired == ["geosite-netflix"])
        #expect(Set(resolved.missingOptional) == ["geosite-category-ads-all", "geosite-telegram"])
    }
}
