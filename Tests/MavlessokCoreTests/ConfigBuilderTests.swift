import Foundation
import MavlessokCore
import Testing

@Suite("ConfigBuilders (sing-box 1.13.21 & Xray 26.11.9)")
struct ConfigBuilderTests {
    private let validUUID = "11111111-2222-3333-4444-555555555555"
    private let validPinSHA256 = String(repeating: "a", count: 64)

    private func makeRuntimeConfig(
        tunName: String = "utun99",
        mtu: Int = 1380,
        sessionDNSPort: UInt16 = 53531,
        probeDomain: String = "probe.example.com",
        cacheDBPath: String = "/tmp/mavlessok-test-cache.db",
        clashAPIPort: UInt16 = 19090,
        clashSecret: String = String(repeating: "ab", count: 32)
    ) -> CoreRuntimeConfig {
        CoreRuntimeConfig(
            tunName: tunName,
            mtu: mtu,
            sessionDNSPort: sessionDNSPort,
            probeDomain: probeDomain,
            cacheDBPath: cacheDBPath,
            clashAPIPort: clashAPIPort,
            clashSecret: clashSecret
        )
    }

    private func decodeJSONObject(_ data: Data) throws -> [String: Any] {
        let raw = try JSONSerialization.jsonObject(with: data, options: [])
        return try #require(raw as? [String: Any])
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

    private func runBinary(
        executable: URL,
        arguments: [String],
        environment: [String: String] = [:]
    ) throws -> (exitCode: Int32, stdout: String, stderr: String) {
        let process = Process()
        process.executableURL = executable
        process.arguments = arguments

        var mergedEnv = ProcessInfo.processInfo.environment
        for (key, value) in environment {
            mergedEnv[key] = value
        }
        process.environment = mergedEnv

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

    private func assertNoEmptyMatchArrays(in rules: [[String: Any]]) {
        let matchArrayKeys = ["domain", "domain_suffix", "domain_keyword", "ip", "ip_cidr", "process", "process_name", "rule_set", "inboundTag"]
        for rule in rules {
            for key in matchArrayKeys {
                if let array = rule[key] as? [Any] {
                    #expect(!array.isEmpty, "Unexpected empty match array for key '\(key)' in rule: \(rule)")
                }
            }
        }
    }

    // MARK: - Tier 1: sing-box Structural Tests

    @Test("sing-box WS TLS config sets store_rdrc, default_domain_resolver, tun fields, and process_name without .exe")
    func test_singbox_ws_tls_structure() throws {
        let profile = try ProfileParser.parse(
            "vless://\(validUUID)@ws.example.com:443?type=ws&security=tls&sni=ws.example.com&host=cdn.ws.example.com&path=%2Fws&alpn=http%2F1.1"
        )
        let runtime = makeRuntimeConfig()
        let rules = RoutingRules(routingMode: .rule, domains: [], geoRules: [], processes: [])
        let data = try SingBoxConfigBuilder.build(
            profile: profile,
            rules: rules,
            attachments: RuleSetAttachments(),
            runtime: runtime
        )

        let root = try decodeJSONObject(data)

        let log = try #require(root["log"] as? [String: Any])
        #expect(log["disabled"] as? Bool == false)
        #expect(log["level"] as? String == "info")
        #expect(log["timestamp"] as? Bool == true)

        let experimental = try #require(root["experimental"] as? [String: Any])
        let cacheFile = try #require(experimental["cache_file"] as? [String: Any])
        #expect(cacheFile["enabled"] as? Bool == true)
        #expect(cacheFile["path"] as? String == runtime.cacheDBPath)
        #expect(cacheFile["store_rdrc"] as? Bool == true)
        #expect(cacheFile["store_dns"] == nil)

        let clashAPI = try #require(experimental["clash_api"] as? [String: Any])
        #expect(clashAPI["default_mode"] as? String == "rule")
        #expect(clashAPI["external_controller"] as? String == "127.0.0.1:\(runtime.clashAPIPort)")
        #expect(clashAPI["secret"] as? String == runtime.clashSecret)

        let inbounds = try #require(root["inbounds"] as? [[String: Any]])
        #expect(inbounds.count == 2)
        let tun = inbounds[0]
        #expect(tun["type"] as? String == "tun")
        #expect(tun["tag"] as? String == "tun-in")
        #expect(tun["interface_name"] as? String == "utun99")
        #expect(tun["mtu"] as? Int == 1380)
        #expect(tun["address"] as? [String] == ["172.28.240.1/30"])
        #expect(tun["auto_route"] as? Bool == true)
        #expect(tun["strict_route"] as? Bool == true)
        #expect(tun["stack"] as? String == "system")
        #expect(tun["endpoint_independent_nat"] as? Bool == false)
        #expect(tun["route_exclude_address"] == nil)

        let sessionDNSInbound = inbounds[1]
        #expect(sessionDNSInbound["type"] as? String == "direct")
        #expect(sessionDNSInbound["tag"] as? String == "session-dns")
        #expect(sessionDNSInbound["listen"] as? String == "127.0.0.1")
        #expect(sessionDNSInbound["listen_port"] as? Int == Int(runtime.sessionDNSPort))
        #expect(sessionDNSInbound["network"] as? String == "udp")

        let outbounds = try #require(root["outbounds"] as? [[String: Any]])
        #expect(outbounds.count == 2)
        let proxy = outbounds[0]
        #expect(proxy["type"] as? String == "vless")
        #expect(proxy["tag"] as? String == "proxy")
        #expect(proxy["domain_resolver"] as? String == "local-dns")
        let transport = try #require(proxy["transport"] as? [String: Any])
        #expect(transport["type"] as? String == "ws")
        #expect(transport["path"] as? String == "/ws")
        #expect((transport["headers"] as? [String: String])?["Host"] == "cdn.ws.example.com")
        let tls = try #require(proxy["tls"] as? [String: Any])
        #expect(tls["enabled"] as? Bool == true)
        #expect(tls["server_name"] as? String == "ws.example.com")
        #expect(tls["alpn"] as? [String] == ["http/1.1"])
        #expect((tls["utls"] as? [String: Any])?["fingerprint"] as? String == "chrome")

        let direct = outbounds[1]
        #expect(direct["type"] as? String == "direct")
        #expect(direct["tag"] as? String == "direct")
        #expect(direct["domain_resolver"] as? String == "local-dns")

        let dns = try #require(root["dns"] as? [String: Any])
        #expect(dns["final"] as? String == "remote-dns")
        #expect(dns["strategy"] as? String == "ipv4_only")
        let dnsRules = try #require(dns["rules"] as? [[String: Any]])
        assertNoEmptyMatchArrays(in: dnsRules)
        #expect(dnsRules.contains { ($0["domain"] as? [String]) == ["ws.example.com"] && ($0["server"] as? String) == "local-dns" })
        #expect(dnsRules.contains { ($0["process_name"] as? [String]) == ["sing-box", "xray"] && ($0["server"] as? String) == "local-dns" })

        let route = try #require(root["route"] as? [String: Any])
        #expect(route["auto_detect_interface"] as? Bool == true)
        #expect(route["find_process"] as? Bool == true)
        #expect(route["default_domain_resolver"] as? String == "local-dns")
        #expect(route["final"] as? String == "direct")

        let routeRules = try #require(route["rules"] as? [[String: Any]])
        assertNoEmptyMatchArrays(in: routeRules)
        #expect(routeRules.contains { ($0["process_name"] as? [String]) == ["sing-box", "xray"] && ($0["outbound"] as? String) == "direct" })
    }

    @Test("sing-box IP server sets route_exclude_address, omits domain_resolver on proxy, and avoids empty arrays")
    func test_singbox_ip_server_and_route_exclude_address() throws {
        let profile = try ProfileParser.parse(
            "vless://\(validUUID)@198.51.100.10:443?type=tcp&security=tls&sni=cdn.example.com"
        )
        let data = try SingBoxConfigBuilder.build(
            profile: profile,
            rules: RoutingRules(routingMode: .rule, domains: [], geoRules: [], processes: []),
            attachments: RuleSetAttachments(),
            runtime: makeRuntimeConfig()
        )
        let root = try decodeJSONObject(data)

        let inbounds = try #require(root["inbounds"] as? [[String: Any]])
        #expect(inbounds[0]["route_exclude_address"] as? [String] == ["198.51.100.10/32"])

        let outbounds = try #require(root["outbounds"] as? [[String: Any]])
        #expect(outbounds[0]["domain_resolver"] == nil)
        #expect(outbounds[1]["domain_resolver"] as? String == "local-dns")

        let dns = try #require(root["dns"] as? [String: Any])
        let dnsRules = try #require(dns["rules"] as? [[String: Any]])
        assertNoEmptyMatchArrays(in: dnsRules)
        #expect(dnsRules.count == 3)

        let route = try #require(root["route"] as? [String: Any])
        let routeRules = try #require(route["rules"] as? [[String: Any]])
        assertNoEmptyMatchArrays(in: routeRules)
        #expect(routeRules.contains { ($0["ip_cidr"] as? [String]) == ["198.51.100.10/32"] && ($0["outbound"] as? String) == "direct" })
        #expect(route["rule_set"] == nil)
    }

    @Test("sing-box Hysteria 2 port hopping omits server_port and sets server_ports, and Hysteria 1 preserves auth_str and string obfs")
    func test_singbox_hy2_port_hopping_and_hysteria1() throws {
        let hy2Profile = try ProfileParser.parse(
            "hy2://de%3Amo:fix%40ture@198.51.100.20:443,20000-30000?obfs=salamander&obfs-password=secretObfs&upmbps=100&downmbps=200&sni=hy2.example.com&alpn=h3&insecure=1"
        )
        let hy2Data = try SingBoxConfigBuilder.build(
            profile: hy2Profile,
            rules: RoutingRules.default,
            attachments: RuleSetAttachments(),
            runtime: makeRuntimeConfig()
        )
        let hy2Root = try decodeJSONObject(hy2Data)
        let hy2Outbounds = try #require(hy2Root["outbounds"] as? [[String: Any]])
        let hy2Proxy = hy2Outbounds[0]

        #expect(hy2Proxy["type"] as? String == "hysteria2")
        #expect(hy2Proxy["server_port"] == nil)
        #expect(hy2Proxy["server_ports"] as? [String] == ["443:443", "20000:30000"])
        #expect(hy2Proxy["password"] as? String == "de:mo:fix@ture")
        #expect(hy2Proxy["up_mbps"] as? Int == 100)
        #expect(hy2Proxy["down_mbps"] as? Int == 200)
        #expect((hy2Proxy["obfs"] as? [String: Any])?["type"] as? String == "salamander")
        #expect((hy2Proxy["obfs"] as? [String: Any])?["password"] as? String == "secretObfs")
        #expect((hy2Proxy["tls"] as? [String: Any])?["insecure"] as? Bool == true)
        #expect((hy2Proxy["tls"] as? [String: Any])?["alpn"] as? [String] == ["h3"])

        let hy1Profile = try ProfileParser.parse(
            "hysteria://hy1.example.com:8443?auth=hy1Secret&upmbps=50&downmbps=150&obfs=xplus&sni=hy1.example.com"
        )
        let hy1Data = try SingBoxConfigBuilder.build(
            profile: hy1Profile,
            rules: RoutingRules.default,
            attachments: RuleSetAttachments(),
            runtime: makeRuntimeConfig()
        )
        let hy1Root = try decodeJSONObject(hy1Data)
        let hy1Proxy = try #require((hy1Root["outbounds"] as? [[String: Any]])?.first)

        #expect(hy1Proxy["type"] as? String == "hysteria")
        #expect(hy1Proxy["server_port"] as? Int == 8443)
        #expect(hy1Proxy["auth_str"] as? String == "hy1Secret")
        #expect(hy1Proxy["up_mbps"] as? Int == 50)
        #expect(hy1Proxy["down_mbps"] as? Int == 150)
        #expect(hy1Proxy["obfs"] as? String == "xplus")
        #expect(hy1Proxy["domain_resolver"] as? String == "local-dns")
    }

    @Test("sing-box sniffing and rule ordering differ cleanly between Rule mode and Global mode")
    func test_singbox_sniff_and_global_vs_rule_order() throws {
        let profile = try ProfileParser.parse(
            "vless://\(validUUID)@ws.example.com:443?type=ws&security=tls&sni=ws.example.com"
        )
        let attachments = RuleSetAttachments(
            insidePath: "/tmp/inside.json",
            outsidePath: "/tmp/outside.json",
            compiledSRSPaths: [
                "geosite-category-ads-all": "/tmp/geo/geosite-category-ads-all.srs",
                "geosite-telegram": "/tmp/geo/geosite-telegram.srs"
            ]
        )

        let ruleModeConfig = RoutingRules(
            routingMode: .rule,
            domains: ["youtube.com"],
            geoRules: ["russia_pack", "telegram_combo"],
            processes: ["CustomApp"]
        )
        let ruleRoot = try decodeJSONObject(
            try SingBoxConfigBuilder.build(profile: profile, rules: ruleModeConfig, attachments: attachments, runtime: makeRuntimeConfig())
        )
        let ruleRoute = try #require(ruleRoot["route"] as? [String: Any])
        #expect(ruleRoute["final"] as? String == "direct")
        let ruleList = try #require(ruleRoute["rules"] as? [[String: Any]])
        assertNoEmptyMatchArrays(in: ruleList)

        #expect(ruleList[0]["inbound"] as? String == "session-dns")
        #expect(ruleList[0]["action"] as? String == "hijack-dns")

        #expect(ruleList[1]["port"] as? [Int] == [443])
        #expect(ruleList[1]["action"] as? String == "sniff")
        #expect(ruleList[1]["timeout"] as? String == "500ms")

        #expect(ruleList[2]["port"] as? [Int] == [443])
        #expect(ruleList[2]["invert"] as? Bool == true)
        #expect(ruleList[2]["action"] as? String == "sniff")
        #expect(ruleList[2]["timeout"] as? String == "100ms")

        #expect(ruleList[3]["process_name"] as? [String] == ["sing-box", "xray"])
        #expect(ruleList[3]["outbound"] as? String == "direct")
        #expect(ruleList[4]["port"] as? [Int] == [53])
        #expect(ruleList[4]["action"] as? String == "hijack-dns")
        #expect(ruleList[5]["domain"] as? [String] == ["ws.example.com"])
        #expect(ruleList[5]["outbound"] as? String == "direct")
        #expect(ruleList[6]["ip_is_private"] as? Bool == true)
        #expect(ruleList[6]["outbound"] as? String == "direct")
        #expect(ruleList[7]["process_name"] as? [String] == ["CustomApp", "Telegram", "Telegram Lite"])
        #expect(ruleList[7]["outbound"] as? String == "proxy")
        #expect(ruleList[8]["domain_keyword"] as? [String] == ["yandex", "metrika", "yastatic"])
        #expect(ruleList[8]["outbound"] as? String == "direct")
        #expect(ruleList[9]["rule_set"] as? [String] == ["geosite-category-ads-all"])
        #expect(ruleList[9]["action"] as? String == "reject")
        #expect(ruleList[10]["rule_set"] as? [String] == ["outside-pack"])
        #expect(ruleList[10]["outbound"] as? String == "direct")
        #expect(ruleList[11]["domain_suffix"] as? [String] == ["youtube.com"])
        #expect(ruleList[11]["outbound"] as? String == "proxy")
        #expect(ruleList[12]["rule_set"] as? [String] == ["inside-pack", "geosite-telegram"])
        #expect(ruleList[12]["outbound"] as? String == "proxy")

        let globalConfig = RoutingRules(
            routingMode: .global,
            domains: ["youtube.com"],
            geoRules: ["russia_pack", "telegram_combo"],
            processes: ["CustomApp"]
        )
        let globalRoot = try decodeJSONObject(
            try SingBoxConfigBuilder.build(profile: profile, rules: globalConfig, attachments: attachments, runtime: makeRuntimeConfig())
        )
        let globalRoute = try #require(globalRoot["route"] as? [String: Any])
        #expect(globalRoute["final"] as? String == "proxy")
        let globalList = try #require(globalRoute["rules"] as? [[String: Any]])
        assertNoEmptyMatchArrays(in: globalList)

        #expect(globalList[1]["action"] as? String == "sniff")
        #expect(globalList[1]["timeout"] as? String == "100ms")
        #expect(globalList[1]["port"] == nil)
        #expect(!globalList.contains { ($0["outbound"] as? String) == "proxy" })

        let globalRuleSets = try #require(globalRoute["rule_set"] as? [[String: Any]])
        let globalTags = Set(globalRuleSets.compactMap { $0["tag"] as? String })
        #expect(globalTags == ["geosite-category-ads-all", "outside-pack"])
    }

    @Test("sing-box deduplicates presets and manual geo_rules in route.rule_set and proxy rule")
    func test_session_config_deduplicates_presets_and_manual_lists() throws {
        let profile = try ProfileParser.parse(
            "vless://\(validUUID)@ws.example.com:443?type=ws&security=tls&sni=ws.example.com"
        )
        let rules = RoutingRules(
            routingMode: .rule,
            domains: ["https://www.YouTube.com/watch?v=1", "youtube.com"],
            geoRules: [
                "russia_pack",
                "telegram_combo",
                "geosite:telegram",
                "discord_combo",
                "geosite:discord",
                "geosite:category-ads-all",
                "geosite:netflix"
            ],
            processes: ["Telegram", "CustomApp"]
        )
        let attachments = RuleSetAttachments(
            insidePath: "/tmp/inside.json",
            outsidePath: "/tmp/outside.json",
            compiledSRSPaths: [
                "geosite-category-ads-all": "/tmp/geo/geosite-category-ads-all.srs",
                "geosite-telegram": "/tmp/geo/geosite-telegram.srs",
                "geosite-discord": "/tmp/geo/geosite-discord.srs",
                "geosite-netflix": "/tmp/geo/geosite-netflix.srs"
            ]
        )

        let root = try decodeJSONObject(
            try SingBoxConfigBuilder.build(profile: profile, rules: rules, attachments: attachments, runtime: makeRuntimeConfig())
        )
        let route = try #require(root["route"] as? [String: Any])
        let declaredRuleSets = try #require(route["rule_set"] as? [[String: Any]])
        let declaredTags = declaredRuleSets.compactMap { $0["tag"] as? String }
        #expect(declaredTags.count == Set(declaredTags).count)
        #expect(Set(declaredTags) == [
            "geosite-category-ads-all",
            "geosite-discord",
            "geosite-netflix",
            "geosite-telegram",
            "inside-pack",
            "outside-pack"
        ])

        let formatsByTag = Dictionary(uniqueKeysWithValues: declaredRuleSets.compactMap { entry -> (String, String)? in
            guard let tag = entry["tag"] as? String, let format = entry["format"] as? String else { return nil }
            return (tag, format)
        })
        #expect(formatsByTag["inside-pack"] == "source")
        #expect(formatsByTag["outside-pack"] == "source")
        #expect(formatsByTag["geosite-telegram"] == "binary")
        #expect(formatsByTag["geosite-category-ads-all"] == "binary")

        let routeRules = try #require(route["rules"] as? [[String: Any]])
        let proxyRuleSetRule = try #require(routeRules.last { ($0["outbound"] as? String) == "proxy" && $0["rule_set"] != nil })
        let proxyTags = try #require(proxyRuleSetRule["rule_set"] as? [String])
        #expect(proxyTags.count == Set(proxyTags).count)
        #expect(proxyTags == ["inside-pack", "geosite-telegram", "geosite-discord", "geosite-netflix"])
    }

    // MARK: - Tier 1: Xray Structural Tests

    @Test("Xray DNS fallback structure emits all 6 servers, omits log.access, and sets tun-in/sniffing")
    func test_xray_dns_fallback_structure() throws {
        let profile = try ProfileParser.parse(
            "vless://\(validUUID)@reality.example.com:443?type=tcp&security=reality&flow=xtls-rprx-vision&sni=www.microsoft.com&pbk=pubKey123&sid=a1b2"
        )
        let runtime = makeRuntimeConfig(tunName: "utun101", mtu: 1400, sessionDNSPort: 54321, probeDomain: "probe.example.org")
        let data = try XrayConfigBuilder.build(
            profile: profile,
            rules: RoutingRules.default,
            insideDomains: ["vk.com"],
            outsideDomains: ["ozon.ru"],
            runtime: runtime,
            processRuleSupportedOnDarwin: true
        )
        let root = try decodeJSONObject(data)

        let log = try #require(root["log"] as? [String: Any])
        #expect(log["loglevel"] as? String == "info")
        #expect(log["access"] == nil)

        let inbounds = try #require(root["inbounds"] as? [[String: Any]])
        #expect(inbounds.count == 2)
        let tunIn = inbounds[0]
        #expect(tunIn["tag"] as? String == "tun-in")
        #expect(tunIn["protocol"] as? String == "tun")
        let tunSettings = try #require(tunIn["settings"] as? [String: Any])
        #expect(tunSettings["name"] as? String == "utun101")
        #expect(tunSettings["mtu"] as? Int == 1400)
        #expect(tunSettings["gateway"] as? [String] == ["172.28.240.1/30"])
        #expect(tunSettings["dns"] as? [String] == ["172.28.240.2"])
        let sniffing = try #require(tunIn["sniffing"] as? [String: Any])
        #expect(sniffing["enabled"] as? Bool == true)
        #expect(sniffing["routeOnly"] as? Bool == true)
        #expect(sniffing["destOverride"] as? [String] == ["http", "tls", "quic"])

        let sessionDNS = inbounds[1]
        #expect(sessionDNS["tag"] as? String == "session-dns")
        #expect(sessionDNS["port"] as? Int == 54321)
        #expect(sessionDNS["protocol"] as? String == "dokodemo-door")

        let dns = try #require(root["dns"] as? [String: Any])
        #expect(dns["queryStrategy"] as? String == "UseIPv4")
        let servers = try #require(dns["servers"] as? [[String: Any]])
        #expect(servers.map { $0["tag"] as? String } == [
            "dns-probe",
            "dns-probe-fallback",
            "dns-local",
            "dns-local-fallback",
            "dns-remote",
            "dns-remote-fallback"
        ])
        #expect(servers[0]["address"] as? String == "https://1.1.1.1/dns-query")
        #expect(servers[0]["domains"] as? [String] == ["full:probe.example.org"])
        #expect(servers[0]["disableCache"] as? Bool == true)
        #expect(servers[0]["skipFallback"] as? Bool == true)

        #expect(servers[1]["address"] as? String == "https://8.8.8.8/dns-query")
        #expect(servers[1]["domains"] as? [String] == ["full:probe.example.org"])
        #expect(servers[1]["disableCache"] as? Bool == true)
        #expect(servers[1]["skipFallback"] as? Bool == true)

        #expect(servers[2]["address"] as? String == "1.1.1.1")
        #expect(servers[2]["domains"] as? [String] == ["domain:local", "full:reality.example.com"])
        #expect(servers[2]["skipFallback"] as? Bool == true)

        #expect(servers[3]["address"] as? String == "8.8.8.8")
        #expect(servers[3]["domains"] as? [String] == ["domain:local", "full:reality.example.com"])
        #expect(servers[3]["skipFallback"] as? Bool == true)

        #expect(servers[4]["address"] as? String == "https://1.1.1.1/dns-query")
        #expect(servers[5]["address"] as? String == "https://8.8.8.8/dns-query")

        let outbounds = try #require(root["outbounds"] as? [[String: Any]])
        #expect(outbounds.map { $0["tag"] as? String } == ["proxy", "direct", "block", "dns-out"])
    }

    @Test("Xray VLESS outbounds handle gRPC Reality (omits flow), XHTTP extra/TLS+pcs, and pqv mldsa65Verify")
    func test_xray_vless_transports_and_security() throws {
        let grpcProfile = try ProfileParser.parse(
            "vless://\(validUUID)@198.51.100.30:443?type=grpc&security=reality&flow=xtls-rprx-vision&mode=multi&authority=grpc.authority.local&serviceName=MyGrpc&sni=www.microsoft.com&pbk=pubKeyGrpc&sid=aa&pqv=mlDsaKey"
        )
        let grpcRoot = try decodeJSONObject(
            try XrayConfigBuilder.build(
                profile: grpcProfile,
                rules: RoutingRules(routingMode: .global, domains: [], geoRules: [], processes: []),
                insideDomains: [],
                outsideDomains: [],
                runtime: makeRuntimeConfig(),
                processRuleSupportedOnDarwin: true
            )
        )
        let grpcProxy = try #require((grpcRoot["outbounds"] as? [[String: Any]])?.first)
        let grpcUsers = try #require(((grpcProxy["settings"] as? [String: Any])?["vnext"] as? [[String: Any]])?.first?["users"] as? [[String: Any]])
        #expect(grpcUsers[0]["flow"] == nil)

        let grpcStream = try #require(grpcProxy["streamSettings"] as? [String: Any])
        #expect(grpcStream["network"] as? String == "grpc")
        #expect(grpcStream["security"] as? String == "reality")
        #expect(grpcStream["sockopt"] == nil)
        let grpcSettings = try #require(grpcStream["grpcSettings"] as? [String: Any])
        #expect(grpcSettings["serviceName"] as? String == "MyGrpc")
        #expect(grpcSettings["multiMode"] as? Bool == true)
        #expect(grpcSettings["authority"] as? String == "grpc.authority.local")
        let realitySettings = try #require(grpcStream["realitySettings"] as? [String: Any])
        #expect(realitySettings["show"] as? Bool == false)
        #expect(realitySettings["publicKey"] as? String == "pubKeyGrpc")
        #expect(realitySettings["mldsa65Verify"] as? String == "mlDsaKey")

        let xhttpExtra = "%7B%22noSSEHeader%22%3Afalse%2C%22scMaxEachPostBytes%22%3A1000000%7D"
        let xhttpProfile = try ProfileParser.parse(
            "vless://\(validUUID)@vpn.example.com:8443?type=xhttp&security=tls&mode=stream-up&path=%2Fxhttp&host=cdn.example.com&sni=edge.example.com&insecure=1&pcs=\(validPinSHA256)&alpn=h2,http/1.1&extra=\(xhttpExtra)"
        )
        let xhttpData = try XrayConfigBuilder.build(
            profile: xhttpProfile,
            rules: RoutingRules.default,
            insideDomains: [],
            outsideDomains: [],
            runtime: makeRuntimeConfig(),
            processRuleSupportedOnDarwin: true
        )
        let xhttpRawJSON = String(decoding: xhttpData, as: UTF8.self)
        #expect(xhttpRawJSON.contains(#""noSSEHeader" : false"#))
        #expect(xhttpRawJSON.contains(#""scMaxEachPostBytes" : 1000000"#))
        let xhttpRoot = try decodeJSONObject(xhttpData)
        let xhttpProxy = try #require((xhttpRoot["outbounds"] as? [[String: Any]])?.first)
        let xhttpStream = try #require(xhttpProxy["streamSettings"] as? [String: Any])
        #expect(xhttpStream["network"] as? String == "xhttp")
        #expect(xhttpStream["security"] as? String == "tls")
        #expect((xhttpStream["sockopt"] as? [String: Any])?["domainStrategy"] as? String == "UseIPv4")
        let xhttpSettings = try #require(xhttpStream["xhttpSettings"] as? [String: Any])
        #expect(xhttpSettings["path"] as? String == "/xhttp")
        #expect(xhttpSettings["host"] as? String == "cdn.example.com")
        #expect(xhttpSettings["mode"] as? String == "stream-up")
        let embeddedExtra = try #require(xhttpSettings["extra"] as? [String: Any])
        #expect(embeddedExtra["noSSEHeader"] as? Bool == false)
        #expect(embeddedExtra["scMaxEachPostBytes"] as? Int == 1_000_000)

        let tlsSettings = try #require(xhttpStream["tlsSettings"] as? [String: Any])
        #expect(tlsSettings["serverName"] as? String == "edge.example.com")
        #expect(tlsSettings["pinnedPeerCertSha256"] as? String == validPinSHA256)
        #expect(tlsSettings["alpn"] as? [String] == ["h2", "http/1.1"])
    }

    @Test("Xray routing rules preserve exact blueprint order, Darwin case-sensitive processes, and no empty arrays")
    func test_xray_routing_rule_order_and_darwin_process_flag() throws {
        let profile = try ProfileParser.parse(
            "vless://\(validUUID)@198.51.100.10:443?type=tcp&security=reality&flow=xtls-rprx-vision&sni=www.microsoft.com&pbk=pubKey123&sid=a1"
        )
        let rules = RoutingRules(
            routingMode: .rule,
            domains: ["youtube.com"],
            geoRules: ["russia_pack", "telegram_combo", "geosite:netflix", "geoip:ru"],
            processes: ["Python", "python"]
        )
        let root = try decodeJSONObject(
            try XrayConfigBuilder.build(
                profile: profile,
                rules: rules,
                insideDomains: ["vk.com"],
                outsideDomains: ["ozon.ru"],
                runtime: makeRuntimeConfig(),
                processRuleSupportedOnDarwin: true
            )
        )
        let routing = try #require(root["routing"] as? [String: Any])
        #expect(routing["domainStrategy"] as? String == "AsIs")
        let routingRules = try #require(routing["rules"] as? [[String: Any]])
        assertNoEmptyMatchArrays(in: routingRules)

        #expect(routingRules.count == 16)
        #expect(routingRules[0]["inboundTag"] as? [String] == ["session-dns"])
        #expect(routingRules[0]["outboundTag"] as? String == "dns-out")
        #expect(routingRules[1]["inboundTag"] as? [String] == ["dns-probe", "dns-probe-fallback"])
        #expect(routingRules[1]["outboundTag"] as? String == "proxy")
        #expect(routingRules[2]["inboundTag"] as? [String] == ["dns-remote", "dns-remote-fallback"])
        #expect(routingRules[2]["outboundTag"] as? String == "proxy")
        #expect(routingRules[3]["inboundTag"] as? [String] == ["dns-local", "dns-local-fallback"])
        #expect(routingRules[3]["outboundTag"] as? String == "direct")
        #expect(routingRules[4]["process"] as? [String] == ["self/"])
        #expect(routingRules[4]["outboundTag"] as? String == "direct")
        #expect(routingRules[5]["inboundTag"] as? [String] == ["tun-in"])
        #expect(routingRules[5]["port"] as? String == "53")
        #expect(routingRules[5]["outboundTag"] as? String == "dns-out")
        #expect(routingRules[6]["ip"] as? [String] == ["198.51.100.10"])
        #expect(routingRules[6]["outboundTag"] as? String == "direct")
        #expect((routingRules[7]["ip"] as? [String])?.contains("100.64.0.0/10") == true)
        #expect(routingRules[7]["outboundTag"] as? String == "direct")
        #expect(routingRules[8]["process"] as? [String] == ["Python", "python", "Telegram", "Telegram Lite"])
        #expect(routingRules[8]["outboundTag"] as? String == "proxy")
        #expect(routingRules[9]["domain"] as? [String] == ["yandex", "metrika", "yastatic"])
        #expect(routingRules[9]["outboundTag"] as? String == "direct")
        #expect(routingRules[10]["domain"] as? [String] == ["geosite:category-ads-all"])
        #expect(routingRules[10]["outboundTag"] as? String == "block")
        #expect(routingRules[11]["domain"] as? [String] == ["domain:ozon.ru"])
        #expect(routingRules[11]["outboundTag"] as? String == "direct")
        #expect(routingRules[12]["domain"] as? [String] == ["domain:youtube.com"])
        #expect(routingRules[12]["outboundTag"] as? String == "proxy")
        #expect(routingRules[13]["domain"] as? [String] == ["domain:vk.com", "geosite:telegram", "geosite:netflix"])
        #expect(routingRules[13]["outboundTag"] as? String == "proxy")
        #expect(routingRules[14]["ip"] as? [String] == ["geoip:ru"])
        #expect(routingRules[14]["outboundTag"] as? String == "proxy")
        #expect(routingRules[15]["network"] as? String == "tcp,udp")
        #expect(routingRules[15]["outboundTag"] as? String == "direct")

        // When process rules are disabled, neither self/ nor user process rules appear
        let noProcessRoot = try decodeJSONObject(
            try XrayConfigBuilder.build(
                profile: profile,
                rules: rules,
                insideDomains: [],
                outsideDomains: [],
                runtime: makeRuntimeConfig(),
                processRuleSupportedOnDarwin: false
            )
        )
        let noProcessRules = try #require((noProcessRoot["routing"] as? [String: Any])?["rules"] as? [[String: Any]])
        assertNoEmptyMatchArrays(in: noProcessRules)
        #expect(!noProcessRules.contains { $0["process"] != nil })
    }

    @Test("Builders reject incompatible core profiles and emit deterministic JSON")
    func test_incompatible_core_and_determinism() throws {
        let xrayProfile = try ProfileParser.parse(
            "vless://\(validUUID)@198.51.100.10:443?type=tcp&security=reality&sni=www.microsoft.com&pbk=pubKey123"
        )
        let singBoxProfile = try ProfileParser.parse(
            "vless://\(validUUID)@ws.example.com:443?type=ws&security=tls&sni=ws.example.com"
        )

        #expect(throws: ConfigBuilderError.incompatibleCore(expected: .singBox, actual: .xray)) {
            _ = try SingBoxConfigBuilder.build(
                profile: xrayProfile,
                rules: RoutingRules.default,
                attachments: RuleSetAttachments(),
                runtime: makeRuntimeConfig()
            )
        }
        #expect(throws: ConfigBuilderError.incompatibleCore(expected: .xray, actual: .singBox)) {
            _ = try XrayConfigBuilder.build(
                profile: singBoxProfile,
                rules: RoutingRules.default,
                insideDomains: [],
                outsideDomains: [],
                runtime: makeRuntimeConfig()
            )
        }

        let first = try SingBoxConfigBuilder.build(
            profile: singBoxProfile,
            rules: RoutingRules.default,
            attachments: RuleSetAttachments(),
            runtime: makeRuntimeConfig()
        )
        let second = try SingBoxConfigBuilder.build(
            profile: singBoxProfile,
            rules: RoutingRules.default,
            attachments: RuleSetAttachments(),
            runtime: makeRuntimeConfig()
        )
        #expect(first == second)

        // Disabling russia_pack omits inside-pack / insideDomains even when paths/domains are provided
        let noRussiaRules = RoutingRules(routingMode: .rule, domains: [], geoRules: [], processes: [])
        let sbNoRussiaRoot = try decodeJSONObject(
            try SingBoxConfigBuilder.build(
                profile: singBoxProfile,
                rules: noRussiaRules,
                attachments: RuleSetAttachments(insidePath: "/tmp/inside.json", outsidePath: "/tmp/outside.json"),
                runtime: makeRuntimeConfig()
            )
        )
        let sbNoRussiaRuleSets = try #require((sbNoRussiaRoot["route"] as? [String: Any])?["rule_set"] as? [[String: Any]])
        #expect(sbNoRussiaRuleSets.compactMap { $0["tag"] as? String } == ["outside-pack"])

        let xrayNoRussiaRoot = try decodeJSONObject(
            try XrayConfigBuilder.build(
                profile: xrayProfile,
                rules: noRussiaRules,
                insideDomains: ["vk.com"],
                outsideDomains: ["ozon.ru"],
                runtime: makeRuntimeConfig()
            )
        )
        let xrayNoRussiaRules = try #require((xrayNoRussiaRoot["routing"] as? [String: Any])?["rules"] as? [[String: Any]])
        #expect(!xrayNoRussiaRules.contains { ($0["domain"] as? [String])?.contains("domain:vk.com") == true })

        // Invalid runtime config & malformed manual ParsedProfile checks
        #expect(throws: ConfigBuilderError.invalidRuntimeConfiguration("tunName не должен быть пустым")) {
            _ = try SingBoxConfigBuilder.build(
                profile: singBoxProfile,
                rules: RoutingRules.default,
                attachments: RuleSetAttachments(),
                runtime: makeRuntimeConfig(tunName: "   ")
            )
        }
        #expect(throws: ConfigBuilderError.invalidRuntimeConfiguration("mtu должен быть положительным")) {
            _ = try XrayConfigBuilder.build(
                profile: xrayProfile,
                rules: RoutingRules.default,
                insideDomains: [],
                outsideDomains: [],
                runtime: makeRuntimeConfig(mtu: 0)
            )
        }

        let manualMissingPBK = ParsedProfile(
            core: .xray,
            scheme: "vless",
            server: "198.51.100.10",
            port: 443,
            isIP: true,
            serverCIDR: "198.51.100.10/32",
            protocolSpec: .vless(VLESSConfig(uuid: validUUID, security: "reality", publicKey: nil))
        )
        #expect(throws: ConfigBuilderError.missingRealityPublicKey) {
            _ = try XrayConfigBuilder.build(
                profile: manualMissingPBK,
                rules: RoutingRules.default,
                insideDomains: [],
                outsideDomains: [],
                runtime: makeRuntimeConfig()
            )
        }

        let manualInsecureTLS = ParsedProfile(
            core: .xray,
            scheme: "vless",
            server: "vpn.example.com",
            port: 443,
            isIP: false,
            serverCIDR: "",
            protocolSpec: .vless(VLESSConfig(uuid: validUUID, transportType: "xhttp", security: "tls", insecure: true))
        )
        #expect(throws: ConfigBuilderError.xrayTLSInsecureWithoutPin) {
            _ = try XrayConfigBuilder.build(
                profile: manualInsecureTLS,
                rules: RoutingRules.default,
                insideDomains: [],
                outsideDomains: [],
                runtime: makeRuntimeConfig()
            )
        }
    }

    // MARK: - Tier 2: Real Binary Config Validation (.cores/sing-box check & .cores/xray -test)

    @Test("Tier 2: sing-box check passes for all sing-box profile types, Rule/Global modes, and compiled .srs rule-sets")
    func test_tier2_real_singbox_check() throws {
        let coresDir = try #require(findCoresDirectory(), "Missing .cores directory with sing-box and xray binaries")
        let singBoxBin = coresDir.appendingPathComponent("sing-box")

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mavlessok-sb-tier2-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let insideJSON = tempDir.appendingPathComponent("inside.json")
        let outsideJSON = tempDir.appendingPathComponent("outside.json")
        try Data(#"{"version":1,"rules":[{"domain_suffix":["vk.com","gosuslugi.ru"]}]}"#.utf8).write(to: insideJSON)
        try Data(#"{"version":1,"rules":[{"domain_suffix":["ozon.ru","wildberries.ru"]}]}"#.utf8).write(to: outsideJSON)

        let ruleSetSources: [(tag: String, json: String)] = [
            ("geosite-category-ads-all", #"{"version":1,"rules":[{"domain_suffix":["ads.example.com"]}]}"#),
            ("geosite-telegram", #"{"version":1,"rules":[{"domain_suffix":["telegram.org","t.me"]}]}"#),
            ("geosite-discord", #"{"version":1,"rules":[{"domain_suffix":["discord.com","discord.gg"]}]}"#),
            ("geosite-netflix", #"{"version":1,"rules":[{"domain_suffix":["netflix.com"]}]}"#),
            ("geoip-ru", #"{"version":1,"rules":[{"ip_cidr":["77.88.0.0/18"]}]}"#)
        ]

        var compiledSRS: [String: String] = [:]
        for item in ruleSetSources {
            let src = tempDir.appendingPathComponent("\(item.tag).json")
            let dst = tempDir.appendingPathComponent("\(item.tag).srs")
            try Data(item.json.utf8).write(to: src)
            let compileRes = try runBinary(
                executable: singBoxBin,
                arguments: ["rule-set", "compile", src.path, "-o", dst.path]
            )
            #expect(compileRes.exitCode == 0, "rule-set compile failed for \(item.tag): \(compileRes.stderr)")
            compiledSRS[item.tag] = dst.path
        }

        let attachments = RuleSetAttachments(
            insidePath: insideJSON.path,
            outsidePath: outsideJSON.path,
            compiledSRSPaths: compiledSRS
        )

        let validRealityPBK = "5bWRYC-LgebiDZHms-3RD6TcwLbmTQJSVsBEh0_2CSg"
        let profileURLs: [(name: String, url: String)] = [
            ("vless-ws-tls", "vless://\(validUUID)@ws.example.com:443?type=ws&security=tls&sni=ws.example.com&host=cdn.ws.example.com&path=%2Fws&alpn=http%2F1.1"),
            ("vless-ws-none", "vless://\(validUUID)@ws-plain.example.com:80?type=ws&security=none&path=%2Fplain"),
            ("vless-ws-reality", "vless://\(validUUID)@ws-real.example.com:443?type=ws&security=reality&sni=www.microsoft.com&password=\(validRealityPBK)&sid=a1b2"),
            ("vless-tcp-none", "vless://\(validUUID)@198.51.100.11:80?type=tcp&security=none"),
            ("vless-tcp-tls", "vless://\(validUUID)@198.51.100.10:443?type=tcp&security=tls&flow=xtls-rprx-vision&sni=cdn.example.com&insecure=1"),
            ("vless-grpc-tls", "vless://\(validUUID)@grpc.example.com:443?type=grpc&security=tls&sni=grpc.example.com&serviceName=tun"),
            ("hy2-single", "hy2://pass%40word@hy2.example.com:443?sni=hy2.example.com&obfs=salamander&obfs-password=obfs1&upmbps=100&downmbps=200"),
            ("hy2-port-hopping", "hy2://de%3Amo:fix%40ture@198.51.100.20:443,20000-30000?mport=40000-40100&sni=hy2.example.com&insecure=1&alpn=h3"),
            ("hy2-ipv6-port-hopping", "hy2://pass@[2606:4700:4700::1111]:443,20000-20100?sni=hy2.example.com"),
            ("hysteria1", "hysteria://hy1.example.com:443?auth=hy1Auth&upmbps=50&downmbps=100&obfs=xplus"),
            ("hysteria1-no-auth", "hysteria://hy1-plain.example.com:443")
        ]

        let ruleMode = RoutingRules(
            routingMode: .rule,
            domains: ["youtube.com"],
            geoRules: ["russia_pack", "telegram_combo", "geosite:telegram", "discord_combo", "geosite:category-ads-all", "geosite:netflix", "geoip:ru"],
            processes: ["Telegram", "CustomApp"]
        )
        let globalMode = RoutingRules(
            routingMode: .global,
            domains: ["youtube.com"],
            geoRules: ["russia_pack", "telegram_combo"],
            processes: ["CustomApp"]
        )

        let runtime = makeRuntimeConfig(cacheDBPath: tempDir.appendingPathComponent("cache.db").path)

        for (index, item) in profileURLs.enumerated() {
            let profile = try ProfileParser.parse(item.url)
            for (modeName, rules) in [("rule", ruleMode), ("global", globalMode)] {
                let configData = try SingBoxConfigBuilder.build(
                    profile: profile,
                    rules: rules,
                    attachments: attachments,
                    runtime: runtime
                )
                let cfgURL = tempDir.appendingPathComponent("sb-\(index)-\(item.name)-\(modeName).json")
                try configData.write(to: cfgURL)

                let checkRes = try runBinary(executable: singBoxBin, arguments: ["check", "-c", cfgURL.path])
                #expect(
                    checkRes.exitCode == 0,
                    "sing-box check failed for \(item.name) [\(modeName)]:\nstderr: \(checkRes.stderr)\nstdout: \(checkRes.stdout)"
                )
            }
        }
    }

    @Test("Tier 2: xray -test passes for all xray profile types, Rule/Global modes, and Darwin process rules")
    func test_tier2_real_xray_test() throws {
        let coresDir = try #require(findCoresDirectory(), "Missing .cores directory with sing-box and xray binaries")
        let xrayBin = coresDir.appendingPathComponent("xray")

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mavlessok-xray-tier2-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let validRealityPBK = "5bWRYC-LgebiDZHms-3RD6TcwLbmTQJSVsBEh0_2CSg"
        let validPQV = "985XIsU1W9r9-FlW52QJT7xiKXpmJn2hgs72_dY5lUMwbQW1pUKbx-CjUX_o_x7huB7rfbA4lsHnwB8jyVuPat9ilhfXK7xywrnD7iz4YQ8eFcgKRxW7knKRybCymLwhqWcgS1nT38fKvihgzNpgc2vxmzZ_MqOgJk3xvB0FMQt4BrTfhV0DmT3VKL-52A1fp98OtOdocbSA_LvYryIBkeSqHDnqyn11gojhIov6o6CdkymqfdzPWJR7kjlj0vRqSPxLUAGI43sqM4sTDcVXvBBpsfl0P3ikfOTcw0E5BWceDdcApkZWF3rIZ119yncQ14yVL_naj9ewUQFW74gj5Y2BM1ctjLHu0pqd0neU0zoQ3gT-eU1eoe_EhR8qULnC57RYRIeMNJhZEikZs5KOpezMatB3i0qYPnMIyAR7b0Ln8IIJWNC7TlIJoruo4TqFKcGNruTeX7y7SFinbt1rMX-NCJ61a5u-pNCYolzYHziO9ft3yIvxwJClzHkvN4Q5LrkHwz7SJ-CftOtnjSR1klyQp8LFAVTJednrhoRUzzF5ZvZi4YOCXj7GsySGZdYSOjM5PVeXCvYPM9YPLL1wMRm6qjHIiya561eCZrstunNO8o1X3E8edcWWxAPkr4vMEYQ0V9WhQ80IXN8Xa03OzAbDrNQTcHvVjQfnvoTM8CwEEmQJcTxUPqlLJ-Ebaz-gw2MlyYOUozQj599wU3aX_0co59MX3CTbZRjNRMIZBZkgYhSR4XOCuNdZfJljjpfjX_qu2E4KTE0ns4tJsWN848KHpWjMThVFEPoKYE5NKdttuqZW6-O1iYrahm2oiURamL6Ea2biGxrJ_SnUP5ONzOnmnEi5BtkoAYTSz7LydjLxS43fB9N3yDKtANn5cRw72Mg9IqoAqhPnf28PqL1UfYpbzAOKw50ASCRavvqEsR4L-ci6Tfh6B-1vQYmsMQDlOkMIUuHUq6l-xGphodtaMb3yLKNLllNdj-efBfVnunxK7Yn4b64uj9Uf-cH9NRWfNdbbfuuQh9Kz00CvcbQuoDl4Kv90cMI6Rnmi_aOrDTWXjMyAHc98bkUB_bfLMlXmn1VGJPeOcvfDdKf0080VH8pJnvOyeX4PmFO_9f7D8JnZQmwGo2NpS8hnAxRG0XIaobnLrVeSKAqqT0qGARG8QLnxX4UIe6alpWrwjRhRuCfu3I0Yr-_95n94ha96dJeHu0YC12crHPHJexBYmhGLrGj46wOfAmvcRWUCHlVxQbVdXNBqfv6mpgll1R1sJ8ICJ0Guo_IiAAj1qSCLAo4UFiPV1KJKJGJuhhjriQz7zN2LVzIYQ0j8o2Cl1bpsVJe0u5tlsfFugS_JJ31O2On6vPp3GQG9A28JQIpwWx9zll_xFDSegnJlNwLGUD0dULGB4PrEvq9fB2MD0JMw3KtSpMBhk1yOpn3lbDAsigUUzt6EGq1cWSRvR4n-Jcz5TtckxgnV4d6ix5PguPPw5r2OLcaZjq0bqHkLDQF5JHJSK5zUCTgEXYW0zXi7pkNvnWYpHRb6mCaSZX0a4jx0mkjl2RoITTyZQue-Q78SCyC7F4FEJoxztQv5f8tzmMH0_IiPPi7PPvEIFM3TLyQwFgTu5lrzZ7qVQmixQf3_NokIFvItbli7XlXFKvBOTOzNQKFODHFq4D5kicBetqcT4c_3iX6TMdHIyStxs1KbWKvTDvrAI1wyVvevwyJdiFe4c58ORLW1ySGoU1ekMk0t0pCuzmkTy0RUkdWIzFdDW5Vq_OH6MqfdWkWtP-z_kSmLEHwSW-Kp1uKZDn9aEXa2DhD14LLh26TJlbUMd6ZZAi1_c-n3QxJCaWesC2bFxaVohO_JajL7_VhshdFHBDT4wlMAraEQU21kPUXmg2nqgNTdoCBeluU5SooslQwV9KvlmHYhPpLNXfKjKczNXRlfTiRCxLuu3OIkw9aiXHJ45JcFlyCqpRV1vS_XSixGbaAHQeTH7rSinFk34SgBPE5xcUkk03Q4uN7pKNnNw9sUUBX74nxmv8uwybAIV-GOv6HS-RLge1ircZ-JNdZi_3yEynOkWzlzWHxVzs43PKXgF8OezR_TX5URD3TXec2Ub6iMU9YnhouRUzpGm4lfCRZXN_ZAAj2EKXhtvqp2bl_dvE1qNu77iTevB9uCFr1lARAbY6MkdSriY7NSo4-3GUYgs0QomR-0UKV5J1F2RYf5f_8lbGtCzzT-IgYuecDjKIKGt4BMVGceOPyyBUIqX9tuFsUemP9RM6xnrOoGH0E36LOJ8y-ZY_E5TK6KVhhA6tM8C_V9soyYIn-1iLlZV9vNUWziOzdZXFfppLdRZzGxEPiVVDzt9XQhst-cD0Mnoyyg54W-rWgx86z7YPa4Ku9Nf3mu-QS4wstCZJkoAf3FSM3u8IuGBngaO2CV8J7zrTEAtCAHjeyh5zew9k_cUBEYfXjzUdrHrWCHYw0UdZdDJEuPws2CX9ldy962WnNNDo-bPUuGddYyCExCNm2gANfnFzFNDxLQub9bmK0EU3vkanazjIC_3tchfGL4jjQFrGk98g6dqSADVQUdFSaWu6pOx6MoevLXVjdrWPyqX8kJ7lvdI58"
        let xhttpExtra = "%7B%22noSSEHeader%22%3Afalse%2C%22scMaxEachPostBytes%22%3A1000000%7D"
        let profileURLs: [(name: String, url: String)] = [
            ("vless-reality-tcp-v4", "vless://\(validUUID)@198.51.100.10:443?type=tcp&security=reality&flow=xtls-rprx-vision&sni=www.microsoft.com&fp=firefox&pbk=\(validRealityPBK)&sid=a1b2&spx=%2F&pqv=\(validPQV)"),
            ("vless-reality-v6", "vless://\(validUUID)@[2606:4700:4700::1111]:443?security=reality&sni=www.microsoft.com&pbk=\(validRealityPBK)"),
            ("vless-reality-grpc", "vless://\(validUUID)@grpc-real.example.com:443?type=grpc&security=reality&flow=xtls-rprx-vision&mode=multi&authority=grpc.local&serviceName=tun&sni=www.microsoft.com&pbk=\(validRealityPBK)"),
            ("vless-xhttp-reality", "vless://\(validUUID)@vpn.example.com:443?type=xhttp&security=reality&sni=cdn.example.com&pbk=\(validRealityPBK)&sid=01&path=%2Fxhttp&extra=\(xhttpExtra)"),
            ("vless-xhttp-tls-pcs", "vless://\(validUUID)@vpn.example.com:8443?type=xhttp&security=tls&mode=stream-up&sni=edge.example.com&host=app.example.com&insecure=1&pcs=\(validPinSHA256)&alpn=h2,http/1.1"),
            ("vless-splithttp-tls", "vless://\(validUUID)@split.example.com:443?type=splithttp&security=tls&sni=split.example.com"),
            ("vless-xhttp-none-local", "vless://\(validUUID)@127.0.0.1:8080?type=xhttp&security=none&path=%2Flocal")
        ]

        let ruleMode = RoutingRules(
            routingMode: .rule,
            domains: ["youtube.com"],
            geoRules: ["russia_pack", "telegram_combo", "discord_combo", "geosite:netflix", "geoip:ru"],
            processes: ["Python", "Telegram"]
        )
        let globalMode = RoutingRules(
            routingMode: .global,
            domains: ["youtube.com"],
            geoRules: ["russia_pack", "telegram_combo"],
            processes: ["Python"]
        )

        let runtime = makeRuntimeConfig()

        for (index, item) in profileURLs.enumerated() {
            let profile = try ProfileParser.parse(item.url)
            for (modeName, rules) in [("rule", ruleMode), ("global", globalMode)] {
                let configData = try XrayConfigBuilder.build(
                    profile: profile,
                    rules: rules,
                    insideDomains: ["vk.com", "gosuslugi.ru"],
                    outsideDomains: ["ozon.ru", "wildberries.ru"],
                    runtime: runtime,
                    processRuleSupportedOnDarwin: true
                )
                let cfgURL = tempDir.appendingPathComponent("xray-\(index)-\(item.name)-\(modeName).json")
                try configData.write(to: cfgURL)

                let testRes = try runBinary(
                    executable: xrayBin,
                    arguments: ["-test", "-c", cfgURL.path],
                    environment: ["XRAY_LOCATION_ASSET": coresDir.path]
                )
                #expect(
                    testRes.exitCode == 0 && testRes.stdout.contains("Configuration OK."),
                    "xray -test failed for \(item.name) [\(modeName)]:\nstdout: \(testRes.stdout)\nstderr: \(testRes.stderr)"
                )
            }
        }
    }

    @Test("Round 3: ConfigBuilders omit hy2 none/empty obfs & zero bandwidth, Hysteria1 none obfs, and normalize/omit VLESS flow")
    func round3ConfigBuilderFlowAndObfsSanitization() throws {
        // 1. Hy2 with obfs=none (or empty obfsPassword) and 0 up_mbps/down_mbps omits invalid fields in sing-box config.
        let hy2EmptyObfsPass = ParsedProfile(
            core: .singBox,
            scheme: "hy2",
            server: "hy2.example.com",
            port: 443,
            serverPorts: [],
            isIP: false,
            serverCIDR: "hy2.example.com",
            remark: "hy2",
            protocolSpec: .hysteria2(
                Hysteria2Config(
                    password: "secret",
                    sni: "hy2.example.com",
                    obfs: "salamander",
                    obfsPassword: "",
                    upMbps: 0,
                    downMbps: 0
                )
            )
        )
        let hy2Root = try decodeJSONObject(
            try SingBoxConfigBuilder.build(
                profile: hy2EmptyObfsPass,
                rules: RoutingRules.default,
                attachments: RuleSetAttachments(),
                runtime: makeRuntimeConfig()
            )
        )
        let hy2Proxy = try #require((hy2Root["outbounds"] as? [[String: Any]])?.first)
        #expect(hy2Proxy["obfs"] == nil)
        #expect(hy2Proxy["up_mbps"] == nil)
        #expect(hy2Proxy["down_mbps"] == nil)

        // 2. Hysteria1 with obfs="none" directly ignores obfs and keeps coerced bandwidth >= 100.
        let hy1Parsed = try ProfileParser.parse("hysteria://hy1.example.com:443?auth=tok&upmbps=0&downmbps=0&obfs=none")
        let hy1Root = try decodeJSONObject(
            try SingBoxConfigBuilder.build(
                profile: hy1Parsed,
                rules: RoutingRules.default,
                attachments: RuleSetAttachments(),
                runtime: makeRuntimeConfig()
            )
        )
        let hy1Proxy = try #require((hy1Root["outbounds"] as? [[String: Any]])?.first)
        #expect(hy1Proxy["obfs"] == nil)
        #expect(hy1Proxy["up_mbps"] as? Int == 100)
        #expect(hy1Proxy["down_mbps"] as? Int == 100)

        // 3. SingBox VLESS maps xtls-rprx-vision-udp443 -> xtls-rprx-vision with TLS, and omits flow with security=none.
        let vlessUDP443 = try ProfileParser.parse(
            "vless://\(validUUID)@vpn.example.com:443?security=tls&type=tcp&flow=xtls-rprx-vision-udp443"
        )
        let sbVisionRoot = try decodeJSONObject(
            try SingBoxConfigBuilder.build(
                profile: vlessUDP443,
                rules: RoutingRules.default,
                attachments: RuleSetAttachments(),
                runtime: makeRuntimeConfig()
            )
        )
        let sbVisionProxy = try #require((sbVisionRoot["outbounds"] as? [[String: Any]])?.first)
        #expect(sbVisionProxy["flow"] as? String == "xtls-rprx-vision")

        let vlessPlainSingBox = ParsedProfile(
            core: .singBox,
            scheme: "vless",
            server: "plain.example.com",
            port: 80,
            serverPorts: [],
            isIP: false,
            serverCIDR: "plain.example.com",
            remark: "plain",
            protocolSpec: .vless(
                VLESSConfig(
                    uuid: validUUID,
                    flow: "none",
                    transportType: "tcp",
                    security: "none"
                )
            )
        )
        let sbPlainRoot = try decodeJSONObject(
            try SingBoxConfigBuilder.build(
                profile: vlessPlainSingBox,
                rules: RoutingRules.default,
                attachments: RuleSetAttachments(),
                runtime: makeRuntimeConfig()
            )
        )
        let sbPlainProxy = try #require((sbPlainRoot["outbounds"] as? [[String: Any]])?.first)
        #expect(sbPlainProxy["flow"] == nil)

        // 4. Xray VLESS with security=none and raw flow="none" also omits flow.
        var vlessPlainXray = vlessPlainSingBox
        vlessPlainXray.core = .xray
        let xrayPlainRoot = try decodeJSONObject(
            try XrayConfigBuilder.build(
                profile: vlessPlainXray,
                rules: RoutingRules.default,
                insideDomains: [],
                outsideDomains: [],
                runtime: makeRuntimeConfig(),
                processRuleSupportedOnDarwin: true
            )
        )
        let xrayProxy = try #require((xrayPlainRoot["outbounds"] as? [[String: Any]])?.first)
        let xrayUsers = try #require(((xrayProxy["settings"] as? [String: Any])?["vnext"] as? [[String: Any]])?.first?["users"] as? [[String: Any]])
        #expect(xrayUsers[0]["flow"] == nil)
    }
}
