import Foundation

/// Dynamic per-session runtime parameters injected into generated `sing-box` and `xray` configurations.
public struct CoreRuntimeConfig: Equatable, Hashable, Sendable {
    public var tunName: String
    public var mtu: Int
    public var sessionDNSPort: UInt16
    public var probeDomain: String
    public var cacheDBPath: String
    public var clashAPIPort: UInt16
    public var clashSecret: String

    public init(
        tunName: String,
        mtu: Int = 1400,
        sessionDNSPort: UInt16,
        probeDomain: String = "example.com",
        cacheDBPath: String = "",
        clashAPIPort: UInt16 = 0,
        clashSecret: String = ""
    ) {
        self.tunName = tunName
        self.mtu = mtu
        self.sessionDNSPort = sessionDNSPort
        self.probeDomain = probeDomain
        self.cacheDBPath = cacheDBPath
        self.clashAPIPort = clashAPIPort
        self.clashSecret = clashSecret
    }
}

/// Local rule-set file attachments passed to `SingBoxConfigBuilder`.
public struct RuleSetAttachments: Equatable, Hashable, Sendable {
    public var insidePath: String?
    public var outsidePath: String?
    public var compiledSRSPaths: [String: String]

    public init(
        insidePath: String? = nil,
        outsidePath: String? = nil,
        compiledSRSPaths: [String: String] = [:]
    ) {
        self.insidePath = insidePath
        self.outsidePath = outsidePath
        self.compiledSRSPaths = compiledSRSPaths
    }
}

/// Typed errors thrown when generating `sing-box` or `xray` JSON configurations.
public enum ConfigBuilderError: Error, LocalizedError, Equatable, Hashable, Sendable {
    case incompatibleCore(expected: CoreKind, actual: CoreKind)
    case unsupportedProtocol(core: CoreKind, scheme: String)
    case unsupportedTransportType(String)
    case missingRealityPublicKey
    case xrayTLSInsecureWithoutPin
    case invalidRuntimeConfiguration(String)
    case serializationFailed(String)

    public var errorDescription: String? {
        switch self {
        case .incompatibleCore(let expected, let actual):
            return "Профиль предназначен для ядра \(actual.rawValue), но вызван генератор \(expected.rawValue)."
        case .unsupportedProtocol(let core, let scheme):
            return "Протокол \(scheme):// не поддерживается генератором \(core.rawValue)."
        case .unsupportedTransportType(let transport):
            return "Неподдерживаемый транспорт '\(transport)' для Xray VLESS outbound."
        case .missingRealityPublicKey:
            return "Для security=reality требуется непустой публичный ключ pbk."
        case .xrayTLSInsecureWithoutPin:
            return "Xray 26+ больше не поддерживает insecure=1 для TLS без pinnedPeerCertSha256 (pcs)."
        case .invalidRuntimeConfiguration(let detail):
            return "Некорректная runtime-конфигурация: \(detail)."
        case .serializationFailed(let detail):
            return "Не удалось сериализовать JSON-конфигурацию ядра: \(detail)."
        }
    }
}

/// Generates deterministic `sing-box 1.13.21` JSON configurations (`docs/01` §4–5, `docs/02` §3).
public enum SingBoxConfigBuilder: Sendable {
    private static let adsRuleSetTag = "geosite-category-ads-all"
    private static let insideRuleSetTag = "inside-pack"
    private static let outsideRuleSetTag = "outside-pack"

    public static func build(
        profile: ParsedProfile,
        rules: RoutingRules,
        attachments: RuleSetAttachments,
        runtime: CoreRuntimeConfig
    ) throws -> Data {
        guard profile.core == .singBox else {
            throw ConfigBuilderError.incompatibleCore(expected: .singBox, actual: profile.core)
        }
        let normalizedRuntime = try ConfigBuilderHelpers.validateRuntime(runtime)
        let validatedRules = try rules.validated()

        let proxyOutbound = try buildProxyOutbound(profile: profile)
        let directOutbound: [String: Any] = [
            "type": "direct",
            "tag": "direct",
            "domain_resolver": "local-dns"
        ]

        let routeSection = try buildRouteSection(
            profile: profile,
            rules: validatedRules,
            attachments: attachments
        )

        let root: [String: Any] = [
            "log": [
                "disabled": false,
                "level": "info",
                "timestamp": true
            ] as [String: Any],
            "experimental": buildExperimentalSection(runtime: normalizedRuntime),
            "inbounds": buildInbounds(profile: profile, runtime: normalizedRuntime),
            "outbounds": [proxyOutbound, directOutbound],
            "dns": buildDNSSection(profile: profile),
            "route": routeSection
        ]

        return try ConfigBuilderHelpers.serializeJSON(root)
    }

    private static func buildExperimentalSection(runtime: CoreRuntimeConfig) -> [String: Any] {
        var cacheFile: [String: Any] = [
            "enabled": true,
            "store_rdrc": true
        ]
        if let cacheDBPath = ConfigBuilderHelpers.nonEmptyTrimmed(runtime.cacheDBPath) {
            cacheFile["path"] = cacheDBPath
        }

        var clashAPI: [String: Any] = [
            "default_mode": "rule",
            "external_controller": "127.0.0.1:\(runtime.clashAPIPort)"
        ]
        if !runtime.clashSecret.isEmpty {
            clashAPI["secret"] = runtime.clashSecret
        }

        return [
            "cache_file": cacheFile,
            "clash_api": clashAPI
        ]
    }

    private static func buildInbounds(profile: ParsedProfile, runtime: CoreRuntimeConfig) -> [[String: Any]] {
        var tunInbound: [String: Any] = [
            "type": "tun",
            "tag": "tun-in",
            "interface_name": runtime.tunName,
            "address": [ConfigBuilderHelpers.tunAddressCIDR],
            "auto_route": true,
            "strict_route": true,
            "stack": "system",
            "endpoint_independent_nat": false,
            "mtu": runtime.mtu
        ]
        if profile.isIP && !profile.serverCIDR.isEmpty {
            tunInbound["route_exclude_address"] = [profile.serverCIDR]
        }

        let sessionDNSInbound: [String: Any] = [
            "type": "direct",
            "tag": "session-dns",
            "listen": "127.0.0.1",
            "listen_port": Int(runtime.sessionDNSPort),
            "network": "udp"
        ]

        return [tunInbound, sessionDNSInbound]
    }

    private static func buildDNSSection(profile: ParsedProfile) -> [String: Any] {
        let servers: [[String: Any]] = [
            [
                "type": "https",
                "tag": "remote-dns",
                "server": "1.1.1.1",
                "domain_resolver": "local-dns",
                "detour": "proxy"
            ],
            [
                "type": "udp",
                "tag": "local-dns",
                "server": "1.1.1.1",
                "detour": "direct"
            ]
        ]

        var dnsRules: [[String: Any]] = [
            [
                "inbound": "session-dns",
                "server": "remote-dns",
                "disable_cache": true
            ]
        ]
        if !profile.isIP && !profile.server.isEmpty {
            dnsRules.append([
                "domain": [profile.server],
                "server": "local-dns"
            ])
        }
        dnsRules.append([
            "process_name": ConfigBuilderHelpers.coreProcessNames,
            "server": "local-dns"
        ])
        dnsRules.append([
            "domain_suffix": [".local"],
            "server": "local-dns"
        ])

        return [
            "servers": servers,
            "rules": dnsRules,
            "final": "remote-dns",
            "strategy": "ipv4_only"
        ]
    }

    private static func buildRouteSection(
        profile: ParsedProfile,
        rules: RoutingRules,
        attachments: RuleSetAttachments
    ) throws -> [String: Any] {
        var registry = RuleSetRegistry()
        var routeRules: [[String: Any]] = [
            [
                "inbound": "session-dns",
                "action": "hijack-dns"
            ]
        ]

        if rules.routingMode == .rule {
            // Delayed TLS ClientHello on port 443 needs 500ms so SNI sniffing finishes before routing.
            routeRules.append([
                "port": [443],
                "action": "sniff",
                "timeout": "500ms"
            ])
            routeRules.append([
                "port": [443],
                "invert": true,
                "action": "sniff",
                "timeout": "100ms"
            ])
        } else {
            routeRules.append([
                "action": "sniff",
                "timeout": "100ms"
            ])
        }

        routeRules.append([
            "process_name": ConfigBuilderHelpers.coreProcessNames,
            "outbound": "direct"
        ])
        routeRules.append([
            "port": [53],
            "action": "hijack-dns"
        ])

        if profile.isIP {
            if !profile.serverCIDR.isEmpty {
                routeRules.append([
                    "ip_cidr": [profile.serverCIDR],
                    "outbound": "direct"
                ])
            }
        } else if !profile.server.isEmpty {
            routeRules.append([
                "domain": [profile.server],
                "outbound": "direct"
            ])
        }

        routeRules.append([
            "ip_is_private": true,
            "outbound": "direct"
        ])

        if rules.routingMode == .rule {
            let expandedProcesses = try ProcessRuleValidator.expandedProcesses(for: rules)
            if !expandedProcesses.isEmpty {
                routeRules.append([
                    "process_name": expandedProcesses,
                    "outbound": "proxy"
                ])
            }
        }

        routeRules.append([
            "domain_keyword": ConfigBuilderHelpers.directDomainKeywords,
            "outbound": "direct"
        ])

        if let adsPath = ConfigBuilderHelpers.nonEmptyTrimmed(attachments.compiledSRSPaths[adsRuleSetTag]) {
            try registry.register(RuleSetEntry(tag: adsRuleSetTag, path: adsPath, format: "binary"))
            routeRules.append([
                "rule_set": [adsRuleSetTag],
                "action": "reject"
            ])
        }

        if let outsidePath = ConfigBuilderHelpers.nonEmptyTrimmed(attachments.outsidePath) {
            try registry.register(RuleSetEntry(tag: outsideRuleSetTag, path: outsidePath, format: "source"))
            routeRules.append([
                "rule_set": [outsideRuleSetTag],
                "outbound": "direct"
            ])
        }

        if rules.routingMode == .rule {
            if !rules.domains.isEmpty {
                routeRules.append([
                    "domain_suffix": rules.domains,
                    "outbound": "proxy"
                ])
            }

            let proxyTags = try collectRuleModeProxyTags(
                geoRules: rules.geoRules,
                attachments: attachments,
                registry: &registry
            )
            if !proxyTags.isEmpty {
                routeRules.append([
                    "rule_set": proxyTags,
                    "outbound": "proxy"
                ])
            }
        }

        var route: [String: Any] = [
            "auto_detect_interface": true,
            "find_process": true,
            "default_domain_resolver": "local-dns",
            "rules": routeRules,
            "final": rules.routingMode == .global ? "proxy" : "direct"
        ]

        if !registry.isEmpty {
            route["rule_set"] = registry.orderedEntries.map { entry in
                [
                    "tag": entry.tag,
                    "type": "local",
                    "format": entry.format,
                    "path": entry.path
                ]
            }
        }

        return route
    }

    private static func collectRuleModeProxyTags(
        geoRules: [String],
        attachments: RuleSetAttachments,
        registry: inout RuleSetRegistry
    ) throws -> [String] {
        var tags: [String] = []
        var seenTags: Set<String> = []

        for rawGeoRule in geoRules {
            let parsed = try GeoRuleValidator.parseEntry(rawGeoRule)
            switch parsed {
            case .russiaPack:
                if let insidePath = ConfigBuilderHelpers.nonEmptyTrimmed(attachments.insidePath) {
                    try registry.register(RuleSetEntry(tag: insideRuleSetTag, path: insidePath, format: "source"))
                    if seenTags.insert(insideRuleSetTag).inserted {
                        tags.append(insideRuleSetTag)
                    }
                }
            case .telegramCombo, .discordCombo, .ruleSet:
                guard let spec = parsed.associatedRuleSetSpec,
                      let srsPath = ConfigBuilderHelpers.nonEmptyTrimmed(attachments.compiledSRSPaths[spec.tag]) else {
                    continue
                }
                try registry.register(RuleSetEntry(tag: spec.tag, path: srsPath, format: "binary"))
                if spec.tag != adsRuleSetTag && seenTags.insert(spec.tag).inserted {
                    tags.append(spec.tag)
                }
            }
        }

        return tags
    }

    private static func buildProxyOutbound(profile: ParsedProfile) throws -> [String: Any] {
        var outbound: [String: Any]

        switch profile.protocolSpec {
        case .vless(let vless):
            outbound = try buildVLESSOutbound(profile: profile, config: vless)
        case .hysteria2(let hy2):
            outbound = buildHysteria2Outbound(profile: profile, config: hy2)
        case .hysteria1(let hy1):
            outbound = buildHysteria1Outbound(profile: profile, config: hy1)
        }

        if !profile.isIP {
            outbound["domain_resolver"] = "local-dns"
        }
        return outbound
    }

    private static func buildVLESSOutbound(profile: ParsedProfile, config: VLESSConfig) throws -> [String: Any] {
        var outbound: [String: Any] = [
            "type": "vless",
            "tag": "proxy",
            "server": profile.server,
            "server_port": Int(profile.port),
            "uuid": config.uuid
        ]

        if config.allowsFlow,
           config.security != "none",
           let rawFlow = ConfigBuilderHelpers.nonEmptyTrimmed(config.flow),
           rawFlow.caseInsensitiveCompare("none") != .orderedSame
        {
            let normalizedFlow = rawFlow.caseInsensitiveCompare("xtls-rprx-vision-udp443") == .orderedSame
                ? "xtls-rprx-vision"
                : rawFlow
            outbound["flow"] = normalizedFlow
        }

        if config.security == "none" {
            outbound["tls"] = ["enabled": false]
        } else {
            let fingerprint = ConfigBuilderHelpers.nonEmptyTrimmed(config.fingerprint) ?? "chrome"
            var tls: [String: Any] = [
                "enabled": true,
                "server_name": config.sni,
                "utls": [
                    "enabled": true,
                    "fingerprint": fingerprint
                ] as [String: Any]
            ]

            if config.security == "reality" {
                guard let publicKey = ConfigBuilderHelpers.nonEmptyTrimmed(config.publicKey) else {
                    throw ConfigBuilderError.missingRealityPublicKey
                }
                tls["reality"] = [
                    "enabled": true,
                    "public_key": publicKey,
                    "short_id": config.shortID
                ] as [String: Any]
            } else if config.security == "tls" && config.insecure {
                tls["insecure"] = true
            }

            if !config.alpn.isEmpty {
                tls["alpn"] = config.alpn
            }
            outbound["tls"] = tls
        }

        switch config.transportType {
        case "ws":
            var transport: [String: Any] = [
                "type": "ws",
                "path": config.path.isEmpty ? "/" : config.path
            ]
            if !config.host.isEmpty {
                transport["headers"] = ["Host": config.host]
            }
            outbound["transport"] = transport
        case "grpc":
            let serviceName = !config.serviceName.isEmpty ? config.serviceName : config.path
            outbound["transport"] = [
                "type": "grpc",
                "service_name": serviceName
            ]
        case "", "tcp", "raw":
            break
        default:
            throw ConfigBuilderError.unsupportedTransportType(config.transportType)
        }

        return outbound
    }

    private static func buildHysteria2Outbound(profile: ParsedProfile, config: Hysteria2Config) -> [String: Any] {
        var outbound: [String: Any] = [
            "type": "hysteria2",
            "tag": "proxy",
            "server": profile.server,
            "password": config.password
        ]

        if !profile.serverPorts.isEmpty {
            outbound["server_ports"] = profile.serverPorts
        } else {
            outbound["server_port"] = Int(profile.port)
        }

        var tls: [String: Any] = [
            "enabled": true,
            "server_name": config.sni.isEmpty ? profile.server : config.sni,
            "insecure": config.insecure
        ]
        if !config.alpn.isEmpty {
            tls["alpn"] = config.alpn
        }
        outbound["tls"] = tls

        if let obfsType = ConfigBuilderHelpers.nonEmptyTrimmed(config.obfs),
           obfsType.caseInsensitiveCompare("none") != .orderedSame,
           let obfsPassword = config.obfsPassword,
           !obfsPassword.isEmpty
        {
            outbound["obfs"] = [
                "type": obfsType,
                "password": obfsPassword
            ]
        }

        if let upMbps = config.upMbps, upMbps > 0 {
            outbound["up_mbps"] = Int(upMbps)
        }
        if let downMbps = config.downMbps, downMbps > 0 {
            outbound["down_mbps"] = Int(downMbps)
        }

        return outbound
    }

    private static func buildHysteria1Outbound(profile: ParsedProfile, config: Hysteria1Config) -> [String: Any] {
        var outbound: [String: Any] = [
            "type": "hysteria",
            "tag": "proxy",
            "server": profile.server,
            "server_port": Int(profile.port),
            "auth_str": config.authString,
            "up_mbps": Int(max(1, config.upMbps)),
            "down_mbps": Int(max(1, config.downMbps)),
            "tls": [
                "enabled": true,
                "server_name": config.sni.isEmpty ? profile.server : config.sni,
                "insecure": config.insecure
            ] as [String: Any]
        ]

        if let obfs = ConfigBuilderHelpers.nonEmptyTrimmed(config.obfs),
           obfs.caseInsensitiveCompare("none") != .orderedSame
        {
            outbound["obfs"] = obfs
        }

        return outbound
    }
}

/// Generates deterministic `Xray-core 26.11.9` JSON configurations (`docs/01` §4–5, `docs/02` §3, `darwin-core-findings.md`).
public enum XrayConfigBuilder: Sendable {
    private static let adsDomainRule = "geosite:category-ads-all"
    private static let privateCIDRs = [
        "10.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "fc00::/7",
        "fe80::/10",
        "::1/128"
    ]

    public static func build(
        profile: ParsedProfile,
        rules: RoutingRules,
        insideDomains: [String],
        outsideDomains: [String],
        runtime: CoreRuntimeConfig,
        processRuleSupportedOnDarwin: Bool = true
    ) throws -> Data {
        guard profile.core == .xray else {
            throw ConfigBuilderError.incompatibleCore(expected: .xray, actual: profile.core)
        }
        guard case .vless(let vlessConfig) = profile.protocolSpec else {
            throw ConfigBuilderError.unsupportedProtocol(core: .xray, scheme: profile.scheme)
        }

        let normalizedRuntime = try ConfigBuilderHelpers.validateRuntime(runtime)
        let validatedRules = try rules.validated()

        let proxyOutbound = try buildProxyOutbound(profile: profile, config: vlessConfig)
        let outbounds: [[String: Any]] = [
            proxyOutbound,
            [
                "tag": "direct",
                "protocol": "freedom",
                "settings": ["domainStrategy": "AsIs"]
            ],
            [
                "tag": "block",
                "protocol": "blackhole"
            ],
            [
                "tag": "dns-out",
                "protocol": "dns"
            ]
        ]

        // Darwin Xray writes `"access": "stdout"` to a `./stdout` file; omit `log.access` so logs go to process stdout.
        let root: [String: Any] = [
            "log": ["loglevel": "info"],
            "inbounds": buildInbounds(runtime: normalizedRuntime),
            "dns": buildDNSSection(profile: profile, runtime: normalizedRuntime),
            "outbounds": outbounds,
            "routing": try buildRoutingSection(
                profile: profile,
                rules: validatedRules,
                insideDomains: insideDomains,
                outsideDomains: outsideDomains,
                processRuleSupportedOnDarwin: processRuleSupportedOnDarwin
            )
        ]

        return try ConfigBuilderHelpers.serializeJSON(root)
    }

    private static func buildInbounds(runtime: CoreRuntimeConfig) -> [[String: Any]] {
        let tunIn: [String: Any] = [
            "tag": "tun-in",
            "protocol": "tun",
            "settings": [
                "name": runtime.tunName,
                "desc": "mavlessok Tunnel",
                "mtu": runtime.mtu,
                "gateway": [ConfigBuilderHelpers.tunAddressCIDR],
                "dns": [ConfigBuilderHelpers.tunDNSIP],
                "autoSystemRoutingTable": ["0.0.0.0/0"],
                "autoOutboundsInterface": "auto"
            ] as [String: Any],
            "sniffing": [
                "enabled": true,
                "destOverride": ["http", "tls", "quic"],
                "routeOnly": true
            ] as [String: Any]
        ]

        let sessionDNS: [String: Any] = [
            "tag": "session-dns",
            "listen": "127.0.0.1",
            "port": Int(runtime.sessionDNSPort),
            "protocol": "dokodemo-door",
            "settings": [
                "address": "1.1.1.1",
                "port": 53,
                "network": "udp"
            ] as [String: Any]
        ]

        return [tunIn, sessionDNS]
    }

    private static func buildDNSSection(profile: ParsedProfile, runtime: CoreRuntimeConfig) -> [String: Any] {
        var localDomains = ["domain:local"]
        if !profile.isIP && !profile.server.isEmpty {
            localDomains.append("full:\(profile.server)")
        }

        let probeDomainRule = "full:\(runtime.probeDomain)"
        let servers: [[String: Any]] = [
            [
                "tag": "dns-probe",
                "address": "https://1.1.1.1/dns-query",
                "domains": [probeDomainRule],
                "disableCache": true,
                "skipFallback": true
            ],
            [
                "tag": "dns-probe-fallback",
                "address": "https://8.8.8.8/dns-query",
                "domains": [probeDomainRule],
                "disableCache": true,
                "skipFallback": true
            ],
            [
                "tag": "dns-local",
                "address": "1.1.1.1",
                "domains": localDomains,
                "skipFallback": true
            ],
            [
                "tag": "dns-local-fallback",
                "address": "8.8.8.8",
                "domains": localDomains,
                "skipFallback": true
            ],
            [
                "tag": "dns-remote",
                "address": "https://1.1.1.1/dns-query"
            ],
            [
                "tag": "dns-remote-fallback",
                "address": "https://8.8.8.8/dns-query"
            ]
        ]

        return [
            "queryStrategy": "UseIPv4",
            "servers": servers
        ]
    }

    private static func buildProxyOutbound(profile: ParsedProfile, config: VLESSConfig) throws -> [String: Any] {
        var user: [String: Any] = [
            "id": config.uuid,
            "encryption": config.encryption.isEmpty ? "none" : config.encryption
        ]
        if let flow = ConfigBuilderHelpers.nonEmptyTrimmed(config.effectiveXrayFlow),
           flow.caseInsensitiveCompare("none") != .orderedSame
        {
            user["flow"] = flow
        }

        let network: String
        switch config.transportType {
        case "xhttp", "splithttp":
            network = "xhttp"
        case "grpc":
            network = "grpc"
        case "", "tcp", "raw":
            network = "tcp"
        default:
            throw ConfigBuilderError.unsupportedTransportType(config.transportType)
        }

        var streamSettings: [String: Any] = [
            "network": network,
            "security": config.security
        ]

        if !profile.isIP {
            streamSettings["sockopt"] = ["domainStrategy": "UseIPv4"]
        }

        if network == "xhttp" {
            var xhttpSettings: [String: Any] = [
                "path": config.path.isEmpty ? "/" : config.path,
                "host": config.host.isEmpty ? config.sni : config.host,
                "mode": config.mode.isEmpty ? "auto" : config.mode
            ]
            if let extra = config.extra {
                xhttpSettings["extra"] = extra.mapValues(\.foundationObject)
            }
            streamSettings["xhttpSettings"] = xhttpSettings
        } else if network == "grpc" {
            var grpcSettings: [String: Any] = [
                "serviceName": !config.serviceName.isEmpty ? config.serviceName : config.path
            ]
            if config.grpcMultiMode {
                grpcSettings["multiMode"] = true
            }
            if let authority = ConfigBuilderHelpers.nonEmptyTrimmed(config.authority) {
                grpcSettings["authority"] = authority
            }
            streamSettings["grpcSettings"] = grpcSettings
        }

        let fingerprint = ConfigBuilderHelpers.nonEmptyTrimmed(config.fingerprint) ?? "chrome"
        if config.security == "reality" {
            guard let publicKey = ConfigBuilderHelpers.nonEmptyTrimmed(config.publicKey) else {
                throw ConfigBuilderError.missingRealityPublicKey
            }
            var realitySettings: [String: Any] = [
                "show": false,
                "publicKey": publicKey,
                "shortId": config.shortID,
                "serverName": config.sni,
                "fingerprint": fingerprint
            ]
            if let spiderX = ConfigBuilderHelpers.nonEmptyTrimmed(config.spiderX) {
                realitySettings["spiderX"] = spiderX
            }
            if let pqv = ConfigBuilderHelpers.nonEmptyTrimmed(config.mldsa65Verify) {
                realitySettings["mldsa65Verify"] = pqv
            }
            streamSettings["realitySettings"] = realitySettings
        } else if config.security == "tls" {
            let pin = ConfigBuilderHelpers.nonEmptyTrimmed(config.pinnedPeerCertSha256)
            if config.insecure && pin == nil {
                throw ConfigBuilderError.xrayTLSInsecureWithoutPin
            }
            var tlsSettings: [String: Any] = [
                "serverName": config.sni,
                "fingerprint": fingerprint
            ]
            if let pin {
                tlsSettings["pinnedPeerCertSha256"] = pin
            }
            if !config.alpn.isEmpty {
                tlsSettings["alpn"] = config.alpn
            }
            streamSettings["tlsSettings"] = tlsSettings
        }

        return [
            "tag": "proxy",
            "protocol": "vless",
            "settings": [
                "vnext": [
                    [
                        "address": profile.server,
                        "port": Int(profile.port),
                        "users": [user]
                    ] as [String: Any]
                ]
            ],
            "streamSettings": streamSettings
        ]
    }

    private static func buildRoutingSection(
        profile: ParsedProfile,
        rules: RoutingRules,
        insideDomains: [String],
        outsideDomains: [String],
        processRuleSupportedOnDarwin: Bool
    ) throws -> [String: Any] {
        var routingRules: [[String: Any]] = [
            [
                "type": "field",
                "inboundTag": ["session-dns"],
                "outboundTag": "dns-out"
            ],
            [
                "type": "field",
                "inboundTag": ["dns-probe", "dns-probe-fallback"],
                "outboundTag": "proxy"
            ],
            [
                "type": "field",
                "inboundTag": ["dns-remote", "dns-remote-fallback"],
                "outboundTag": "proxy"
            ],
            [
                "type": "field",
                "inboundTag": ["dns-local", "dns-local-fallback"],
                "outboundTag": "direct"
            ]
        ]

        if processRuleSupportedOnDarwin {
            routingRules.append([
                "type": "field",
                "process": ["self/"],
                "outboundTag": "direct"
            ])
        }

        routingRules.append([
            "type": "field",
            "inboundTag": ["tun-in"],
            "port": "53",
            "outboundTag": "dns-out"
        ])

        if profile.isIP {
            if !profile.server.isEmpty {
                routingRules.append([
                    "type": "field",
                    "ip": [profile.server],
                    "outboundTag": "direct"
                ])
            }
        } else if !profile.server.isEmpty {
            routingRules.append([
                "type": "field",
                "domain": ["full:\(profile.server)"],
                "outboundTag": "direct"
            ])
        }

        routingRules.append([
            "type": "field",
            "ip": privateCIDRs,
            "outboundTag": "direct"
        ])

        if rules.routingMode == .rule && processRuleSupportedOnDarwin {
            let expandedProcesses = try ProcessRuleValidator.expandedProcesses(for: rules)
            if !expandedProcesses.isEmpty {
                routingRules.append([
                    "type": "field",
                    "process": expandedProcesses,
                    "outboundTag": "proxy"
                ])
            }
        }

        routingRules.append([
            "type": "field",
            "domain": ConfigBuilderHelpers.directDomainKeywords,
            "outboundTag": "direct"
        ])
        routingRules.append([
            "type": "field",
            "domain": [adsDomainRule],
            "outboundTag": "block"
        ])

        let formattedOutside = formatXrayDomainRules(outsideDomains)
        if !formattedOutside.isEmpty {
            routingRules.append([
                "type": "field",
                "domain": formattedOutside,
                "outboundTag": "direct"
            ])
        }

        if rules.routingMode == .rule {
            try appendRuleModeDomainAndGeoRules(
                rules: rules,
                insideDomains: insideDomains,
                to: &routingRules
            )
        }

        routingRules.append([
            "type": "field",
            "network": "tcp,udp",
            "outboundTag": rules.routingMode == .global ? "proxy" : "direct"
        ])

        return [
            "domainStrategy": "AsIs",
            "rules": routingRules
        ]
    }

    private static func appendRuleModeDomainAndGeoRules(
        rules: RoutingRules,
        insideDomains: [String],
        to routingRules: inout [[String: Any]]
    ) throws {
        let userDomains = formatXrayDomainRules(rules.domains)
        if !userDomains.isEmpty {
            routingRules.append([
                "type": "field",
                "domain": userDomains,
                "outboundTag": "proxy"
            ])
        }

        let parsedGeoRules = try rules.geoRules.map(GeoRuleValidator.parseEntry)
        let hasRussiaPack = parsedGeoRules.contains(.russiaPack)

        var insideAndGeoSite: [String] = []
        if hasRussiaPack {
            insideAndGeoSite.append(contentsOf: formatXrayDomainRules(insideDomains))
        }
        var geoIPRules: [String] = []

        for parsed in parsedGeoRules {
            switch parsed {
            case .russiaPack:
                continue
            case .telegramCombo, .discordCombo:
                if let spec = parsed.associatedRuleSetSpec {
                    insideAndGeoSite.append(spec.xrayRuleValue)
                }
            case .ruleSet(let spec):
                if spec.kind == "geosite" {
                    if spec.xrayRuleValue != adsDomainRule {
                        insideAndGeoSite.append(spec.xrayRuleValue)
                    }
                } else if spec.kind == "geoip" {
                    geoIPRules.append(spec.xrayRuleValue)
                }
            }
        }

        let deduplicatedInsideAndGeoSite = ConfigBuilderHelpers.deduplicatePreservingOrder(insideAndGeoSite)
        if !deduplicatedInsideAndGeoSite.isEmpty {
            routingRules.append([
                "type": "field",
                "domain": deduplicatedInsideAndGeoSite,
                "outboundTag": "proxy"
            ])
        }

        let deduplicatedGeoIP = ConfigBuilderHelpers.deduplicatePreservingOrder(geoIPRules)
        if !deduplicatedGeoIP.isEmpty {
            routingRules.append([
                "type": "field",
                "ip": deduplicatedGeoIP,
                "outboundTag": "proxy"
            ])
        }
    }

    private static func formatXrayDomainRules(_ rawDomains: [String]) -> [String] {
        let formatted = rawDomains.compactMap { raw -> String? in
            guard let trimmed = ConfigBuilderHelpers.nonEmptyTrimmed(raw)?.lowercased() else {
                return nil
            }
            if trimmed.hasPrefix("domain:")
                || trimmed.hasPrefix("full:")
                || trimmed.hasPrefix("geosite:")
                || trimmed.hasPrefix("regexp:")
                || trimmed.hasPrefix("keyword:")
                || trimmed.hasPrefix("ext:") {
                return trimmed
            }
            return "domain:\(trimmed)"
        }
        return ConfigBuilderHelpers.deduplicatePreservingOrder(formatted)
    }
}

private enum ConfigBuilderHelpers {
    static let tunAddressCIDR = "172.28.240.1/30"
    static let tunDNSIP = "172.28.240.2"
    static let coreProcessNames = ["sing-box", "xray"]
    static let directDomainKeywords = ["yandex", "metrika", "yastatic"]

    static func validateRuntime(_ runtime: CoreRuntimeConfig) throws -> CoreRuntimeConfig {
        guard let tunName = nonEmptyTrimmed(runtime.tunName) else {
            throw ConfigBuilderError.invalidRuntimeConfiguration("tunName не должен быть пустым")
        }
        guard runtime.mtu > 0 else {
            throw ConfigBuilderError.invalidRuntimeConfiguration("mtu должен быть положительным")
        }
        let probeDomain = nonEmptyTrimmed(runtime.probeDomain) ?? "example.com"
        return CoreRuntimeConfig(
            tunName: tunName,
            mtu: runtime.mtu,
            sessionDNSPort: runtime.sessionDNSPort,
            probeDomain: probeDomain,
            cacheDBPath: runtime.cacheDBPath,
            clashAPIPort: runtime.clashAPIPort,
            clashSecret: runtime.clashSecret
        )
    }

    static func nonEmptyTrimmed(_ value: String?) -> String? {
        guard let value else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    static func deduplicatePreservingOrder(_ items: [String]) -> [String] {
        var seen: Set<String> = []
        var result: [String] = []
        result.reserveCapacity(items.count)
        for item in items where seen.insert(item).inserted {
            result.append(item)
        }
        return result
    }

    static func serializeJSON(_ object: [String: Any]) throws -> Data {
        guard JSONSerialization.isValidJSONObject(object) else {
            throw ConfigBuilderError.serializationFailed("корневой объект содержит неподдерживаемые JSON-значения")
        }
        do {
            return try JSONSerialization.data(
                withJSONObject: object,
                options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
            )
        } catch {
            throw ConfigBuilderError.serializationFailed(error.localizedDescription)
        }
    }
}
