import Darwin
import Foundation

/// Typed JSON value representation preserving Sendable & Equatable guarantees for `xhttp` `extra`.
public enum JSONValue: Equatable, Hashable, Sendable, Codable {
    case null
    case bool(Bool)
    case int(Int64)
    case double(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let bool = try? container.decode(Bool.self) {
            self = .bool(bool)
        } else if let int = try? container.decode(Int64.self) {
            self = .int(int)
        } else if let double = try? container.decode(Double.self) {
            self = .double(double)
        } else if let string = try? container.decode(String.self) {
            self = .string(string)
        } else if let array = try? container.decode([JSONValue].self) {
            self = .array(array)
        } else if let object = try? container.decode([String: JSONValue].self) {
            self = .object(object)
        } else {
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Unsupported JSON value"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .null:
            try container.encodeNil()
        case .bool(let value):
            try container.encode(value)
        case .int(let value):
            try container.encode(value)
        case .double(let value):
            try container.encode(value)
        case .string(let value):
            try container.encode(value)
        case .array(let value):
            try container.encode(value)
        case .object(let value):
            try container.encode(value)
        }
    }

    /// Converts to a Foundation value suitable for `JSONSerialization` if needed by builders.
    public var foundationObject: Any {
        switch self {
        case .null:
            return NSNull()
        case .bool(let value):
            return NSNumber(value: value)
        case .int(let value):
            return NSNumber(value: value)
        case .double(let value):
            return NSNumber(value: value)
        case .string(let value):
            return value
        case .array(let value):
            return value.map(\.foundationObject)
        case .object(let value):
            return value.mapValues(\.foundationObject)
        }
    }
}

/// Validation and parsing errors emitted by `ProfileParser`.
public enum ProfileParseError: Error, LocalizedError, Equatable, Hashable, Sendable {
    case emptyURL
    case missingScheme
    case unsupportedScheme(String)
    case missingHost
    case invalidHost(String)
    case missingPort
    case invalidPort(String)
    case invalidPercentEncoding(String)
    case invalidUUID(String)
    case unsupportedSecurity(String)
    case unsupportedTransportType(String)
    case missingRealityPublicKey
    case insecureXHTTPOnPublicHost
    case invalidXHTTPExtra(String)
    case xrayTLSInsecureWithoutPin
    case missingHysteria2Auth
    case unsupportedHysteria2Pin

    public var errorDescription: String? {
        switch self {
        case .emptyURL:
            return "Ссылка профиля пуста."
        case .missingScheme:
            return "Отсутствует схема URL (ожидается vless://, hy2://, hysteria2:// или hysteria://)."
        case .unsupportedScheme(let scheme):
            return "Неподдерживаемая схема протокола: \(scheme)://."
        case .missingHost:
            return "В ссылке не указан адрес сервера."
        case .invalidHost(let host):
            return "Некорректный адрес сервера: \(host)."
        case .missingPort:
            return "Для VLESS обязательно должен быть указан порт."
        case .invalidPort(let spec):
            return "Некорректный порт или диапазон портов: \(spec)."
        case .invalidPercentEncoding(let value):
            return "Некорректное процентное кодирование (%XX) в ссылке: \(value)."
        case .invalidUUID(let uuid):
            return "Некорректный UUID в ссылке VLESS: \(uuid)."
        case .unsupportedSecurity(let security):
            return "Неподдерживаемый параметр security=\(security) для VLESS."
        case .unsupportedTransportType(let transport):
            return "Неподдерживаемый параметр type=\(transport) для VLESS."
        case .missingRealityPublicKey:
            return "Для security=reality требуется непустой публичный ключ pbk."
        case .insecureXHTTPOnPublicHost:
            return "Xray XHTTP/SplitHTTP без TLS или Reality запрещён для публичных серверов."
        case .invalidXHTTPExtra(let detail):
            return "Параметр extra для XHTTP должен быть валидным JSON-объектом ({...}): \(detail)."
        case .xrayTLSInsecureWithoutPin:
            return "Xray 26+ больше не поддерживает insecure=1 для TLS. Укажите pcs=<SHA256 сертификата в hex> или используйте валидный сертификат."
        case .missingHysteria2Auth:
            return "В ссылке Hysteria 2 отсутствует пароль аутентификации."
        case .unsupportedHysteria2Pin:
            return "pinSHA256 закрепляет сертификат, этот формат pin в sing-box 1.13.21 не поддерживается."
        }
    }
}

/// Parsed and validated parameters for VLESS profiles targeting either Xray or sing-box.
public struct VLESSConfig: Equatable, Hashable, Sendable {
    public var uuid: String
    public var encryption: String
    public var flow: String?
    public var transportType: String
    public var security: String
    public var sni: String
    public var fingerprint: String
    public var publicKey: String?
    public var shortID: String
    public var spiderX: String?
    public var mldsa65Verify: String?
    public var insecure: Bool
    public var pinnedPeerCertSha256: String?
    public var alpn: [String]
    public var path: String
    public var host: String
    public var mode: String
    public var serviceName: String
    public var authority: String?
    public var extra: [String: JSONValue]?

    public init(
        uuid: String,
        encryption: String = "none",
        flow: String? = nil,
        transportType: String = "",
        security: String = "none",
        sni: String = "",
        fingerprint: String = "chrome",
        publicKey: String? = nil,
        shortID: String = "",
        spiderX: String? = nil,
        mldsa65Verify: String? = nil,
        insecure: Bool = false,
        pinnedPeerCertSha256: String? = nil,
        alpn: [String] = [],
        path: String = "",
        host: String = "",
        mode: String = "",
        serviceName: String = "",
        authority: String? = nil,
        extra: [String: JSONValue]? = nil
    ) {
        self.uuid = uuid
        self.encryption = encryption
        self.flow = flow
        self.transportType = transportType
        self.security = security
        self.sni = sni
        self.fingerprint = fingerprint
        self.publicKey = publicKey
        self.shortID = shortID
        self.spiderX = spiderX
        self.mldsa65Verify = mldsa65Verify
        self.insecure = insecure
        self.pinnedPeerCertSha256 = pinnedPeerCertSha256
        self.alpn = alpn
        self.path = path
        self.host = host
        self.mode = mode
        self.serviceName = serviceName
        self.authority = authority
        self.extra = extra
    }

    /// True only when Xray allows `users[0].flow` (`""`, `"tcp"`, or `"raw"`).
    public var allowsFlow: Bool {
        transportType.isEmpty || transportType == "tcp" || transportType == "raw"
    }

    /// Flow value to emit in Xray outbounds (`nil` for `grpc`, `xhttp`, `splithttp`).
    public var effectiveXrayFlow: String? {
        allowsFlow ? flow : nil
    }

    /// True when gRPC transport explicitly requests `mode=multi` (case-insensitive).
    public var grpcMultiMode: Bool {
        transportType == "grpc" && mode.caseInsensitiveCompare("multi") == .orderedSame
    }
}

/// Parsed and validated parameters for Hysteria 2 (`hy2://` / `hysteria2://`) profiles.
public struct Hysteria2Config: Equatable, Hashable, Sendable {
    public var password: String
    public var sni: String
    public var insecure: Bool
    public var alpn: [String]
    public var obfs: String?
    public var obfsPassword: String?
    public var upMbps: UInt32?
    public var downMbps: UInt32?

    public init(
        password: String,
        sni: String,
        insecure: Bool = false,
        alpn: [String] = [],
        obfs: String? = nil,
        obfsPassword: String? = nil,
        upMbps: UInt32? = nil,
        downMbps: UInt32? = nil
    ) {
        self.password = password
        self.sni = sni
        self.insecure = insecure
        self.alpn = alpn
        self.obfs = obfs
        self.obfsPassword = obfsPassword
        self.upMbps = upMbps
        self.downMbps = downMbps
    }
}

/// Parsed and validated parameters for Hysteria v1 (`hysteria://`) profiles.
public struct Hysteria1Config: Equatable, Hashable, Sendable {
    public var authString: String
    public var upMbps: UInt32
    public var downMbps: UInt32
    public var sni: String
    public var insecure: Bool
    public var obfs: String?

    public init(
        authString: String = "",
        upMbps: UInt32 = 100,
        downMbps: UInt32 = 100,
        sni: String,
        insecure: Bool = false,
        obfs: String? = nil
    ) {
        self.authString = authString
        self.upMbps = upMbps
        self.downMbps = downMbps
        self.sni = sni
        self.insecure = insecure
        self.obfs = obfs
    }
}

/// Protocol-specific validated payload carried inside `ParsedProfile`.
public enum ProtocolSpec: Equatable, Hashable, Sendable {
    case vless(VLESSConfig)
    case hysteria2(Hysteria2Config)
    case hysteria1(Hysteria1Config)
}

/// Normalized, validated representation of a proxy profile URL ready for config generation.
public struct ParsedProfile: Equatable, Hashable, Sendable {
    public var core: CoreKind
    public var scheme: String
    public var server: String
    public var port: UInt16
    public var serverPorts: [String]
    public var isIP: Bool
    public var serverCIDR: String
    public var remark: String
    public var protocolSpec: ProtocolSpec

    public init(
        core: CoreKind,
        scheme: String,
        server: String,
        port: UInt16,
        serverPorts: [String] = [],
        isIP: Bool,
        serverCIDR: String,
        remark: String = "",
        protocolSpec: ProtocolSpec
    ) {
        self.core = core
        self.scheme = scheme
        self.server = server
        self.port = port
        self.serverPorts = serverPorts
        self.isIP = isIP
        self.serverCIDR = serverCIDR
        self.remark = remark
        self.protocolSpec = protocolSpec
    }

    /// Host formatted for display/ping (wrapping IPv6 addresses in `[...]`).
    public var displayHost: String {
        server.contains(":") ? "[\(server)]" : server
    }
}

/// Strict profile URL parser and validator (`docs/01-protocols-and-configs.md` §2–4).
public enum ProfileParser: Sendable {
    private static let supportedSchemes: Set<String> = ["vless", "hy2", "hysteria2", "hysteria"]
    private static let allowedVLESSSecurities: Set<String> = ["none", "tls", "reality"]
    private static let allowedVLESSTransports: Set<String> = ["", "tcp", "raw", "grpc", "ws", "xhttp", "splithttp"]

    // MARK: - Public Entry Points

    public static func parse(_ rawURL: String) throws -> ParsedProfile {
        let trimmed = rawURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw ProfileParseError.emptyURL
        }
        guard !trimmed.contains("\n") && !trimmed.contains("\r") else {
            throw ProfileParseError.invalidHost("многострочный ввод")
        }

        let components = try splitURLComponents(trimmed)
        let serverInfo = serverCIDRInfo(components.host)
        let remark = decodeRemark(components.rawFragment)

        switch components.scheme {
        case "vless":
            return try parseVLESS(components: components, serverInfo: serverInfo, remark: remark)
        case "hy2", "hysteria2":
            return try parseHysteria2(components: components, serverInfo: serverInfo, remark: remark)
        case "hysteria":
            return try parseHysteria1(components: components, serverInfo: serverInfo, remark: remark)
        default:
            throw ProfileParseError.unsupportedScheme(components.scheme)
        }
    }

    /// Extracts the host formatted for UI display or bypass ping (wraps IPv6 in `[...]`, supports port hopping).
    public static func extractDisplayHost(_ rawURL: String) -> String? {
        let trimmed = rawURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("\n"), !trimmed.contains("\r") else {
            return nil
        }
        guard let authority = try? splitAuthorityComponents(trimmed) else {
            return nil
        }
        if let rawPortSpec = authority.rawPortSpec {
            switch authority.scheme {
            case "hy2", "hysteria2":
                guard (try? parseHysteria2AuthorityPorts(rawPortSpec)) != nil else {
                    return nil
                }
            default:
                guard (try? parseSinglePort(rawPortSpec)) != nil else {
                    return nil
                }
            }
        }
        return authority.host.contains(":") ? "[\(authority.host)]" : authority.host
    }

    /// Extracts and URL-decodes the `#remark` fragment, returning `nil` if absent, empty, or malformed.
    public static func extractRemark(_ rawURL: String) -> String? {
        let trimmed = rawURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let hashIndex = trimmed.firstIndex(of: "#") else {
            return nil
        }
        let rawFragment = String(trimmed[trimmed.index(after: hashIndex)...])
        guard !rawFragment.isEmpty else {
            return nil
        }
        guard let decoded = try? percentDecode(rawFragment) else {
            return nil
        }
        return decoded.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : decoded
    }

    /// Classifies a host string (with or without IPv6 brackets) into canonical address, IP flag, and CIDR.
    public static func serverCIDRInfo(_ rawHost: String) -> (server: String, isIP: Bool, cidr: String) {
        let stripped = stripIPv6Brackets(rawHost)
        if let ipv4 = canonicalIPv4(stripped) {
            return (ipv4, true, "\(ipv4)/32")
        }
        if let ipv6 = canonicalIPv6(stripped) {
            return (ipv6, true, "\(ipv6)/128")
        }
        return (stripped.lowercased(), false, "")
    }

    /// Returns `true` for `localhost`, IPv4 loopback/private/link-local, and IPv6 `::1` / ULA `fc00::/7`.
    public static func isPrivateOrLoopback(_ host: String) -> Bool {
        let stripped = stripIPv6Brackets(host)
        if stripped.caseInsensitiveCompare("localhost") == .orderedSame {
            return true
        }

        var addr4 = in_addr()
        if inet_pton(AF_INET, stripped, &addr4) == 1 {
            let ip = UInt32(bigEndian: addr4.s_addr)
            let octet0 = (ip >> 24) & 0xFF
            let octet1 = (ip >> 16) & 0xFF
            if octet0 == 127 || octet0 == 10 {
                return true
            }
            if octet0 == 172 && (16...31).contains(octet1) {
                return true
            }
            if octet0 == 192 && octet1 == 168 {
                return true
            }
            if octet0 == 169 && octet1 == 254 {
                return true
            }
            return false
        }

        var addr6 = in6_addr()
        if inet_pton(AF_INET6, stripped, &addr6) == 1 {
            return withUnsafeBytes(of: addr6) { raw -> Bool in
                let isLoopback = (0..<15).allSatisfy { raw[$0] == 0 } && raw[15] == 1
                let isULA = (raw[0] & 0xFE) == 0xFC
                return isLoopback || isULA
            }
        }

        return false
    }

    // MARK: - Protocol Parsers

    private static func parseVLESS(
        components: RawURLComponents,
        serverInfo: (server: String, isIP: Bool, cidr: String),
        remark: String
    ) throws -> ParsedProfile {
        guard let rawUsername = components.rawUsername, components.rawPassword == nil else {
            throw ProfileParseError.invalidUUID(components.rawUsername ?? "")
        }
        let uuid = try percentDecode(rawUsername)
        guard isValidUUID(uuid) else {
            throw ProfileParseError.invalidUUID(uuid)
        }

        guard let rawPort = components.rawPortSpec, !rawPort.isEmpty else {
            throw ProfileParseError.missingPort
        }
        let port = try parseSinglePort(rawPort)

        let rawSecurity = (components.query.value(forAnyOf: "security") ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        let security = rawSecurity.isEmpty ? "none" : rawSecurity
        guard allowedVLESSSecurities.contains(security) else {
            throw ProfileParseError.unsupportedSecurity(security)
        }

        let transportType = (components.query.value(forAnyOf: "type") ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        guard allowedVLESSTransports.contains(transportType) else {
            throw ProfileParseError.unsupportedTransportType(transportType)
        }

        let core: CoreKind
        if transportType == "xhttp" || transportType == "splithttp" {
            core = .xray
        } else if security == "reality" && (transportType.isEmpty || transportType == "tcp" || transportType == "raw" || transportType == "grpc") {
            core = .xray
        } else {
            core = .singBox
        }

        let rawHostParam = nonEmptyTrimmed(components.query.value(forAnyOf: "host"))
        let sni = nonEmptyTrimmed(components.query.value(forAnyOf: "sni"))
            ?? (security == "tls" ? nonEmptyTrimmed(components.query.value(forAnyOf: "peer")) : nil)
            ?? (security == "tls" ? rawHostParam : nil)
            ?? (security == "tls" && !serverInfo.isIP ? serverInfo.server : nil)
            ?? ""
        let pbk = nonEmptyTrimmed(components.query.value(forAnyOf: "pbk"))
        let realityPasswordFallback = nonEmptyTrimmed(components.query.value(forAnyOf: "password"))
        let resolvedPublicKey: String?
        if security == "reality" {
            if core == .xray {
                guard let pbk else {
                    throw ProfileParseError.missingRealityPublicKey
                }
                resolvedPublicKey = pbk
            } else {
                guard let key = pbk ?? realityPasswordFallback else {
                    throw ProfileParseError.missingRealityPublicKey
                }
                resolvedPublicKey = key
            }
        } else {
            resolvedPublicKey = pbk
        }

        let insecure = isTruthyFlag(components.query.value(forAnyOf: "insecure"))
            || isTruthyFlag(components.query.value(forAnyOf: "allowInsecure"))
        let pin = nonEmptyTrimmed(components.query.value(forAnyOf: "pcs"))
            ?? nonEmptyTrimmed(components.query.value(forAnyOf: "pinSHA256", "pin_sha256"))

        if core == .xray && security == "tls" && insecure && pin == nil {
            throw ProfileParseError.xrayTLSInsecureWithoutPin
        }

        var extraObject: [String: JSONValue]?
        if transportType == "xhttp" || transportType == "splithttp" {
            if security == "none" && !isPrivateOrLoopback(serverInfo.server) {
                throw ProfileParseError.insecureXHTTPOnPublicHost
            }
            if let rawExtra = nonEmptyTrimmed(components.query.value(forAnyOf: "extra")) {
                extraObject = try parseExtraJSONObject(rawExtra)
            }
        }

        let encryption = nonEmptyTrimmed(components.query.value(forAnyOf: "encryption")) ?? "none"
        let rawFlow = nonEmptyTrimmed(components.query.value(forAnyOf: "flow"))
        let flow = (rawFlow?.caseInsensitiveCompare("none") == .orderedSame) ? nil : rawFlow
        let fingerprint = nonEmptyTrimmed(components.query.value(forAnyOf: "fp")) ?? "chrome"
        let shortID = nonEmptyTrimmed(components.query.value(forAnyOf: "sid")) ?? ""
        let spiderX = nonEmptyTrimmed(components.query.value(forAnyOf: "spx"))
        let mldsa65Verify = nonEmptyTrimmed(components.query.value(forAnyOf: "pqv"))
        let alpn = parseALPN(components.query.value(forAnyOf: "alpn"))
        let rawPath = nonEmpty(components.query.value(forAnyOf: "path"))
        let rawHost = nonEmptyTrimmed(components.query.value(forAnyOf: "host"))
        let rawMode = nonEmptyTrimmed(components.query.value(forAnyOf: "mode"))
        let rawServiceName = nonEmptyTrimmed(components.query.value(forAnyOf: "serviceName"))
        let authority = nonEmptyTrimmed(components.query.value(forAnyOf: "authority"))

        let resolvedPath: String
        let resolvedHost: String
        let resolvedMode: String
        let resolvedServiceName: String

        switch transportType {
        case "xhttp", "splithttp":
            resolvedPath = rawPath ?? "/"
            resolvedHost = rawHost ?? sni
            resolvedMode = rawMode ?? "auto"
            resolvedServiceName = ""
        case "ws":
            resolvedPath = rawPath ?? "/"
            resolvedHost = rawHost ?? ""
            resolvedMode = rawMode ?? ""
            resolvedServiceName = ""
        case "grpc":
            resolvedPath = rawPath ?? ""
            resolvedHost = rawHost ?? ""
            resolvedMode = rawMode ?? ""
            resolvedServiceName = rawServiceName ?? rawPath ?? ""
        default:
            resolvedPath = rawPath ?? ""
            resolvedHost = rawHost ?? ""
            resolvedMode = rawMode ?? ""
            resolvedServiceName = rawServiceName ?? ""
        }

        let config = VLESSConfig(
            uuid: uuid,
            encryption: encryption,
            flow: flow,
            transportType: transportType,
            security: security,
            sni: sni,
            fingerprint: fingerprint,
            publicKey: resolvedPublicKey,
            shortID: shortID,
            spiderX: spiderX,
            mldsa65Verify: mldsa65Verify,
            insecure: insecure,
            pinnedPeerCertSha256: pin,
            alpn: alpn,
            path: resolvedPath,
            host: resolvedHost,
            mode: resolvedMode,
            serviceName: resolvedServiceName,
            authority: authority,
            extra: extraObject
        )

        return ParsedProfile(
            core: core,
            scheme: components.scheme,
            server: serverInfo.server,
            port: port,
            serverPorts: [],
            isIP: serverInfo.isIP,
            serverCIDR: serverInfo.cidr,
            remark: remark,
            protocolSpec: .vless(config)
        )
    }

    private static func parseHysteria2(
        components: RawURLComponents,
        serverInfo: (server: String, isIP: Bool, cidr: String),
        remark: String
    ) throws -> ParsedProfile {
        if components.query.containsLowercasedKey("pinsha256")
            || components.query.containsLowercasedKey("pin_sha256") {
            throw ProfileParseError.unsupportedHysteria2Pin
        }

        let username = try components.rawUsername.map(percentDecode) ?? ""
        let decodedPassword = try components.rawPassword.map(percentDecode)

        let password: String
        if let decodedPassword, !(username.isEmpty && decodedPassword.isEmpty) {
            password = "\(username):\(decodedPassword)"
        } else if !username.isEmpty {
            password = username
        } else if let fallback = nonEmpty(components.query.value(forAnyOf: "password"))
            ?? nonEmpty(components.query.value(forAnyOf: "auth")) {
            password = fallback
        } else {
            throw ProfileParseError.missingHysteria2Auth
        }

        let (port, authorityRanges) = try parseHysteria2AuthorityPorts(components.rawPortSpec)
        let queryRanges = try parseHysteria2QueryPortRanges(components.query)
        let serverPorts = mergePortRanges(authorityRanges, queryRanges)

        let sni = nonEmptyTrimmed(components.query.value(forAnyOf: "sni"))
            ?? nonEmptyTrimmed(components.query.value(forAnyOf: "peer"))
            ?? serverInfo.server
        let insecure = isTruthyFlag(components.query.value(forAnyOf: "insecure"))
            || isTruthyFlag(components.query.value(forAnyOf: "allowInsecure"))
        let alpn = parseALPN(components.query.value(forAnyOf: "alpn"))
        let rawObfs = nonEmptyTrimmed(components.query.value(forAnyOf: "obfs"))
        let obfs = (rawObfs?.caseInsensitiveCompare("none") == .orderedSame) ? nil : rawObfs
        let obfsPassword = nonEmpty(components.query.value(forAnyOf: "obfs-password", "obfs_password"))
        let upMbps = parseOptionalUInt32(components.query.value(forAnyOf: "upmbps", "up_mbps"))
        let downMbps = parseOptionalUInt32(components.query.value(forAnyOf: "downmbps", "down_mbps"))

        let config = Hysteria2Config(
            password: password,
            sni: sni,
            insecure: insecure,
            alpn: alpn,
            obfs: obfs,
            obfsPassword: obfsPassword,
            upMbps: upMbps,
            downMbps: downMbps
        )

        return ParsedProfile(
            core: .singBox,
            scheme: components.scheme,
            server: serverInfo.server,
            port: port,
            serverPorts: serverPorts,
            isIP: serverInfo.isIP,
            serverCIDR: serverInfo.cidr,
            remark: remark,
            protocolSpec: .hysteria2(config)
        )
    }

    private static func parseHysteria1(
        components: RawURLComponents,
        serverInfo: (server: String, isIP: Bool, cidr: String),
        remark: String
    ) throws -> ParsedProfile {
        let port: UInt16
        if let rawPort = components.rawPortSpec {
            port = try parseSinglePort(rawPort)
        } else {
            port = 443
        }

        let username = try components.rawUsername.map(percentDecode) ?? ""
        // Validate password percent encoding if present in userinfo even though Hysteria 1 uses username/auth_str.
        _ = try components.rawPassword.map(percentDecode)
        let authString = !username.isEmpty
            ? username
            : (components.query.value(forAnyOf: "auth") ?? "")

        let parsedUpMbps = parseOptionalUInt32(components.query.value(forAnyOf: "upmbps", "up_mbps"))
        let upMbps = (parsedUpMbps ?? 0) > 0 ? parsedUpMbps! : 100
        let parsedDownMbps = parseOptionalUInt32(components.query.value(forAnyOf: "downmbps", "down_mbps"))
        let downMbps = (parsedDownMbps ?? 0) > 0 ? parsedDownMbps! : 100
        let sni = nonEmptyTrimmed(components.query.value(forAnyOf: "sni"))
            ?? nonEmptyTrimmed(components.query.value(forAnyOf: "peer"))
            ?? serverInfo.server
        let insecure = isTruthyFlag(components.query.value(forAnyOf: "insecure"))
            || isTruthyFlag(components.query.value(forAnyOf: "allowInsecure"))
        let rawObfs = nonEmptyTrimmed(components.query.value(forAnyOf: "obfs"))
        let obfs = (rawObfs?.caseInsensitiveCompare("none") == .orderedSame) ? nil : rawObfs

        let config = Hysteria1Config(
            authString: authString,
            upMbps: upMbps,
            downMbps: downMbps,
            sni: sni,
            insecure: insecure,
            obfs: obfs
        )

        return ParsedProfile(
            core: .singBox,
            scheme: components.scheme,
            server: serverInfo.server,
            port: port,
            serverPorts: [],
            isIP: serverInfo.isIP,
            serverCIDR: serverInfo.cidr,
            remark: remark,
            protocolSpec: .hysteria1(config)
        )
    }

    // MARK: - URL Splitting & Port Hopping Normalization

    private struct AuthorityComponents {
        let scheme: String
        let rawUsername: String?
        let rawPassword: String?
        let host: String
        let rawPortSpec: String?
        let rawQuery: String?
        let rawFragment: String?
    }

    private struct RawURLComponents {
        let scheme: String
        let rawUsername: String?
        let rawPassword: String?
        let host: String
        let rawPortSpec: String?
        let query: QueryMap
        let rawFragment: String?
    }

    private struct QueryMap {
        private var exactValues: [String: String] = [:]
        private var lowercasedValues: [String: String] = [:]
        private var lowercasedKeys: Set<String> = []

        init(rawQuery: String?) throws {
            guard let rawQuery, !rawQuery.isEmpty else {
                return
            }
            for item in rawQuery.split(separator: "&", omittingEmptySubsequences: true) {
                let segment = String(item)
                let rawKey: String
                let rawValue: String
                if let eqIndex = segment.firstIndex(of: "=") {
                    rawKey = String(segment[..<eqIndex])
                    rawValue = String(segment[segment.index(after: eqIndex)...])
                } else {
                    rawKey = segment
                    rawValue = ""
                }
                let key = try ProfileParser.percentDecode(rawKey)
                let value = try ProfileParser.percentDecode(rawValue)
                exactValues[key] = value
                let lower = key.lowercased()
                lowercasedValues[lower] = value
                lowercasedKeys.insert(lower)
            }
        }

        func value(forAnyOf keys: String...) -> String? {
            for key in keys {
                if let found = exactValues[key] {
                    return found
                }
            }
            for key in keys {
                if let found = lowercasedValues[key.lowercased()] {
                    return found
                }
            }
            return nil
        }

        func containsLowercasedKey(_ lowerKey: String) -> Bool {
            lowercasedKeys.contains(lowerKey)
        }
    }

    private static func splitURLComponents(_ url: String) throws -> RawURLComponents {
        let authority = try splitAuthorityComponents(url)
        let query = try QueryMap(rawQuery: authority.rawQuery)

        return RawURLComponents(
            scheme: authority.scheme,
            rawUsername: authority.rawUsername,
            rawPassword: authority.rawPassword,
            host: authority.host,
            rawPortSpec: authority.rawPortSpec,
            query: query,
            rawFragment: authority.rawFragment
        )
    }

    private static func splitAuthorityComponents(_ url: String) throws -> AuthorityComponents {
        let beforeFragment: String
        let rawFragment: String?
        if let hashIndex = url.firstIndex(of: "#") {
            beforeFragment = String(url[..<hashIndex])
            rawFragment = String(url[url.index(after: hashIndex)...])
        } else {
            beforeFragment = url
            rawFragment = nil
        }

        guard let schemeRange = beforeFragment.range(of: "://") else {
            throw ProfileParseError.missingScheme
        }
        let scheme = String(beforeFragment[..<schemeRange.lowerBound]).lowercased()
        guard supportedSchemes.contains(scheme) else {
            throw ProfileParseError.unsupportedScheme(scheme)
        }

        let afterScheme = String(beforeFragment[schemeRange.upperBound...])
        let authorityAndPath: String
        let rawQuery: String?
        if let queryIndex = afterScheme.firstIndex(of: "?") {
            authorityAndPath = String(afterScheme[..<queryIndex])
            rawQuery = String(afterScheme[afterScheme.index(after: queryIndex)...])
        } else {
            authorityAndPath = afterScheme
            rawQuery = nil
        }

        let authority: String
        if let slashIndex = authorityAndPath.firstIndex(of: "/") {
            authority = String(authorityAndPath[..<slashIndex])
        } else {
            authority = authorityAndPath
        }

        let rawUsername: String?
        let rawPassword: String?
        let hostPort: String
        if let atIndex = authority.lastIndex(of: "@") {
            let userInfo = String(authority[..<atIndex])
            hostPort = String(authority[authority.index(after: atIndex)...])
            if let colonIndex = userInfo.firstIndex(of: ":") {
                rawUsername = String(userInfo[..<colonIndex])
                rawPassword = String(userInfo[userInfo.index(after: colonIndex)...])
            } else {
                rawUsername = userInfo
                rawPassword = nil
            }
        } else {
            rawUsername = nil
            rawPassword = nil
            hostPort = authority
        }

        let (host, rawPortSpec) = try splitAndValidateHostPort(hostPort, scheme: scheme)

        return AuthorityComponents(
            scheme: scheme,
            rawUsername: rawUsername,
            rawPassword: rawPassword,
            host: host,
            rawPortSpec: rawPortSpec,
            rawQuery: rawQuery,
            rawFragment: rawFragment
        )
    }

    private static func splitAndValidateHostPort(
        _ hostPort: String,
        scheme: String
    ) throws -> (host: String, rawPortSpec: String?) {
        guard !hostPort.isEmpty else {
            throw ProfileParseError.missingHost
        }

        if hostPort.hasPrefix("[") {
            guard let closeIndex = hostPort.firstIndex(of: "]") else {
                throw ProfileParseError.invalidHost(hostPort)
            }
            let inner = String(hostPort[hostPort.index(after: hostPort.startIndex)..<closeIndex])
            guard !inner.isEmpty, let canonicalV6 = canonicalIPv6(inner) else {
                throw ProfileParseError.invalidHost(hostPort)
            }

            let remainder = hostPort[hostPort.index(after: closeIndex)...]
            if remainder.isEmpty {
                return (canonicalV6, nil)
            }
            guard remainder.hasPrefix(":") else {
                throw ProfileParseError.invalidHost(hostPort)
            }
            let portSpec = String(remainder.dropFirst())
            guard !portSpec.isEmpty else {
                throw ProfileParseError.invalidPort("")
            }
            return (canonicalV6, portSpec)
        }

        guard !hostPort.contains("["), !hostPort.contains("]") else {
            throw ProfileParseError.invalidHost(hostPort)
        }
        guard !hostPort.contains("::") else {
            throw ProfileParseError.invalidHost(hostPort)
        }
        let colonCount = hostPort.filter({ $0 == ":" }).count
        if colonCount > 1 {
            guard (scheme == "hy2" || scheme == "hysteria2"),
                  canonicalIPv6(hostPort) == nil,
                  (colonCount <= 2 || hostPort.contains(","))
            else {
                throw ProfileParseError.invalidHost(hostPort)
            }
        }

        let rawHost: String
        let rawPortSpec: String?
        if let colonIndex = hostPort.firstIndex(of: ":") {
            rawHost = String(hostPort[..<colonIndex])
            let portSpec = String(hostPort[hostPort.index(after: colonIndex)...])
            guard !portSpec.isEmpty else {
                throw ProfileParseError.invalidPort("")
            }
            rawPortSpec = portSpec
        } else {
            rawHost = hostPort
            rawPortSpec = nil
        }

        guard !rawHost.isEmpty else {
            throw ProfileParseError.missingHost
        }
        guard isValidUnbracketedHost(rawHost) else {
            throw ProfileParseError.invalidHost(rawHost)
        }

        let normalizedHost = canonicalIPv4(rawHost) ?? rawHost.lowercased()
        return (normalizedHost, rawPortSpec)
    }

    private static func isValidUnbracketedHost(_ host: String) -> Bool {
        if canonicalIPv4(host) != nil {
            return true
        }
        guard !host.hasPrefix("."), !host.hasSuffix("."), !host.contains("..") else {
            return false
        }
        for scalar in host.unicodeScalars {
            if CharacterSet.whitespacesAndNewlines.contains(scalar) || CharacterSet.controlCharacters.contains(scalar) {
                return false
            }
            switch scalar {
            case "/", "\\", "@", "?", "#", ":", "[", "]":
                return false
            default:
                break
            }
        }
        // Reject malformed numeric IPv4-like strings (e.g. "999.1.1.1", "1.2.3.4.5") while allowing "1vpn.example.com".
        if let lastLabel = host.split(separator: ".").last,
           !lastLabel.isEmpty,
           lastLabel.allSatisfy({ $0.isASCII && $0.isNumber }) {
            return false
        }
        return true
    }

    private static func parseHysteria2AuthorityPorts(_ rawPortSpec: String?) throws -> (port: UInt16, ranges: [String]) {
        guard let rawPortSpec else {
            return (443, [])
        }
        if rawPortSpec.contains(",") || rawPortSpec.contains("-") || rawPortSpec.contains(":") {
            let parsed = try parsePortRanges(rawPortSpec)
            return (parsed.firstPort, parsed.ranges)
        }
        return (try parseSinglePort(rawPortSpec), [])
    }

    private static func parseHysteria2QueryPortRanges(_ query: QueryMap) throws -> [String] {
        var combined: [String] = []
        if let mport = nonEmptyTrimmed(query.value(forAnyOf: "mport")) {
            combined.append(contentsOf: try parsePortRanges(mport).ranges)
        }
        if let ports = nonEmptyTrimmed(query.value(forAnyOf: "ports")) {
            combined.append(contentsOf: try parsePortRanges(ports).ranges)
        }
        return combined
    }

    private static func mergePortRanges(_ first: [String], _ second: [String]) -> [String] {
        var result: [String] = []
        var seen: Set<String> = []
        for entry in first + second where seen.insert(entry).inserted {
            result.append(entry)
        }
        return result
    }

    private static func parsePortRanges(_ spec: String) throws -> (firstPort: UInt16, ranges: [String]) {
        let tokens = spec.split(separator: ",", omittingEmptySubsequences: false)
        var ranges: [String] = []
        var firstPort: UInt16?

        for token in tokens {
            let item = String(token).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !item.isEmpty else {
                throw ProfileParseError.invalidPort(spec)
            }

            if item.contains("-") || item.contains(":") {
                let separator: Character = item.contains("-") ? "-" : ":"
                let bounds = item.split(separator: separator, omittingEmptySubsequences: false)
                guard bounds.count == 2 else {
                    throw ProfileParseError.invalidPort(spec)
                }
                let start = try parseSinglePort(String(bounds[0]), fullSpec: spec)
                let end = try parseSinglePort(String(bounds[1]), fullSpec: spec)
                guard end >= start else {
                    throw ProfileParseError.invalidPort(spec)
                }
                if firstPort == nil {
                    firstPort = start
                }
                ranges.append("\(start):\(end)")
            } else {
                let single = try parseSinglePort(item, fullSpec: spec)
                if firstPort == nil {
                    firstPort = single
                }
                ranges.append("\(single):\(single)")
            }
        }

        guard let resolvedFirst = firstPort, !ranges.isEmpty else {
            throw ProfileParseError.invalidPort(spec)
        }
        return (resolvedFirst, ranges)
    }

    private static func parseSinglePort(_ raw: String, fullSpec: String? = nil) throws -> UInt16 {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              trimmed.allSatisfy({ $0.isASCII && $0.isNumber }),
              let port = UInt16(trimmed),
              port >= 1 else {
            throw ProfileParseError.invalidPort(fullSpec ?? raw)
        }
        return port
    }

    // MARK: - Decoding & Validation Helpers

    private static func percentDecode(_ raw: String) throws -> String {
        let bytes = Array(raw.utf8)
        var out: [UInt8] = []
        out.reserveCapacity(bytes.count)

        var index = 0
        while index < bytes.count {
            let byte = bytes[index]
            if byte == 0x25 { // '%'
                guard index + 2 < bytes.count,
                      let high = asciiHexValue(bytes[index + 1]),
                      let low = asciiHexValue(bytes[index + 2]) else {
                    throw ProfileParseError.invalidPercentEncoding(raw)
                }
                out.append((high << 4) | low)
                index += 3
            } else {
                out.append(byte)
                index += 1
            }
        }

        guard let decoded = String(bytes: out, encoding: .utf8) else {
            throw ProfileParseError.invalidPercentEncoding(raw)
        }
        return decoded
    }

    private static func asciiHexValue(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 0x30...0x39:
            return byte - 0x30
        case 0x61...0x66:
            return byte - 0x61 + 10
        case 0x41...0x46:
            return byte - 0x41 + 10
        default:
            return nil
        }
    }

    private static func decodeRemark(_ rawFragment: String?) -> String {
        guard let rawFragment, !rawFragment.isEmpty else {
            return ""
        }
        return (try? percentDecode(rawFragment)) ?? rawFragment
    }

    private static func isValidUUID(_ uuid: String) -> Bool {
        let bytes = Array(uuid.utf8)
        guard bytes.count == 36 else {
            return false
        }
        for (index, byte) in bytes.enumerated() {
            if index == 8 || index == 13 || index == 18 || index == 23 {
                if byte != 0x2D { // '-'
                    return false
                }
            } else if asciiHexValue(byte) == nil {
                return false
            }
        }
        return true
    }

    private static func parseExtraJSONObject(_ rawExtra: String) throws -> [String: JSONValue] {
        let data = Data(rawExtra.utf8)
        do {
            return try JSONDecoder().decode([String: JSONValue].self, from: data)
        } catch {
            throw ProfileParseError.invalidXHTTPExtra(error.localizedDescription)
        }
    }

    private static func parseALPN(_ rawALPN: String?) -> [String] {
        guard let rawALPN else {
            return []
        }
        return rawALPN
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    private static func parseOptionalUInt32(_ raw: String?) -> UInt32? {
        guard let trimmed = nonEmptyTrimmed(raw),
              trimmed.allSatisfy({ $0.isASCII && $0.isNumber }) else {
            return nil
        }
        return UInt32(trimmed)
    }

    private static func isTruthyFlag(_ raw: String?) -> Bool {
        guard let trimmed = nonEmptyTrimmed(raw) else {
            return false
        }
        return trimmed == "1" || trimmed.caseInsensitiveCompare("true") == .orderedSame
    }

    private static func nonEmpty(_ raw: String?) -> String? {
        guard let raw, !raw.isEmpty else {
            return nil
        }
        return raw
    }

    private static func nonEmptyTrimmed(_ raw: String?) -> String? {
        guard let raw else {
            return nil
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private static func stripIPv6Brackets(_ host: String) -> String {
        if host.hasPrefix("["), host.hasSuffix("]"), host.count >= 2 {
            return String(host.dropFirst().dropLast())
        }
        return host
    }

    private static func canonicalIPv4(_ host: String) -> String? {
        var addr4 = in_addr()
        guard inet_pton(AF_INET, host, &addr4) == 1 else {
            return nil
        }
        return withUnsafePointer(to: &addr4) { ptr in
            formatIP(family: AF_INET, bufferLength: Int(INET_ADDRSTRLEN), address: ptr)
        }
    }

    private static func canonicalIPv6(_ host: String) -> String? {
        var addr6 = in6_addr()
        guard inet_pton(AF_INET6, host, &addr6) == 1 else {
            return nil
        }
        return withUnsafePointer(to: &addr6) { ptr in
            formatIP(family: AF_INET6, bufferLength: Int(INET6_ADDRSTRLEN), address: ptr)
        }
    }

    private static func formatIP(family: Int32, bufferLength: Int, address: UnsafeRawPointer) -> String? {
        var buffer = [CChar](repeating: 0, count: bufferLength)
        guard inet_ntop(family, address, &buffer, socklen_t(bufferLength)) != nil else {
            return nil
        }
        return buffer.withUnsafeBufferPointer { ptr -> String? in
            guard let baseAddress = ptr.baseAddress else { return nil }
            return String(cString: baseAddress)
        }
    }
}
