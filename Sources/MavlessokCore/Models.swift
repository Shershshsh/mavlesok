import Foundation

/// Supported tunneling core engines bundled with mavlessok.
public enum CoreKind: String, Codable, CaseIterable, Equatable, Hashable, Sendable {
    case singBox = "sing-box"
    case xray = "xray"
}

/// Split-tunneling mode persisted in `routing.json` and sent to the helper.
public enum RoutingMode: String, Codable, CaseIterable, Equatable, Hashable, Sendable {
    case global
    case rule
}

/// User-configured routing rules for split tunneling (`docs/02-routing-and-rule-sets.md` §1.1).
public struct RoutingRules: Codable, Equatable, Hashable, Sendable {
    public var routingMode: RoutingMode
    public var domains: [String]
    public var geoRules: [String]
    public var processes: [String]

    /// Out-of-the-box default: `rule` mode with `russia_pack` enabled.
    public static let `default` = RoutingRules(
        routingMode: .rule,
        domains: [],
        geoRules: ["russia_pack"],
        processes: []
    )

    public init(
        routingMode: RoutingMode = .rule,
        domains: [String] = [],
        geoRules: [String] = ["russia_pack"],
        processes: [String] = []
    ) {
        self.routingMode = routingMode
        self.domains = domains
        self.geoRules = geoRules
        self.processes = processes
    }

    public enum CodingKeys: String, CodingKey {
        case routingMode = "routing_mode"
        case domains
        case geoRules = "geo_rules"
        case processes
    }

    /// Decodes `routing_mode` if present; otherwise falls back to `.global` for backward compatibility.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.routingMode = try container.decodeIfPresent(RoutingMode.self, forKey: .routingMode) ?? .global
        self.domains = try container.decodeIfPresent([String].self, forKey: .domains) ?? []
        self.geoRules = try container.decodeIfPresent([String].self, forKey: .geoRules) ?? []
        self.processes = try container.decodeIfPresent([String].self, forKey: .processes) ?? []
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(routingMode, forKey: .routingMode)
        try container.encode(domains, forKey: .domains)
        try container.encode(geoRules, forKey: .geoRules)
        try container.encode(processes, forKey: .processes)
    }
}

/// High-level tunnel lifecycle phase (`docs/03-session-lifecycle-and-reliability.md` §2).
public enum SessionPhase: String, Codable, CaseIterable, Equatable, Hashable, Sendable {
    case disconnected
    case starting
    case ready
    case degraded
    case stopping
    case failed
}

/// Fine-grained lifecycle stage published within `SessionStatus` (`docs/03` §2).
public enum SessionStage: String, Codable, CaseIterable, Equatable, Hashable, Sendable {
    case idle
    case configuration
    case optionalRuleSets = "optional_rule_sets"
    case singboxTun = "singbox_tun"
    case xrayTun = "xray_tun"
    case dnsApply = "dns_apply"
    case verifiedDNS = "verified_dns"
    case routeLost = "route_lost"
    case dnsProbe = "dns_probe"
    case coreExit = "core_exit"
    case cleanup
    case cancelled
    case dnsRestore = "dns_restore"
}

/// Monotonically ordered session status snapshot emitted by the helper (`docs/03` §2).
public struct SessionStatus: Codable, Equatable, Hashable, Sendable {
    public var sessionID: UInt64
    public var revision: UInt64
    public var phase: SessionPhase
    public var stage: SessionStage
    public var detail: String

    public static let initial = SessionStatus(
        sessionID: 0,
        revision: 0,
        phase: .disconnected,
        stage: .idle,
        detail: ""
    )

    public init(
        sessionID: UInt64,
        revision: UInt64,
        phase: SessionPhase,
        stage: SessionStage,
        detail: String = ""
    ) {
        self.sessionID = sessionID
        self.revision = revision
        self.phase = phase
        self.stage = stage
        self.detail = detail
    }

    public enum CodingKeys: String, CodingKey {
        case sessionID = "session_id"
        case revision
        case phase
        case stage
        case detail
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.sessionID = try container.decode(UInt64.self, forKey: .sessionID)
        self.revision = try container.decode(UInt64.self, forKey: .revision)
        self.phase = try container.decode(SessionPhase.self, forKey: .phase)
        self.stage = try container.decode(SessionStage.self, forKey: .stage)
        self.detail = try container.decodeIfPresent(String.self, forKey: .detail) ?? ""
    }
}

/// Metadata attached to an active or logged connection (`docs/01-protocols-and-configs.md` §6.3).
public struct ConnectionMetadata: Codable, Equatable, Hashable, Sendable {
    public var network: String
    public var host: String
    public var destinationIP: String
    public var destinationPort: UInt16
    public var processPath: String

    public init(
        network: String,
        host: String = "",
        destinationIP: String = "",
        destinationPort: UInt16,
        processPath: String = ""
    ) {
        self.network = network
        self.host = host
        self.destinationIP = destinationIP
        self.destinationPort = destinationPort
        self.processPath = processPath
    }

    public enum CodingKeys: String, CodingKey {
        case network
        case host
        case destinationIP
        case destinationPort
        case processPath
    }

    /// Supports both integer ports (Xray access log format) and string ports (Clash API JSON).
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.network = try container.decodeIfPresent(String.self, forKey: .network) ?? ""
        self.host = try container.decodeIfPresent(String.self, forKey: .host) ?? ""
        self.destinationIP = try container.decodeIfPresent(String.self, forKey: .destinationIP) ?? ""
        self.processPath = try container.decodeIfPresent(String.self, forKey: .processPath) ?? ""

        if !container.contains(.destinationPort) || (try? container.decodeNil(forKey: .destinationPort)) == true {
            self.destinationPort = 0
        } else if let intPort = try? container.decode(UInt16.self, forKey: .destinationPort) {
            self.destinationPort = intPort
        } else if let strPort = try? container.decode(String.self, forKey: .destinationPort) {
            let trimmed = strPort.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty {
                self.destinationPort = 0
            } else if let parsed = UInt16(trimmed) {
                self.destinationPort = parsed
            } else {
                throw DecodingError.dataCorruptedError(
                    forKey: .destinationPort,
                    in: container,
                    debugDescription: "Invalid destinationPort string: \(strPort)"
                )
            }
        } else {
            throw DecodingError.typeMismatch(
                UInt16.self,
                DecodingError.Context(
                    codingPath: container.codingPath + [CodingKeys.destinationPort],
                    debugDescription: "Expected destinationPort as UInt16 or numeric String"
                )
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(network, forKey: .network)
        try container.encode(host, forKey: .host)
        try container.encode(destinationIP, forKey: .destinationIP)
        try container.encode(destinationPort, forKey: .destinationPort)
        try container.encode(processPath, forKey: .processPath)
    }
}

/// Unified connection snapshot compatible with both Clash API and Xray access-log parsing (`docs/01` §6.3).
public struct ConnectionSnapshot: Codable, Equatable, Hashable, Sendable {
    public var id: String
    public var start: String
    public var upload: UInt64
    public var download: UInt64
    public var chains: [String]
    public var rule: String
    public var metadata: ConnectionMetadata

    public init(
        id: String,
        start: String,
        upload: UInt64 = 0,
        download: UInt64 = 0,
        chains: [String],
        rule: String,
        metadata: ConnectionMetadata
    ) {
        self.id = id
        self.start = start
        self.upload = upload
        self.download = download
        self.chains = chains
        self.rule = rule
        self.metadata = metadata
    }

    public init(
        id: String,
        startDate: Date,
        upload: UInt64 = 0,
        download: UInt64 = 0,
        chains: [String],
        rule: String,
        metadata: ConnectionMetadata
    ) {
        self.init(
            id: id,
            start: Self.formatRFC3339UTC(startDate),
            upload: upload,
            download: download,
            chains: chains,
            rule: rule,
            metadata: metadata
        )
    }

    public enum CodingKeys: String, CodingKey {
        case id
        case start
        case upload
        case download
        case chains
        case rule
        case metadata
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decode(String.self, forKey: .id)
        self.start = try container.decode(String.self, forKey: .start)
        self.upload = try container.decodeIfPresent(UInt64.self, forKey: .upload) ?? 0
        self.download = try container.decodeIfPresent(UInt64.self, forKey: .download) ?? 0
        self.chains = try container.decodeIfPresent([String].self, forKey: .chains) ?? []
        self.rule = try container.decodeIfPresent(String.self, forKey: .rule) ?? ""
        self.metadata = try container.decode(ConnectionMetadata.self, forKey: .metadata)
    }

    /// Parses `start` as a `Date`, handling both whole-second and nanosecond-fractional RFC3339 timestamps.
    public var startDate: Date? {
        Self.parseRFC3339Date(start)
    }

    public static func formatRFC3339UTC(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.string(from: date)
    }

    public static func parseRFC3339Date(_ raw: String) -> Date? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        let standard = ISO8601DateFormatter()
        standard.formatOptions = [.withInternetDateTime]
        if let date = standard.date(from: trimmed) {
            return date
        }

        // Normalize >3 fractional digits (e.g., Go time.Time RFC3339Nano) to 3 digits for ISO8601DateFormatter.
        let normalized = normalizeFractionalSeconds(trimmed)
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return fractional.date(from: normalized)
    }

    private static func normalizeFractionalSeconds(_ timestamp: String) -> String {
        guard let dotIndex = timestamp.firstIndex(of: ".") else {
            return timestamp
        }
        let afterDot = timestamp.index(after: dotIndex)
        var fractionEnd = afterDot
        while fractionEnd < timestamp.endIndex, timestamp[fractionEnd].isASCII, timestamp[fractionEnd].isNumber {
            fractionEnd = timestamp.index(after: fractionEnd)
        }
        guard fractionEnd > afterDot else {
            return timestamp
        }
        let digits = String(timestamp[afterDot..<fractionEnd])
        let millis: String
        if digits.count >= 3 {
            millis = String(digits.prefix(3))
        } else {
            millis = digits.padding(toLength: 3, withPad: "0", startingAt: 0)
        }
        return String(timestamp[..<afterDot]) + millis + String(timestamp[fractionEnd...])
    }
}

/// Reason reported by `MavlessokApp` when notifying the helper of network/power transitions (`docs/05` §5.2).
public enum NetworkChangeReason: String, Codable, CaseIterable, Equatable, Hashable, Sendable {
    case wake
    case pathChanged = "path_changed"
}
