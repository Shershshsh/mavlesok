import Foundation

/// Constants shared by `MavlessokHelper` and `MavlessokApp` over the Unix domain socket.
public enum IPCProtocolConstants: Sendable {
    public static let protocolVersion: Int = 1
    public static let socketDirectoryPath = "/var/run/mavlessok"
    public static let socketPath = "/var/run/mavlessok/helper.sock"
}

/// Errors thrown when encoding or decoding NDJSON IPC frames.
public enum IPCProtocolError: Error, LocalizedError, Equatable, Sendable {
    case invalidFrame
    case encodingContainsNewline

    public var errorDescription: String? {
        switch self {
        case .invalidFrame:
            return "Malformed or invalid IPC NDJSON frame."
        case .encodingContainsNewline:
            return "Encoded IPC frame unexpectedly contained a raw newline."
        }
    }
}

/// Payload for the `hello` command (`docs/05-macos-architecture-blueprint.md` §5.2).
public struct HelperHelloPayload: Codable, Equatable, Sendable {
    public var appVersion: String
    public var protocolVersion: Int

    public init(appVersion: String, protocolVersion: Int = IPCProtocolConstants.protocolVersion) {
        self.appVersion = appVersion
        self.protocolVersion = protocolVersion
    }

    public enum CodingKeys: String, CodingKey {
        case appVersion = "app_version"
        case protocolVersion = "protocol_version"
    }
}

/// Versions of bundled core binaries reported by `hello_reply`.
public struct CoreVersions: Codable, Equatable, Sendable {
    public var singBox: String?
    public var xray: String?

    public init(singBox: String? = nil, xray: String? = nil) {
        self.singBox = singBox
        self.xray = xray
    }

    public enum CodingKeys: String, CodingKey {
        case singBox = "sing-box"
        case xray
    }
}

/// Reply payload for the `hello` command (`docs/05` §5.2).
public struct HelloReply: Codable, Equatable, Sendable {
    public var helperVersion: String
    public var protocolVersion: Int
    public var coreVersions: CoreVersions
    public var status: SessionStatus
    public var debugLoggingEnabled: Bool?

    public init(
        helperVersion: String,
        protocolVersion: Int = IPCProtocolConstants.protocolVersion,
        coreVersions: CoreVersions,
        status: SessionStatus,
        debugLoggingEnabled: Bool? = nil
    ) {
        self.helperVersion = helperVersion
        self.protocolVersion = protocolVersion
        self.coreVersions = coreVersions
        self.status = status
        self.debugLoggingEnabled = debugLoggingEnabled
    }

    public enum CodingKeys: String, CodingKey {
        case helperVersion = "helper_version"
        case protocolVersion = "protocol_version"
        case coreVersions = "core_versions"
        case status
        case debugLoggingEnabled = "debug_logging_enabled"
    }
}

/// Payload for the `connect` command (`docs/05` §5.2).
public struct ConnectPayload: Codable, Equatable, Sendable {
    public var url: String
    public var rules: RoutingRules
    public var dataDir: String
    public var replace: Bool

    public init(url: String, rules: RoutingRules, dataDir: String, replace: Bool = false) {
        self.url = url
        self.rules = rules
        self.dataDir = dataDir
        self.replace = replace
    }

    public enum CodingKeys: String, CodingKey {
        case url
        case rules
        case dataDir = "data_dir"
        case replace
    }
}

/// Payload for the `refresh` command (`docs/05` §5.2).
public struct RefreshPayload: Codable, Equatable, Sendable {
    public var rules: RoutingRules
    public var dataDir: String

    public init(rules: RoutingRules, dataDir: String) {
        self.rules = rules
        self.dataDir = dataDir
    }

    public enum CodingKeys: String, CodingKey {
        case rules
        case dataDir = "data_dir"
    }
}

/// Optional payload for the `diagnostics` command (`docs/05` §5.2).
public struct DiagnosticsPayload: Codable, Equatable, Sendable {
    public var appVersion: String

    public init(appVersion: String) {
        self.appVersion = appVersion
    }

    public enum CodingKeys: String, CodingKey {
        case appVersion = "app_version"
    }
}

/// Payload for the `notify_network_change` command (`docs/05` §5.2).
public struct NotifyNetworkChangePayload: Codable, Equatable, Sendable {
    public var reason: NetworkChangeReason

    public init(reason: NetworkChangeReason) {
        self.reason = reason
    }
}

/// Payload for the `set_debug_logging` command (`docs/05` §5.2).
public struct SetDebugLoggingPayload: Codable, Equatable, Sendable {
    public var enabled: Bool

    public init(enabled: Bool) {
        self.enabled = enabled
    }
}

/// Standard acknowledgment payload returned by state-changing commands (`connect`, `refresh`, `disconnect`, `reset_network`, etc.).
public struct IPCCommandResult: Codable, Equatable, Sendable {
    public var ok: Bool
    public var status: SessionStatus
    public var message: String?

    public init(ok: Bool = true, status: SessionStatus, message: String? = nil) {
        self.ok = ok
        self.status = status
        self.message = message
    }
}

/// Error payload returned when an IPC request fails validation, authorization, or execution.
public struct IPCErrorPayload: Codable, Equatable, Sendable {
    public var code: String
    public var message: String

    public init(code: String, message: String) {
        self.code = code
        self.message = message
    }
}

/// Unsolicited push event sent from `MavlessokHelper` to subscribed clients (`docs/05` §5.2).
public enum HelperPushEvent: Codable, Equatable, Sendable {
    case sessionStatus(SessionStatus)
    case sessionMessage(String)
}

/// All command, reply, and push message variants transported over NDJSON IPC (`docs/05` §5.2).
public enum IPCMessage: Equatable, Sendable {
    // Commands (App -> Helper)
    case hello(HelperHelloPayload)
    case status
    case connect(ConnectPayload)
    case refresh(RefreshPayload)
    case disconnect
    case resetNetwork
    case connections
    case diagnostics(DiagnosticsPayload?)
    case notifyNetworkChange(NotifyNetworkChangePayload)
    case setDebugLogging(SetDebugLoggingPayload)

    // Replies (Helper -> App)
    case helloReply(HelloReply)
    case statusReply(SessionStatus)
    case commandResult(IPCCommandResult)
    case connectionsReply([ConnectionSnapshot])
    case diagnosticsReply(DiagnosticExport)
    case error(IPCErrorPayload)

    // Push events (Helper -> App)
    case sessionStatus(SessionStatus)
    case sessionMessage(String)

    public var wireType: String {
        switch self {
        case .hello:
            return "hello"
        case .status:
            return "status"
        case .connect:
            return "connect"
        case .refresh:
            return "refresh"
        case .disconnect:
            return "disconnect"
        case .resetNetwork:
            return "reset_network"
        case .connections:
            return "connections"
        case .diagnostics:
            return "diagnostics"
        case .notifyNetworkChange:
            return "notify_network_change"
        case .setDebugLogging:
            return "set_debug_logging"
        case .helloReply:
            return "hello_reply"
        case .statusReply:
            return "status_reply"
        case .commandResult:
            return "command_result"
        case .connectionsReply:
            return "connections_reply"
        case .diagnosticsReply:
            return "diagnostics_reply"
        case .error:
            return "error"
        case .sessionStatus:
            return "session_status"
        case .sessionMessage:
            return "session_message"
        }
    }

    public var pushEvent: HelperPushEvent? {
        switch self {
        case .sessionStatus(let status):
            return .sessionStatus(status)
        case .sessionMessage(let message):
            return .sessionMessage(message)
        default:
            return nil
        }
    }
}

/// NDJSON envelope carrying correlation `id`, discriminator `type`, and typed `payload` (`docs/05` §5.1).
public struct IPCEnvelope: Codable, Equatable, Sendable {
    public var id: UInt64
    public var message: IPCMessage

    public init(id: UInt64 = 0, message: IPCMessage) {
        self.id = id
        self.message = message
    }

    public init(id: UInt64 = 0, pushEvent: HelperPushEvent) {
        self.id = id
        switch pushEvent {
        case .sessionStatus(let status):
            self.message = .sessionStatus(status)
        case .sessionMessage(let text):
            self.message = .sessionMessage(text)
        }
    }

    private enum CodingKeys: String, CodingKey {
        case id
        case type
        case payload
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let id = try container.decode(UInt64.self, forKey: .id)
        let type = try container.decode(String.self, forKey: .type)

        let message: IPCMessage
        switch type {
        case "hello":
            message = .hello(try container.decode(HelperHelloPayload.self, forKey: .payload))
        case "status":
            message = .status
        case "connect":
            message = .connect(try container.decode(ConnectPayload.self, forKey: .payload))
        case "refresh":
            message = .refresh(try container.decode(RefreshPayload.self, forKey: .payload))
        case "disconnect":
            message = .disconnect
        case "reset_network":
            message = .resetNetwork
        case "connections":
            message = .connections
        case "diagnostics":
            let payload = try container.decodeIfPresent(DiagnosticsPayload.self, forKey: .payload)
            message = .diagnostics(payload)
        case "notify_network_change":
            message = .notifyNetworkChange(try container.decode(NotifyNetworkChangePayload.self, forKey: .payload))
        case "set_debug_logging":
            message = .setDebugLogging(try container.decode(SetDebugLoggingPayload.self, forKey: .payload))
        case "hello_reply":
            message = .helloReply(try container.decode(HelloReply.self, forKey: .payload))
        case "status_reply":
            message = .statusReply(try container.decode(SessionStatus.self, forKey: .payload))
        case "command_result":
            message = .commandResult(try container.decode(IPCCommandResult.self, forKey: .payload))
        case "connections_reply":
            message = .connectionsReply(try container.decode([ConnectionSnapshot].self, forKey: .payload))
        case "diagnostics_reply":
            message = .diagnosticsReply(try container.decode(DiagnosticExport.self, forKey: .payload))
        case "error":
            message = .error(try container.decode(IPCErrorPayload.self, forKey: .payload))
        case "session_status":
            message = .sessionStatus(try container.decode(SessionStatus.self, forKey: .payload))
        case "session_message":
            message = .sessionMessage(try container.decode(String.self, forKey: .payload))
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .type,
                in: container,
                debugDescription: "Unknown IPC message type: \(type)"
            )
        }

        self.id = id
        self.message = message
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(message.wireType, forKey: .type)

        switch message {
        case .hello(let payload):
            try container.encode(payload, forKey: .payload)
        case .status:
            break
        case .connect(let payload):
            try container.encode(payload, forKey: .payload)
        case .refresh(let payload):
            try container.encode(payload, forKey: .payload)
        case .disconnect, .resetNetwork, .connections:
            break
        case .diagnostics(let payload):
            if let payload {
                try container.encode(payload, forKey: .payload)
            }
        case .notifyNetworkChange(let payload):
            try container.encode(payload, forKey: .payload)
        case .setDebugLogging(let payload):
            try container.encode(payload, forKey: .payload)
        case .helloReply(let payload):
            try container.encode(payload, forKey: .payload)
        case .statusReply(let payload):
            try container.encode(payload, forKey: .payload)
        case .commandResult(let payload):
            try container.encode(payload, forKey: .payload)
        case .connectionsReply(let payload):
            try container.encode(payload, forKey: .payload)
        case .diagnosticsReply(let payload):
            try container.encode(payload, forKey: .payload)
        case .error(let payload):
            try container.encode(payload, forKey: .payload)
        case .sessionStatus(let payload):
            try container.encode(payload, forKey: .payload)
        case .sessionMessage(let payload):
            try container.encode(payload, forKey: .payload)
        }
    }

    /// Encodes the envelope as a single-line JSON string (without trailing newline).
    public func encodeJSONString() throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(self)
        if data.contains(0x0A) || data.contains(0x0D) {
            throw IPCProtocolError.encodingContainsNewline
        }
        guard let string = String(data: data, encoding: .utf8) else {
            throw IPCProtocolError.invalidFrame
        }
        return string
    }

    /// Encodes the envelope as a UTF-8 NDJSON line terminated with `\n`.
    public func encodeNDJSONLine() throws -> Data {
        let jsonString = try encodeJSONString()
        return Data((jsonString + "\n").utf8)
    }

    /// Decodes a single NDJSON line from UTF-8 `Data` (accepts at most one trailing `\r\n`, `\n`, or `\r`; rejects embedded newlines).
    public static func decodeNDJSONLine(_ data: Data) throws -> IPCEnvelope {
        var slice = data[...]
        if slice.suffix(2).elementsEqual([0x0D, 0x0A]) {
            slice = slice.dropLast(2)
        } else if let last = slice.last, last == 0x0A || last == 0x0D {
            slice = slice.dropLast()
        }

        guard !slice.isEmpty,
              !slice.contains(0x0A),
              !slice.contains(0x0D)
        else {
            throw IPCProtocolError.invalidFrame
        }

        let frameData = Data(slice)
        guard let utf8String = String(data: frameData, encoding: .utf8),
              !utf8String.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        else {
            throw IPCProtocolError.invalidFrame
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        do {
            return try decoder.decode(IPCEnvelope.self, from: frameData)
        } catch {
            throw IPCProtocolError.invalidFrame
        }
    }

    /// Decodes a single NDJSON line from a `String` (accepts at most one trailing `\r\n`, `\n`, or `\r`; rejects embedded newlines).
    public static func decodeNDJSONLine(_ line: String) throws -> IPCEnvelope {
        try decodeNDJSONLine(Data(line.utf8))
    }
}
