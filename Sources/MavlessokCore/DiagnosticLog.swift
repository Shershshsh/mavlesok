import Darwin
import Foundation
import os

/// Anonymized diagnostic event stored in `DiagnosticBuffer` (`docs/03-session-lifecycle-and-reliability.md` §6.2).
/// Strictly omits profile URLs, UUIDs, server IPs/domains, user domains, configs, and process paths.
public struct DiagnosticEvent: Codable, Equatable, Hashable, Sendable {
    public let utc: String
    public let sessionID: UInt64
    public let kind: String
    public let dnsID: UInt16?
    public let outbound: String?
    public let mode: RoutingMode?

    public enum CodingKeys: String, CodingKey {
        case utc
        case sessionID = "session_id"
        case kind
        case dnsID = "dns_id"
        case outbound
        case mode
    }

    public init(
        utc: String,
        sessionID: UInt64,
        kind: String,
        dnsID: UInt16? = nil,
        outbound: String? = nil,
        mode: RoutingMode? = nil
    ) {
        self.utc = utc
        self.sessionID = sessionID
        self.kind = Self.sanitizeText(kind)
        self.dnsID = dnsID
        self.outbound = outbound.map(Self.sanitizeText)
        self.mode = mode
    }

    public init(
        date: Date = Date(),
        sessionID: UInt64,
        kind: String,
        dnsID: UInt16? = nil,
        outbound: String? = nil,
        mode: RoutingMode? = nil
    ) {
        self.init(
            utc: ConnectionSnapshot.formatRFC3339UTC(date),
            sessionID: sessionID,
            kind: kind,
            dnsID: dnsID,
            outbound: outbound,
            mode: mode
        )
    }

    /// Redacts URL schemes, filesystem paths, and IP literals as defense-in-depth against secret leakage.
    private static func sanitizeText(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }

        if trimmed.contains("://") {
            return "[redacted-url]"
        }
        if trimmed.hasPrefix("/") || trimmed.hasPrefix("~/") || trimmed.contains("\\") {
            return "[redacted-path]"
        }

        let tokens = trimmed.split(whereSeparator: { $0.isWhitespace })
        var sanitizedTokens: [String] = []
        sanitizedTokens.reserveCapacity(tokens.count)

        for tokenSub in tokens {
            let token = String(tokenSub)
            if token.contains("://") {
                sanitizedTokens.append("[redacted-url]")
            } else if token.hasPrefix("/") || token.hasPrefix("~/") || token.contains("\\") {
                sanitizedTokens.append("[redacted-path]")
            } else if isIPLiteral(token) {
                sanitizedTokens.append("[redacted-ip]")
            } else {
                sanitizedTokens.append(token)
            }
        }
        return sanitizedTokens.joined(separator: " ")
    }

    private static func isIPLiteral(_ token: String) -> Bool {
        var stripped = token.trimmingCharacters(in: CharacterSet(charactersIn: "(),;"))
        if stripped.hasPrefix("["), let closeBracket = stripped.firstIndex(of: "]") {
            let inside = String(stripped[stripped.index(after: stripped.startIndex)..<closeBracket])
            let afterBracket = stripped[stripped.index(after: closeBracket)...]
            if afterBracket.isEmpty || (afterBracket.hasPrefix(":") && UInt16(afterBracket.dropFirst()) != nil) {
                stripped = inside
            }
        } else {
            stripped = stripped.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            if let colonIndex = stripped.lastIndex(of: ":"),
               !stripped[..<colonIndex].contains(":"),
               UInt16(stripped[stripped.index(after: colonIndex)...]) != nil
            {
                stripped = String(stripped[..<colonIndex])
            }
        }
        guard !stripped.isEmpty else { return false }

        var ipv4 = in_addr()
        if stripped.withCString({ inet_pton(AF_INET, $0, &ipv4) }) == 1 {
            return true
        }
        var ipv6 = in6_addr()
        if stripped.withCString({ inet_pton(AF_INET6, $0, &ipv6) }) == 1 {
            return true
        }
        return false
    }
}

/// Top-level JSON export payload returned by `diagnostics` (`docs/03` §6.2).
public struct DiagnosticExport: Codable, Equatable, Sendable {
    public let appVersion: String
    public let events: [DiagnosticEvent]

    public enum CodingKeys: String, CodingKey {
        case appVersion = "app_version"
        case events
    }

    public init(appVersion: String, events: [DiagnosticEvent]) {
        self.appVersion = appVersion
        self.events = events
    }
}

/// Thread-safe fixed-capacity ring buffer of anonymized diagnostic events (default capacity: 256).
public final class DiagnosticBuffer: @unchecked Sendable {
    private struct RingState {
        let capacity: Int
        var storage: [DiagnosticEvent] = []
        var head: Int = 0

        init(capacity: Int) {
            self.capacity = max(1, capacity)
            self.storage.reserveCapacity(self.capacity)
        }

        mutating func append(_ event: DiagnosticEvent) {
            if storage.count < capacity {
                storage.append(event)
            } else {
                storage[head] = event
                head = (head + 1) % capacity
            }
        }

        func orderedEvents() -> [DiagnosticEvent] {
            guard !storage.isEmpty else { return [] }
            if storage.count < capacity || head == 0 {
                return storage
            }
            return Array(storage[head...] + storage[..<head])
        }

        mutating func clear() {
            storage.removeAll(keepingCapacity: true)
            head = 0
        }
    }

    private let lock: OSAllocatedUnfairLock<RingState>

    public init(capacity: Int = 256) {
        self.lock = OSAllocatedUnfairLock(initialState: RingState(capacity: capacity))
    }

    public var count: Int {
        lock.withLock { $0.storage.count }
    }

    public func append(_ event: DiagnosticEvent) {
        lock.withLock { $0.append(event) }
    }

    public func record(
        sessionID: UInt64,
        kind: String,
        dnsID: UInt16? = nil,
        outbound: String? = nil,
        mode: RoutingMode? = nil,
        at date: Date = Date()
    ) {
        let event = DiagnosticEvent(
            date: date,
            sessionID: sessionID,
            kind: kind,
            dnsID: dnsID,
            outbound: outbound,
            mode: mode
        )
        append(event)
    }

    public func allEvents() -> [DiagnosticEvent] {
        lock.withLock { $0.orderedEvents() }
    }

    public func clear() {
        lock.withLock { $0.clear() }
    }

    public func exportJSON(appVersion: String) -> DiagnosticExport {
        let snapshot = lock.withLock { $0.orderedEvents() }
        return DiagnosticExport(appVersion: appVersion, events: snapshot)
    }

    public func exportEncodedJSON(appVersion: String, prettyPrinted: Bool = true) throws -> Data {
        let export = exportJSON(appVersion: appVersion)
        let encoder = JSONEncoder()
        encoder.outputFormatting = prettyPrinted
            ? [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
            : [.sortedKeys, .withoutEscapingSlashes]
        encoder.dateEncodingStrategy = .iso8601
        return try encoder.encode(export)
    }
}
