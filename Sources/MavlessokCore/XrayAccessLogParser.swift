import Darwin
import Foundation

/// Parses Xray `tun-in` access-log lines into Clash-compatible `ConnectionSnapshot` items stored in a 250-entry ring buffer (`docs/01` §6.3).
public struct XrayAccessLogParser: Sendable {
    public static let defaultCapacity = 250

    private struct PendingSniffedDetour {
        let network: String
        let port: UInt16
        let outbound: String
        let host: String
        let timestamp: Date
    }

    private let capacity: Int
    private var entries: [ConnectionSnapshot] = []
    private var head: Int = 0
    private var nextCounter: UInt64 = 0
    private var pendingDetours: [PendingSniffedDetour] = []
    private static let detourMatchTTL: TimeInterval = 5.0
    private static let maxPendingDetours = 64

    public init(capacity: Int = defaultCapacity) {
        self.capacity = max(1, capacity)
        self.entries.reserveCapacity(self.capacity)
    }

    /// Parses a single access-log line; returns the created `ConnectionSnapshot` and appends it to the ring buffer if accepted.
    public mutating func observeLine(_ line: String, now: Date = Date()) -> ConnectionSnapshot? {
        pruneExpiredDetours(now: now)

        if let detourEvent = parseDetourLine(line) {
            recordPendingDetour(detourEvent, now: now)
            return nil
        }

        guard let parsed = parseLine(line, now: now) else {
            return nil
        }

        nextCounter += 1
        let snapshot = ConnectionSnapshot(
            id: "xray-\(nextCounter)",
            startDate: now,
            upload: 0,
            download: 0,
            chains: [parsed.outbound],
            rule: parsed.rule,
            metadata: parsed.metadata
        )
        append(snapshot)
        return snapshot
    }

    /// Returns retained connection snapshots in chronological order (up to `capacity`, default 250).
    public func snapshot() -> [ConnectionSnapshot] {
        guard !entries.isEmpty else { return [] }
        if entries.count < capacity || head == 0 {
            return entries
        }
        return Array(entries[head...] + entries[..<head])
    }

    private mutating func append(_ item: ConnectionSnapshot) {
        if entries.count < capacity {
            entries.append(item)
        } else {
            entries[head] = item
            head = (head + 1) % capacity
        }
    }

    private struct ParsedAccessEvent {
        let outbound: String
        let rule: String
        let metadata: ConnectionMetadata
    }

    private mutating func parseLine(_ rawLine: String, now: Date) -> ParsedAccessEvent? {
        var line = rawLine
        while line.last == "\n" || line.last == "\r" {
            line.removeLast()
        }

        guard let acceptedRange = line.range(of: " accepted ") else {
            return nil
        }
        let afterAccepted = line[acceptedRange.upperBound...]

        guard let bracketOpenRange = afterAccepted.range(of: " [") else {
            return nil
        }
        let dest = String(afterAccepted[..<bracketOpenRange.lowerBound])
            .trimmingCharacters(in: .whitespacesAndNewlines)

        let afterBracketOpen = afterAccepted[bracketOpenRange.upperBound...]
        guard let bracketClose = afterBracketOpen.firstIndex(of: "]") else {
            return nil
        }
        let detour = String(afterBracketOpen[..<bracketClose])

        guard detour.hasPrefix("tun-in") else {
            return nil
        }

        let routeResult: (rule: String, outbound: String)?
        if let range = detour.range(of: " ==> ") {
            routeResult = ("rule", String(detour[range.upperBound...]))
        } else if let range = detour.range(of: " -> ") {
            routeResult = ("rule", String(detour[range.upperBound...]))
        } else if let range = detour.range(of: " >> ") {
            routeResult = ("default", String(detour[range.upperBound...]))
        } else {
            routeResult = nil
        }

        guard let (rule, rawOutbound) = routeResult else {
            return nil
        }
        let outbound = rawOutbound.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !outbound.isEmpty, outbound != "dns-out", outbound != "block" else {
            return nil
        }

        guard var metadata = parseDestination(dest) else {
            return nil
        }
        if metadata.host.isEmpty, !metadata.destinationIP.isEmpty,
           let sniffedHost = consumeMatchingDetourHost(
               network: metadata.network,
               port: metadata.destinationPort,
               outbound: outbound,
               now: now
           )
        {
            metadata.host = sniffedHost
        }
        return ParsedAccessEvent(outbound: outbound, rule: rule, metadata: metadata)
    }

    private func parseDetourLine(_ rawLine: String) -> (network: String, port: UInt16, outbound: String, host: String)? {
        var line = rawLine
        while line.last == "\n" || line.last == "\r" {
            line.removeLast()
        }

        // Matches: [Info] [<sid>] app/dispatcher: taking detour [<outbound>] for [<net>:<host>:<port>]
        guard let detourMarker = line.range(of: "app/dispatcher: taking detour [") else {
            return nil
        }
        let afterMarker = line[detourMarker.upperBound...]
        guard let outboundEnd = afterMarker.firstIndex(of: "]") else {
            return nil
        }
        let outbound = String(afterMarker[..<outboundEnd]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !outbound.isEmpty, outbound != "dns-out", outbound != "block" else {
            return nil
        }

        let afterOutbound = afterMarker[afterMarker.index(after: outboundEnd)...]
        guard let forMarker = afterOutbound.range(of: " for [") else {
            return nil
        }
        let targetPart = afterOutbound[forMarker.upperBound...]
        guard let targetEnd = targetPart.firstIndex(of: "]") else {
            return nil
        }
        let target = String(targetPart[..<targetEnd]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard let metadata = parseDestination(target), !metadata.host.isEmpty else {
            return nil
        }
        return (metadata.network, metadata.destinationPort, outbound, metadata.host)
    }

    private mutating func recordPendingDetour(
        _ event: (network: String, port: UInt16, outbound: String, host: String),
        now: Date
    ) {
        if pendingDetours.count >= Self.maxPendingDetours {
            pendingDetours.removeFirst()
        }
        pendingDetours.append(
            PendingSniffedDetour(
                network: event.network,
                port: event.port,
                outbound: event.outbound,
                host: event.host,
                timestamp: now
            )
        )
    }

    private mutating func consumeMatchingDetourHost(
        network: String,
        port: UInt16,
        outbound: String,
        now: Date
    ) -> String? {
        guard let index = pendingDetours.firstIndex(where: { entry in
            entry.network == network
                && entry.port == port
                && entry.outbound == outbound
                && abs(now.timeIntervalSince(entry.timestamp)) <= Self.detourMatchTTL
        }) else {
            return nil
        }
        let host = pendingDetours[index].host
        pendingDetours.remove(at: index)
        return host
    }

    private mutating func pruneExpiredDetours(now: Date) {
        pendingDetours.removeAll { entry in
            abs(now.timeIntervalSince(entry.timestamp)) > Self.detourMatchTTL
        }
    }

    private func parseDestination(_ dest: String) -> ConnectionMetadata? {
        guard let firstColon = dest.firstIndex(of: ":") else {
            return nil
        }
        let network = String(dest[..<firstColon])
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        guard !network.isEmpty else {
            return nil
        }

        let hostAndPort = dest[dest.index(after: firstColon)...]
        guard let lastColon = hostAndPort.lastIndex(of: ":") else {
            return nil
        }

        let rawHost = String(hostAndPort[..<lastColon])
        let portString = String(hostAndPort[hostAndPort.index(after: lastColon)...])
        guard let port = UInt16(portString), port != 53 else {
            return nil
        }

        let cleanHost: String
        if rawHost.hasPrefix("[") || rawHost.hasSuffix("]") {
            guard rawHost.hasPrefix("["), rawHost.hasSuffix("]") else {
                return nil
            }
            cleanHost = String(rawHost.dropFirst().dropLast())
        } else {
            cleanHost = rawHost
        }

        guard !cleanHost.isEmpty else {
            return nil
        }

        let isIP = Self.isIPAddress(cleanHost)
        return ConnectionMetadata(
            network: network,
            host: isIP ? "" : cleanHost,
            destinationIP: isIP ? cleanHost : "",
            destinationPort: port,
            processPath: ""
        )
    }

    private static func isIPAddress(_ candidate: String) -> Bool {
        var addr4 = in_addr()
        if candidate.withCString({ inet_pton(AF_INET, $0, &addr4) }) == 1 {
            return true
        }
        var addr6 = in6_addr()
        if candidate.withCString({ inet_pton(AF_INET6, $0, &addr6) }) == 1 {
            return true
        }
        return false
    }
}
