import Darwin
import Foundation

/// Pure parsers for macOS networking utilities, TUN MTU calculation, BSD ping output, and external IP responses.
public enum SystemNetworkParsers: Sendable {
    public static let defaultTunMTU = 1400
    public static let minPhysicalMTU = 1280
    public static let minTunMTU = 1280
    public static let maxTunMTU = 1420
    public static let tunOverheadBytes = 100

    /// Computes TUN MTU from physical interface MTU (`docs/03` §3.1 #8).
    /// Returns `clamp(physicalMTU - 100, 1280, 1420)` when `physicalMTU >= 1280`, otherwise `1400`.
    public static func computeTunMTU(physicalMTU: Int?) -> Int {
        guard let physicalMTU, physicalMTU >= minPhysicalMTU else {
            return defaultTunMTU
        }
        return min(maxTunMTU, max(minTunMTU, physicalMTU - tunOverheadBytes))
    }

    /// Extracts the interface name from `route -n get default` output (`interface: <iface>`).
    /// By default (`ignoreUtun: true`), returns `nil` when the default route points to a `utun*` tunnel interface.
    public static func parseRouteGetDefault(_ output: String, ignoreUtun: Bool = true) -> String? {
        for rawLine in output.split(whereSeparator: \.isNewline) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            guard trimmed.hasPrefix("interface:") else { continue }
            let remainder = trimmed.dropFirst("interface:".count)
            if let iface = remainder.split(whereSeparator: \.isWhitespace).first {
                let name = String(iface)
                if ignoreUtun && isVirtualInterface(name) {
                    return nil
                }
                return name
            }
        }
        return nil
    }

    /// Parses macOS `netstat -rn -f inet` output to find the primary non-`utun` default-route interface.
    public static func parseNetstatPrimaryPhysicalInterface(
        _ output: String,
        excludingUtun: String? = nil
    ) -> String? {
        let excluded = excludingUtun?.trimmingCharacters(in: .whitespacesAndNewlines)
        var inIPv6Section = false
        var netifColumnIndex = 3

        for rawLine in output.split(whereSeparator: \.isNewline) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty else { continue }

            if trimmed == "Internet:" {
                inIPv6Section = false
                netifColumnIndex = 3
                continue
            }
            if trimmed == "Internet6:" {
                inIPv6Section = true
                continue
            }
            if inIPv6Section {
                continue
            }

            let tokens = trimmed.split(whereSeparator: \.isWhitespace).map(String.init)
            if tokens.first == "Destination" {
                if let idx = tokens.firstIndex(of: "Netif") {
                    netifColumnIndex = idx
                }
                continue
            }

            guard tokens.first == "default", tokens.count > netifColumnIndex else {
                continue
            }

            let iface = tokens[netifColumnIndex]
            guard !iface.isEmpty, !isVirtualInterface(iface) else {
                continue
            }
            if let excluded, !excluded.isEmpty, iface == excluded {
                continue
            }
            return iface
        }
        return nil
    }

    /// Parses `ifconfig <iface>` output to extract interface `mtu` and the first valid `inet` IPv4 address.
    public static func parseIfconfigInterface(_ output: String) -> (mtu: Int?, ipv4: String?) {
        var mtu: Int?
        var ipv4: String?

        for rawLine in output.split(whereSeparator: \.isNewline) {
            let tokens = rawLine.split(whereSeparator: \.isWhitespace).map(String.init)
            guard !tokens.isEmpty else { continue }

            if mtu == nil,
               let mtuIndex = tokens.firstIndex(of: "mtu"),
               mtuIndex + 1 < tokens.count,
               let parsedMTU = Int(tokens[mtuIndex + 1]),
               parsedMTU >= 0
            {
                mtu = parsedMTU
            }

            if ipv4 == nil,
               tokens.count >= 2,
               tokens[0] == "inet",
               isValidIPv4(tokens[1])
            {
                ipv4 = tokens[1]
            }

            if mtu != nil && ipv4 != nil {
                break
            }
        }

        return (mtu, ipv4)
    }

    /// Returns the lowest unused `utun<N>` name in `range` given active interface names.
    public static func pickFreeUtunName(
        existingInterfaces: [String],
        range: ClosedRange<Int> = 99...199
    ) -> String? {
        let existing = Set(
            existingInterfaces.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        )
        for index in range where index >= 0 {
            let candidate = "utun\(index)"
            if !existing.contains(candidate) {
                return candidate
            }
        }
        return nil
    }

    /// Convenience overload splitting whitespace-delimited `ifconfig -l` output.
    public static func pickFreeUtunName(
        ifconfigListOutput: String,
        range: ClosedRange<Int> = 99...199
    ) -> String? {
        let interfaces = ifconfigListOutput
            .split(whereSeparator: \.isWhitespace)
            .map(String.init)
        return pickFreeUtunName(existingInterfaces: interfaces, range: range)
    }

    /// Parses `networksetup -listnetworkserviceorder` into `[bsdDevice: serviceName]`,
    /// skipping disabled `(*)` services and entries without a BSD device.
    public static func parseNetworkServiceOrder(_ output: String) -> [String: String] {
        var mapping: [String: String] = [:]
        var pendingServiceName: String?

        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty else { continue }

            switch classifyServiceOrderLine(line) {
            case .enabled(let name):
                pendingServiceName = name
            case .disabled:
                pendingServiceName = nil
            case .hardwareDevice(let device):
                if let serviceName = pendingServiceName,
                   let device,
                   mapping[device] == nil
                {
                    mapping[device] = serviceName
                }
                pendingServiceName = nil
            case .other:
                break
            }
        }

        return mapping
    }

    /// Parses `networksetup -getdnsservers <service>` output, returning `[]` when DHCP/empty or invalid.
    public static func parseNetworksetupDNSServers(_ output: String) -> [String] {
        if output.lowercased().contains("there aren't any dns servers set") {
            return []
        }

        return output
            .split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && isValidIPAddress($0) }
    }

    /// Parses macOS BSD `ping` output (`time=<ms> ms`), rounding up with a minimum of `1` ms (`docs/05` §3).
    public static func parseBSDPingMillis(_ output: String) -> Int? {
        guard let match = output.firstMatch(of: #/time=([0-9]+(?:\.[0-9]+)?)\s*ms/#),
              let value = Double(match.1),
              value.isFinite,
              value >= 0
        else {
            return nil
        }

        let rounded = ceil(value)
        guard rounded < Double(Int.max) else {
            return nil
        }
        return max(1, Int(rounded))
    }

    /// Validates an HTTP external-IP response body: trims whitespace, checks `1...64` chars, and verifies IPv4/IPv6 via `inet_pton`.
    public static func parseExternalIP(_ body: String) -> String? {
        let trimmed = body.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (1...64).contains(trimmed.count), isValidIPAddress(trimmed) else {
            return nil
        }
        return trimmed
    }

    private enum ServiceOrderLine {
        case enabled(String)
        case disabled
        case hardwareDevice(String?)
        case other
    }

    private static func classifyServiceOrderLine(_ line: String) -> ServiceOrderLine {
        guard line.hasPrefix("(") else {
            return .other
        }

        if line.hasPrefix("(Hardware Port:"), line.hasSuffix(")") {
            guard let deviceRange = line.range(of: ", Device:", options: .backwards) else {
                return .hardwareDevice(nil)
            }
            let deviceSlice = line[deviceRange.upperBound..<line.index(before: line.endIndex)]
            let device = deviceSlice.trimmingCharacters(in: .whitespaces)
            return .hardwareDevice(device.isEmpty ? nil : device)
        }

        guard let closeParen = line.firstIndex(of: ")") else {
            return .other
        }
        let marker = line[line.index(after: line.startIndex)..<closeParen]
            .trimmingCharacters(in: .whitespaces)

        if marker == "*" {
            return .disabled
        }

        guard !marker.isEmpty,
              marker.unicodeScalars.allSatisfy({ $0.isASCII && CharacterSet.decimalDigits.contains($0) }),
              Int(marker) != nil
        else {
            return .other
        }

        let name = line[line.index(after: closeParen)...]
            .trimmingCharacters(in: .whitespaces)
        return name.isEmpty ? .other : .enabled(name)
    }

    private static func isVirtualInterface(_ iface: String) -> Bool {
        iface.hasPrefix("utun")
            || iface.hasPrefix("ppp")
            || iface.hasPrefix("ipsec")
            || iface.hasPrefix("gpd")
    }

    private static func isValidIPAddress(_ candidate: String) -> Bool {
        isValidIPv4(candidate) || isValidIPv6(candidate)
    }

    private static func isValidIPv4(_ candidate: String) -> Bool {
        guard !candidate.isEmpty, !candidate.utf8.contains(0) else {
            return false
        }
        var addr4 = in_addr()
        return candidate.withCString { inet_pton(AF_INET, $0, &addr4) } == 1
    }

    private static func isValidIPv6(_ candidate: String) -> Bool {
        guard !candidate.isEmpty, !candidate.utf8.contains(0) else {
            return false
        }
        let baseAddress: String
        if let zoneIndex = candidate.firstIndex(of: "%") {
            let zone = candidate[candidate.index(after: zoneIndex)...]
            guard !zone.isEmpty else {
                return false
            }
            baseAddress = String(candidate[..<zoneIndex])
        } else {
            baseAddress = candidate
        }
        guard !baseAddress.isEmpty else {
            return false
        }
        var addr6 = in6_addr()
        return baseAddress.withCString { inet_pton(AF_INET6, $0, &addr6) } == 1
    }
}
