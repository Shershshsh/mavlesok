import Foundation

/// Aggregated readiness, interface-route, and fatal error signals parsed from core logs (`docs/01` §6.1–6.2).
public struct CoreSignalState: Equatable, Hashable, Sendable {
    public var ready: Bool
    public var route: Bool?
    public var routeGeneration: UInt64
    public var fatal: String?

    public init(
        ready: Bool = false,
        route: Bool? = nil,
        routeGeneration: UInt64 = 0,
        fatal: String? = nil
    ) {
        self.ready = ready
        self.route = route
        self.routeGeneration = routeGeneration
        self.fatal = fatal
    }
}

/// Stateful line-by-line observer for `sing-box` and `xray` stdout/stderr log output (`docs/01` §6.1–6.2).
public struct CoreLogObserver: Equatable, Sendable {
    public private(set) var state: CoreSignalState

    public init(state: CoreSignalState = CoreSignalState()) {
        self.state = state
    }

    public mutating func observeLine(_ line: String, core: CoreKind) {
        let trimmedLine = trimTrailingNewlines(line)
        switch core {
        case .singBox:
            observeSingBoxLine(stripANSICSISequences(trimmedLine))
        case .xray:
            observeXrayLine(trimmedLine)
        }
    }

    private mutating func observeSingBoxLine(_ line: String) {
        if line.contains("FATAL") {
            state.fatal = String(line.prefix(500))
        }

        if let startedRange = line.range(of: " sing-box started (") {
            let prefix = line[..<startedRange.lowerBound].trimmingCharacters(in: .whitespacesAndNewlines)
            if isSingBoxInfoPrefix(prefix) {
                state.ready = true
            }
        }

        if line.contains("missing default interface") {
            if state.route != false {
                state.route = false
                state.routeGeneration += 1
            }
        }

        if line.contains("updated default interface") {
            state.route = true
            state.routeGeneration += 1
        }
    }

    private mutating func observeXrayLine(_ line: String) {
        if line.contains("Failed to start") || line.contains("FATAL") {
            state.fatal = String(line.prefix(500))
        }

        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.contains("[Warning] core: Xray") && trimmed.hasSuffix(" started") {
            state.ready = true
        }

        if line.contains("[tun] failed to update interface") {
            if state.route != false {
                state.route = false
                state.routeGeneration += 1
            }
        }

        if line.contains("[tun] update interface ") {
            state.route = true
            state.routeGeneration += 1
        }
    }

    private func isSingBoxInfoPrefix(_ prefix: String) -> Bool {
        var normalized = prefix
        // Support both timestamped (`... INFO`) and elapsed-time (`INFO[0001]`) log formats.
        if normalized.hasSuffix("]"),
           let openBracket = normalized.lastIndex(of: "["),
           openBracket < normalized.index(before: normalized.endIndex)
        {
            let inner = normalized[normalized.index(after: openBracket)..<normalized.index(before: normalized.endIndex)]
            if inner.unicodeScalars.allSatisfy({ $0.isASCII && CharacterSet.decimalDigits.contains($0) }) {
                normalized = String(normalized[..<openBracket]).trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }

        return normalized == "INFO" || normalized.hasSuffix(" INFO") || normalized.hasSuffix("\tINFO")
    }

    private func trimTrailingNewlines(_ line: String) -> String {
        var result = line
        while result.last == "\n" || result.last == "\r" {
            result.removeLast()
        }
        return result
    }

    private func stripANSICSISequences(_ text: String) -> String {
        let scalars = Array(text.unicodeScalars)
        var output = String.UnicodeScalarView()
        output.reserveCapacity(scalars.count)

        var index = 0
        while index < scalars.count {
            if scalars[index].value == 0x1B, index + 1 < scalars.count, scalars[index + 1].value == 0x5B {
                // Skip CSI sequence: ESC '[' <param/intermediate 0x20..0x3F>* <final 0x40..0x7E>
                var cursor = index + 2
                while cursor < scalars.count, (0x20...0x3F).contains(scalars[cursor].value) {
                    cursor += 1
                }
                if cursor < scalars.count, (0x40...0x7E).contains(scalars[cursor].value) {
                    index = cursor + 1
                } else {
                    index = cursor
                }
                continue
            }

            output.append(scalars[index])
            index += 1
        }

        return String(output)
    }
}
