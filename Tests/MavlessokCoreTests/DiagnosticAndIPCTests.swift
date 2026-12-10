import Foundation
import MavlessokCore
import Testing

@Suite("DiagnosticLog, Core Models, and IPCProtocol")
struct DiagnosticAndIPCTests {
    @Test("DiagnosticBuffer caps at 256 events, keeps newest 256, and omits sensitive fields")
    func diagnosticBufferCapsAt256AndOmitsSensitiveFields() throws {
        let buffer = DiagnosticBuffer()
        let baseDate = Date(timeIntervalSince1970: 1_796_929_200) // 2026-12-10T19:00:00Z

        for index in 0..<300 {
            buffer.record(
                sessionID: UInt64(index),
                kind: "event_\(index)",
                dnsID: UInt16(index),
                outbound: "remote-dns via proxy",
                mode: .rule,
                at: baseDate.addingTimeInterval(TimeInterval(index))
            )
        }

        let export = buffer.exportJSON(appVersion: "1.2.9")
        #expect(export.appVersion == "1.2.9")
        #expect(export.events.count == 256)
        #expect(export.events.first?.sessionID == 44)
        #expect(export.events.first?.kind == "event_44")
        #expect(export.events.first?.dnsID == 44)
        #expect(export.events.last?.sessionID == 299)
        #expect(export.events.last?.kind == "event_299")

        // Verify sensitive tokens injected into kind/outbound are sanitized and no prohibited keys exist.
        buffer.record(
            sessionID: 999,
            kind: "vless://secret-uuid@198.51.100.10:443#MyProfile",
            dnsID: 777,
            outbound: "/Users/alice/secret/config.json",
            mode: .global,
            at: baseDate
        )
        buffer.record(
            sessionID: 1000,
            kind: "connect [2606:4700:4700::1111]:443 failed",
            dnsID: nil,
            outbound: "proxy 198.51.100.10:443",
            mode: .rule,
            at: baseDate
        )

        let sanitizedExport = buffer.exportJSON(appVersion: "1.2.9")
        #expect(sanitizedExport.events.count == 256)
        #expect(sanitizedExport.events.first?.sessionID == 46)

        let data = try JSONEncoder().encode(sanitizedExport)
        let jsonString = try #require(String(data: data, encoding: .utf8))

        #expect(!jsonString.contains("vless://"))
        #expect(!jsonString.contains("secret-uuid"))
        #expect(!jsonString.contains("198.51.100.10"))
        #expect(!jsonString.contains("2606:4700"))
        #expect(!jsonString.contains("/Users/alice"))

        let topObject = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(Set(topObject.keys) == Set(["app_version", "events"]))

        let encodedEvents = try #require(topObject["events"] as? [[String: Any]])
        let allowedKeys: Set<String> = ["utc", "session_id", "kind", "dns_id", "outbound", "mode"]
        for eventObj in encodedEvents {
            #expect(Set(eventObj.keys).isSubset(of: allowedKeys))
            let utc = try #require(eventObj["utc"] as? String)
            #expect(utc.hasSuffix("Z"))
        }
    }

    @Test("RoutingRules defaults to rule+russia_pack and decodes legacy JSON without routing_mode as global")
    func routingRulesDefaultVsLegacyDecode() throws {
        let defaultRules = RoutingRules.default
        #expect(defaultRules.routingMode == .rule)
        #expect(defaultRules.domains == [])
        #expect(defaultRules.geoRules == ["russia_pack"])
        #expect(defaultRules.processes == [])

        let legacyJSON = #"""
        {
          "domains": ["youtube.com"],
          "geo_rules": [],
          "processes": ["Telegram"]
        }
        """#
        let legacyData = Data(legacyJSON.utf8)
        let decodedLegacy = try JSONDecoder().decode(RoutingRules.self, from: legacyData)
        #expect(decodedLegacy.routingMode == .global)
        #expect(decodedLegacy.domains == ["youtube.com"])
        #expect(decodedLegacy.geoRules == [])
        #expect(decodedLegacy.processes == ["Telegram"])

        let emptyLegacyData = Data(#"{ "domains": [], "geo_rules": [], "processes": [] }"#.utf8)
        let decodedEmptyLegacy = try JSONDecoder().decode(RoutingRules.self, from: emptyLegacyData)
        #expect(decodedEmptyLegacy.routingMode == .global)

        let roundTrippedData = try JSONEncoder().encode(defaultRules)
        let roundTripped = try JSONDecoder().decode(RoutingRules.self, from: roundTrippedData)
        #expect(roundTripped == defaultRules)

        let invalidModeData = Data(#"{ "routing_mode": "invalid", "domains": [], "geo_rules": [], "processes": [] }"#.utf8)
        #expect(throws: (any Error).self) {
            _ = try JSONDecoder().decode(RoutingRules.self, from: invalidModeData)
        }
    }

    @Test("ConnectionSnapshot decodes both Xray integer ports and Clash API string ports + fractional RFC3339 timestamps")
    func connectionSnapshotJSONCompatibility() throws {
        let xrayJSON = #"""
        {
          "id": "xray-1",
          "start": "2026-12-10T19:00:00Z",
          "upload": 120,
          "download": 4096,
          "chains": ["proxy"],
          "rule": "rule",
          "metadata": {
            "network": "tcp",
            "host": "example.com",
            "destinationIP": "93.184.216.34",
            "destinationPort": 443,
            "processPath": ""
          }
        }
        """#
        let xraySnap = try JSONDecoder().decode(ConnectionSnapshot.self, from: Data(xrayJSON.utf8))
        #expect(xraySnap.id == "xray-1")
        #expect(xraySnap.metadata.destinationPort == 443)
        #expect(xraySnap.startDate != nil)

        let clashJSON = #"""
        {
          "id": "clash-abc",
          "start": "2026-12-11T00:33:24.123456789+04:00",
          "upload": 512,
          "download": 2048,
          "chains": ["direct"],
          "rule": "default",
          "metadata": {
            "network": "udp",
            "destinationIP": "1.1.1.1",
            "destinationPort": "53",
            "processPath": "/usr/bin/curl"
          }
        }
        """#
        let clashSnap = try JSONDecoder().decode(ConnectionSnapshot.self, from: Data(clashJSON.utf8))
        #expect(clashSnap.id == "clash-abc")
        #expect(clashSnap.metadata.destinationPort == 53)
        #expect(clashSnap.metadata.host == "")
        #expect(clashSnap.metadata.processPath == "/usr/bin/curl")
        let clashStartDate = try #require(clashSnap.startDate)
        // 2026-12-11T00:33:24+04:00 == 2026-12-10T20:33:24Z
        #expect(abs(clashStartDate.timeIntervalSince1970 - 1_796_934_804.123) < 0.01)
    }

    @Test("IPCEnvelope NDJSON round-trip for all commands, replies, push events, and malformed frame rejection")
    func ipcEnvelopeRoundTripAndMalformedRejection() throws {
        let status = SessionStatus(
            sessionID: 7,
            revision: 12,
            phase: .ready,
            stage: .verifiedDNS,
            detail: ""
        )
        let connection = ConnectionSnapshot(
            id: "xray-42",
            start: "2026-12-10T19:00:00Z",
            upload: 100,
            download: 2048,
            chains: ["proxy"],
            rule: "rule",
            metadata: ConnectionMetadata(
                network: "tcp",
                host: "youtube.com",
                destinationIP: "",
                destinationPort: 443,
                processPath: "/Applications/Safari.app/Contents/MacOS/Safari"
            )
        )
        let diagnosticExport = DiagnosticExport(
            appVersion: "1.0.0",
            events: [
                DiagnosticEvent(
                    utc: "2026-12-10T19:00:00Z",
                    sessionID: 7,
                    kind: "verified_dns",
                    dnsID: 412,
                    outbound: "remote-dns via proxy",
                    mode: .rule
                )
            ]
        )

        let envelopes: [IPCEnvelope] = [
            IPCEnvelope(id: 1, message: .hello(HelperHelloPayload(appVersion: "1.0.0", protocolVersion: 1))),
            IPCEnvelope(id: 2, message: .status),
            IPCEnvelope(
                id: 3,
                message: .connect(
                    ConnectPayload(
                        url: "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=reality&pbk=abc",
                        rules: .default,
                        dataDir: "/Users/test/Library/Application Support/mavlessok",
                        replace: true
                    )
                )
            ),
            IPCEnvelope(
                id: 4,
                message: .refresh(
                    RefreshPayload(
                        rules: RoutingRules(routingMode: .global, domains: [], geoRules: [], processes: []),
                        dataDir: "/Users/test/Library/Application Support/mavlessok"
                    )
                )
            ),
            IPCEnvelope(id: 5, message: .disconnect),
            IPCEnvelope(id: 6, message: .resetNetwork),
            IPCEnvelope(id: 7, message: .connections),
            IPCEnvelope(id: 8, message: .diagnostics(nil)),
            IPCEnvelope(id: 9, message: .diagnostics(DiagnosticsPayload(appVersion: "1.0.0"))),
            IPCEnvelope(id: 10, message: .notifyNetworkChange(NotifyNetworkChangePayload(reason: .wake))),
            IPCEnvelope(id: 11, message: .notifyNetworkChange(NotifyNetworkChangePayload(reason: .pathChanged))),
            IPCEnvelope(id: 12, message: .setDebugLogging(SetDebugLoggingPayload(enabled: true))),
            // Replies
            IPCEnvelope(
                id: 1,
                message: .helloReply(
                    HelloReply(
                        helperVersion: "1.0.0",
                        protocolVersion: 1,
                        coreVersions: CoreVersions(singBox: "1.13.21", xray: "26.11.9"),
                        status: status
                    )
                )
            ),
            IPCEnvelope(id: 2, message: .statusReply(status)),
            IPCEnvelope(id: 3, message: .commandResult(IPCCommandResult(ok: true, status: status, message: "started"))),
            IPCEnvelope(id: 7, message: .connectionsReply([connection])),
            IPCEnvelope(id: 8, message: .diagnosticsReply(diagnosticExport)),
            IPCEnvelope(id: 12, message: .error(IPCErrorPayload(code: "unauthorized", message: "UID mismatch"))),
            // Push events
            IPCEnvelope(id: 0, message: .sessionStatus(status)),
            IPCEnvelope(id: 0, message: .sessionMessage("Line 1\nLine 2")),
        ]

        for envelope in envelopes {
            let lineData = try envelope.encodeNDJSONLine()
            let lineString = try #require(String(data: lineData, encoding: .utf8))
            #expect(lineString.hasSuffix("\n"))
            let body = lineString.dropLast()
            #expect(!body.contains("\n"))
            #expect(!body.contains("\r"))

            let decodedFromData = try IPCEnvelope.decodeNDJSONLine(lineData)
            #expect(decodedFromData == envelope)

            let decodedFromBody = try IPCEnvelope.decodeNDJSONLine(String(body))
            #expect(decodedFromBody == envelope)
        }

        // Verify exact wire command names
        let connectString = try String(
            decoding: IPCEnvelope(id: 99, message: .notifyNetworkChange(.init(reason: .pathChanged))).encodeNDJSONLine(),
            as: UTF8.self
        )
        #expect(connectString.contains(#""type":"notify_network_change""#))
        #expect(connectString.contains(#""reason":"path_changed""#))

        // Malformed frames must throw IPCProtocolError.invalidFrame
        let malformedStrings = [
            "",
            "   \n",
            "{not valid json",
            #"{"id":1}"#,
            #"{"id":1,"type":"unknown_command"}"#,
            #"{"id":1,"type":"connect"}"#,
            #"{"id":1,"type":"hello","payload":{"app_version":123}}"#,
            "{\"id\":1,\"type\":\"status\"}\n{\"id\":2,\"type\":\"status\"}",
            "{\"id\":1,\n\"type\":\"status\"}",
            #"{"id":1,"type":"session_status","payload":{"session_id":1,"revision":1,"phase":"bogus","stage":"idle","detail":""}}"#,
        ]

        for bad in malformedStrings {
            #expect(throws: IPCProtocolError.invalidFrame) {
                _ = try IPCEnvelope.decodeNDJSONLine(bad)
            }
        }

        let invalidUTF8 = Data([0xFF, 0xFE, 0x0A])
        #expect(throws: IPCProtocolError.invalidFrame) {
            _ = try IPCEnvelope.decodeNDJSONLine(invalidUTF8)
        }
    }

    @Test("CRLF framing decodes valid CRLF lines and rejects empty or embedded CRLF without crashing")
    func crlfFramingAndEmbeddedRejection() throws {
        let statusEnvelope = IPCEnvelope(id: 2, message: .status)
        let crlfString = #"{"id":2,"type":"status"}"# + "\r\n"
        #expect(try IPCEnvelope.decodeNDJSONLine(crlfString) == statusEnvelope)
        #expect(try IPCEnvelope.decodeNDJSONLine(Data(crlfString.utf8)) == statusEnvelope)

        let crString = #"{"id":2,"type":"status"}"# + "\r"
        #expect(try IPCEnvelope.decodeNDJSONLine(crString) == statusEnvelope)
        #expect(try IPCEnvelope.decodeNDJSONLine(Data(crString.utf8)) == statusEnvelope)

        let escapedCRLFEnvelope = IPCEnvelope(id: 3, message: .sessionMessage("Line 1\r\nLine 2"))
        let escapedCRLFLine = try escapedCRLFEnvelope.encodeJSONString() + "\r\n"
        #expect(try IPCEnvelope.decodeNDJSONLine(escapedCRLFLine) == escapedCRLFEnvelope)
        #expect(try IPCEnvelope.decodeNDJSONLine(Data(escapedCRLFLine.utf8)) == escapedCRLFEnvelope)

        let rejectedCRLFInputs = [
            "\r\n",
            "\r",
            "\n",
            "   \r\n",
            "{\"id\":1,\r\n\"type\":\"status\"}",
            "{\"id\":1,\r\n\"type\":\"status\"}\r\n",
            "{\"id\":1,\"type\":\"status\"}\r\n{\"id\":2,\"type\":\"status\"}",
            "{\"id\":1,\"type\":\"status\"}\r\n\r\n",
        ]

        for bad in rejectedCRLFInputs {
            #expect(throws: IPCProtocolError.invalidFrame) {
                _ = try IPCEnvelope.decodeNDJSONLine(bad)
            }
            #expect(throws: IPCProtocolError.invalidFrame) {
                _ = try IPCEnvelope.decodeNDJSONLine(Data(bad.utf8))
            }
        }
    }

    @Test("Enum raw values match specification")
    func enumRawValuesMatchSpecification() {
        #expect(CoreKind.singBox.rawValue == "sing-box")
        #expect(CoreKind.xray.rawValue == "xray")

        let expectedStages: [String] = [
            "idle", "configuration", "optional_rule_sets", "singbox_tun", "xray_tun",
            "dns_apply", "verified_dns", "route_lost", "dns_probe", "core_exit",
            "cleanup", "cancelled", "dns_restore",
        ]
        #expect(SessionStage.allCases.map(\.rawValue) == expectedStages)

        let expectedPhases: [String] = [
            "disconnected", "starting", "ready", "degraded", "stopping", "failed",
        ]
        #expect(SessionPhase.allCases.map(\.rawValue) == expectedPhases)
    }
}
