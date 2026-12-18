import Foundation
import MavlessokCore
import Testing

@Suite("ProfileParser")
struct ProfileParserTests {
    private let validUUID = "11111111-2222-3333-4444-555555555555"

    // MARK: - 1-15: VLESS

    @Test("1. Valid VLESS Reality TCP + flow=xtls-rprx-vision parses to Xray")
    func test_valid_vless_url_parses_ok() throws {
        let url = "vless://\(validUUID)@198.51.100.10:443?type=tcp&security=reality&flow=xtls-rprx-vision&sni=www.microsoft.com&fp=firefox&pbk=publicKey123&sid=a1b2&spx=%2Fsearch&pqv=pqvKey123#My%20VLESS"
        let profile = try ProfileParser.parse(url)

        #expect(profile.core == .xray)
        #expect(profile.scheme == "vless")
        #expect(profile.server == "198.51.100.10")
        #expect(profile.port == 443)
        #expect(profile.serverPorts == [])
        #expect(profile.isIP == true)
        #expect(profile.serverCIDR == "198.51.100.10/32")
        #expect(profile.remark == "My VLESS")
        #expect(ProfileParser.extractDisplayHost(url) == "198.51.100.10")
        #expect(ProfileParser.extractRemark(url) == "My VLESS")

        guard case .vless(let vless) = profile.protocolSpec else {
            Issue.record("Expected .vless protocolSpec")
            return
        }
        #expect(vless.uuid == validUUID)
        #expect(vless.encryption == "none")
        #expect(vless.transportType == "tcp")
        #expect(vless.security == "reality")
        #expect(vless.sni == "www.microsoft.com")
        #expect(vless.fingerprint == "firefox")
        #expect(vless.publicKey == "publicKey123")
        #expect(vless.shortID == "a1b2")
        #expect(vless.spiderX == "/search")
        #expect(vless.mldsa65Verify == "pqvKey123")
        #expect(vless.flow == "xtls-rprx-vision")
        #expect(vless.allowsFlow == true)
        #expect(vless.effectiveXrayFlow == "xtls-rprx-vision")
    }

    @Test("2. VLESS XHTTP + Reality parses to Xray native")
    func test_vless_xhttp_parses_to_xray_native() throws {
        let url = "vless://\(validUUID)@vpn.example.com:443?type=xhttp&security=reality&sni=cdn.example.com&pbk=pubkey123&sid=01&path=%2Fxhttp#XHTTP"
        let profile = try ProfileParser.parse(url)

        #expect(profile.core == .xray)
        #expect(profile.isIP == false)
        #expect(profile.serverCIDR == "")

        guard case .vless(let vless) = profile.protocolSpec else {
            Issue.record("Expected .vless protocolSpec")
            return
        }
        #expect(vless.transportType == "xhttp")
        #expect(vless.security == "reality")
        #expect(vless.path == "/xhttp")
        #expect(vless.host == "cdn.example.com") // falls back to sni when host is absent
        #expect(vless.mode == "auto")
        #expect(vless.fingerprint == "chrome")
        #expect(vless.allowsFlow == false)
        #expect(vless.effectiveXrayFlow == nil)
    }

    @Test("3. VLESS XHTTP + TLS + mode=stream-up parses to Xray")
    func test_vless_xhttp_tls_mode() throws {
        let url = "vless://\(validUUID)@vpn.example.com:8443?type=xhttp&security=tls&mode=stream-up&sni=edge.example.com&host=app.example.com"
        let profile = try ProfileParser.parse(url)

        #expect(profile.core == .xray)
        #expect(profile.port == 8443)

        guard case .vless(let vless) = profile.protocolSpec else {
            Issue.record("Expected .vless protocolSpec")
            return
        }
        #expect(vless.transportType == "xhttp")
        #expect(vless.security == "tls")
        #expect(vless.mode == "stream-up")
        #expect(vless.path == "/")
        #expect(vless.host == "app.example.com")
        #expect(vless.sni == "edge.example.com")
        #expect(vless.insecure == false)
    }

    @Test("4. VLESS splithttp parses to Xray")
    func test_vless_splithttp() throws {
        let url = "vless://\(validUUID)@vpn.example.com:443?type=splithttp&security=tls&sni=vpn.example.com&flow=xtls-rprx-vision"
        let profile = try ProfileParser.parse(url)

        #expect(profile.core == .xray)
        guard case .vless(let vless) = profile.protocolSpec else {
            Issue.record("Expected .vless protocolSpec")
            return
        }
        #expect(vless.transportType == "splithttp")
        #expect(vless.mode == "auto")
        #expect(vless.path == "/")
        #expect(vless.allowsFlow == false)
        #expect(vless.effectiveXrayFlow == nil)
    }

    @Test("5. VLESS ws and grpc with TLS route to sing-box (and ws reality uses password fallback)")
    func test_vless_ws_and_grpc() throws {
        let wsURL = "vless://\(validUUID)@ws.example.com:443?type=ws&security=tls&sni=ws.example.com&host=cdn.ws.example.com&path=%2Fws&alpn=http%2F1.1"
        let wsProfile = try ProfileParser.parse(wsURL)
        #expect(wsProfile.core == .singBox)
        guard case .vless(let ws) = wsProfile.protocolSpec else {
            Issue.record("Expected .vless protocolSpec for ws")
            return
        }
        #expect(ws.transportType == "ws")
        #expect(ws.security == "tls")
        #expect(ws.path == "/ws")
        #expect(ws.host == "cdn.ws.example.com")
        #expect(ws.alpn == ["http/1.1"])

        let wsDefaultHostURL = "vless://\(validUUID)@ws.example.com:443?type=ws&security=tls&sni=ws.example.com"
        let wsDefaultProfile = try ProfileParser.parse(wsDefaultHostURL)
        guard case .vless(let wsDefault) = wsDefaultProfile.protocolSpec else {
            Issue.record("Expected .vless protocolSpec")
            return
        }
        #expect(wsDefault.path == "/")
        #expect(wsDefault.host == "")

        let wsRealityURL = "vless://\(validUUID)@ws.example.com:443?type=ws&security=reality&sni=ws.example.com&password=fallbackPubKey"
        let wsRealityProfile = try ProfileParser.parse(wsRealityURL)
        #expect(wsRealityProfile.core == .singBox)
        guard case .vless(let wsReality) = wsRealityProfile.protocolSpec else {
            Issue.record("Expected .vless protocolSpec for ws reality")
            return
        }
        #expect(wsReality.publicKey == "fallbackPubKey")

        let grpcURL = "vless://\(validUUID)@grpc.example.com:443?type=grpc&security=tls&sni=grpc.example.com&serviceName=myService"
        let grpcProfile = try ProfileParser.parse(grpcURL)
        #expect(grpcProfile.core == .singBox)
        guard case .vless(let grpc) = grpcProfile.protocolSpec else {
            Issue.record("Expected .vless protocolSpec for grpc")
            return
        }
        #expect(grpc.transportType == "grpc")
        #expect(grpc.serviceName == "myService")
    }

    @Test("6. IPv6 server parses brackets off into server and /128 CIDR, while display host retains brackets")
    func test_ipv6_server_parses() throws {
        let url = "vless://\(validUUID)@[2606:4700:4700::1111]:443?type=tcp&security=reality&pbk=pubkey123&sni=cloudflare.com"
        let profile = try ProfileParser.parse(url)

        #expect(profile.core == .xray)
        #expect(profile.server == "2606:4700:4700::1111")
        #expect(profile.port == 443)
        #expect(profile.isIP == true)
        #expect(profile.serverCIDR == "2606:4700:4700::1111/128")
        #expect(ProfileParser.extractDisplayHost(url) == "[2606:4700:4700::1111]")
    }

    @Test("7. VLESS Reality without type and without flow defaults transportType to empty string and flow to nil")
    func test_vless_reality_without_type_and_without_flow() throws {
        let url = "vless://\(validUUID)@198.51.100.20:443?security=reality&pbk=pubkey123&sni=example.com"
        let profile = try ProfileParser.parse(url)

        #expect(profile.core == .xray)
        guard case .vless(let vless) = profile.protocolSpec else {
            Issue.record("Expected .vless protocolSpec")
            return
        }
        #expect(vless.transportType == "")
        #expect(vless.flow == nil)
        #expect(vless.allowsFlow == true)
        #expect(vless.effectiveXrayFlow == nil)
        #expect(vless.shortID == "")
        #expect(vless.fingerprint == "chrome")
    }

    @Test("8. VLESS gRPC Reality uses Xray, preserves mode=multi and authority, and marks flow to be omitted")
    func test_vless_grpc_reality_uses_xray() throws {
        let url = "vless://\(validUUID)@grpc.example.com:443?type=grpc&security=reality&mode=multi&authority=grpc.auth.example.com&path=grpcPath&flow=xtls-rprx-vision&pbk=pubkey123&sni=grpc.example.com"
        let profile = try ProfileParser.parse(url)

        #expect(profile.core == .xray)
        guard case .vless(let vless) = profile.protocolSpec else {
            Issue.record("Expected .vless protocolSpec")
            return
        }
        #expect(vless.transportType == "grpc")
        #expect(vless.serviceName == "grpcPath")
        #expect(vless.grpcMultiMode == true)
        #expect(vless.authority == "grpc.auth.example.com")
        #expect(vless.flow == "xtls-rprx-vision")
        #expect(vless.allowsFlow == false)
        #expect(vless.effectiveXrayFlow == nil)

        // When neither serviceName nor path is given, serviceName must be "" (never "/").
        let emptyServiceURL = "vless://\(validUUID)@grpc.example.com:443?type=grpc&security=reality&pbk=pubkey123&sni=grpc.example.com"
        let emptyServiceProfile = try ProfileParser.parse(emptyServiceURL)
        guard case .vless(let emptyServiceVless) = emptyServiceProfile.protocolSpec else {
            Issue.record("Expected .vless protocolSpec")
            return
        }
        #expect(emptyServiceVless.serviceName == "")
    }

    @Test("9. VLESS Reality missing or whitespace-only pbk returns error")
    func test_vless_reality_missing_pbk_returns_error() {
        let missingPBK = "vless://\(validUUID)@198.51.100.10:443?type=tcp&security=reality&sni=example.com"
        #expect(throws: ProfileParseError.missingRealityPublicKey) {
            try ProfileParser.parse(missingPBK)
        }

        let emptyPBK = "vless://\(validUUID)@198.51.100.10:443?type=tcp&security=reality&pbk=&sni=example.com"
        #expect(throws: ProfileParseError.missingRealityPublicKey) {
            try ProfileParser.parse(emptyPBK)
        }

        let whitespacePBK = "vless://\(validUUID)@198.51.100.10:443?type=tcp&security=reality&pbk=%20%20&sni=example.com"
        #expect(throws: ProfileParseError.missingRealityPublicKey) {
            try ProfileParser.parse(whitespacePBK)
        }

        // Xray Reality must still reject when only password is present without pbk.
        let passwordOnlyXray = "vless://\(validUUID)@198.51.100.10:443?type=tcp&security=reality&password=fallbackOnly&sni=example.com"
        #expect(throws: ProfileParseError.missingRealityPublicKey) {
            try ProfileParser.parse(passwordOnlyXray)
        }
    }

    @Test("10. VLESS TCP/raw/none TLS stays sing-box only (and allows insecure=1 on sing-box)")
    func test_vless_tls_tcp_stays_singbox_only() throws {
        for transport in ["", "tcp", "raw"] {
            let typeParam = transport.isEmpty ? "" : "type=\(transport)&"
            let tlsURL = "vless://\(validUUID)@tls.example.com:443?\(typeParam)security=tls&sni=tls.example.com&insecure=1"
            let tlsProfile = try ProfileParser.parse(tlsURL)
            #expect(tlsProfile.core == .singBox)

            let noneURL = "vless://\(validUUID)@plain.example.com:80?\(typeParam)security=none"
            let noneProfile = try ProfileParser.parse(noneURL)
            #expect(noneProfile.core == .singBox)
        }
    }

    @Test("11. XHTTP/SplitHTTP TLS insecure=1 without pcs returns error, succeeds with pcs")
    func test_xhttp_insecure_without_pcs_returns_error() throws {
        let insecure1 = "vless://\(validUUID)@x.example.com:443?type=xhttp&security=tls&insecure=1&sni=x.example.com"
        #expect(throws: ProfileParseError.xrayTLSInsecureWithoutPin) {
            try ProfileParser.parse(insecure1)
        }

        let allowInsecureTrue = "vless://\(validUUID)@x.example.com:443?type=splithttp&security=tls&allowInsecure=TRUE&sni=x.example.com"
        #expect(throws: ProfileParseError.xrayTLSInsecureWithoutPin) {
            try ProfileParser.parse(allowInsecureTrue)
        }

        let whitespacePCS = "vless://\(validUUID)@x.example.com:443?type=xhttp&security=tls&insecure=1&pcs=%20%20&sni=x.example.com"
        #expect(throws: ProfileParseError.xrayTLSInsecureWithoutPin) {
            try ProfileParser.parse(whitespacePCS)
        }

        let withPCS = "vless://\(validUUID)@x.example.com:443?type=xhttp&security=tls&insecure=1&pcs=abcdef0123456789&sni=x.example.com"
        let profile = try ProfileParser.parse(withPCS)
        #expect(profile.core == .xray)
        guard case .vless(let vless) = profile.protocolSpec else {
            Issue.record("Expected .vless protocolSpec")
            return
        }
        #expect(vless.insecure == true)
        #expect(vless.pinnedPeerCertSha256 == "abcdef0123456789")
    }

    @Test("12. XHTTP security=none is rejected for public hosts/IPs and allowed for loopback/private")
    func test_xhttp_security_none_public_ip_returns_error() throws {
        for publicHost in ["1.2.3.4", "public.example.com", "[2606:4700:4700::1111]", "172.32.0.1", "11.0.0.1"] {
            let url = "vless://\(validUUID)@\(publicHost):8080?type=xhttp&security=none"
            #expect(throws: ProfileParseError.insecureXHTTPOnPublicHost) {
                try ProfileParser.parse(url)
            }
        }

        for localHost in [
            "127.0.0.1",
            "127.1.2.3",
            "localhost",
            "LOCALHOST",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.10",
            "169.254.1.1",
            "[::1]",
            "[fc00::1]",
            "[fd12:3456:789a::1]"
        ] {
            let url = "vless://\(validUUID)@\(localHost):8080?type=xhttp&security=none"
            let profile = try ProfileParser.parse(url)
            #expect(profile.core == .xray)
        }
    }

    @Test("13. XHTTP extra JSON object and alpn list parsing, rejecting non-object extra")
    func test_xhttp_extra_and_alpn() throws {
        let extraJSON = #"{"scMaxEachPostBytes":1000000,"noGRPCHeader":false,"xPaddingBytes":"100-1000","ratio":1.5,"nested":{"items":[1,"two",null]}}"#
        let encodedExtra = try #require(extraJSON.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed))
        let validURL = "vless://\(validUUID)@x.example.com:443?type=xhttp&security=tls&sni=x.example.com&alpn=h2,%20http/1.1,,&extra=\(encodedExtra)"
        let profile = try ProfileParser.parse(validURL)

        guard case .vless(let vless) = profile.protocolSpec else {
            Issue.record("Expected .vless protocolSpec")
            return
        }
        #expect(vless.alpn == ["h2", "http/1.1"])
        let expectedExtra: [String: JSONValue] = [
            "scMaxEachPostBytes": .int(1_000_000),
            "noGRPCHeader": .bool(false),
            "xPaddingBytes": .string("100-1000"),
            "ratio": .double(1.5),
            "nested": .object(["items": .array([.int(1), .string("two"), .null])])
        ]
        #expect(vless.extra == expectedExtra)

        for badExtra in ["%5B1%2C2%5D", "%22hello%22", "123", "true", "null", "%7Bbad"] {
            let badURL = "vless://\(validUUID)@x.example.com:443?type=xhttp&security=tls&sni=x.example.com&extra=\(badExtra)"
            #expect(throws: ProfileParseError.self) {
                try ProfileParser.parse(badURL)
            }
        }
    }

    @Test("14. Digit-prefixed domain is not treated as an IP address")
    func test_digit_prefixed_domain_is_not_treated_as_ip() throws {
        let url = "vless://\(validUUID)@1vpn.example.com:443?type=tcp&security=reality&pbk=pubkey123&sni=1vpn.example.com"
        let profile = try ProfileParser.parse(url)

        #expect(profile.server == "1vpn.example.com")
        #expect(profile.isIP == false)
        #expect(profile.serverCIDR == "")
        #expect(ProfileParser.extractDisplayHost(url) == "1vpn.example.com")
    }

    @Test("15. Invalid UUID formats return error while uppercase/lowercase hex succeeds")
    func test_invalid_uuid_returns_error() throws {
        let badUUIDs = [
            "11111111-2222-3333-4444-55555555555",   // 35 chars
            "11111111-2222-3333-4444-5555555555555", // 37 chars
            "111111112-222-3333-4444-555555555555",  // wrong hyphen position
            "11111111-2222-3333-4444_555555555555",  // missing hyphen at index 23
            "11111111-2222-3333-4444-55555555555g",  // non-hex 'g'
            ""                                        // empty
        ]
        for bad in badUUIDs {
            let url = "vless://\(bad)@example.com:443?type=tcp&security=tls"
            #expect(throws: ProfileParseError.self) {
                try ProfileParser.parse(url)
            }
        }

        let upperUUID = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
        let upperProfile = try ProfileParser.parse("vless://\(upperUUID)@example.com:443?type=tcp&security=tls")
        guard case .vless(let vless) = upperProfile.protocolSpec else {
            Issue.record("Expected .vless protocolSpec")
            return
        }
        #expect(vless.uuid == upperUUID)
    }

    // MARK: - 16-22: Hysteria 2 & Hysteria 1

    @Test("16. Hysteria 2 full scheme parses obfs, obfs-password, speeds, sni, alpn, insecure")
    func test_hysteria2_parses_ok() throws {
        let url = "hysteria2://secretPass@hy2.example.com:8443?obfs=salamander&obfs-password=obfsSecret&upmbps=100&downmbps=300&sni=sni.example.com&insecure=1&alpn=h3#Hy2Node"
        let profile = try ProfileParser.parse(url)

        #expect(profile.core == .singBox)
        #expect(profile.scheme == "hysteria2")
        #expect(profile.server == "hy2.example.com")
        #expect(profile.port == 8443)
        #expect(profile.serverPorts == [])
        #expect(profile.remark == "Hy2Node")

        guard case .hysteria2(let hy2) = profile.protocolSpec else {
            Issue.record("Expected .hysteria2 protocolSpec")
            return
        }
        #expect(hy2.password == "secretPass")
        #expect(hy2.sni == "sni.example.com")
        #expect(hy2.insecure == true)
        #expect(hy2.alpn == ["h3"])
        #expect(hy2.obfs == "salamander")
        #expect(hy2.obfsPassword == "obfsSecret")
        #expect(hy2.upMbps == 100)
        #expect(hy2.downMbps == 300)
    }

    @Test("17. Hysteria 2 short scheme hy2:// parses to sing-box")
    func test_hy2_short_scheme_parses_ok() throws {
        let url = "hy2://pass123@1.2.3.4:443/?obfs=salamander&obfs_password=pw&up_mbps=50&down_mbps=150&peer=peer.example.com"
        let profile = try ProfileParser.parse(url)

        #expect(profile.core == .singBox)
        #expect(profile.scheme == "hy2")
        #expect(profile.server == "1.2.3.4")
        #expect(profile.isIP == true)
        #expect(profile.serverCIDR == "1.2.3.4/32")

        guard case .hysteria2(let hy2) = profile.protocolSpec else {
            Issue.record("Expected .hysteria2 protocolSpec")
            return
        }
        #expect(hy2.password == "pass123")
        #expect(hy2.sni == "peer.example.com")
        #expect(hy2.obfs == "salamander")
        #expect(hy2.obfsPassword == "pw")
        #expect(hy2.upMbps == 50)
        #expect(hy2.downMbps == 150)
    }

    @Test("18. hy2 decodes %20 and %21 in auth and defaults port to 443")
    func test_hy2_percent_encoded_and_default_port() throws {
        let url = "hy2://my%20pass%21@hy2.example.com"
        let profile = try ProfileParser.parse(url)

        #expect(profile.port == 443)
        #expect(profile.serverPorts == [])
        guard case .hysteria2(let hy2) = profile.protocolSpec else {
            Issue.record("Expected .hysteria2 protocolSpec")
            return
        }
        #expect(hy2.password == "my pass!")
        #expect(hy2.sni == "hy2.example.com")
    }

    @Test("19. hy2 preserves username:password auth and rejects bad ports and invalid %XX")
    func test_hy2_preserves_auth_and_rejects_bad_ports() throws {
        let userpassURL = "hy2://de%3Amo:fix%40ture@1.2.3.4:443"
        let profile = try ProfileParser.parse(userpassURL)
        guard case .hysteria2(let hy2) = profile.protocolSpec else {
            Issue.record("Expected .hysteria2 protocolSpec")
            return
        }
        #expect(hy2.password == "de:mo:fix@ture")

        // Plus sign in credentials must remain literal '+' (not converted to space).
        let plusURL = "hy2://a+b:c+d@1.2.3.4:443"
        let plusProfile = try ProfileParser.parse(plusURL)
        guard case .hysteria2(let plusHy2) = plusProfile.protocolSpec else {
            Issue.record("Expected .hysteria2 protocolSpec")
            return
        }
        #expect(plusHy2.password == "a+b:c+d")

        for badPortSpec in ["443,0", "443,", "65536", "6000-5000", "0"] {
            let badURL = "hy2://pass@1.2.3.4:\(badPortSpec)"
            #expect(throws: ProfileParseError.self) {
                try ProfileParser.parse(badURL)
            }
        }

        for badEncoding in ["hy2://bad%FFpass@1.2.3.4:443", "hy2://bad%2@1.2.3.4:443", "hy2://pass@1.2.3.4:443?sni=a%ZZb"] {
            #expect(throws: ProfileParseError.self) {
                try ProfileParser.parse(badEncoding)
            }
        }
    }

    @Test("20. hy2 rejects pinSHA256 / pin_sha256 case-insensitively at import")
    func test_hy2_pin_is_rejected_at_import() {
        let urls = [
            "hy2://pass@1.2.3.4:443?pinSHA256=sha256/abcdef",
            "hy2://pass@1.2.3.4:443?pin_sha256=abcdef",
            "hysteria2://pass@1.2.3.4:443?PINSHA256=abcdef",
            "hy2://pass@1.2.3.4:443?PIN_SHA256="
        ]
        for url in urls {
            #expect(throws: ProfileParseError.unsupportedHysteria2Pin) {
                try ProfileParser.parse(url)
            }
        }
    }

    @Test("21. hy2 port hopping via authority and mport/ports including IPv6")
    func test_hy2_port_hopping_authority_and_mport() throws {
        let authURL = "hy2://pass@1.2.3.4:443,20000-30000?sni=example.com"
        let authProfile = try ProfileParser.parse(authURL)
        #expect(authProfile.port == 443)
        #expect(authProfile.serverPorts == ["443:443", "20000:30000"])
        #expect(ProfileParser.extractDisplayHost(authURL) == "1.2.3.4")

        let rangeOnlyURL = "hy2://pass@1.2.3.4:20000-30000"
        let rangeOnlyProfile = try ProfileParser.parse(rangeOnlyURL)
        #expect(rangeOnlyProfile.port == 20000)
        #expect(rangeOnlyProfile.serverPorts == ["20000:30000"])

        let ipv6HopURL = "hy2://pass@[::1]:443,20000-20100"
        let ipv6HopProfile = try ProfileParser.parse(ipv6HopURL)
        #expect(ipv6HopProfile.server == "::1")
        #expect(ipv6HopProfile.port == 443)
        #expect(ipv6HopProfile.isIP == true)
        #expect(ipv6HopProfile.serverCIDR == "::1/128")
        #expect(ipv6HopProfile.serverPorts == ["443:443", "20000:20100"])
        #expect(ProfileParser.extractDisplayHost(ipv6HopURL) == "[::1]")

        let mportURL = "hy2://pass@1.2.3.4:443?mport=20000-30000"
        let mportProfile = try ProfileParser.parse(mportURL)
        #expect(mportProfile.port == 443)
        #expect(mportProfile.serverPorts == ["20000:30000"])

        let portsQueryURL = "hy2://pass@1.2.3.4?ports=443,20000:30000"
        let portsQueryProfile = try ProfileParser.parse(portsQueryURL)
        #expect(portsQueryProfile.port == 443)
        #expect(portsQueryProfile.serverPorts == ["443:443", "20000:30000"])

        #expect(throws: ProfileParseError.self) {
            try ProfileParser.parse("hy2://pass@1.2.3.4:443?mport=6000-5000")
        }
        #expect(throws: ProfileParseError.self) {
            try ProfileParser.parse("hy2://pass@1.2.3.4:443?mport=443,")
        }
    }

    @Test("22. Hysteria 1 parses auth_str, default 100/100 speeds, default port 443, and obfs")
    func test_hysteria1_parses_ok() throws {
        let defaultURL = "hysteria://1.2.3.4?auth=myAuth&insecure=true"
        let defaultProfile = try ProfileParser.parse(defaultURL)

        #expect(defaultProfile.core == .singBox)
        #expect(defaultProfile.scheme == "hysteria")
        #expect(defaultProfile.port == 443)
        guard case .hysteria1(let hy1Default) = defaultProfile.protocolSpec else {
            Issue.record("Expected .hysteria1 protocolSpec")
            return
        }
        #expect(hy1Default.authString == "myAuth")
        #expect(hy1Default.upMbps == 100)
        #expect(hy1Default.downMbps == 100)
        #expect(hy1Default.sni == "1.2.3.4")
        #expect(hy1Default.insecure == true)
        #expect(hy1Default.obfs == nil)

        let userURL = "hysteria://user%20auth@hy1.example.com:5000?upmbps=200&downmbps=500&obfs=xplus&peer=peer.hy1.example.com"
        let userProfile = try ProfileParser.parse(userURL)
        #expect(userProfile.port == 5000)
        guard case .hysteria1(let hy1User) = userProfile.protocolSpec else {
            Issue.record("Expected .hysteria1 protocolSpec")
            return
        }
        #expect(hy1User.authString == "user auth")
        #expect(hy1User.upMbps == 200)
        #expect(hy1User.downMbps == 500)
        #expect(hy1User.sni == "peer.hy1.example.com")
        #expect(hy1User.obfs == "xplus")
    }

    // MARK: - 23+: Additional Edge Cases & Review Focus

    @Test("23. Rejects unknown schemes, unknown VLESS security/type, missing/zero VLESS port, and handles mixed case + remark")
    func test_unsupported_schemes_params_ports_mixed_case_and_remark() throws {
        #expect(throws: ProfileParseError.unsupportedScheme("vmess")) {
            try ProfileParser.parse("vmess://eyJhZGQiOiIxLjIuMy40In0=")
        }
        #expect(throws: ProfileParseError.emptyURL) {
            try ProfileParser.parse("   ")
        }
        #expect(throws: ProfileParseError.missingScheme) {
            try ProfileParser.parse("not-a-url")
        }

        #expect(throws: ProfileParseError.unsupportedSecurity("xtls")) {
            try ProfileParser.parse("vless://\(validUUID)@example.com:443?security=xtls")
        }
        #expect(throws: ProfileParseError.unsupportedTransportType("kcp")) {
            try ProfileParser.parse("vless://\(validUUID)@example.com:443?type=kcp&security=tls")
        }

        #expect(throws: ProfileParseError.missingPort) {
            try ProfileParser.parse("vless://\(validUUID)@example.com?type=tcp&security=tls")
        }
        #expect(throws: ProfileParseError.invalidPort("0")) {
            try ProfileParser.parse("vless://\(validUUID)@example.com:0?type=tcp&security=tls")
        }
        #expect(throws: ProfileParseError.invalidPort("65536")) {
            try ProfileParser.parse("vless://\(validUUID)@example.com:65536?type=tcp&security=tls")
        }

        // Mixed-case scheme + remark extraction
        let mixedCaseURL = "  VLESS://\(validUUID)@Example.COM:443?TYPE=TCP&SECURITY=REALITY&pbk=pk123&sni=example.com#%D0%A1%D0%B5%D1%80%D0%B2%D0%B5%D1%80%201  "
        let profile = try ProfileParser.parse(mixedCaseURL)
        #expect(profile.scheme == "vless")
        #expect(profile.core == .xray)
        #expect(profile.server == "example.com")
        #expect(profile.remark == "Сервер 1")
        #expect(ProfileParser.extractRemark(mixedCaseURL) == "Сервер 1")
        #expect(ProfileParser.extractDisplayHost(mixedCaseURL) == "example.com")

        #expect(ProfileParser.extractRemark("vless://\(validUUID)@example.com:443") == nil)
        #expect(ProfileParser.extractRemark("vless://\(validUUID)@example.com:443#") == nil)
        #expect(ProfileParser.extractDisplayHost("vmess://abcdef") == nil)
        #expect(ProfileParser.extractDisplayHost("invalid") == nil)
    }

    @Test("24. Edge cases: whitespace fields, Xray pinSHA256, ws reality missing key, hy2 query auth fallback, JSONValue round-trip")
    func test_additional_edge_cases() throws {
        // Xray TLS insecure=1 succeeds when pinSHA256 is supplied.
        let xrayPinURL = "vless://\(validUUID)@x.example.com:443?type=xhttp&security=tls&insecure=1&pinSHA256=deadbeef&sni=x.example.com"
        let xrayPinProfile = try ProfileParser.parse(xrayPinURL)
        guard case .vless(let xrayPinVLESS) = xrayPinProfile.protocolSpec else {
            Issue.record("Expected .vless protocolSpec")
            return
        }
        #expect(xrayPinVLESS.pinnedPeerCertSha256 == "deadbeef")

        // ws + reality without both pbk and password fails.
        #expect(throws: ProfileParseError.missingRealityPublicKey) {
            try ProfileParser.parse("vless://\(validUUID)@ws.example.com:443?type=ws&security=reality&sni=ws.example.com")
        }

        // Whitespace pqv is omitted -> nil.
        let wsPQV = try ProfileParser.parse("vless://\(validUUID)@1.2.3.4:443?type=tcp&security=reality&pbk=pk&pqv=%20%20")
        guard case .vless(let wsPQVSpec) = wsPQV.protocolSpec else {
            Issue.record("Expected .vless protocolSpec")
            return
        }
        #expect(wsPQVSpec.mldsa65Verify == nil)

        // Whitespace sni in hy2 falls back to server.
        let hy2WhitespaceSNI = try ProfileParser.parse("hy2://pass@1.2.3.4:443?sni=%20%20&upmbps=notanumber")
        guard case .hysteria2(let hy2Spec) = hy2WhitespaceSNI.protocolSpec else {
            Issue.record("Expected .hysteria2 protocolSpec")
            return
        }
        #expect(hy2Spec.sni == "1.2.3.4")
        #expect(hy2Spec.upMbps == nil)

        // hy2 auth fallback from query ?auth= or ?password= and missing auth rejection.
        let hy2QueryAuth = try ProfileParser.parse("hy2://1.2.3.4:443?auth=querySecret")
        guard case .hysteria2(let hy2QuerySpec) = hy2QueryAuth.protocolSpec else {
            Issue.record("Expected .hysteria2 protocolSpec")
            return
        }
        #expect(hy2QuerySpec.password == "querySecret")

        #expect(throws: ProfileParseError.missingHysteria2Auth) {
            try ProfileParser.parse("hy2://1.2.3.4:443")
        }

        // Reject malformed numeric IPv4-like hosts and unbracketed IPv6.
        for badHost in ["999.1.1.1", "1.2.3.4.5", "2606:4700:4700::1111", "[not-ipv6]"] {
            #expect(throws: ProfileParseError.self) {
                try ProfileParser.parse("vless://\(validUUID)@\(badHost):443?type=tcp&security=tls")
            }
        }

        // Verify JSONValue encodes back cleanly and distinguishes bool vs int vs double.
        let extraEncoded = #"{"flag":true,"one":1,"zero":0,"ratio":1.5}"#
            .addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed)!
        let extraProfile = try ProfileParser.parse("vless://\(validUUID)@x.example.com:443?type=xhttp&security=tls&extra=\(extraEncoded)")
        guard case .vless(let extraVLESS) = extraProfile.protocolSpec,
              let extra = extraVLESS.extra else {
            Issue.record("Expected .vless with extra")
            return
        }
        #expect(extra["flag"] == .bool(true))
        #expect(extra["one"] == .int(1))
        #expect(extra["zero"] == .int(0))
        #expect(extra["ratio"] == .double(1.5))

        let reencoded = try JSONEncoder().encode(extra)
        let redecoded = try JSONDecoder().decode([String: JSONValue].self, from: reencoded)
        #expect(redecoded == extra)
        #expect(JSONSerialization.isValidJSONObject(extra.mapValues(\.foundationObject)))
    }

    @Test("25. Unbracketed IPv6 emits .invalidHost and extractDisplayHost validates authority & ports without query percent-decoding")
    func test_unbracketed_ipv6_and_display_host_authority_validation() throws {
        // Unbracketed IPv6 (including hex-leading like fe80::1 / fc00::1:443 and full 8-group) must emit .invalidHost, not .invalidPort.
        #expect(throws: ProfileParseError.invalidHost("fe80::1")) {
            try ProfileParser.parse("hy2://pass@fe80::1")
        }
        #expect(throws: ProfileParseError.invalidHost("2001:db8::1")) {
            try ProfileParser.parse("hy2://pass@2001:db8::1")
        }
        #expect(throws: ProfileParseError.invalidHost("fc00::1:443")) {
            try ProfileParser.parse("vless://\(validUUID)@fc00::1:443?type=tcp&security=tls")
        }
        #expect(throws: ProfileParseError.invalidHost("2001:db8:0:0:0:0:0:1")) {
            try ProfileParser.parse("hy2://pass@2001:db8:0:0:0:0:0:1")
        }

        // extractDisplayHost rejects unbracketed IPv6 and invalid port tokens.
        #expect(ProfileParser.extractDisplayHost("hy2://pass@fe80::1") == nil)
        #expect(ProfileParser.extractDisplayHost("hy2://pass@fc00::1:443") == nil)
        #expect(ProfileParser.extractDisplayHost("hy2://pass@2001:db8::1") == nil)
        #expect(ProfileParser.extractDisplayHost("vless://\(validUUID)@example.com:notaport") == nil)
        #expect(ProfileParser.extractDisplayHost("vless://\(validUUID)@example.com:0") == nil)
        #expect(ProfileParser.extractDisplayHost("vless://\(validUUID)@example.com:443,20000-30000") == nil)
        #expect(ProfileParser.extractDisplayHost("hy2://pass@1.2.3.4:443,0") == nil)
        #expect(ProfileParser.extractDisplayHost("hy2://pass@1.2.3.4:notaport") == nil)

        // extractDisplayHost parses authority only (does not fail on unrelated query percent-decoding) and formats bracketed IPv6.
        #expect(ProfileParser.extractDisplayHost("vless://\(validUUID)@example.com:443?bad=%FF") == "example.com")
        #expect(ProfileParser.extractDisplayHost("hy2://pass@[fe80::1]:443,20000-20100") == "[fe80::1]")
        #expect(ProfileParser.extractDisplayHost("hy2://pass@1.2.3.4:443,20000-30000") == "1.2.3.4")
    }

    @Test("Round 3: VLESS flow=none & omitted TLS SNI, Hysteria2 password/port edge cases, and Hysteria1 zero bandwidth")
    func round3ProfileParserEdgeCases() throws {
        // 1. VLESS flow=none normalizes to nil and omitted TLS SNI defaults to non-IP server hostname.
        let vless = try ProfileParser.parse(
            "vless://\(validUUID)@vpn.example.com:443?security=tls&type=tcp&flow=none#VLESSDefaultSNI"
        )
        guard case .vless(let vlessSpec) = vless.protocolSpec else {
            Issue.record("Expected .vless protocolSpec")
            return
        }
        #expect(vlessSpec.flow == nil)
        #expect(vlessSpec.sni == "vpn.example.com")

        // 2. Hysteria2 preserves trailing ':' password when password portion is empty.
        let hy2TrailingColon = try ProfileParser.parse("hy2://user:@hy2.example.com:443")
        guard case .hysteria2(let hy2TrailingSpec) = hy2TrailingColon.protocolSpec else {
            Issue.record("Expected .hysteria2 protocolSpec")
            return
        }
        #expect(hy2TrailingSpec.password == "user:")

        // 3. Hysteria2 handles unencoded '@' in password, colon port hopping, obfs=none, and zero bandwidth.
        let hy2Edge = try ProfileParser.parse(
            "hy2://p@ss:sec@hy2.example.com:20000:20010?obfs=none&obfs-password=ignored&upmbps=0&downmbps=0"
        )
        #expect(hy2Edge.port == 20000)
        #expect(hy2Edge.serverPorts == ["20000:20010"])
        guard case .hysteria2(let hy2EdgeSpec) = hy2Edge.protocolSpec else {
            Issue.record("Expected .hysteria2 protocolSpec")
            return
        }
        #expect(hy2EdgeSpec.password == "p@ss:sec")
        #expect(hy2EdgeSpec.obfs == nil)
        #expect(hy2EdgeSpec.obfsPassword == "ignored")

        // 4. Hysteria1 coerces upmbps=0/downmbps=0 to 100 and obfs=none to nil.
        let hy1 = try ProfileParser.parse(
            "hysteria://hy1.example.com:8443?auth=tok&upmbps=0&downmbps=0&obfs=none"
        )
        guard case .hysteria1(let hy1Spec) = hy1.protocolSpec else {
            Issue.record("Expected .hysteria1 protocolSpec")
            return
        }
        #expect(hy1Spec.upMbps == 100)
        #expect(hy1Spec.downMbps == 100)
        #expect(hy1Spec.obfs == nil)
    }
}
