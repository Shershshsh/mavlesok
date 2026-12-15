import AppKit
import Darwin
import Foundation
@testable import MavlessokAppKit
import MavlessokCore
import Network
import os
import Testing

// MARK: - ExternalIP Mock URLProtocol

private final class MockExternalIPURLProtocol: URLProtocol, @unchecked Sendable {
    enum Action: Sendable {
        case response(statusCode: Int, headers: [String: String] = [:], body: Data)
        case chunkedResponse(statusCode: Int, headers: [String: String] = [:], chunks: [Data])
        case redirect(location: String, statusCode: Int = 302)
        case failure(URLError.Code)
    }

    struct CapturedRequest: Sendable {
        let url: URL
        let method: String?
    }

    private struct RegistryState: Sendable {
        var handlers: [String: @Sendable (URLRequest) -> Action] = [:]
        var capturedRequests: [String: [CapturedRequest]] = [:]
    }

    private static let lock = OSAllocatedUnfairLock<RegistryState>(initialState: RegistryState())
    private static let sessionIDHeader = "X-Mock-Test-ID"

    static func register(
        testID: String,
        handler: @escaping @Sendable (URLRequest) -> Action
    ) {
        lock.withLock { state in
            state.handlers[testID] = handler
            state.capturedRequests[testID] = []
        }
    }

    static func unregister(testID: String) -> [CapturedRequest] {
        lock.withLock { state in
            state.handlers.removeValue(forKey: testID)
            return state.capturedRequests.removeValue(forKey: testID) ?? []
        }
    }

    static func makeConfiguration(testID: String) -> URLSessionConfiguration {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [MockExternalIPURLProtocol.self]
        configuration.httpAdditionalHeaders = [sessionIDHeader: testID]
        // Intentionally seed a bogus proxy to verify ExternalIPService clears connectionProxyDictionary.
        configuration.connectionProxyDictionary = ["HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": 9]
        return configuration
    }

    override class func canInit(with request: URLRequest) -> Bool {
        request.value(forHTTPHeaderField: sessionIDHeader) != nil
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        guard let url = request.url,
              let testID = request.value(forHTTPHeaderField: Self.sessionIDHeader)
        else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }

        let handler = Self.lock.withLock { state -> (@Sendable (URLRequest) -> Action)? in
            state.capturedRequests[testID, default: []].append(
                CapturedRequest(url: url, method: request.httpMethod)
            )
            return state.handlers[testID]
        }

        guard let handler else {
            client?.urlProtocol(self, didFailWithError: URLError(.unknown))
            return
        }

        switch handler(request) {
        case .response(let statusCode, let headers, let body):
            let response = HTTPURLResponse(
                url: url,
                statusCode: statusCode,
                httpVersion: "HTTP/1.1",
                headerFields: headers
            )!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: body)
            client?.urlProtocolDidFinishLoading(self)

        case .chunkedResponse(let statusCode, let headers, let chunks):
            let response = HTTPURLResponse(
                url: url,
                statusCode: statusCode,
                httpVersion: "HTTP/1.1",
                headerFields: headers
            )!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            for chunk in chunks {
                client?.urlProtocol(self, didLoad: chunk)
            }
            client?.urlProtocolDidFinishLoading(self)

        case .redirect(let location, let statusCode):
            guard let targetURL = URL(string: location, relativeTo: url)?.absoluteURL else {
                client?.urlProtocol(self, didFailWithError: URLError(.badURL))
                return
            }
            var headers = ["Location": targetURL.absoluteString]
            headers["Content-Length"] = "0"
            let redirectResponse = HTTPURLResponse(
                url: url,
                statusCode: statusCode,
                httpVersion: "HTTP/1.1",
                headerFields: headers
            )!
            var redirectRequest = URLRequest(url: targetURL)
            if let testID = request.value(forHTTPHeaderField: Self.sessionIDHeader) {
                redirectRequest.setValue(testID, forHTTPHeaderField: Self.sessionIDHeader)
            }
            client?.urlProtocol(self, wasRedirectedTo: redirectRequest, redirectResponse: redirectResponse)
            client?.urlProtocolDidFinishLoading(self)

        case .failure(let code):
            client?.urlProtocol(self, didFailWithError: URLError(code))
        }
    }

    override func stopLoading() {}
}

// MARK: - BypassPing Test Doubles

private final class MockSystemCommandRunner: SystemCommandRunning, @unchecked Sendable {
    struct Invocation: Equatable, Sendable {
        let executable: String
        let arguments: [String]
    }

    private struct State: Sendable {
        var invocations: [Invocation] = []
        var handler: (@Sendable (String, [String], Duration) async throws -> (exitCode: Int32, stdout: String, stderr: String))
    }

    private let lock: OSAllocatedUnfairLock<State>

    init(
        handler: @escaping @Sendable (String, [String], Duration) async throws -> (exitCode: Int32, stdout: String, stderr: String)
    ) {
        self.lock = OSAllocatedUnfairLock(initialState: State(handler: handler))
    }

    var invocations: [Invocation] {
        lock.withLock { $0.invocations }
    }

    func run(
        _ executable: String,
        arguments: [String],
        timeout: Duration
    ) async throws -> (exitCode: Int32, stdout: String, stderr: String) {
        let handler = lock.withLock { state in
            state.invocations.append(Invocation(executable: executable, arguments: arguments))
            return state.handler
        }
        return try await handler(executable, arguments, timeout)
    }
}

private final class LocalLoopbackTCPServer: @unchecked Sendable {
    let port: UInt16
    private let listenFD: Int32
    private let acceptQueue = DispatchQueue(label: "com.mavlessok.tests.mock-tcp-server")
    private let stopped = OSAllocatedUnfairLock<Bool>(initialState: false)

    init(ipv6: Bool = false) throws {
        let family = ipv6 ? AF_INET6 : AF_INET
        let fd = Darwin.socket(family, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }

        var one: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))

        if ipv6 {
            var addr = sockaddr_in6()
            addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            addr.sin6_family = sa_family_t(AF_INET6)
            addr.sin6_port = 0
            addr.sin6_addr = in6addr_loopback

            let bindResult = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
            guard bindResult == 0 else {
                let code = errno
                _ = Darwin.close(fd)
                throw POSIXError(POSIXErrorCode(rawValue: code) ?? .EADDRNOTAVAIL)
            }

            var bound = sockaddr_in6()
            var length = socklen_t(MemoryLayout<sockaddr_in6>.size)
            let nameResult = withUnsafeMutablePointer(to: &bound) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.getsockname(fd, sockPtr, &length)
                }
            }
            guard nameResult == 0 else {
                let code = errno
                _ = Darwin.close(fd)
                throw POSIXError(POSIXErrorCode(rawValue: code) ?? .EIO)
            }
            self.port = UInt16(bigEndian: bound.sin6_port)
        } else {
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = 0
            addr.sin_addr.s_addr = inet_addr("127.0.0.1")

            let bindResult = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard bindResult == 0 else {
                let code = errno
                _ = Darwin.close(fd)
                throw POSIXError(POSIXErrorCode(rawValue: code) ?? .EADDRNOTAVAIL)
            }

            var bound = sockaddr_in()
            var length = socklen_t(MemoryLayout<sockaddr_in>.size)
            let nameResult = withUnsafeMutablePointer(to: &bound) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.getsockname(fd, sockPtr, &length)
                }
            }
            guard nameResult == 0 else {
                let code = errno
                _ = Darwin.close(fd)
                throw POSIXError(POSIXErrorCode(rawValue: code) ?? .EIO)
            }
            self.port = UInt16(bigEndian: bound.sin_port)
        }

        guard Darwin.listen(fd, 8) == 0 else {
            let code = errno
            _ = Darwin.close(fd)
            throw POSIXError(POSIXErrorCode(rawValue: code) ?? .EIO)
        }

        self.listenFD = fd
        startAccepting()
    }

    private func startAccepting() {
        acceptQueue.async { [listenFD, stopped] in
            while !stopped.withLock({ $0 }) {
                let clientFD = Darwin.accept(listenFD, nil, nil)
                if clientFD >= 0 {
                    _ = Darwin.close(clientFD)
                } else if errno == EINTR {
                    continue
                } else {
                    break
                }
            }
        }
    }

    func stop() {
        let alreadyStopped = stopped.withLock { current -> Bool in
            let was = current
            current = true
            return was
        }
        guard !alreadyStopped else { return }
        _ = Darwin.shutdown(listenFD, SHUT_RDWR)
        _ = Darwin.close(listenFD)
    }

    deinit {
        stop()
    }
}

private func allocateClosedLoopbackPort(ipv6: Bool = false) throws -> UInt16 {
    let family = ipv6 ? AF_INET6 : AF_INET
    let fd = Darwin.socket(family, SOCK_STREAM, 0)
    guard fd >= 0 else {
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
    defer { _ = Darwin.close(fd) }

    if ipv6 {
        var addr = sockaddr_in6()
        addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        addr.sin6_family = sa_family_t(AF_INET6)
        addr.sin6_port = 0
        addr.sin6_addr = in6addr_loopback
        _ = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        var bound = sockaddr_in6()
        var len = socklen_t(MemoryLayout<sockaddr_in6>.size)
        _ = withUnsafeMutablePointer(to: &bound) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(fd, $0, &len)
            }
        }
        return UInt16(bigEndian: bound.sin6_port)
    } else {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        _ = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        var bound = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(fd, $0, &len)
            }
        }
        return UInt16(bigEndian: bound.sin_port)
    }
}

// MARK: - NetworkEventMonitor Test Doubles

private final class FakePathMonitor: PathMonitoring, @unchecked Sendable {
    private struct State: Sendable {
        var queue: DispatchQueue?
        var onUpdate: (@Sendable (NetworkPathSnapshot) -> Void)?
        var cancelled = false
        var deliveredCount = 0
    }

    private let lock = OSAllocatedUnfairLock<State>(initialState: State())

    var isCancelled: Bool {
        lock.withLock { $0.cancelled }
    }

    var deliveredCount: Int {
        lock.withLock { $0.deliveredCount }
    }

    func start(queue: DispatchQueue, onUpdate: @escaping @Sendable (NetworkPathSnapshot) -> Void) {
        lock.withLock { state in
            state.queue = queue
            state.onUpdate = onUpdate
            state.cancelled = false
        }
    }

    func emit(_ snapshot: NetworkPathSnapshot, evenIfCancelled: Bool = false) {
        let target = lock.withLock { state -> (DispatchQueue, @Sendable (NetworkPathSnapshot) -> Void)? in
            guard (evenIfCancelled || !state.cancelled), let queue = state.queue, let onUpdate = state.onUpdate else {
                return nil
            }
            return (queue, onUpdate)
        }
        target?.0.async { [lock] in
            target?.1(snapshot)
            lock.withLock { $0.deliveredCount += 1 }
        }
    }

    func cancel() {
        lock.withLock { state in
            state.cancelled = true
        }
    }
}

private func waitUntilCondition(
    timeout: Duration = .seconds(5),
    pollInterval: Duration = .milliseconds(10),
    condition: @Sendable () -> Bool
) async -> Bool {
    let clock = ContinuousClock()
    let deadline = clock.now + timeout
    while clock.now < deadline {
        if condition() {
            return true
        }
        try? await Task.sleep(for: pollInterval)
    }
    return condition()
}

// MARK: - Suite

@Suite("macOS Services")
struct MacServicesTests {

    // MARK: - ExternalIPService

    @Test("ExternalIPService skips HTML responses, checks proxy-free config, and returns first valid IP")
    func externalIPSkipsHTMLAndReturnsValidIP() async throws {
        let testID = UUID().uuidString
        let inspectedConfig = OSAllocatedUnfairLock<URLSessionConfiguration?>(initialState: nil)

        MockExternalIPURLProtocol.register(testID: testID) { request in
            switch request.url?.host {
            case "api.ipify.org":
                return .response(
                    statusCode: 200,
                    headers: ["Content-Type": "text/html"],
                    body: Data("<!DOCTYPE html><html><body>502 Bad Gateway</body></html>".utf8)
                )
            case "ifconfig.me":
                return .response(
                    statusCode: 200,
                    headers: ["Content-Type": "text/plain"],
                    body: Data("198.51.100.42\n".utf8)
                )
            default:
                return .response(
                    statusCode: 200,
                    body: Data("203.0.113.99\n".utf8)
                )
            }
        }
        defer { _ = MockExternalIPURLProtocol.unregister(testID: testID) }

        let service = ExternalIPService(
            configurationFactory: {
                let config = MockExternalIPURLProtocol.makeConfiguration(testID: testID)
                inspectedConfig.withLock { $0 = config }
                return config
            }
        )

        let ip = await service.fetchCurrentIP()
        #expect(ip == "198.51.100.42")

        let captured = MockExternalIPURLProtocol.unregister(testID: testID)
        #expect(captured.map { $0.url.absoluteString } == [
            "https://api.ipify.org",
            "https://ifconfig.me/ip"
        ])

        let config = try #require(inspectedConfig.withLock { $0 })
        #expect((config.connectionProxyDictionary ?? [:]).isEmpty)
        #expect(config.timeoutIntervalForRequest == 3.0)
        #expect(config.timeoutIntervalForResource == 3.0)
    }

    @Test("ExternalIPService rejects HTTP 302 redirects and never requests the redirect target")
    func externalIPRejectsRedirects() async {
        let testID = UUID().uuidString
        let ep1 = URL(string: "https://ep1.example.test/ip")!
        let ep2 = URL(string: "https://ep2.example.test/ip")!
        let ep3 = URL(string: "https://ep3.example.test/ip")!

        MockExternalIPURLProtocol.register(testID: testID) { request in
            switch request.url?.host {
            case "ep1.example.test":
                return .redirect(location: "https://redirected.example.test/evil", statusCode: 302)
            case "ep2.example.test":
                return .response(
                    statusCode: 302,
                    headers: ["Location": "https://redirected.example.test/evil"],
                    body: Data("198.51.100.99".utf8)
                )
            case "ep3.example.test":
                return .response(statusCode: 200, body: Data("  2606:4700:4700::1111 \r\n".utf8))
            default:
                return .response(statusCode: 200, body: Data("203.0.113.250".utf8))
            }
        }

        let service = ExternalIPService(
            endpoints: [ep1, ep2, ep3],
            configurationFactory: { MockExternalIPURLProtocol.makeConfiguration(testID: testID) }
        )

        let ip = await service.fetchCurrentIP()
        #expect(ip == "2606:4700:4700::1111")

        let captured = MockExternalIPURLProtocol.unregister(testID: testID)
        #expect(!captured.contains { $0.url.host == "redirected.example.test" })
        #expect(captured.map(\.url) == [ep1, ep2, ep3])
    }

    @Test("ExternalIPService rejects payloads larger than 256 bytes and non-2xx statuses")
    func externalIPEnforces256ByteLimitAndHTTPStatus() async {
        let testID = UUID().uuidString
        let oversizedHeader = URL(string: "https://oversized-header.example.test/ip")!
        let oversizedSingleChunk = URL(string: "https://oversized-single.example.test/ip")!
        let oversizedStreamed = URL(string: "https://oversized-stream.example.test/ip")!
        let non2xxWithValidIP = URL(string: "https://server-error.example.test/ip")!
        let exact256Bytes = URL(string: "https://exact-256.example.test/ip")!

        MockExternalIPURLProtocol.register(testID: testID) { request in
            switch request.url?.host {
            case "oversized-header.example.test":
                return .response(
                    statusCode: 200,
                    headers: ["Content-Length": "512"],
                    body: Data("198.51.100.5".utf8)
                )

            case "oversized-single.example.test":
                // 257 bytes total: valid IP followed by spaces exceeding 256-byte limit.
                let body = "198.51.100.10" + String(repeating: " ", count: 244)
                #expect(body.utf8.count == 257)
                return .response(statusCode: 200, body: Data(body.utf8))

            case "oversized-stream.example.test":
                let chunk1 = Data(("198.51.100.20" + String(repeating: " ", count: 187)).utf8) // 200 bytes
                let chunk2 = Data(String(repeating: " ", count: 57).utf8) // +57 = 257 bytes
                return .chunkedResponse(statusCode: 200, chunks: [chunk1, chunk2])

            case "server-error.example.test":
                return .response(statusCode: 500, body: Data("198.51.100.30".utf8))

            case "exact-256.example.test":
                // Exactly 256 bytes total -> within limit, trims to valid IP.
                let body = "198.51.100.77" + String(repeating: " ", count: 243)
                #expect(body.utf8.count == 256)
                return .response(statusCode: 200, body: Data(body.utf8))

            default:
                return .failure(.cannotFindHost)
            }
        }

        let service = ExternalIPService(
            endpoints: [oversizedHeader, oversizedSingleChunk, oversizedStreamed, non2xxWithValidIP, exact256Bytes],
            configurationFactory: { MockExternalIPURLProtocol.makeConfiguration(testID: testID) }
        )

        let ip = await service.fetchCurrentIP()
        #expect(ip == "198.51.100.77")
        _ = MockExternalIPURLProtocol.unregister(testID: testID)
    }

    @Test("ExternalIPService returns nil when all endpoints fail or return invalid bodies")
    func externalIPReturnsNilWhenAllFail() async {
        let testID = UUID().uuidString
        let ep1 = URL(string: "https://fail1.example.test/ip")!
        let ep2 = URL(string: "https://fail2.example.test/ip")!

        MockExternalIPURLProtocol.register(testID: testID) { request in
            if request.url?.host == "fail1.example.test" {
                return .failure(.timedOut)
            }
            return .response(statusCode: 200, body: Data("not-an-ip".utf8))
        }
        defer { _ = MockExternalIPURLProtocol.unregister(testID: testID) }

        let service = ExternalIPService(
            endpoints: [ep1, ep2],
            configurationFactory: { MockExternalIPURLProtocol.makeConfiguration(testID: testID) }
        )
        #expect(await service.fetchCurrentIP() == nil)
    }

    // MARK: - BypassPingService

    @Test("BypassPingService normalizes Hysteria2 port-hopping URL to the first port")
    func bypassPingNormalizesHy2PortHopping() throws {
        let target = try #require(
            BypassPingService.parseTarget(from: "hy2://pass@127.0.0.1:443,20000-30000?sni=edge.example.com")
        )
        #expect(target.host == "127.0.0.1")
        #expect(target.port == 443)
        #expect(target.isIP)

        let hopOnly = try #require(
            BypassPingService.parseTarget(from: "hysteria2://pass@[2001:db8::1]:20000-30000?obfs=salamander")
        )
        #expect(hopOnly.host == "2001:db8::1")
        #expect(hopOnly.port == 20000)
        #expect(hopOnly.isIP)

        #expect(BypassPingService.parseTarget(from: "not a url") == nil)
    }

    @Test("BypassPingService performs TCP ping against local IPv4 mock TCP server without falling back to ICMP")
    func bypassPingTCPMockServerIPv4() async throws {
        let server = try LocalLoopbackTCPServer(ipv6: false)
        defer { server.stop() }

        let runner = MockSystemCommandRunner { executable, arguments, _ in
            if executable == "/sbin/route" {
                return (0, "   interface: en0\n", "")
            }
            Issue.record("Unexpected command invocation on open TCP port: \(executable) \(arguments)")
            return (1, "", "unexpected")
        }

        let service = BypassPingService(commandRunner: runner)
        let hy2URL = "hy2://pass@127.0.0.1:\(server.port),20000-30000?sni=localhost"
        let latency = await service.measurePing(profileURL: hy2URL)
        let ms = try #require(latency)
        #expect(ms >= 1)
        #expect(!runner.invocations.contains { $0.executable == "/sbin/ping" || $0.executable == "/sbin/ping6" })
    }

    @Test("BypassPingService performs TCP ping against local IPv6 mock TCP server")
    func bypassPingTCPMockServerIPv6() async throws {
        let server = try LocalLoopbackTCPServer(ipv6: true)
        defer { server.stop() }

        let runner = MockSystemCommandRunner { executable, _, _ in
            if executable == "/sbin/route" {
                return (0, "   interface: en0\n", "")
            }
            return (1, "", "")
        }

        let service = BypassPingService(commandRunner: runner)
        let url = "hy2://pass@[::1]:\(server.port),20000-30000"
        let ms = try #require(await service.measurePing(profileURL: url))
        #expect(ms >= 1)
        #expect(!runner.invocations.contains { $0.executable == "/sbin/ping6" })
    }

    @Test("BypassPingService falls back to BSD ping on closed port and bypasses utun via netstat")
    func bypassPingFallbackToBSDPingWithUtunBypass() async throws {
        let closedPort = try allocateClosedLoopbackPort(ipv6: false)

        let runner = MockSystemCommandRunner { executable, arguments, _ in
            if executable == "/sbin/route" {
                return (0, """
                   route to: default
                destination: default
                    gateway: link#24
                  interface: utun99
                """, "")
            }
            if executable == "/usr/sbin/netstat" {
                return (0, """
                Routing tables

                Internet:
                Destination        Gateway            Flags               Netif Expire
                default            link#24            UCSg              utun99
                default            192.168.1.1        UGScg                 en5
                """, "")
            }
            if executable == "/sbin/ping" {
                return (0, """
                PING 127.0.0.1 (127.0.0.1): 56 data bytes
                64 bytes from 127.0.0.1: icmp_seq=0 ttl=64 time=14.321 ms
                """, "")
            }
            return (1, "", "unexpected \(executable) \(arguments)")
        }

        let service = BypassPingService(commandRunner: runner)
        let url = "hy2://pass@127.0.0.1:\(closedPort),20000-30000"
        let ms = try #require(await service.measurePing(profileURL: url))
        #expect(ms == 15)

        let pingCall = try #require(runner.invocations.first { $0.executable == "/sbin/ping" })
        #expect(pingCall.arguments == ["-c", "1", "-t", "2", "-b", "en5", "127.0.0.1"])
    }

    @Test("BypassPingService falls back to ping6 with -B boundif for closed IPv6 port")
    func bypassPingFallbackToPing6OnIPv6() async throws {
        let closedPort = try allocateClosedLoopbackPort(ipv6: true)

        let runner = MockSystemCommandRunner { executable, _, _ in
            if executable == "/sbin/route" {
                return (0, "  interface: en0\n", "")
            }
            if executable == "/sbin/ping6" {
                return (0, """
                PING6(56=40+8+8 bytes) ::1 --> ::1
                16 bytes from ::1, icmp_seq=0 hlim=64 time=0.095 ms
                """, "")
            }
            return (1, "", "")
        }

        let service = BypassPingService(commandRunner: runner)
        let url = "hy2://pass@[::1]:\(closedPort),20000-30000"
        let ms = try #require(await service.measurePing(profileURL: url))
        #expect(ms == 1)

        let ping6Call = try #require(runner.invocations.first { $0.executable == "/sbin/ping6" })
        #expect(ping6Call.arguments == ["-c", "1", "-B", "en0", "::1"])
    }

    @Test("BypassPingService executes real BSD /sbin/ping fallback on closed loopback port and returns nil for invalid URL")
    func bypassPingRealPingFallbackAndInvalidURL() async throws {
        let closedPort = try allocateClosedLoopbackPort(ipv6: false)
        let service = BypassPingService()

        #expect(await service.measurePing(profileURL: "https://example.com") == nil)

        let ms = await service.measurePing(profileURL: "hy2://pass@127.0.0.1:\(closedPort),20000-30000")
        let measured = try #require(ms)
        #expect(measured >= 1)
    }

    @Test("BypassPingService resolves localhost via getaddrinfo and terminates stalled subprocesses on timeout")
    func bypassPingResolvesHostnameAndEnforcesSubprocessTimeout() async throws {
        let server = try LocalLoopbackTCPServer(ipv6: false)
        defer { server.stop() }

        let runner = MockSystemCommandRunner { executable, _, _ in
            if executable == "/sbin/route" {
                return (0, "  interface: en0\n", "")
            }
            return (1, "", "")
        }

        let service = BypassPingService(commandRunner: runner)
        let vlessURL = "vless://11111111-1111-1111-1111-111111111111@localhost:\(server.port)?security=none"
        let ms = try #require(await service.measurePing(profileURL: vlessURL))
        #expect(ms >= 1)

        let liveRunner = ProcessSystemCommandRunner()
        let start = ContinuousClock.now
        await #expect(throws: POSIXError.self) {
            _ = try await liveRunner.run("/bin/sleep", arguments: ["5"], timeout: .milliseconds(100))
        }
        let elapsed = ContinuousClock.now - start
        #expect(elapsed < .seconds(2))
    }

    // MARK: - ProcessDiscoveryService

    @Test("ProcessDiscoveryService discovers running macOS processes and converts app icon to PNG")
    func processDiscoveryLiveMacOS() async throws {
        let service = ProcessDiscoveryService()
        let processes = await service.listProcesses()

        #expect(!processes.isEmpty)

        // All discovered IDs must be unique and valid for RoutingRules process entries.
        let ids = processes.map(\.id)
        #expect(Set(ids).count == ids.count)
        for process in processes {
            #expect(try ProcessRuleValidator.normalizeProcess(process.id) == process.id)
            #expect(process.id != "sing-box")
            #expect(process.id != "xray")
        }

        let regularApps = processes.filter(\.isRegularApp)
        if let appWithIcon = regularApps.first(where: { $0.iconPNG != nil }) {
            let png = try #require(appWithIcon.iconPNG)
            #expect(png.count > 8)
            #expect(Array(png.prefix(8)) == [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
        } else {
            // Headless environment without GUI apps must still discover the test runner process.
            #expect(processes.contains { !$0.isRegularApp })
        }
    }

    @Test("ProcessDiscoveryService preserves exact executable case, deduplicates regular apps over background processes, and converts NSImage")
    func processDiscoveryCasePreservationAndDeduplication() async throws {
        let rawPNG: Data? = await MainActor.run {
            let syntheticImage = NSImage(size: NSSize(width: 64, height: 64), flipped: false) { rect in
                NSColor.systemGreen.setFill()
                rect.fill()
                return true
            }
            return ProcessDiscoveryService.pngData(from: syntheticImage, pixelSize: 48)
        }
        let convertedPNG = try #require(rawPNG)
        #expect(Array(convertedPNG.prefix(8)) == [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])

        let service = ProcessDiscoveryService(
            regularAppsProvider: {
                [
                    DiscoveredProcess(
                        id: "Telegram",
                        name: "Telegram",
                        isRegularApp: true,
                        bundleIdentifier: "ru.keepcoder.Telegram",
                        iconPNG: convertedPNG
                    ),
                    DiscoveredProcess(
                        id: "Terminal",
                        name: "Терминал",
                        isRegularApp: true,
                        bundleIdentifier: "com.apple.Terminal",
                        iconPNG: nil
                    )
                ]
            },
            backgroundNamesProvider: {
                ["Python", "python", "Telegram", "sing-box", "xray", "MavlessokHelper", "curl"]
            }
        )

        let listed = await service.listProcesses()
        #expect(listed.count == 5)
        #expect(listed.prefix(2).allSatisfy { $0.isRegularApp })
        #expect(listed.dropFirst(2).allSatisfy { !$0.isRegularApp })
        #expect(Set(listed.prefix(2).map(\.id)) == Set(["Telegram", "Terminal"]))
        #expect(Set(listed.dropFirst(2).map(\.id)) == Set(["curl", "Python", "python"]))

        let terminalEntry = try #require(listed.first { $0.id == "Terminal" })
        #expect(terminalEntry.name == "Терминал")

        let telegramEntries = listed.filter { $0.id == "Telegram" }
        #expect(telegramEntries.count == 1)
        #expect(telegramEntries[0].isRegularApp)
        #expect(telegramEntries[0].iconPNG == convertedPNG)

        #expect(listed.contains { $0.id == "Python" && !$0.isRegularApp })
        #expect(listed.contains { $0.id == "python" && !$0.isRegularApp })
        #expect(!listed.contains { $0.id == "sing-box" || $0.id == "xray" || $0.id == "MavlessokHelper" })
    }

    // MARK: - NetworkEventMonitor

    @Test("NetworkEventMonitor suppresses initial baseline, coalesces path bursts, prioritizes wake, and cleans up on stop")
    func networkEventMonitorDebouncesAndHandlesWake() async throws {
        let notificationCenter = NotificationCenter()
        let activeMonitors = OSAllocatedUnfairLock<[FakePathMonitor]>(initialState: [])
        let receivedEvents = OSAllocatedUnfairLock<[NetworkChangeReason]>(initialState: [])

        let monitor = NetworkEventMonitor(
            debounceInterval: .milliseconds(120),
            pathMonitorFactory: {
                let fake = FakePathMonitor()
                activeMonitors.withLock { $0.append(fake) }
                return fake
            },
            notificationCenter: notificationCenter
        )

        monitor.start { reason in
            receivedEvents.withLock { $0.append(reason) }
        }

        let firstFake = try #require(activeMonitors.withLock { $0.first })

        // 1. Initial baseline path update must NOT emit an event.
        let baseline = NetworkPathSnapshot(
            status: .satisfied,
            nonUtunInterfaces: ["wifi:en0"],
            nonUtunGateways: ["v4:192.168.1.1"],
            supportsIPv4: true,
            supportsIPv6: false
        )
        firstFake.emit(baseline)
        #expect(await waitUntilCondition { firstFake.deliveredCount >= 1 })
        try await Task.sleep(for: .milliseconds(160))
        #expect(receivedEvents.withLock { $0.isEmpty })

        // 2. Duplicate baseline update must NOT emit an event.
        firstFake.emit(baseline)
        #expect(await waitUntilCondition { firstFake.deliveredCount >= 2 })
        try await Task.sleep(for: .milliseconds(160))
        #expect(receivedEvents.withLock { $0.isEmpty })

        // 3. Burst of 3 rapid path changes coalesces into a single .pathChanged.
        firstFake.emit(NetworkPathSnapshot(status: .unsatisfied, nonUtunInterfaces: [], nonUtunGateways: [], supportsIPv4: false, supportsIPv6: false))
        firstFake.emit(NetworkPathSnapshot(status: .satisfied, nonUtunInterfaces: ["wiredEthernet:en5"], nonUtunGateways: ["v4:10.0.0.1"], supportsIPv4: true, supportsIPv6: false))
        firstFake.emit(NetworkPathSnapshot(status: .satisfied, nonUtunInterfaces: ["wiredEthernet:en5"], nonUtunGateways: ["v4:10.0.0.1"], supportsIPv4: true, supportsIPv6: true))

        #expect(await waitUntilCondition { receivedEvents.withLock { $0.count } >= 1 })
        try await Task.sleep(for: .milliseconds(150))
        #expect(receivedEvents.withLock { $0 } == [.pathChanged])

        // 4. Path change followed rapidly by wake notification coalesces into .wake.
        firstFake.emit(NetworkPathSnapshot(status: .satisfied, nonUtunInterfaces: ["wifi:en0"], nonUtunGateways: ["v4:192.168.1.1"], supportsIPv4: true, supportsIPv6: false))
        #expect(await waitUntilCondition { firstFake.deliveredCount >= 6 })
        notificationCenter.post(name: NSWorkspace.didWakeNotification, object: nil)

        #expect(await waitUntilCondition { receivedEvents.withLock { $0.count } >= 2 })
        try await Task.sleep(for: .milliseconds(150))
        #expect(receivedEvents.withLock { $0 } == [.pathChanged, .wake])

        // 5. stop() cancels pending timers, cancels monitor, and detaches wake observer.
        notificationCenter.post(name: NSWorkspace.didWakeNotification, object: nil)
        monitor.stop()
        #expect(firstFake.isCancelled)

        try await Task.sleep(for: .milliseconds(160))
        #expect(receivedEvents.withLock { $0 } == [.pathChanged, .wake])

        // Posting wake while stopped does nothing.
        notificationCenter.post(name: NSWorkspace.didWakeNotification, object: nil)
        try await Task.sleep(for: .milliseconds(150))
        #expect(receivedEvents.withLock { $0 } == [.pathChanged, .wake])

        // 6. Restarting creates a fresh PathMonitor, ignores callbacks from evicted monitor, and works again.
        monitor.start { reason in
            receivedEvents.withLock { $0.append(reason) }
        }
        #expect(activeMonitors.withLock { $0.count } == 2)
        let secondFake = try #require(activeMonitors.withLock { $0.last })
        secondFake.emit(baseline)
        #expect(await waitUntilCondition { secondFake.deliveredCount >= 1 })

        // Stale callback arriving from evicted firstFake must be ignored by monitorID guard.
        firstFake.emit(NetworkPathSnapshot(status: .unsatisfied, nonUtunInterfaces: [], nonUtunGateways: [], supportsIPv4: false, supportsIPv6: false), evenIfCancelled: true)
        #expect(await waitUntilCondition { firstFake.deliveredCount >= 7 })
        try await Task.sleep(for: .milliseconds(160))
        #expect(receivedEvents.withLock { $0 } == [.pathChanged, .wake])

        notificationCenter.post(name: NSWorkspace.didWakeNotification, object: nil)
        #expect(await waitUntilCondition { receivedEvents.withLock { $0.count } >= 3 })
        #expect(receivedEvents.withLock { $0 } == [.pathChanged, .wake, .wake])

        monitor.stop()
    }

    @Test("NetworkEventMonitor real NWPathMonitor start and stop lifecycle does not crash or hang")
    func networkEventMonitorRealLifecycle() async {
        let monitor = NetworkEventMonitor(debounceInterval: .milliseconds(50))
        monitor.start { _ in }
        try? await Task.sleep(for: .milliseconds(50))
        monitor.stop()
    }

    // MARK: - Round 1 Regression Tests

    @Test("BypassPingService handles concurrent cancellation safely without FD use-after-close")
    func bypassPingConcurrentCancellationSafety() async throws {
        let server = try LocalLoopbackTCPServer(ipv6: false)
        defer { server.stop() }

        let runner = MockSystemCommandRunner { executable, _, _ in
            if executable == "/sbin/route" {
                return (0, "  interface: en0\n", "")
            }
            return (1, "", "")
        }

        let service = BypassPingService(commandRunner: runner)
        let url = "hy2://pass@127.0.0.1:\(server.port),20000-30000"

        for _ in 0..<40 {
            let task = Task {
                await service.measurePing(profileURL: url)
            }
            await Task.yield()
            task.cancel()
            _ = await task.value
        }

        // Subsequent non-cancelled call must still succeed cleanly with no leaked/corrupted descriptors.
        let ms = try #require(await service.measurePing(profileURL: url))
        #expect(ms >= 1)
    }

    @Test("ProcessDiscoveryService excludes self from both regular apps and background processes when running as Mavlessok app")
    func processDiscoverySelfExclusionInAppAndBackgroundLists() async throws {
        let providerScopedService = ProcessDiscoveryService(
            selfBundleIdentifier: "com.mavlessok.app",
            selfExecutableName: "Mavlessok",
            selfPID: getpid(),
            regularAppsProvider: {
                [
                    DiscoveredProcess(
                        id: "Mavlessok",
                        name: "mavlessok",
                        isRegularApp: true,
                        bundleIdentifier: "com.mavlessok.app",
                        iconPNG: nil
                    ),
                    DiscoveredProcess(
                        id: "Safari",
                        name: "Safari",
                        isRegularApp: true,
                        bundleIdentifier: "com.apple.Safari",
                        iconPNG: nil
                    )
                ]
            },
            backgroundNamesProvider: {
                ["Mavlessok", "Python", "curl"]
            }
        )

        let mockedListed = await providerScopedService.listProcesses()
        #expect(mockedListed.map(\.id) == ["Safari", "curl", "Python"])
        #expect(!mockedListed.contains { $0.id == "Mavlessok" || $0.bundleIdentifier == "com.mavlessok.app" })

        // Verify live Darwin proc_listallpids / proc_pidpath skips self PID & executable when configured as com.mavlessok.app.
        var ownPathBuffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let pathLen = ownPathBuffer.withUnsafeMutableBufferPointer { buf -> Int32 in
            guard let base = buf.baseAddress else { return 0 }
            return Darwin.proc_pidpath(getpid(), base, UInt32(buf.count))
        }
        #expect(pathLen > 0)
        let ownPath = ownPathBuffer.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
        let ownBasename = URL(fileURLWithPath: ownPath).lastPathComponent
        #expect(!ownBasename.isEmpty)

        let liveSelfExcludedService = ProcessDiscoveryService(
            selfBundleIdentifier: "com.mavlessok.app",
            selfExecutableName: ownBasename,
            selfPID: getpid()
        )
        let liveListed = await liveSelfExcludedService.listProcesses()
        #expect(!liveListed.isEmpty)
        #expect(!liveListed.contains { $0.id == ownBasename })
    }

    @Test("NetworkEventMonitor concurrent start calls cancel prior monitors and do not leak wake observers")
    func networkEventMonitorConcurrentStartDoesNotLeak() async throws {
        let notificationCenter = NotificationCenter()
        let createdMonitors = OSAllocatedUnfairLock<[FakePathMonitor]>(initialState: [])
        let wakeEvents = OSAllocatedUnfairLock<Int>(initialState: 0)

        let monitor = NetworkEventMonitor(
            debounceInterval: .milliseconds(30),
            pathMonitorFactory: {
                let fake = FakePathMonitor()
                createdMonitors.withLock { $0.append(fake) }
                return fake
            },
            notificationCenter: notificationCenter
        )

        await withTaskGroup(of: Void.self) { group in
            for _ in 0..<16 {
                group.addTask {
                    monitor.start { reason in
                        if reason == .wake {
                            wakeEvents.withLock { $0 += 1 }
                        }
                    }
                }
            }
        }

        let monitors = createdMonitors.withLock { $0 }
        #expect(monitors.count == 16)
        let activeCount = monitors.filter { !$0.isCancelled }.count
        #expect(activeCount == 1)

        // Exactly one NotificationCenter observer must remain active -> 1 wake notification yields 1 event.
        notificationCenter.post(name: NSWorkspace.didWakeNotification, object: nil)
        #expect(await waitUntilCondition { wakeEvents.withLock { $0 } >= 1 })
        try await Task.sleep(for: .milliseconds(80))
        #expect(wakeEvents.withLock { $0 } == 1)

        monitor.stop()
        #expect(monitors.allSatisfy { $0.isCancelled })

        notificationCenter.post(name: NSWorkspace.didWakeNotification, object: nil)
        try await Task.sleep(for: .milliseconds(80))
        #expect(wakeEvents.withLock { $0 } == 1)
    }
}
