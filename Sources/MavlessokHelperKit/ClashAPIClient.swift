import Foundation
import MavlessokCore

/// Abstraction over fetching live connection snapshots from `sing-box` Clash API (`docs/01` §6.3).
public protocol ClashAPIFetching: Sendable {
    func fetchConnections(port: UInt16, secret: String) async throws -> [ConnectionSnapshot]
}

/// Errors emitted by `ClashAPIClient` when querying `127.0.0.1:<port>/connections`.
public enum ClashAPIError: Error, LocalizedError, Equatable, Sendable {
    case invalidPort(UInt16)
    case invalidTimeout(TimeInterval)
    case invalidURL(port: UInt16)
    case invalidHTTPResponse
    case httpStatus(Int)
    case invalidPayload(String)

    public var errorDescription: String? {
        switch self {
        case .invalidPort(let port):
            return "Invalid Clash API port \(port)."
        case .invalidTimeout(let timeout):
            return "Invalid Clash API timeout \(timeout)s."
        case .invalidURL(let port):
            return "Could not construct Clash API URL for port \(port)."
        case .invalidHTTPResponse:
            return "Clash API returned a non-HTTP response."
        case .httpStatus(let statusCode):
            return "Clash API returned HTTP status \(statusCode)."
        case .invalidPayload(let detail):
            return "Failed to decode Clash API connections payload: \(detail)"
        }
    }
}

/// Local HTTP client querying `sing-box` Clash API `/connections` on `127.0.0.1:<port>`.
/// Explicitly clears `connectionProxyDictionary = [:]` so loopback API requests bypass any system proxy.
public final class ClashAPIClient: ClashAPIFetching, Sendable {
    public static let defaultTimeoutSeconds: TimeInterval = 2.0

    public let timeoutSeconds: TimeInterval
    private let configurationFactory: @Sendable () -> URLSessionConfiguration

    private struct ConnectionsEnvelope: Decodable {
        let connections: [ConnectionSnapshot]?
    }

    public init(
        timeoutSeconds: TimeInterval = defaultTimeoutSeconds,
        configurationFactory: (@Sendable () -> URLSessionConfiguration)? = nil
    ) {
        self.timeoutSeconds = timeoutSeconds
        self.configurationFactory = configurationFactory ?? {
            Self.makeSessionConfiguration(timeoutSeconds: timeoutSeconds)
        }
    }

    /// Builds an ephemeral `URLSessionConfiguration` with proxies disabled and a 2s timeout.
    public static func makeSessionConfiguration(
        timeoutSeconds: TimeInterval = defaultTimeoutSeconds
    ) -> URLSessionConfiguration {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.connectionProxyDictionary = [:]
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.urlCache = nil
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.timeoutIntervalForRequest = timeoutSeconds
        configuration.timeoutIntervalForResource = timeoutSeconds
        return configuration
    }

    public func fetchConnections(port: UInt16, secret: String) async throws -> [ConnectionSnapshot] {
        try Task.checkCancellation()

        guard port > 0 else {
            throw ClashAPIError.invalidPort(port)
        }
        guard timeoutSeconds > 0, timeoutSeconds.isFinite else {
            throw ClashAPIError.invalidTimeout(timeoutSeconds)
        }
        guard let url = URL(string: "http://127.0.0.1:\(port)/connections") else {
            throw ClashAPIError.invalidURL(port: port)
        }

        var request = URLRequest(
            url: url,
            cachePolicy: .reloadIgnoringLocalCacheData,
            timeoutInterval: timeoutSeconds
        )
        request.httpMethod = "GET"
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if !secret.isEmpty {
            request.setValue("Bearer \(secret)", forHTTPHeaderField: "Authorization")
        }

        let configuration = configurationFactory()
        // Enforce proxy bypass and request timeout even if a custom factory supplies a configuration.
        configuration.connectionProxyDictionary = [:]
        configuration.timeoutIntervalForRequest = timeoutSeconds
        configuration.timeoutIntervalForResource = timeoutSeconds

        let session = URLSession(configuration: configuration)
        defer { session.finishTasksAndInvalidate() }

        let (data, response) = try await session.data(for: request)
        guard let httpResponse = response as? HTTPURLResponse else {
            throw ClashAPIError.invalidHTTPResponse
        }
        guard (200..<300).contains(httpResponse.statusCode) else {
            throw ClashAPIError.httpStatus(httpResponse.statusCode)
        }

        do {
            let envelope = try JSONDecoder().decode(ConnectionsEnvelope.self, from: data)
            return envelope.connections ?? []
        } catch {
            throw ClashAPIError.invalidPayload(error.localizedDescription)
        }
    }
}
