import Foundation
import MavlessokCore
import os

/// Abstraction over fetching the current public IP address via direct HTTP requests (`docs/03` §5.1).
public protocol ExternalIPFetching: Sendable {
    func fetchCurrentIP() async -> String?
}

/// Queries external IP endpoints sequentially without system proxies or HTTP redirects,
/// enforcing a 3-second timeout and a hard 256-byte response limit (`docs/03` §5.1).
public final class ExternalIPService: ExternalIPFetching, Sendable {
    public static let defaultEndpoints: [URL] = [
        URL(string: "https://api.ipify.org")!,
        URL(string: "https://ifconfig.me/ip")!,
        URL(string: "https://icanhazip.com")!,
        URL(string: "https://api64.ipify.org")!
    ]
    public static let defaultTimeoutSeconds: TimeInterval = 3.0
    public static let defaultMaxBytes: Int = 256

    public let endpoints: [URL]
    public let timeoutSeconds: TimeInterval
    public let maxBytes: Int
    private let configurationFactory: @Sendable () -> URLSessionConfiguration

    public init(
        endpoints: [URL] = defaultEndpoints,
        timeoutSeconds: TimeInterval = defaultTimeoutSeconds,
        maxBytes: Int = defaultMaxBytes,
        configurationFactory: (@Sendable () -> URLSessionConfiguration)? = nil
    ) {
        self.endpoints = endpoints
        self.timeoutSeconds = timeoutSeconds
        self.maxBytes = maxBytes
        self.configurationFactory = configurationFactory ?? {
            Self.makeSessionConfiguration(timeoutSeconds: timeoutSeconds)
        }
    }

    /// Builds an ephemeral `URLSessionConfiguration` with proxies disabled, cookies/cache disabled,
    /// and a 3-second request/resource timeout.
    public static func makeSessionConfiguration(
        timeoutSeconds: TimeInterval = defaultTimeoutSeconds
    ) -> URLSessionConfiguration {
        let configuration = URLSessionConfiguration.ephemeral
        applySecurityAndTimeoutSettings(to: configuration, timeoutSeconds: timeoutSeconds)
        return configuration
    }

    public func fetchCurrentIP() async -> String? {
        guard timeoutSeconds > 0, timeoutSeconds.isFinite, maxBytes > 0 else {
            return nil
        }

        for endpoint in endpoints {
            if Task.isCancelled {
                return nil
            }
            if let ip = await fetchIP(from: endpoint) {
                return ip
            }
        }
        return nil
    }

    private func fetchIP(from url: URL) async -> String? {
        guard !Task.isCancelled else { return nil }

        let configuration = configurationFactory()
        Self.applySecurityAndTimeoutSettings(to: configuration, timeoutSeconds: timeoutSeconds)

        var request = URLRequest(
            url: url,
            cachePolicy: .reloadIgnoringLocalCacheData,
            timeoutInterval: timeoutSeconds
        )
        request.httpMethod = "GET"
        request.setValue("text/plain", forHTTPHeaderField: "Accept")

        let delegate = StreamingIPDelegate(maxBytes: maxBytes)
        let queue = OperationQueue()
        queue.maxConcurrentOperationCount = 1
        queue.name = "com.mavlessok.app.external-ip"

        let session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: queue)

        do {
            let data = try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    let task = session.dataTask(with: request)
                    delegate.attach(session: session, task: task, continuation: continuation)
                    task.resume()
                }
            } onCancel: {
                delegate.cancel()
            }

            guard let text = String(data: data, encoding: .utf8) else {
                return nil
            }
            return SystemNetworkParsers.parseExternalIP(text)
        } catch {
            return nil
        }
    }

    private static func applySecurityAndTimeoutSettings(
        to configuration: URLSessionConfiguration,
        timeoutSeconds: TimeInterval
    ) {
        configuration.connectionProxyDictionary = [:]
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.urlCache = nil
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.timeoutIntervalForRequest = timeoutSeconds
        configuration.timeoutIntervalForResource = timeoutSeconds
    }

    private enum FetchRejection: Error, Sendable {
        case invalidHTTPResponse
        case unexpectedStatus(Int)
        case redirectBlocked
        case payloadTooLarge
    }

    private final class StreamingIPDelegate: NSObject, URLSessionDataDelegate, Sendable {
        private struct State: Sendable {
            var session: URLSession?
            var task: URLSessionDataTask?
            var continuation: CheckedContinuation<Data, Error>?
            var buffer = Data()
            var finished = false
            var cancelled = false
            var redirectBlocked = false
        }

        private let maxBytes: Int
        private let stateLock = OSAllocatedUnfairLock<State>(initialState: State())

        init(maxBytes: Int) {
            self.maxBytes = maxBytes
        }

        func attach(
            session: URLSession,
            task: URLSessionDataTask,
            continuation: CheckedContinuation<Data, Error>
        ) {
            let alreadyCancelled = stateLock.withLock { state -> Bool in
                state.session = session
                state.task = task
                if state.cancelled {
                    state.finished = true
                    return true
                }
                state.continuation = continuation
                return false
            }

            if alreadyCancelled {
                session.invalidateAndCancel()
                continuation.resume(throwing: CancellationError())
            }
        }

        func cancel() {
            let taskToCancel = stateLock.withLock { state -> URLSessionDataTask? in
                state.cancelled = true
                return state.task
            }
            taskToCancel?.cancel()
        }

        func urlSession(
            _ session: URLSession,
            task: URLSessionTask,
            willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest,
            completionHandler: @escaping (URLRequest?) -> Void
        ) {
            stateLock.withLock { state in
                state.redirectBlocked = true
            }
            completionHandler(nil)
            finish(with: .failure(FetchRejection.redirectBlocked))
            task.cancel()
        }

        func urlSession(
            _ session: URLSession,
            dataTask: URLSessionDataTask,
            didReceive response: URLResponse,
            completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
        ) {
            let blockedRedirect = stateLock.withLock { $0.redirectBlocked }
            if blockedRedirect {
                finish(with: .failure(FetchRejection.redirectBlocked))
                completionHandler(.cancel)
                return
            }

            guard let httpResponse = response as? HTTPURLResponse else {
                finish(with: .failure(FetchRejection.invalidHTTPResponse))
                completionHandler(.cancel)
                return
            }

            guard (200..<300).contains(httpResponse.statusCode) else {
                finish(with: .failure(FetchRejection.unexpectedStatus(httpResponse.statusCode)))
                completionHandler(.cancel)
                return
            }

            if response.expectedContentLength > Int64(maxBytes) {
                finish(with: .failure(FetchRejection.payloadTooLarge))
                completionHandler(.cancel)
                return
            }

            completionHandler(.allow)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
            let exceeded = stateLock.withLock { state -> Bool in
                guard !state.finished, !state.redirectBlocked else { return false }
                if state.buffer.count + data.count > maxBytes {
                    return true
                }
                state.buffer.append(data)
                return false
            }

            if exceeded {
                finish(with: .failure(FetchRejection.payloadTooLarge))
                dataTask.cancel()
            }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
            if let error {
                finish(with: .failure(error))
                return
            }

            let outcome = stateLock.withLock { state -> Result<Data, Error> in
                if state.redirectBlocked {
                    return .failure(FetchRejection.redirectBlocked)
                }
                return .success(state.buffer)
            }
            finish(with: outcome)
        }

        private func finish(with result: Result<Data, Error>) {
            let outcome = stateLock.withLock { state -> (CheckedContinuation<Data, Error>, URLSession?)? in
                guard !state.finished, let continuation = state.continuation else {
                    return nil
                }
                state.finished = true
                state.continuation = nil
                let session = state.session
                state.session = nil
                state.task = nil
                return (continuation, session)
            }

            guard let (continuation, session) = outcome else {
                return
            }

            session?.finishTasksAndInvalidate()
            continuation.resume(with: result)
        }
    }
}
