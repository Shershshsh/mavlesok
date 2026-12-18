import Foundation
import os

/// Abstraction over downloading binary payloads (such as `.srs` rule-set files).
public protocol RemoteDataFetcher: Sendable {
    func fetchData(from url: URL) async throws -> Data
}

/// Errors emitted by `URLSessionRemoteFetcher` during HTTP downloads.
public enum RemoteFetchError: Error, LocalizedError, Equatable, Sendable {
    case invalidHTTPResponse
    case httpStatus(Int)
    case payloadTooLarge(bytes: Int, limit: Int)
    case invalidUTF8Text

    public var errorDescription: String? {
        switch self {
        case .invalidHTTPResponse:
            return "Сервер вернул некорректный HTTP-ответ."
        case .httpStatus(let code):
            return "HTTP-запрос завершился со статусом \(code)."
        case .payloadTooLarge(let bytes, let limit):
            return "Размер ответа (\(bytes) байт) превышает допустимый лимит \(limit) байт."
        case .invalidUTF8Text:
            return "Загруженный текстовый файл не является корректным UTF-8."
        }
    }
}

/// Default `URLSession` fetcher enforcing a 10-second timeout and hard 32 MiB streaming cap (`docs/02` §5–6).
public final class URLSessionRemoteFetcher: RemoteDataFetcher, RemoteTextFetcher, Sendable {
    public static let defaultTimeoutSeconds: TimeInterval = 10
    public static let defaultMaxBytes: Int = 32 * 1024 * 1024

    public let timeoutSeconds: TimeInterval
    public let maxBytes: Int
    private let configurationFactory: @Sendable () -> URLSessionConfiguration

    public init(
        timeoutSeconds: TimeInterval = defaultTimeoutSeconds,
        maxBytes: Int = defaultMaxBytes,
        configurationFactory: (@Sendable () -> URLSessionConfiguration)? = nil
    ) {
        self.timeoutSeconds = timeoutSeconds
        self.maxBytes = maxBytes
        self.configurationFactory = configurationFactory ?? {
            let configuration = URLSessionConfiguration.ephemeral
            configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
            configuration.urlCache = nil
            return configuration
        }
    }

    public func fetchData(from url: URL) async throws -> Data {
        try Task.checkCancellation()

        let configuration = configurationFactory()
        configuration.timeoutIntervalForRequest = timeoutSeconds
        configuration.timeoutIntervalForResource = timeoutSeconds

        let request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeoutSeconds)

        let delegate = StreamingDownloadDelegate(maxBytes: maxBytes)
        let queue = OperationQueue()
        queue.maxConcurrentOperationCount = 1
        queue.name = "com.mavlessok.remote-fetcher"

        let session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: queue)

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let task = session.dataTask(with: request)
                delegate.attach(session: session, task: task, continuation: continuation)
                task.resume()
            }
        } onCancel: {
            delegate.cancel()
        }
    }

    public func fetchText(from url: URL) async throws -> String {
        let data = try await fetchData(from: url)
        guard let text = String(data: data, encoding: .utf8) else {
            throw RemoteFetchError.invalidUTF8Text
        }
        return text
    }

    private final class StreamingDownloadDelegate: NSObject, URLSessionDataDelegate, Sendable {
        private struct State: Sendable {
            var session: URLSession?
            var task: URLSessionDataTask?
            var continuation: CheckedContinuation<Data, Error>?
            var buffer = Data()
            var finished = false
            var cancelled = false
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
            enum Action {
                case none
                case alreadyCancelled
            }

            let action: Action = stateLock.withLock { state in
                state.session = session
                state.task = task
                if state.cancelled {
                    state.finished = true
                    return .alreadyCancelled
                }
                state.continuation = continuation
                return .none
            }

            if case .alreadyCancelled = action {
                session.invalidateAndCancel()
                continuation.resume(throwing: CancellationError())
            }
        }

        func cancel() {
            let taskToCancel: URLSessionDataTask? = stateLock.withLock { state in
                state.cancelled = true
                return state.task
            }
            taskToCancel?.cancel()
        }

        func urlSession(
            _ session: URLSession,
            dataTask: URLSessionDataTask,
            didReceive response: URLResponse,
            completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
        ) {
            guard let httpResponse = response as? HTTPURLResponse else {
                finish(with: .failure(RemoteFetchError.invalidHTTPResponse))
                completionHandler(.cancel)
                return
            }

            guard (200..<300).contains(httpResponse.statusCode) else {
                finish(with: .failure(RemoteFetchError.httpStatus(httpResponse.statusCode)))
                completionHandler(.cancel)
                return
            }

            let expectedLength = response.expectedContentLength
            if expectedLength > Int64(maxBytes) {
                let reported = Int(clamping: expectedLength)
                finish(with: .failure(RemoteFetchError.payloadTooLarge(bytes: reported, limit: maxBytes)))
                completionHandler(.cancel)
                return
            }

            completionHandler(.allow)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
            let exceededSize: Int? = stateLock.withLock { state in
                guard !state.finished else { return nil }
                let nextCount = state.buffer.count + data.count
                if nextCount > maxBytes {
                    return nextCount
                }
                state.buffer.append(data)
                return nil
            }

            if let exceededSize {
                finish(with: .failure(RemoteFetchError.payloadTooLarge(bytes: exceededSize, limit: maxBytes)))
                dataTask.cancel()
            }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
            if let error {
                finish(with: .failure(error))
            } else {
                let data = stateLock.withLock { $0.buffer }
                finish(with: .success(data))
            }
        }

        private func finish(with result: Result<Data, Error>) {
            let outcome: (CheckedContinuation<Data, Error>, URLSession?)? = stateLock.withLock { state in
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

/// Errors emitted while validating tags, downloading, or verifying `.srs` rule-set binaries.
public enum RuleSetError: Error, LocalizedError, Equatable, Sendable {
    case invalidRuleSetTag(String)
    case emptyPayload(tag: String)
    case payloadTooLarge(tag: String, bytes: Int, limit: Int)
    case singBoxBinaryMissing(String)
    case verificationFailed(tag: String, exitCode: Int32, detail: String)

    public var errorDescription: String? {
        switch self {
        case .invalidRuleSetTag(let tag):
            return "Некорректный тег rule-set: \(tag)."
        case .emptyPayload(let tag):
            return "Загружен пустой файл rule-set для тега \(tag)."
        case .payloadTooLarge(let tag, let bytes, let limit):
            return "Файл rule-set для тега \(tag) (\(bytes) байт) превышает лимит \(limit) байт."
        case .singBoxBinaryMissing(let path):
            return "Не найден исполняемый бинарник sing-box по пути: \(path)."
        case .verificationFailed(let tag, let exitCode, let detail):
            if detail.isEmpty {
                return "Проверка sing-box rule-set decompile для '\(tag)' завершилась с кодом \(exitCode)."
            }
            return "Проверка sing-box rule-set decompile для '\(tag)' завершилась с кодом \(exitCode): \(detail)."
        }
    }
}

/// Result of scanning `<dataDir>/geo-v1.13/{tag}.srs` for a `RoutingRules` configuration (`docs/02` §5).
public struct RuleSetResolution: Equatable, Hashable, Sendable {
    public let readyPaths: [String: String]
    public let missingRequired: [String]
    public let missingOptional: [String]
    public let staleTags: [String]

    public init(
        readyPaths: [String: String] = [:],
        missingRequired: [String] = [],
        missingOptional: [String] = [],
        staleTags: [String] = []
    ) {
        self.readyPaths = readyPaths
        self.missingRequired = missingRequired
        self.missingOptional = missingOptional
        self.staleTags = staleTags
    }
}

/// Manages local `.srs` rule-set caching, 24-hour TTL freshness checks, and `sing-box rule-set decompile` verification (`docs/02` §5).
public actor RuleSetManager {
    public static let cacheDirectoryName = "geo-v1.13"
    public static let ttlSeconds: TimeInterval = 24 * 60 * 60
    public static let maxDownloadBytes: Int = 32 * 1024 * 1024
    public static let adsRuleSetTag = "geosite-category-ads-all"
    public static let defaultDecompileTimeout: Duration = .seconds(30)

    public let decompileTimeout: Duration

    public init(decompileTimeout: Duration = RuleSetManager.defaultDecompileTimeout) {
        self.decompileTimeout = decompileTimeout
    }

    /// Returns `<dataDir>/geo-v1.13`.
    public nonisolated static func cacheDirectory(in dataDir: URL) -> URL {
        dataDir.appendingPathComponent(cacheDirectoryName, isDirectory: true)
    }

    /// Validates `tag` and returns its local cache file URL `<dataDir>/geo-v1.13/{tag}.srs`.
    public nonisolated static func srsURL(forTag tag: String, in dataDir: URL) throws -> URL {
        let resolved = try spec(forTag: tag)
        return cacheDirectory(in: dataDir).appendingPathComponent("\(resolved.tag).srs", isDirectory: false)
    }

    /// Parses and validates a canonical `geosite-*` or `geoip-*` tag into a `GeoRuleSetSpec`.
    public nonisolated static func spec(forTag tag: String) throws -> GeoRuleSetSpec {
        let normalized = tag.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let rawRule: String
        if normalized.hasPrefix("geosite-") {
            rawRule = "geosite:\(normalized.dropFirst("geosite-".count))"
        } else if normalized.hasPrefix("geoip-") {
            rawRule = "geoip:\(normalized.dropFirst("geoip-".count))"
        } else {
            throw RuleSetError.invalidRuleSetTag(tag)
        }

        do {
            let parsed = try GeoRuleValidator.normalizeAndValidate(rawRule)
            return GeoRuleSetSpec(kind: parsed.kind, name: parsed.name)
        } catch {
            throw RuleSetError.invalidRuleSetTag(tag)
        }
    }

    /// Resolves required, optional, ready, and >=24h stale `.srs` rule-sets on disk without network I/O.
    public func resolveRuleSets(
        rules: RoutingRules,
        dataDir: URL,
        now: Date = Date()
    ) -> RuleSetResolution {
        let tags = Self.targetTags(for: rules)
        let geoDir = Self.cacheDirectory(in: dataDir)
        let fileManager = FileManager.default

        var readyPaths: [String: String] = [:]
        var missingRequired: [String] = []
        var missingOptional: [String] = []
        var staleTags: [String] = []

        for tag in tags {
            let fileURL = geoDir.appendingPathComponent("\(tag).srs", isDirectory: false)
            var isDirectory: ObjCBool = false
            let attributes = try? fileManager.attributesOfItem(atPath: fileURL.path)
            let fileSize = (attributes?[.size] as? NSNumber)?.uint64Value ?? 0
            guard fileManager.fileExists(atPath: fileURL.path, isDirectory: &isDirectory),
                  !isDirectory.boolValue,
                  fileSize > 0
            else {
                if RuleSetClassification.isOptionalTag(tag) {
                    missingOptional.append(tag)
                } else {
                    missingRequired.append(tag)
                }
                continue
            }

            readyPaths[tag] = fileURL.path

            if let modificationDate = attributes?[.modificationDate] as? Date {
                if now.timeIntervalSince(modificationDate) >= Self.ttlSeconds {
                    staleTags.append(tag)
                }
            } else {
                staleTags.append(tag)
            }
        }

        return RuleSetResolution(
            readyPaths: readyPaths,
            missingRequired: missingRequired,
            missingOptional: missingOptional,
            staleTags: staleTags
        )
    }

    /// Downloads `.srs` payloads for `tags`, verifies each with `sing-box rule-set decompile`, and atomically updates the cache.
    public func downloadAndVerify(
        tags: [String],
        dataDir: URL,
        singBoxPath: String,
        fetcher: any RemoteDataFetcher = URLSessionRemoteFetcher()
    ) async -> [String: Result<URL, Error>] {
        let uniqueTags = deduplicatePreservingOrder(tags)
        guard !uniqueTags.isEmpty else {
            return [:]
        }

        let geoDir = Self.cacheDirectory(in: dataDir)
        do {
            try AtomicFileWriter.createDirectoryIfNeeded(geoDir, permissions: 0o755)
        } catch {
            return Dictionary(uniqueKeysWithValues: uniqueTags.map { ($0, .failure(error)) })
        }

        var results: [String: Result<URL, Error>] = [:]
        for tag in uniqueTags {
            if Task.isCancelled {
                results[tag] = .failure(CancellationError())
                continue
            }
            do {
                let savedURL = try await downloadAndVerifySingle(
                    tag: tag,
                    geoDir: geoDir,
                    singBoxPath: singBoxPath,
                    fetcher: fetcher
                )
                results[tag] = .success(savedURL)
            } catch let error as CancellationError {
                results[tag] = .failure(error)
            } catch {
                results[tag] = .failure(error)
            }
        }
        return results
    }

    /// Convenience overload accepting `GeoRuleSetSpec` values directly.
    public func downloadAndVerify(
        specs: [GeoRuleSetSpec],
        dataDir: URL,
        singBoxPath: String,
        fetcher: any RemoteDataFetcher = URLSessionRemoteFetcher()
    ) async -> [String: Result<URL, Error>] {
        await downloadAndVerify(
            tags: specs.map(\.tag),
            dataDir: dataDir,
            singBoxPath: singBoxPath,
            fetcher: fetcher
        )
    }

    private func downloadAndVerifySingle(
        tag: String,
        geoDir: URL,
        singBoxPath: String,
        fetcher: any RemoteDataFetcher
    ) async throws -> URL {
        let resolvedSpec = try Self.spec(forTag: tag)
        guard let remoteURL = URL(string: resolvedSpec.srsURLString) else {
            throw RuleSetError.invalidRuleSetTag(tag)
        }

        let data = try await fetcher.fetchData(from: remoteURL)
        guard !data.isEmpty else {
            throw RuleSetError.emptyPayload(tag: resolvedSpec.tag)
        }
        guard data.count <= Self.maxDownloadBytes else {
            throw RuleSetError.payloadTooLarge(
                tag: resolvedSpec.tag,
                bytes: data.count,
                limit: Self.maxDownloadBytes
            )
        }

        guard FileManager.default.isExecutableFile(atPath: singBoxPath) else {
            throw RuleSetError.singBoxBinaryMissing(singBoxPath)
        }

        let destinationURL = geoDir.appendingPathComponent("\(resolvedSpec.tag).srs", isDirectory: false)
        let candidateURL = try AtomicFileWriter.writeTempFile(data: data, nextTo: destinationURL)
        let decompileOutputURL = geoDir.appendingPathComponent(
            ".\(resolvedSpec.tag).decompile.\(UUID().uuidString).json",
            isDirectory: false
        )

        var committed = false
        defer {
            try? FileManager.default.removeItem(at: decompileOutputURL)
            if !committed {
                try? FileManager.default.removeItem(at: candidateURL)
            }
        }

        let processResult: ProcessCommandOutput
        do {
            processResult = try await Self.runSingBoxDecompile(
                singBoxPath: singBoxPath,
                candidateURL: candidateURL,
                outputURL: decompileOutputURL,
                timeout: decompileTimeout
            )
        } catch let error as ProcessCommandError {
            throw RuleSetError.verificationFailed(
                tag: resolvedSpec.tag,
                exitCode: -1,
                detail: error.localizedDescription
            )
        }

        guard processResult.exitCode == 0,
              FileManager.default.fileExists(atPath: decompileOutputURL.path) else {
            let detail = processResult.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            throw RuleSetError.verificationFailed(
                tag: resolvedSpec.tag,
                exitCode: processResult.exitCode,
                detail: detail
            )
        }

        try AtomicFileWriter.commitTempFile(candidateURL, to: destinationURL)
        committed = true
        return destinationURL
    }

    private nonisolated static func targetTags(for rules: RoutingRules) -> [String] {
        var tags: [String] = [adsRuleSetTag]
        var seen: Set<String> = [adsRuleSetTag]

        guard rules.routingMode == .rule else {
            return tags
        }

        for rawGeoRule in rules.geoRules {
            guard let parsed = try? GeoRuleValidator.parseEntry(rawGeoRule),
                  let spec = parsed.associatedRuleSetSpec else {
                continue
            }
            if seen.insert(spec.tag).inserted {
                tags.append(spec.tag)
            }
        }
        return tags
    }

    private func deduplicatePreservingOrder(_ tags: [String]) -> [String] {
        var seen: Set<String> = []
        var result: [String] = []
        result.reserveCapacity(tags.count)
        for tag in tags where seen.insert(tag).inserted {
            result.append(tag)
        }
        return result
    }

    /// Verifies that a compiled binary `.srs` rule-set decompiles cleanly via `sing-box rule-set decompile`.
    public nonisolated static func verifyCompiledRuleSet(
        at candidateURL: URL,
        singBoxPath: String,
        timeout: Duration = defaultDecompileTimeout
    ) async -> Bool {
        guard FileManager.default.isExecutableFile(atPath: singBoxPath) else {
            return false
        }
        let outputURL = FileManager.default.temporaryDirectory
            .appendingPathComponent(".srs-verify-\(UUID().uuidString).json", isDirectory: false)
        defer {
            try? FileManager.default.removeItem(at: outputURL)
        }
        guard let result = try? await runSingBoxDecompile(
            singBoxPath: singBoxPath,
            candidateURL: candidateURL,
            outputURL: outputURL,
            timeout: timeout
        ) else {
            return false
        }
        return result.exitCode == 0 && FileManager.default.fileExists(atPath: outputURL.path)
    }

    private nonisolated static func runSingBoxDecompile(
        singBoxPath: String,
        candidateURL: URL,
        outputURL: URL,
        timeout: Duration = defaultDecompileTimeout
    ) async throws -> ProcessCommandOutput {
        try await ProcessCommandRunner.run(
            singBoxPath,
            arguments: [
                "rule-set",
                "decompile",
                candidateURL.path,
                "--output",
                outputURL.path
            ],
            timeout: timeout
        )
    }
}
