import AppKit
import CoreGraphics
import Darwin
import Foundation
import ImageIO
import MavlessokCore
import UniformTypeIdentifiers

/// Discovered running macOS application or background process for Split Tunneling rules (`docs/04` §2.3).
public struct DiscoveredProcess: Identifiable, Equatable, Hashable, Sendable {
    public let id: String
    public let name: String
    public let isRegularApp: Bool
    public let bundleIdentifier: String?
    public let iconPNG: Data?

    public init(
        id: String,
        name: String,
        isRegularApp: Bool,
        bundleIdentifier: String? = nil,
        iconPNG: Data? = nil
    ) {
        self.id = id
        self.name = name
        self.isRegularApp = isRegularApp
        self.bundleIdentifier = bundleIdentifier
        self.iconPNG = iconPNG
    }
}

/// Interface for discovering running GUI applications and background processes.
public protocol ProcessDiscovering: Sendable {
    func listProcesses() async -> [DiscoveredProcess]
    func listRegularAppIDs() async -> Set<String>
}

public extension ProcessDiscovering {
    func listRegularAppIDs() async -> Set<String> {
        let processes = await listProcesses()
        return Set(processes.filter(\.isRegularApp).map(\.id))
    }
}

/// Discovers running regular GUI apps via `NSWorkspace` (encoding bounded PNG icons)
/// and background processes via Darwin `proc_listallpids` / `proc_pidpath`,
/// preserving exact executable basename case (`darwin-core-findings.md` §3.2).
public final class ProcessDiscoveryService: ProcessDiscovering, Sendable {
    public static let defaultIconPixelSize: Int = 48

    private static let excludedExecutableNames: Set<String> = [
        "sing-box",
        "xray",
        "com.mavlessok.helper",
        "MavlessokHelper"
    ]
    private static let appBundleIdentifierToExclude = "com.mavlessok.app"
    private static let maxPIDCapacity = 65_536
    private static let pidPathBufferCapacity = 4 * Int(MAXPATHLEN)

    private struct RawRegularAppSnapshot: Sendable {
        let id: String
        let name: String
        let bundleIdentifier: String?
        let cgImage: CGImage?
        let fallbackPNG: Data?
    }

    internal struct SelfExclusionContext: Sendable {
        let pid: pid_t?
        let bundleIdentifier: String?
        let executableName: String?

        static var current: SelfExclusionContext {
            from(
                bundleIdentifier: Bundle.main.bundleIdentifier,
                executableName: Bundle.main.executableURL?.lastPathComponent,
                pid: Darwin.getpid()
            )
        }

        static func from(
            bundleIdentifier: String?,
            executableName: String?,
            pid: pid_t?
        ) -> SelfExclusionContext {
            guard bundleIdentifier == appBundleIdentifierToExclude else {
                return SelfExclusionContext(pid: nil, bundleIdentifier: nil, executableName: nil)
            }
            return SelfExclusionContext(
                pid: pid,
                bundleIdentifier: bundleIdentifier,
                executableName: nonEmptyTrimmed(executableName)
            )
        }
    }

    public let iconPixelSize: Int
    private let selfExclusion: SelfExclusionContext
    private let regularAppsProvider: (@Sendable () async -> [DiscoveredProcess])?
    private let backgroundNamesProvider: (@Sendable () async -> [String])?

    public init(
        iconPixelSize: Int = defaultIconPixelSize,
        regularAppsProvider: (@Sendable () async -> [DiscoveredProcess])? = nil,
        backgroundNamesProvider: (@Sendable () async -> [String])? = nil
    ) {
        self.iconPixelSize = max(16, min(256, iconPixelSize))
        self.selfExclusion = SelfExclusionContext.current
        self.regularAppsProvider = regularAppsProvider
        self.backgroundNamesProvider = backgroundNamesProvider
    }

    internal init(
        iconPixelSize: Int = defaultIconPixelSize,
        selfBundleIdentifier: String?,
        selfExecutableName: String?,
        selfPID: pid_t? = Darwin.getpid(),
        regularAppsProvider: (@Sendable () async -> [DiscoveredProcess])? = nil,
        backgroundNamesProvider: (@Sendable () async -> [String])? = nil
    ) {
        self.iconPixelSize = max(16, min(256, iconPixelSize))
        self.selfExclusion = SelfExclusionContext.from(
            bundleIdentifier: selfBundleIdentifier,
            executableName: selfExecutableName,
            pid: selfPID
        )
        self.regularAppsProvider = regularAppsProvider
        self.backgroundNamesProvider = backgroundNamesProvider
    }

    public func listProcesses() async -> [DiscoveredProcess] {
        async let regularAppsTask = fetchRegularApps()
        async let backgroundNamesTask = fetchBackgroundExecutableNames()

        let regularApps = await regularAppsTask
        let backgroundNames = await backgroundNamesTask
        return Self.mergeAndSort(
            regularApps: regularApps,
            backgroundNames: backgroundNames,
            selfExclusion: selfExclusion
        )
    }

    /// Lightweight query returning regular GUI app executable names without PNG icon encoding or `proc_listallpids`.
    public func listRegularAppIDs() async -> Set<String> {
        if let regularAppsProvider {
            let apps = await regularAppsProvider()
            return Set(apps.filter(\.isRegularApp).map(\.id))
        }
        let exclusion = selfExclusion
        return await MainActor.run {
            Self.collectRegularAppIDs(selfExclusion: exclusion)
        }
    }

    /// Converts an `NSImage` into a bounded square PNG `Data` payload.
    @MainActor
    public static func pngData(
        from image: NSImage,
        pixelSize: Int = defaultIconPixelSize
    ) -> Data? {
        let boundedSize = max(16, min(256, pixelSize))
        var proposedRect = NSRect(origin: .zero, size: NSSize(width: boundedSize, height: boundedSize))
        if let cgImage = image.cgImage(forProposedRect: &proposedRect, context: nil, hints: nil),
           let png = pngData(from: cgImage, pixelSize: boundedSize)
        {
            return png
        }
        return rasterizeFallbackPNG(from: image, pixelSize: boundedSize)
    }

    // MARK: - Regular Applications

    private func fetchRegularApps() async -> [DiscoveredProcess] {
        if let regularAppsProvider {
            return await regularAppsProvider()
        }

        let targetSize = iconPixelSize
        let exclusion = selfExclusion
        let snapshots = await MainActor.run {
            Self.captureRegularAppSnapshots(iconPixelSize: targetSize, selfExclusion: exclusion)
        }

        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let processes = snapshots.map { snapshot -> DiscoveredProcess in
                    let iconData = snapshot.fallbackPNG
                        ?? snapshot.cgImage.flatMap { Self.pngData(from: $0, pixelSize: targetSize) }
                    return DiscoveredProcess(
                        id: snapshot.id,
                        name: snapshot.name,
                        isRegularApp: true,
                        bundleIdentifier: snapshot.bundleIdentifier,
                        iconPNG: iconData
                    )
                }
                continuation.resume(returning: processes)
            }
        }
    }

    @MainActor
    private static func captureRegularAppSnapshots(
        iconPixelSize: Int,
        selfExclusion: SelfExclusionContext
    ) -> [RawRegularAppSnapshot] {
        let apps = NSWorkspace.shared.runningApplications
        var snapshots: [RawRegularAppSnapshot] = []
        snapshots.reserveCapacity(apps.count)

        for app in apps {
            guard app.activationPolicy == .regular, !app.isTerminated else {
                continue
            }
            if let excludedPID = selfExclusion.pid, app.processIdentifier == excludedPID {
                continue
            }
            if let excludedBundleID = selfExclusion.bundleIdentifier,
               app.bundleIdentifier == excludedBundleID
            {
                continue
            }

            let executableName = nonEmptyTrimmed(app.executableURL?.lastPathComponent)
            let localizedName = nonEmptyTrimmed(app.localizedName)
            guard let rawID = executableName ?? localizedName,
                  let normalizedID = try? ProcessRuleValidator.normalizeProcess(rawID),
                  !excludedExecutableNames.contains(normalizedID),
                  normalizedID != selfExclusion.executableName
            else {
                continue
            }

            let displayName: String
            if let localizedName,
               let normalizedDisplay = try? ProcessRuleValidator.normalizeProcess(localizedName)
            {
                displayName = normalizedDisplay
            } else {
                displayName = normalizedID
            }

            var cgImage: CGImage?
            var fallbackPNG: Data?
            if let icon = app.icon {
                var proposedRect = NSRect(origin: .zero, size: NSSize(width: iconPixelSize, height: iconPixelSize))
                cgImage = icon.cgImage(forProposedRect: &proposedRect, context: nil, hints: nil)
                if cgImage == nil {
                    fallbackPNG = rasterizeFallbackPNG(from: icon, pixelSize: iconPixelSize)
                }
            }

            snapshots.append(
                RawRegularAppSnapshot(
                    id: normalizedID,
                    name: displayName,
                    bundleIdentifier: nonEmptyTrimmed(app.bundleIdentifier),
                    cgImage: cgImage,
                    fallbackPNG: fallbackPNG
                )
            )
        }

        return snapshots
    }

    @MainActor
    private static func collectRegularAppIDs(selfExclusion: SelfExclusionContext) -> Set<String> {
        let apps = NSWorkspace.shared.runningApplications
        var result: Set<String> = []
        result.reserveCapacity(apps.count)

        for app in apps {
            guard app.activationPolicy == .regular, !app.isTerminated else {
                continue
            }
            if let excludedPID = selfExclusion.pid, app.processIdentifier == excludedPID {
                continue
            }
            if let excludedBundleID = selfExclusion.bundleIdentifier,
               app.bundleIdentifier == excludedBundleID
            {
                continue
            }

            let executableName = nonEmptyTrimmed(app.executableURL?.lastPathComponent)
            let localizedName = nonEmptyTrimmed(app.localizedName)
            guard let rawID = executableName ?? localizedName,
                  let normalizedID = try? ProcessRuleValidator.normalizeProcess(rawID),
                  !excludedExecutableNames.contains(normalizedID),
                  normalizedID != selfExclusion.executableName
            else {
                continue
            }
            result.insert(normalizedID)
        }
        return result
    }

    private static func pngData(from cgImage: CGImage, pixelSize: Int) -> Data? {
        let colorSpace = CGColorSpaceCreateDeviceRGB()
        let bitmapInfo = CGBitmapInfo.byteOrder32Big.rawValue | CGImageAlphaInfo.premultipliedLast.rawValue
        guard let context = CGContext(
            data: nil,
            width: pixelSize,
            height: pixelSize,
            bitsPerComponent: 8,
            bytesPerRow: 0,
            space: colorSpace,
            bitmapInfo: bitmapInfo
        ) else {
            return nil
        }

        context.interpolationQuality = .high
        context.clear(CGRect(x: 0, y: 0, width: pixelSize, height: pixelSize))
        context.draw(cgImage, in: CGRect(x: 0, y: 0, width: pixelSize, height: pixelSize))

        guard let resizedImage = context.makeImage() else {
            return nil
        }

        let mutableData = NSMutableData()
        guard let destination = CGImageDestinationCreateWithData(
            mutableData,
            UTType.png.identifier as CFString,
            1,
            nil
        ) else {
            return nil
        }
        CGImageDestinationAddImage(destination, resizedImage, nil)
        guard CGImageDestinationFinalize(destination), mutableData.length > 0 else {
            return nil
        }
        return mutableData as Data
    }

    @MainActor
    private static func rasterizeFallbackPNG(from image: NSImage, pixelSize: Int) -> Data? {
        guard !image.representations.isEmpty else {
            return nil
        }
        guard let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: pixelSize,
            pixelsHigh: pixelSize,
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        ) else {
            return nil
        }

        let pointSize = NSSize(width: pixelSize, height: pixelSize)
        rep.size = pointSize
        guard let graphicsContext = NSGraphicsContext(bitmapImageRep: rep) else {
            return nil
        }

        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = graphicsContext
        image.draw(
            in: NSRect(origin: .zero, size: pointSize),
            from: .zero,
            operation: .copy,
            fraction: 1.0
        )
        NSGraphicsContext.restoreGraphicsState()

        guard let data = rep.representation(using: .png, properties: [:]), !data.isEmpty else {
            return nil
        }
        return data
    }

    // MARK: - Background Processes (libproc)

    private func fetchBackgroundExecutableNames() async -> [String] {
        if let backgroundNamesProvider {
            return await backgroundNamesProvider()
        }

        let excludedPID = selfExclusion.pid
        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(returning: Self.discoverDarwinProcessBasenames(excludingPID: excludedPID))
            }
        }
    }

    internal static func discoverDarwinProcessBasenames(excludingPID: pid_t? = nil) -> [String] {
        let pids = listAllPIDs()
        guard !pids.isEmpty else {
            return []
        }

        var pathBuffer = [CChar](repeating: 0, count: pidPathBufferCapacity)
        var names: [String] = []
        names.reserveCapacity(pids.count)

        for pid in pids where pid > 0 {
            if let excludingPID, pid == excludingPID {
                continue
            }
            let pathLength = pathBuffer.withUnsafeMutableBufferPointer { buffer -> Int32 in
                guard let baseAddress = buffer.baseAddress else { return 0 }
                return Darwin.proc_pidpath(pid, baseAddress, UInt32(buffer.count))
            }
            guard pathLength > 0 else {
                continue
            }

            let fullPath = pathBuffer.withUnsafeBufferPointer { buffer -> String in
                guard let baseAddress = buffer.baseAddress else { return "" }
                return String(cString: baseAddress)
            }
            guard !fullPath.isEmpty else {
                continue
            }

            let basename = URL(fileURLWithPath: fullPath).lastPathComponent
            if !basename.isEmpty {
                names.append(basename)
            }
        }

        return names
    }

    private static func listAllPIDs() -> [pid_t] {
        // Note: on Darwin, proc_listallpids takes bufferSize in bytes and returns the number of pid_t elements.
        let estimatedCount = max(128, Int(Darwin.proc_listallpids(nil, 0)))
        var capacity = min(maxPIDCapacity, estimatedCount + 64)

        for _ in 0..<6 {
            var pids = [pid_t](repeating: 0, count: capacity)
            let byteCount = Int32(capacity * MemoryLayout<pid_t>.stride)
            let filledCount = Int(Darwin.proc_listallpids(&pids, byteCount))
            guard filledCount > 0 else {
                return []
            }
            if filledCount < capacity || capacity >= maxPIDCapacity {
                return Array(pids.prefix(min(filledCount, pids.count)))
            }
            capacity = min(maxPIDCapacity, capacity * 2)
        }

        return []
    }

    // MARK: - Merging & Sorting

    private static func mergeAndSort(
        regularApps: [DiscoveredProcess],
        backgroundNames: [String],
        selfExclusion: SelfExclusionContext
    ) -> [DiscoveredProcess] {
        var byID: [String: DiscoveredProcess] = [:]

        for app in regularApps {
            if let excludedBundleID = selfExclusion.bundleIdentifier,
               app.bundleIdentifier == excludedBundleID
            {
                continue
            }
            guard let normalizedID = try? ProcessRuleValidator.normalizeProcess(app.id),
                  !excludedExecutableNames.contains(normalizedID),
                  normalizedID != selfExclusion.executableName
            else {
                continue
            }

            let normalizedName = (try? ProcessRuleValidator.normalizeProcess(app.name)) ?? normalizedID
            let candidate = DiscoveredProcess(
                id: normalizedID,
                name: normalizedName,
                isRegularApp: true,
                bundleIdentifier: app.bundleIdentifier,
                iconPNG: app.iconPNG
            )

            if let existing = byID[normalizedID] {
                if existing.iconPNG == nil && candidate.iconPNG != nil {
                    byID[normalizedID] = candidate
                }
            } else {
                byID[normalizedID] = candidate
            }
        }

        for rawName in backgroundNames {
            guard let normalizedID = try? ProcessRuleValidator.normalizeProcess(rawName),
                  !excludedExecutableNames.contains(normalizedID),
                  normalizedID != selfExclusion.executableName,
                  byID[normalizedID] == nil
            else {
                continue
            }

            byID[normalizedID] = DiscoveredProcess(
                id: normalizedID,
                name: normalizedID,
                isRegularApp: false,
                bundleIdentifier: nil,
                iconPNG: nil
            )
        }

        return byID.values.sorted { lhs, rhs in
            if lhs.isRegularApp != rhs.isRegularApp {
                return lhs.isRegularApp
            }
            let nameOrder = lhs.name.localizedStandardCompare(rhs.name)
            if nameOrder != .orderedSame {
                return nameOrder == .orderedAscending
            }
            return lhs.id < rhs.id
        }
    }

    private static func nonEmptyTrimmed(_ value: String?) -> String? {
        guard let value else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}
