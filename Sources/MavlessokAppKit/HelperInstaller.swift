import Darwin
import Foundation
import MavlessokCore

/// Standard macOS filesystem paths and LaunchDaemon metadata for `MavlessokHelper` (`docs/05` §6.1).
public struct HelperInstallPaths: Equatable, Sendable {
    public static let standard = HelperInstallPaths()
    public static let appBundleIdentifier = "com.mavlessok.app"
    public static let defaultHelperLabel = "com.mavlessok.helper"
    public static let defaultHelperVersion = "1.0.0"
    public static let defaultHelperBinaryPath = "/Library/PrivilegedHelperTools/com.mavlessok.helper"
    public static let defaultApplicationSupportDirectory = "/Library/Application Support/com.mavlessok.helper"
    public static let defaultCoresDirectory = "/Library/Application Support/com.mavlessok.helper/bin"
    public static let defaultStateDirectory = "/Library/Application Support/com.mavlessok.helper"
    public static let defaultLogsDirectory = "/Library/Logs/mavlessok-helper"
    public static let defaultLaunchDaemonPlistPath = "/Library/LaunchDaemons/com.mavlessok.helper.plist"
    public static let defaultInstalledApplicationPrefix = "/Applications/Mavlessok.app/"

    public let label: String
    public let helperBinaryPath: String
    public let applicationSupportDirectory: String
    public let coresDirectory: String
    public let stateDirectory: String
    public let logsDirectory: String
    public let socketDirectory: String
    public let socketPath: String
    public let launchDaemonPlistPath: String
    public let installedApplicationPrefix: String

    public init(
        label: String = defaultHelperLabel,
        helperBinaryPath: String = defaultHelperBinaryPath,
        applicationSupportDirectory: String = defaultApplicationSupportDirectory,
        coresDirectory: String = defaultCoresDirectory,
        stateDirectory: String = defaultStateDirectory,
        logsDirectory: String = defaultLogsDirectory,
        socketDirectory: String = IPCProtocolConstants.socketDirectoryPath,
        socketPath: String = IPCProtocolConstants.socketPath,
        launchDaemonPlistPath: String = defaultLaunchDaemonPlistPath,
        installedApplicationPrefix: String = defaultInstalledApplicationPrefix
    ) {
        self.label = label
        self.helperBinaryPath = helperBinaryPath
        self.applicationSupportDirectory = applicationSupportDirectory
        self.coresDirectory = coresDirectory
        self.stateDirectory = stateDirectory
        self.logsDirectory = logsDirectory
        self.socketDirectory = socketDirectory
        self.socketPath = socketPath
        self.launchDaemonPlistPath = launchDaemonPlistPath
        self.installedApplicationPrefix = installedApplicationPrefix
    }

    public var launchdServiceTarget: String {
        "system/\(label)"
    }

    public var helperToolsDirectory: String {
        URL(fileURLWithPath: helperBinaryPath, isDirectory: false).deletingLastPathComponent().path
    }

    public var launchDaemonsDirectory: String {
        URL(fileURLWithPath: launchDaemonPlistPath, isDirectory: false).deletingLastPathComponent().path
    }

    public var standardOutPath: String {
        logFile("launchd-stdout.log")
    }

    public var standardErrorPath: String {
        logFile("launchd-stderr.log")
    }

    public var installedSingBoxPath: String { coreFile("sing-box") }
    public var installedXrayPath: String { coreFile("xray") }
    public var installedGeositeDataPath: String { coreFile("geosite.dat") }
    public var installedGeoipDataPath: String { coreFile("geoip.dat") }
    public var installedInsideBaseListPath: String { coreFile("inside_base.lst") }
    public var installedOutsideBaseListPath: String { coreFile("outside_base.lst") }

    private func logFile(_ name: String) -> String {
        URL(fileURLWithPath: logsDirectory, isDirectory: true)
            .appendingPathComponent(name, isDirectory: false)
            .path
    }

    private func coreFile(_ name: String) -> String {
        URL(fileURLWithPath: coresDirectory, isDirectory: true)
            .appendingPathComponent(name, isDirectory: false)
            .path
    }
}

/// Source paths inside `Mavlessok.app` for the privileged helper, core binaries, geodata, and Russia Pack lists.
public struct HelperBundlePaths: Equatable, Sendable {
    public let helperBinaryPath: String
    public let singBoxBinaryPath: String
    public let xrayBinaryPath: String
    public let geositeDataPath: String
    public let geoipDataPath: String
    public let insideBaseListPath: String?
    public let outsideBaseListPath: String?

    public init(
        helperBinaryPath: String,
        singBoxBinaryPath: String,
        xrayBinaryPath: String,
        geositeDataPath: String,
        geoipDataPath: String,
        insideBaseListPath: String? = nil,
        outsideBaseListPath: String? = nil
    ) {
        self.helperBinaryPath = helperBinaryPath
        self.singBoxBinaryPath = singBoxBinaryPath
        self.xrayBinaryPath = xrayBinaryPath
        self.geositeDataPath = geositeDataPath
        self.geoipDataPath = geoipDataPath
        self.insideBaseListPath = insideBaseListPath
        self.outsideBaseListPath = outsideBaseListPath
    }
}

/// Errors emitted when discovering bundle artifacts or running privileged `LaunchDaemon` installation/uninstallation.
public enum HelperInstallerError: Error, LocalizedError, Equatable, Sendable {
    case missingBundleArtifact(artifact: String, searchedPaths: [String])
    case invalidInstallPath(name: String, path: String)
    case invalidBundlePath(name: String, path: String)
    case userCancelled
    case installFailed(exitCode: Int32, message: String)
    case uninstallFailed(exitCode: Int32, message: String)

    public var errorDescription: String? {
        switch self {
        case .missingBundleArtifact(let artifact, let searchedPaths):
            let locations = searchedPaths.joined(separator: ", ")
            return "Missing packaged helper artifact '\(artifact)' inside application bundle (searched: \(locations))."
        case .invalidInstallPath(let name, let path):
            return "Invalid system install path for '\(name)': '\(path)'."
        case .invalidBundlePath(let name, let path):
            return "Invalid bundle artifact path for '\(name)': '\(path)'."
        case .userCancelled:
            return "Administrator authentication was canceled."
        case .installFailed(let exitCode, let message):
            return "Failed to install mavlessok helper (exit code \(exitCode)): \(message)"
        case .uninstallFailed(let exitCode, let message):
            return "Failed to uninstall mavlessok helper (exit code \(exitCode)): \(message)"
        }
    }
}

/// Installs, updates, and uninstalls the `com.mavlessok.helper` `LaunchDaemon` via `osascript` privilege escalation (`docs/05` §6.1).
public enum HelperInstaller: Sendable {
    public static let defaultAuthorizationTimeout: Duration = .seconds(120)

    private enum PrivilegedOperation {
        case install
        case uninstall
    }

    /// Returns `true` when the helper executable and `LaunchDaemon` plist are present as regular files at the expected locations.
    public static func isInstalled(
        at installPaths: HelperInstallPaths = .standard,
        fileManager: FileManager = .default
    ) -> Bool {
        var helperIsDirectory: ObjCBool = false
        let helperExists = fileManager.fileExists(
            atPath: installPaths.helperBinaryPath,
            isDirectory: &helperIsDirectory
        ) && !helperIsDirectory.boolValue && fileManager.isExecutableFile(atPath: installPaths.helperBinaryPath)

        var plistIsDirectory: ObjCBool = false
        let plistExists = fileManager.fileExists(
            atPath: installPaths.launchDaemonPlistPath,
            isDirectory: &plistIsDirectory
        ) && !plistIsDirectory.boolValue

        return helperExists && plistExists
    }

    /// Resolves the app version string reported to `MavlessokHelper --helper-version` from `Mavlessok.app`'s `Info.plist`.
    public static func resolveAppVersion(in bundle: Bundle = .main) -> String {
        if bundle.bundleIdentifier == HelperInstallPaths.appBundleIdentifier,
           let version = bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
        {
            let trimmed = version.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                return trimmed
            }
        }
        return HelperInstallPaths.defaultHelperVersion
    }

    /// Locates all packaged helper binaries, geodata, and embedded Russia Pack `.lst` files inside `bundle`.
    public static func resolveBundlePaths(
        in bundle: Bundle = .main,
        requireRussiaPackLists: Bool = true
    ) throws -> HelperBundlePaths {
        try resolveBundlePaths(
            bundleURL: bundle.bundleURL,
            resourceURL: bundle.resourceURL,
            requireRussiaPackLists: requireRussiaPackLists
        )
    }

    /// Locates all packaged helper binaries, geodata, and embedded Russia Pack `.lst` files inside `bundleURL`.
    public static func resolveBundlePaths(
        bundleURL: URL,
        resourceURL: URL? = nil,
        requireRussiaPackLists: Bool = true
    ) throws -> HelperBundlePaths {
        let fileManager = FileManager.default
        let contentsDir = bundleURL.appendingPathComponent("Contents", isDirectory: true)
        let helpersDir = contentsDir.appendingPathComponent("Helpers", isDirectory: true)
        let macOSDir = contentsDir.appendingPathComponent("MacOS", isDirectory: true)
        let defaultResourcesDir = contentsDir.appendingPathComponent("Resources", isDirectory: true)

        var resourceRoots = [defaultResourcesDir]
        if let resourceURL, resourceURL.standardizedFileURL != defaultResourcesDir.standardizedFileURL {
            resourceRoots.append(resourceURL)
        }

        let helperPath = try resolveRequiredArtifact(
            named: "com.mavlessok.helper",
            candidates: [
                helpersDir.appendingPathComponent("com.mavlessok.helper", isDirectory: false).path,
                macOSDir.appendingPathComponent("com.mavlessok.helper", isDirectory: false).path
            ] + resourceRoots.map {
                $0.appendingPathComponent("com.mavlessok.helper", isDirectory: false).path
            },
            fileManager: fileManager
        )

        let singBoxPath = try resolveRequiredArtifact(
            named: "sing-box",
            candidates: resourceRoots.map {
                $0.appendingPathComponent("sing-box", isDirectory: false).path
            } + [
                helpersDir.appendingPathComponent("sing-box", isDirectory: false).path
            ],
            fileManager: fileManager
        )

        let xrayPath = try resolveRequiredArtifact(
            named: "xray",
            candidates: resourceRoots.map {
                $0.appendingPathComponent("xray", isDirectory: false).path
            } + [
                helpersDir.appendingPathComponent("xray", isDirectory: false).path
            ],
            fileManager: fileManager
        )

        let geositePath = try resolveRequiredArtifact(
            named: "geosite.dat",
            candidates: resourceRoots.map {
                $0.appendingPathComponent("geosite.dat", isDirectory: false).path
            },
            fileManager: fileManager
        )

        let geoipPath = try resolveRequiredArtifact(
            named: "geoip.dat",
            candidates: resourceRoots.map {
                $0.appendingPathComponent("geoip.dat", isDirectory: false).path
            },
            fileManager: fileManager
        )

        let insideCandidates = resourceListCandidates(
            fileName: "inside_base.lst",
            bundleURL: bundleURL,
            resourceRoots: resourceRoots
        )
        let outsideCandidates = resourceListCandidates(
            fileName: "outside_base.lst",
            bundleURL: bundleURL,
            resourceRoots: resourceRoots
        )

        let insideBasePath: String?
        let outsideBasePath: String?
        if requireRussiaPackLists {
            insideBasePath = try resolveRequiredArtifact(
                named: "inside_base.lst",
                candidates: insideCandidates,
                fileManager: fileManager
            )
            outsideBasePath = try resolveRequiredArtifact(
                named: "outside_base.lst",
                candidates: outsideCandidates,
                fileManager: fileManager
            )
        } else {
            insideBasePath = firstExistingRegularFile(in: insideCandidates, fileManager: fileManager)
            outsideBasePath = firstExistingRegularFile(in: outsideCandidates, fileManager: fileManager)
        }

        return HelperBundlePaths(
            helperBinaryPath: helperPath,
            singBoxBinaryPath: singBoxPath,
            xrayBinaryPath: xrayPath,
            geositeDataPath: geositePath,
            geoipDataPath: geoipPath,
            insideBaseListPath: insideBasePath,
            outsideBaseListPath: outsideBasePath
        )
    }

    /// Computes deduplicated `--allowed-client-prefix` values covering `/Applications/Mavlessok.app/` and the active `.app` bundle.
    public static func defaultAllowedClientPrefixes(
        for bundleURL: URL = Bundle.main.bundleURL,
        installedApplicationPrefix: String = HelperInstallPaths.defaultInstalledApplicationPrefix
    ) -> [String] {
        var candidates: [String] = []
        if let normalizedInstalled = normalizeDirectoryPrefix(installedApplicationPrefix) {
            candidates.append(normalizedInstalled)
        }

        let fileManager = FileManager.default
        let isAppBundle = bundleURL.pathExtension.lowercased() == "app"
            || fileManager.fileExists(atPath: bundleURL.appendingPathComponent("Contents/Helpers", isDirectory: true).path)
            || fileManager.fileExists(atPath: bundleURL.appendingPathComponent("Contents/MacOS", isDirectory: true).path)

        if isAppBundle {
            if let direct = normalizeDirectoryPrefix(bundleURL.path) {
                candidates.append(direct)
            }
            let resolvedURL = bundleURL.resolvingSymlinksInPath()
            if let resolved = normalizeDirectoryPrefix(resolvedURL.path) {
                candidates.append(resolved)
            }
        }

        return deduplicatePreservingOrder(candidates)
    }

    /// Builds the XML `LaunchDaemon` property list (`com.mavlessok.helper.plist`) matching `HelperConfiguration.parse`.
    public static func buildLaunchDaemonPlist(
        allowedUID: uid_t,
        coresDirectory: String = HelperInstallPaths.defaultCoresDirectory,
        installPaths: HelperInstallPaths = .standard,
        helperVersion: String = HelperInstallPaths.defaultHelperVersion,
        allowedClientPrefixes: [String] = defaultAllowedClientPrefixes()
    ) -> Data {
        var programArguments = [
            installPaths.helperBinaryPath,
            "--socket-path", installPaths.socketPath,
            "--allowed-uid", String(allowedUID),
            "--cores-dir", coresDirectory,
            "--state-dir", installPaths.stateDirectory,
            "--logs-dir", installPaths.logsDirectory,
            "--helper-version", helperVersion
        ]

        let deduplicatedPrefixes = deduplicatePreservingOrder(
            allowedClientPrefixes.filter { !$0.isEmpty }
        )
        for prefix in deduplicatedPrefixes {
            programArguments.append("--allowed-client-prefix")
            programArguments.append(prefix)
        }

        let plist: [String: Any] = [
            "Label": installPaths.label,
            "ProgramArguments": programArguments,
            "RunAtLoad": true,
            "KeepAlive": true,
            "StandardOutPath": installPaths.standardOutPath,
            "StandardErrorPath": installPaths.standardErrorPath
        ]

        return (try? PropertyListSerialization.data(
            fromPropertyList: plist,
            format: .xml,
            options: 0
        )) ?? Data()
    }

    /// Generates the root `/bin/sh` script that installs/updates the helper, cores, geodata, `.lst` files, and `LaunchDaemon`.
    public static func buildInstallShellScript(
        bundlePaths: HelperBundlePaths,
        allowedUID: uid_t,
        installPaths: HelperInstallPaths = .standard,
        helperVersion: String = HelperInstallPaths.defaultHelperVersion,
        allowedClientPrefixes: [String] = defaultAllowedClientPrefixes()
    ) -> String {
        let plistData = buildLaunchDaemonPlist(
            allowedUID: allowedUID,
            coresDirectory: installPaths.coresDirectory,
            installPaths: installPaths,
            helperVersion: helperVersion,
            allowedClientPrefixes: allowedClientPrefixes
        )
        let plistXML = String(decoding: plistData, as: UTF8.self)

        let plistURL = URL(fileURLWithPath: installPaths.launchDaemonPlistPath, isDirectory: false)
        let tempPlistTemplate = plistURL
            .deletingLastPathComponent()
            .appendingPathComponent(".\(plistURL.lastPathComponent).XXXXXX", isDirectory: false)
            .path

        let helperToolsDir = installPaths.helperToolsDirectory
        let isSystemHelperToolsDir = (helperToolsDir == "/Library/PrivilegedHelperTools")

        let directoriesToCreate = deduplicatePreservingOrder([
            helperToolsDir,
            installPaths.applicationSupportDirectory,
            installPaths.stateDirectory,
            installPaths.coresDirectory,
            installPaths.logsDirectory,
            installPaths.launchDaemonsDirectory
        ].filter { $0 != "/" })

        let directoriesToChown = deduplicatePreservingOrder([
            helperToolsDir,
            installPaths.applicationSupportDirectory,
            installPaths.stateDirectory,
            installPaths.coresDirectory,
            installPaths.logsDirectory
        ].filter { $0 != "/" })

        let mode755Dirs = deduplicatePreservingOrder(
            (isSystemHelperToolsDir ? [] : [helperToolsDir]) + [
                installPaths.coresDirectory,
                installPaths.logsDirectory
            ]
        ).filter { $0 != "/" }

        var copyPairs: [(source: String, destination: String, isExecutable: Bool)] = [
            (bundlePaths.helperBinaryPath, installPaths.helperBinaryPath, true),
            (bundlePaths.singBoxBinaryPath, installPaths.installedSingBoxPath, true),
            (bundlePaths.xrayBinaryPath, installPaths.installedXrayPath, true),
            (bundlePaths.geositeDataPath, installPaths.installedGeositeDataPath, false),
            (bundlePaths.geoipDataPath, installPaths.installedGeoipDataPath, false)
        ]
        if let insideBaseListPath = bundlePaths.insideBaseListPath {
            copyPairs.append((insideBaseListPath, installPaths.installedInsideBaseListPath, false))
        }
        if let outsideBaseListPath = bundlePaths.outsideBaseListPath {
            copyPairs.append((outsideBaseListPath, installPaths.installedOutsideBaseListPath, false))
        }

        let destinationFilesToReplace = copyPairs.map(\.destination)
        let executableDestinations = copyPairs.filter(\.isExecutable).map(\.destination)
        let dataDestinations = copyPairs.filter { !$0.isExecutable }.map(\.destination) + [installPaths.launchDaemonPlistPath]

        let quotedTarget = shellQuote(installPaths.launchdServiceTarget)
        let waitForBootoutLoop = "/bin/launchctl print \(quotedTarget) >/dev/null 2>&1 && { i=0; while /bin/launchctl print \(quotedTarget) >/dev/null 2>&1 && [ \"$i\" -lt 30 ]; do /bin/sleep 0.1; i=$((i + 1)); done; } || true"

        var lines: [String] = [
            "set -eu",
            "/bin/launchctl bootout \(shellQuote(installPaths.launchdServiceTarget)) >/dev/null 2>&1 || true",
            waitForBootoutLoop,
            "/bin/rm -f \(shellQuote(installPaths.socketPath))",
            "/bin/mkdir -p " + directoriesToCreate.map(shellQuote).joined(separator: " "),
            "/usr/sbin/chown root:wheel " + directoriesToChown.map(shellQuote).joined(separator: " ")
        ]
        if !mode755Dirs.isEmpty {
            lines.append("/bin/chmod 755 " + mode755Dirs.map(shellQuote).joined(separator: " "))
        }
        if isSystemHelperToolsDir {
            lines.append("/bin/chmod 1755 \(shellQuote(helperToolsDir))")
        }
        lines.append("/bin/chmod 700 \(shellQuote(installPaths.stateDirectory))")
        lines.append("/bin/rm -f " + destinationFilesToReplace.map(shellQuote).joined(separator: " "))

        for pair in copyPairs {
            lines.append("/bin/cp -f \(shellQuote(pair.source)) \(shellQuote(pair.destination))")
        }

        lines.append(
            "/usr/bin/xattr -d com.apple.quarantine "
                + executableDestinations.map(shellQuote).joined(separator: " ")
                + " >/dev/null 2>&1 || true"
        )

        lines.append("tmp_plist=\"$(/usr/bin/mktemp \(shellQuote(tempPlistTemplate)))\"")
        lines.append("cleanup_tmp_plist() { /bin/rm -f \"$tmp_plist\"; }")
        lines.append("trap cleanup_tmp_plist EXIT")
        lines.append("/usr/bin/printf '%s' \(shellQuote(plistXML)) > \"$tmp_plist\"")
        lines.append("/usr/sbin/chown root:wheel \"$tmp_plist\"")
        lines.append("/bin/chmod 644 \"$tmp_plist\"")
        lines.append("/bin/mv -f \"$tmp_plist\" \(shellQuote(installPaths.launchDaemonPlistPath))")
        lines.append("trap - EXIT")

        lines.append(
            "/usr/sbin/chown root:wheel \(shellQuote(installPaths.helperBinaryPath)) \(shellQuote(installPaths.launchDaemonPlistPath))"
        )
        lines.append("/usr/sbin/chown -R root:wheel \(shellQuote(installPaths.coresDirectory))")
        lines.append("/bin/chmod 755 " + executableDestinations.map(shellQuote).joined(separator: " "))
        lines.append("/bin/chmod 644 " + dataDestinations.map(shellQuote).joined(separator: " "))
        lines.append("/bin/launchctl enable \(shellQuote(installPaths.launchdServiceTarget)) >/dev/null 2>&1 || true")
        lines.append("/bin/launchctl bootstrap system \(shellQuote(installPaths.launchDaemonPlistPath))")

        return lines.joined(separator: "\n") + "\n"
    }

    /// Generates the root `/bin/sh` script that unloads `com.mavlessok.helper` and removes all helper files and directories.
    public static func buildUninstallShellScript(
        installPaths: HelperInstallPaths = .standard
    ) -> String {
        let pathsToRemove = deduplicatePreservingOrder([
            installPaths.launchDaemonPlistPath,
            installPaths.helperBinaryPath,
            installPaths.applicationSupportDirectory,
            installPaths.stateDirectory,
            installPaths.coresDirectory,
            installPaths.socketDirectory,
            installPaths.logsDirectory
        ])

        let quotedTarget = shellQuote(installPaths.launchdServiceTarget)
        let waitForBootoutLoop = "/bin/launchctl print \(quotedTarget) >/dev/null 2>&1 && { i=0; while /bin/launchctl print \(quotedTarget) >/dev/null 2>&1 && [ \"$i\" -lt 30 ]; do /bin/sleep 0.1; i=$((i + 1)); done; } || true"

        let lines = [
            "set -eu",
            "/bin/launchctl bootout \(shellQuote(installPaths.launchdServiceTarget)) >/dev/null 2>&1 || true",
            waitForBootoutLoop,
            "/bin/rm -rf " + pathsToRemove.map(shellQuote).joined(separator: " ")
        ]
        return lines.joined(separator: "\n") + "\n"
    }

    /// Single-quote escapes an argument for `/bin/sh`, safely preserving spaces, quotes, `$`, backticks, and newlines.
    public static func shellQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// Escapes a shell script string for embedding inside an AppleScript double-quoted string literal.
    public static func escapeForAppleScriptString(_ value: String) -> String {
        value
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "\r", with: "\\r")
            .replacingOccurrences(of: "\n", with: "\\n")
            .replacingOccurrences(of: "\t", with: "\\t")
    }

    /// Wraps a `/bin/sh` script inside `do shell script "..." with administrator privileges`.
    public static func buildAdminAppleScript(shellScript: String) -> String {
        "do shell script \"\(escapeForAppleScriptString(shellScript))\" with administrator privileges"
    }

    /// Installs or updates the `LaunchDaemon` helper from `bundle` using a single administrator prompt via `osascript`.
    public static func install(
        bundle: Bundle = .main,
        allowedUID: uid_t = Darwin.getuid(),
        installPaths: HelperInstallPaths = .standard,
        helperVersion: String? = nil,
        allowedClientPrefixes: [String]? = nil,
        commandRunner: any SystemCommandRunning = ProcessSystemCommandRunner(),
        timeout: Duration = defaultAuthorizationTimeout
    ) async throws {
        try validateInstallPaths(installPaths)
        let bundlePaths = try resolveBundlePaths(in: bundle)
        let resolvedVersion = helperVersion ?? resolveAppVersion(in: bundle)
        let resolvedPrefixes = allowedClientPrefixes ?? defaultAllowedClientPrefixes(
            for: bundle.bundleURL,
            installedApplicationPrefix: installPaths.installedApplicationPrefix
        )
        try await install(
            bundlePaths: bundlePaths,
            allowedUID: allowedUID,
            installPaths: installPaths,
            helperVersion: resolvedVersion,
            allowedClientPrefixes: resolvedPrefixes,
            commandRunner: commandRunner,
            timeout: timeout
        )
    }

    /// Installs or updates the `LaunchDaemon` helper from explicit `bundlePaths` using `osascript`.
    public static func install(
        bundlePaths: HelperBundlePaths,
        allowedUID: uid_t = Darwin.getuid(),
        installPaths: HelperInstallPaths = .standard,
        helperVersion: String = HelperInstallPaths.defaultHelperVersion,
        allowedClientPrefixes: [String] = defaultAllowedClientPrefixes(),
        commandRunner: any SystemCommandRunning = ProcessSystemCommandRunner(),
        timeout: Duration = defaultAuthorizationTimeout
    ) async throws {
        try validateInstallPaths(installPaths)
        try validateBundlePaths(bundlePaths)
        try validateNonControlString(helperVersion, fieldName: "helperVersion", isBundleError: true)
        for prefix in allowedClientPrefixes {
            try validateSafeAbsolutePath(prefix, fieldName: "allowedClientPrefix", isBundleError: false)
        }

        let script = buildInstallShellScript(
            bundlePaths: bundlePaths,
            allowedUID: allowedUID,
            installPaths: installPaths,
            helperVersion: helperVersion,
            allowedClientPrefixes: allowedClientPrefixes
        )
        try await executePrivilegedShellScript(
            script,
            operation: .install,
            commandRunner: commandRunner,
            timeout: timeout
        )
    }

    /// Unloads and deletes the `LaunchDaemon` helper and its support/log/socket files via `osascript`.
    public static func uninstall(
        installPaths: HelperInstallPaths = .standard,
        commandRunner: any SystemCommandRunning = ProcessSystemCommandRunner(),
        timeout: Duration = defaultAuthorizationTimeout
    ) async throws {
        try validateInstallPaths(installPaths)
        let script = buildUninstallShellScript(installPaths: installPaths)
        try await executePrivilegedShellScript(
            script,
            operation: .uninstall,
            commandRunner: commandRunner,
            timeout: timeout
        )
    }

    // MARK: - Private Helpers

    private static func executePrivilegedShellScript(
        _ shellScript: String,
        operation: PrivilegedOperation,
        commandRunner: any SystemCommandRunning,
        timeout: Duration
    ) async throws {
        let appleScript = buildAdminAppleScript(shellScript: shellScript)
        let result: (exitCode: Int32, stdout: String, stderr: String)
        do {
            result = try await commandRunner.run(
                "/usr/bin/osascript",
                arguments: ["-e", appleScript],
                timeout: timeout
            )
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            let detail = error.localizedDescription
            throw mapFailure(operation: operation, exitCode: -1, detail: detail)
        }

        if result.exitCode == 0 {
            return
        }

        if isUserCancellationOutput(stderr: result.stderr, stdout: result.stdout) {
            throw HelperInstallerError.userCancelled
        }

        let trimmedStderr = result.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedStdout = result.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        let detail = !trimmedStderr.isEmpty
            ? trimmedStderr
            : (!trimmedStdout.isEmpty ? trimmedStdout : "osascript exited with status \(result.exitCode)")

        throw mapFailure(operation: operation, exitCode: result.exitCode, detail: detail)
    }

    private static func mapFailure(
        operation: PrivilegedOperation,
        exitCode: Int32,
        detail: String
    ) -> HelperInstallerError {
        switch operation {
        case .install:
            return .installFailed(exitCode: exitCode, message: detail)
        case .uninstall:
            return .uninstallFailed(exitCode: exitCode, message: detail)
        }
    }

    private static func isUserCancellationOutput(stderr: String, stdout: String) -> Bool {
        let combined = "\(stderr)\n\(stdout)"
        let lower = combined.lowercased()
        return lower.contains("user canceled")
            || lower.contains("user cancelled")
            || combined.contains("(-128)")
    }

    private static func resourceListCandidates(
        fileName: String,
        bundleURL: URL,
        resourceRoots: [URL]
    ) -> [String] {
        var candidates: [String] = []
        for root in resourceRoots {
            candidates.append(root.appendingPathComponent(fileName, isDirectory: false).path)
        }
        let bundleNames = ["mavlessok_MavlessokCore.bundle"]
        for root in resourceRoots {
            for bundleName in bundleNames {
                let subBundle = root.appendingPathComponent(bundleName, isDirectory: true)
                candidates.append(subBundle.appendingPathComponent(fileName, isDirectory: false).path)
                candidates.append(
                    subBundle
                        .appendingPathComponent("Contents/Resources", isDirectory: true)
                        .appendingPathComponent(fileName, isDirectory: false)
                        .path
                )
            }
        }
        for bundleName in bundleNames {
            let rootSubBundle = bundleURL.appendingPathComponent(bundleName, isDirectory: true)
            candidates.append(rootSubBundle.appendingPathComponent(fileName, isDirectory: false).path)
            candidates.append(
                rootSubBundle
                    .appendingPathComponent("Contents/Resources", isDirectory: true)
                    .appendingPathComponent(fileName, isDirectory: false)
                    .path
            )
        }
        return deduplicatePreservingOrder(candidates)
    }

    private static func resolveRequiredArtifact(
        named artifact: String,
        candidates: [String],
        fileManager: FileManager
    ) throws -> String {
        let deduplicated = deduplicatePreservingOrder(candidates)
        if let found = firstExistingRegularFile(in: deduplicated, fileManager: fileManager) {
            return found
        }
        throw HelperInstallerError.missingBundleArtifact(artifact: artifact, searchedPaths: deduplicated)
    }

    private static func firstExistingRegularFile(
        in candidates: [String],
        fileManager: FileManager
    ) -> String? {
        for candidate in candidates {
            var isDirectory: ObjCBool = false
            if fileManager.fileExists(atPath: candidate, isDirectory: &isDirectory), !isDirectory.boolValue {
                return candidate
            }
        }
        return nil
    }

    private static func normalizeDirectoryPrefix(_ path: String) -> String? {
        guard isSafeAbsolutePath(path) else {
            return nil
        }
        var cleaned = path
        while cleaned.count > 1 && cleaned.hasSuffix("/") {
            cleaned.removeLast()
        }
        return cleaned == "/" ? "/" : (cleaned + "/")
    }

    private static func deduplicatePreservingOrder(_ items: [String]) -> [String] {
        var seen: Set<String> = []
        var result: [String] = []
        result.reserveCapacity(items.count)
        for item in items where seen.insert(item).inserted {
            result.append(item)
        }
        return result
    }

    private static func validateInstallPaths(_ paths: HelperInstallPaths) throws {
        try validateNonControlString(paths.label, fieldName: "label", isBundleError: false)
        guard !paths.label.contains("/"),
              !paths.label.contains(where: \.isWhitespace)
        else {
            throw HelperInstallerError.invalidInstallPath(name: "label", path: paths.label)
        }

        let pathFields: [(name: String, value: String, requireNonRootParent: Bool)] = [
            ("helperBinaryPath", paths.helperBinaryPath, true),
            ("applicationSupportDirectory", paths.applicationSupportDirectory, false),
            ("coresDirectory", paths.coresDirectory, false),
            ("stateDirectory", paths.stateDirectory, false),
            ("logsDirectory", paths.logsDirectory, false),
            ("socketDirectory", paths.socketDirectory, false),
            ("socketPath", paths.socketPath, true),
            ("launchDaemonPlistPath", paths.launchDaemonPlistPath, true),
            ("installedApplicationPrefix", paths.installedApplicationPrefix, false)
        ]

        for field in pathFields {
            try validateSafeAbsolutePath(
                field.value,
                fieldName: field.name,
                isBundleError: false,
                requireNonRootParent: field.requireNonRootParent
            )
        }
    }

    private static func validateBundlePaths(_ paths: HelperBundlePaths) throws {
        let required: [(name: String, value: String)] = [
            ("helperBinaryPath", paths.helperBinaryPath),
            ("singBoxBinaryPath", paths.singBoxBinaryPath),
            ("xrayBinaryPath", paths.xrayBinaryPath),
            ("geositeDataPath", paths.geositeDataPath),
            ("geoipDataPath", paths.geoipDataPath)
        ]
        for field in required {
            try validateSafeAbsolutePath(field.value, fieldName: field.name, isBundleError: true, requireNonRootParent: true)
        }
        if let inside = paths.insideBaseListPath {
            try validateSafeAbsolutePath(inside, fieldName: "insideBaseListPath", isBundleError: true, requireNonRootParent: true)
        }
        if let outside = paths.outsideBaseListPath {
            try validateSafeAbsolutePath(outside, fieldName: "outsideBaseListPath", isBundleError: true, requireNonRootParent: true)
        }
    }

    private static func isNonEmptyWithoutControlChars(_ value: String) -> Bool {
        guard !value.isEmpty else { return false }
        return !value.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7F }
    }

    private static func isSafeAbsolutePath(_ path: String, requireNonRootParent: Bool = false) -> Bool {
        guard isNonEmptyWithoutControlChars(path),
              path.hasPrefix("/"),
              path != "/",
              !path.contains("//")
        else {
            return false
        }
        let components = path.split(separator: "/", omittingEmptySubsequences: true)
        guard !components.isEmpty,
              !components.contains("."),
              !components.contains(".."),
              URL(fileURLWithPath: path).standardized.path != "/"
        else {
            return false
        }
        if requireNonRootParent {
            guard !path.hasSuffix("/"),
                  components.count >= 2,
                  URL(fileURLWithPath: path, isDirectory: false).deletingLastPathComponent().path != "/"
            else {
                return false
            }
        }
        return true
    }

    private static func validateSafeAbsolutePath(
        _ path: String,
        fieldName: String,
        isBundleError: Bool,
        requireNonRootParent: Bool = false
    ) throws {
        guard isSafeAbsolutePath(path, requireNonRootParent: requireNonRootParent) else {
            throw pathValidationError(fieldName: fieldName, value: path, isBundleError: isBundleError)
        }
    }

    private static func validateNonControlString(
        _ value: String,
        fieldName: String,
        isBundleError: Bool
    ) throws {
        guard isNonEmptyWithoutControlChars(value) else {
            throw pathValidationError(fieldName: fieldName, value: value, isBundleError: isBundleError)
        }
    }

    private static func pathValidationError(
        fieldName: String,
        value: String,
        isBundleError: Bool
    ) -> HelperInstallerError {
        isBundleError
            ? .invalidBundlePath(name: fieldName, path: value)
            : .invalidInstallPath(name: fieldName, path: value)
    }
}
