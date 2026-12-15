import Darwin
import Foundation
@testable import MavlessokAppKit
import MavlessokCore
@testable import MavlessokHelperKit
import os
import Testing

private final class MockInstallerCommandRunner: SystemCommandRunning, @unchecked Sendable {
    struct Invocation: Equatable, Sendable {
        let executable: String
        let arguments: [String]
        let timeout: Duration
    }

    private struct State: Sendable {
        var invocations: [Invocation] = []
        var handler: @Sendable (String, [String], Duration) async throws -> (exitCode: Int32, stdout: String, stderr: String)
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
            state.invocations.append(Invocation(executable: executable, arguments: arguments, timeout: timeout))
            return state.handler
        }
        return try await handler(executable, arguments, timeout)
    }
}

@Suite("HelperInstaller")
struct HelperInstallerTests {
    private func makeTempDirectory(prefix: String = "mavlessok-installer-tests") throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func createCompleteMockAppBundle(
        at appURL: URL,
        placeListsInsideCoreBundle: Bool = false,
        includePlist: Bool = true
    ) throws {
        let fm = FileManager.default
        let contentsDir = appURL.appendingPathComponent("Contents", isDirectory: true)
        let helpersDir = contentsDir.appendingPathComponent("Helpers", isDirectory: true)
        let resourcesDir = contentsDir.appendingPathComponent("Resources", isDirectory: true)
        try fm.createDirectory(at: helpersDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: resourcesDir, withIntermediateDirectories: true)

        if includePlist {
            let infoPlist: [String: Any] = [
                "CFBundleIdentifier": "com.mavlessok.app",
                "CFBundleName": "mavlessok",
                "CFBundlePackageType": "APPL",
                "CFBundleShortVersionString": "1.2.9",
                "CFBundleVersion": "129"
            ]
            let plistData = try PropertyListSerialization.data(fromPropertyList: infoPlist, format: .xml, options: 0)
            try plistData.write(to: contentsDir.appendingPathComponent("Info.plist"))
        }

        try Data("#!/bin/sh\n".utf8).write(to: helpersDir.appendingPathComponent("com.mavlessok.helper"))
        try Data("sing-box".utf8).write(to: resourcesDir.appendingPathComponent("sing-box"))
        try Data("xray".utf8).write(to: resourcesDir.appendingPathComponent("xray"))
        try Data("geosite".utf8).write(to: resourcesDir.appendingPathComponent("geosite.dat"))
        try Data("geoip".utf8).write(to: resourcesDir.appendingPathComponent("geoip.dat"))

        if placeListsInsideCoreBundle {
            let coreBundleDir = resourcesDir.appendingPathComponent("mavlessok_MavlessokCore.bundle", isDirectory: true)
            try fm.createDirectory(at: coreBundleDir, withIntermediateDirectories: true)
            try Data("youtube.com\n".utf8).write(to: coreBundleDir.appendingPathComponent("inside_base.lst"))
            try Data("yandex.ru\n".utf8).write(to: coreBundleDir.appendingPathComponent("outside_base.lst"))
        } else {
            try Data("youtube.com\n".utf8).write(to: resourcesDir.appendingPathComponent("inside_base.lst"))
            try Data("yandex.ru\n".utf8).write(to: resourcesDir.appendingPathComponent("outside_base.lst"))
        }
    }

    @Test("HelperInstallPaths exposes standard macOS system paths and buildLaunchDaemonPlist round-trips through HelperConfiguration.parse")
    func launchDaemonPlistMatchesHelperConfiguration() throws {
        let paths = HelperInstallPaths.standard
        #expect(paths.label == "com.mavlessok.helper")
        #expect(paths.helperBinaryPath == "/Library/PrivilegedHelperTools/com.mavlessok.helper")
        #expect(paths.applicationSupportDirectory == "/Library/Application Support/com.mavlessok.helper")
        #expect(paths.coresDirectory == "/Library/Application Support/com.mavlessok.helper/bin")
        #expect(paths.stateDirectory == "/Library/Application Support/com.mavlessok.helper")
        #expect(paths.logsDirectory == "/Library/Logs/mavlessok-helper")
        #expect(paths.socketDirectory == IPCProtocolConstants.socketDirectoryPath)
        #expect(paths.socketPath == IPCProtocolConstants.socketPath)
        #expect(paths.launchDaemonPlistPath == "/Library/LaunchDaemons/com.mavlessok.helper.plist")

        let localBuildURL = URL(fileURLWithPath: "/Users/Dev User/mavlessok/build/Mavlessok 'dev'.app", isDirectory: true)
        let prefixes = HelperInstaller.defaultAllowedClientPrefixes(for: localBuildURL)
        #expect(prefixes.contains("/Applications/Mavlessok.app/"))
        #expect(prefixes.contains("/Users/Dev User/mavlessok/build/Mavlessok 'dev'.app/"))

        let plistData = HelperInstaller.buildLaunchDaemonPlist(
            allowedUID: 501,
            coresDirectory: paths.coresDirectory,
            installPaths: paths,
            helperVersion: "1.2.9",
            allowedClientPrefixes: prefixes + ["/Applications/Mavlessok.app/"]
        )

        var format: PropertyListSerialization.PropertyListFormat = .binary
        let rawPlist = try PropertyListSerialization.propertyList(
            from: plistData,
            options: [],
            format: &format
        )
        #expect(format == .xml)

        let dict = try #require(rawPlist as? [String: Any])
        #expect(dict["Label"] as? String == "com.mavlessok.helper")
        #expect(dict["RunAtLoad"] as? Bool == true)
        #expect(dict["KeepAlive"] as? Bool == true)
        #expect(dict["StandardOutPath"] as? String == "/Library/Logs/mavlessok-helper/launchd-stdout.log")
        #expect(dict["StandardErrorPath"] as? String == "/Library/Logs/mavlessok-helper/launchd-stderr.log")

        let programArgs = try #require(dict["ProgramArguments"] as? [String])
        #expect(programArgs.first == "/Library/PrivilegedHelperTools/com.mavlessok.helper")
        #expect(programArgs.contains("--socket-path"))
        #expect(programArgs.contains("--allowed-uid"))
        #expect(programArgs.contains("--cores-dir"))
        #expect(programArgs.contains("--state-dir"))
        #expect(programArgs.contains("--logs-dir"))
        #expect(programArgs.contains("--helper-version"))
        #expect(programArgs.contains("--allowed-client-prefix"))

        let parsed = try HelperConfiguration.parse(arguments: programArgs, effectiveUID: 0, processUID: 0)
        #expect(parsed.socketPath == IPCProtocolConstants.socketPath)
        #expect(parsed.peerUIDPolicy == .pinned(501))
        #expect(parsed.allowedUID == 501)
        #expect(parsed.coresDirectory.path == "/Library/Application Support/com.mavlessok.helper/bin")
        #expect(parsed.stateDirectory.path == "/Library/Application Support/com.mavlessok.helper")
        #expect(parsed.logsDirectory.path == "/Library/Logs/mavlessok-helper")
        #expect(parsed.helperVersion == "1.2.9")
        #expect(parsed.allowedClientExecutablePrefixes == [
            "/Applications/Mavlessok.app/",
            "/Users/Dev User/mavlessok/build/Mavlessok 'dev'.app/"
        ])

        // Verify 2-argument convenience call from task spec also parses cleanly.
        let defaultPlistData = HelperInstaller.buildLaunchDaemonPlist(
            allowedUID: 502,
            coresDirectory: paths.coresDirectory
        )
        let defaultDict = try #require(
            try PropertyListSerialization.propertyList(from: defaultPlistData, options: [], format: nil) as? [String: Any]
        )
        let defaultArgs = try #require(defaultDict["ProgramArguments"] as? [String])
        let defaultParsed = try HelperConfiguration.parse(arguments: defaultArgs, effectiveUID: 0, processUID: 0)
        #expect(defaultParsed.allowedUID == 502)
        #expect(defaultParsed.allowedClientExecutablePrefixes.contains("/Applications/Mavlessok.app/"))
    }

    @Test("defaultAllowedClientPrefixes deduplicates /Applications/Mavlessok.app/ when running from installed location")
    func clientPrefixDeduplication() {
        let installedPrefixes = HelperInstaller.defaultAllowedClientPrefixes(
            for: URL(fileURLWithPath: "/Applications/Mavlessok.app/", isDirectory: true)
        )
        #expect(installedPrefixes == ["/Applications/Mavlessok.app/"])

        let nonAppURL = URL(fileURLWithPath: "/Library/Developer/CommandLineTools/usr/bin", isDirectory: true)
        let cliPrefixes = HelperInstaller.defaultAllowedClientPrefixes(for: nonAppURL)
        #expect(cliPrefixes == ["/Applications/Mavlessok.app/"])

        let controlCharAppURL = URL(fileURLWithPath: "/Users/Dev/Bad\n.app", isDirectory: true)
        #expect(HelperInstaller.defaultAllowedClientPrefixes(for: controlCharAppURL) == ["/Applications/Mavlessok.app/"])

        let rootTraversalURL = URL(fileURLWithPath: "/..", isDirectory: true)
        #expect(HelperInstaller.defaultAllowedClientPrefixes(for: rootTraversalURL) == ["/Applications/Mavlessok.app/"])
    }

    @Test("buildInstallShellScript quotes special paths, stages .lst files, orders operations strictly, and passes sh -n")
    func installShellScriptOrderingAndQuoting() async throws {
        let bundleDir = "/Users/First Last/build/Mavlessok 'dev' \"1\" $HOME `id` Тест.app"
        let bundlePaths = HelperBundlePaths(
            helperBinaryPath: "\(bundleDir)/Contents/Helpers/com.mavlessok.helper",
            singBoxBinaryPath: "\(bundleDir)/Contents/Resources/sing-box",
            xrayBinaryPath: "\(bundleDir)/Contents/Resources/xray",
            geositeDataPath: "\(bundleDir)/Contents/Resources/geosite.dat",
            geoipDataPath: "\(bundleDir)/Contents/Resources/geoip.dat",
            insideBaseListPath: "\(bundleDir)/Contents/Resources/inside_base.lst",
            outsideBaseListPath: "\(bundleDir)/Contents/Resources/outside_base.lst"
        )

        let script = HelperInstaller.buildInstallShellScript(
            bundlePaths: bundlePaths,
            allowedUID: 501,
            installPaths: .standard,
            helperVersion: "1.2.9",
            allowedClientPrefixes: ["/Applications/Mavlessok.app/", "\(bundleDir)/"]
        )

        // Verify shell quoting escapes embedded single quotes and leaves paths safely single-quoted.
        let expectedQuotedHelperSrc = HelperInstaller.shellQuote(bundlePaths.helperBinaryPath)
        let expectedQuotedSingBoxSrc = HelperInstaller.shellQuote(bundlePaths.singBoxBinaryPath)
        let expectedQuotedInsideSrc = HelperInstaller.shellQuote(try #require(bundlePaths.insideBaseListPath))
        let expectedQuotedOutsideSrc = HelperInstaller.shellQuote(try #require(bundlePaths.outsideBaseListPath))
        #expect(script.contains(expectedQuotedHelperSrc))
        #expect(script.contains(expectedQuotedSingBoxSrc))
        #expect(script.contains(expectedQuotedInsideSrc))
        #expect(script.contains(expectedQuotedOutsideSrc))
        #expect(script.contains("'/Library/Application Support/com.mavlessok.helper/bin/inside_base.lst'"))
        #expect(script.contains("'/Library/Application Support/com.mavlessok.helper/bin/outside_base.lst'"))
        #expect(script.contains("/bin/chmod 700 '/Library/Application Support/com.mavlessok.helper'"))
        #expect(script.contains("/bin/chmod 755"))
        #expect(script.contains("/bin/chmod 644"))
        // Preserve sticky bit (1755) on /Library/PrivilegedHelperTools instead of stripping to 755.
        #expect(!script.contains("/bin/chmod 755 '/Library/PrivilegedHelperTools'\n"))
        #expect(!script.contains("/bin/chmod 755 '/Library/PrivilegedHelperTools' "))
        #expect(script.contains("/bin/chmod 1755 '/Library/PrivilegedHelperTools'"))

        // Verify strict ordering: bootout -> rm socket -> mkdir -> copy/stage plist -> chown -> chmod -> bootstrap system.
        let bootoutRange = try #require(script.range(of: "/bin/launchctl bootout 'system/com.mavlessok.helper'"))
        let rmSockRange = try #require(script.range(of: "/bin/rm -f '/var/run/mavlessok/helper.sock'"))
        let mkdirRange = try #require(script.range(of: "/bin/mkdir -p"))
        let cpHelperRange = try #require(script.range(of: "/bin/cp -f \(expectedQuotedHelperSrc)"))
        let cpInsideRange = try #require(script.range(of: "/bin/cp -f \(expectedQuotedInsideSrc)"))
        let mktempPlistRange = try #require(script.range(of: "/usr/bin/mktemp"))
        let mvPlistRange = try #require(script.range(of: "/bin/mv -f \"$tmp_plist\" '/Library/LaunchDaemons/com.mavlessok.helper.plist'"))
        let chownBinRange = try #require(script.range(of: "/usr/sbin/chown -R root:wheel '/Library/Application Support/com.mavlessok.helper/bin'"))
        let chmodExecRange = try #require(script.range(of: "/bin/chmod 755 '/Library/PrivilegedHelperTools/com.mavlessok.helper'"))
        let chmodDataRange = try #require(script.range(of: "/bin/chmod 644 '/Library/Application Support/com.mavlessok.helper/bin/geosite.dat'"))
        let bootstrapRange = try #require(script.range(of: "/bin/launchctl bootstrap system '/Library/LaunchDaemons/com.mavlessok.helper.plist'"))

        #expect(bootoutRange.lowerBound < rmSockRange.lowerBound)
        #expect(rmSockRange.lowerBound < mkdirRange.lowerBound)
        #expect(mkdirRange.lowerBound < cpHelperRange.lowerBound)
        #expect(cpHelperRange.lowerBound < cpInsideRange.lowerBound)
        #expect(cpInsideRange.lowerBound < mktempPlistRange.lowerBound)
        #expect(mktempPlistRange.lowerBound < mvPlistRange.lowerBound)
        #expect(mvPlistRange.lowerBound < chownBinRange.lowerBound)
        #expect(chownBinRange.lowerBound < chmodExecRange.lowerBound)
        #expect(chmodExecRange.lowerBound < chmodDataRange.lowerBound)
        #expect(chmodDataRange.lowerBound < bootstrapRange.lowerBound)

        // Validate generated script syntax with real /bin/sh -n.
        let tempDir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let scriptFile = tempDir.appendingPathComponent("install.sh")
        try Data(script.utf8).write(to: scriptFile)

        let syntaxCheck = try await ProcessSystemCommandRunner().run(
            "/bin/sh",
            arguments: ["-n", scriptFile.path],
            timeout: .seconds(5)
        )
        #expect(syntaxCheck.exitCode == 0, "Install script failed sh -n: \(syntaxCheck.stderr)")
    }

    @Test("buildUninstallShellScript orders bootout before rm -rf across all helper paths and passes sh -n")
    func uninstallShellScriptOrderingAndCleanup() async throws {
        let script = HelperInstaller.buildUninstallShellScript()

        let bootoutRange = try #require(script.range(of: "/bin/launchctl bootout 'system/com.mavlessok.helper'"))
        let rmRange = try #require(script.range(of: "/bin/rm -rf"))

        #expect(bootoutRange.lowerBound < rmRange.lowerBound)
        #expect(script.contains("'/Library/LaunchDaemons/com.mavlessok.helper.plist'"))
        #expect(script.contains("'/Library/PrivilegedHelperTools/com.mavlessok.helper'"))
        #expect(script.contains("'/Library/Application Support/com.mavlessok.helper'"))
        #expect(script.contains("'/var/run/mavlessok'"))
        #expect(script.contains("'/Library/Logs/mavlessok-helper'"))

        let tempDir = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let scriptFile = tempDir.appendingPathComponent("uninstall.sh")
        try Data(script.utf8).write(to: scriptFile)

        let syntaxCheck = try await ProcessSystemCommandRunner().run(
            "/bin/sh",
            arguments: ["-n", scriptFile.path],
            timeout: .seconds(5)
        )
        #expect(syntaxCheck.exitCode == 0, "Uninstall script failed sh -n: \(syntaxCheck.stderr)")
    }

    @Test("resolveBundlePaths locates packaged app artifacts and reports explicit missing artifact errors")
    func bundlePathResolutionAndErrors() throws {
        let tempRoot = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        // 1. Standard Task 6 layout with .lst directly inside Contents/Resources/.
        let appURL1 = tempRoot.appendingPathComponent("Mavlessok.app", isDirectory: true)
        try createCompleteMockAppBundle(at: appURL1, placeListsInsideCoreBundle: false)

        let bundle1 = try #require(Bundle(url: appURL1))
        let resolved1 = try HelperInstaller.resolveBundlePaths(in: bundle1)
        #expect(resolved1.helperBinaryPath == appURL1.appendingPathComponent("Contents/Helpers/com.mavlessok.helper").path)
        #expect(resolved1.singBoxBinaryPath == appURL1.appendingPathComponent("Contents/Resources/sing-box").path)
        #expect(resolved1.xrayBinaryPath == appURL1.appendingPathComponent("Contents/Resources/xray").path)
        #expect(resolved1.geositeDataPath == appURL1.appendingPathComponent("Contents/Resources/geosite.dat").path)
        #expect(resolved1.geoipDataPath == appURL1.appendingPathComponent("Contents/Resources/geoip.dat").path)
        #expect(resolved1.insideBaseListPath == appURL1.appendingPathComponent("Contents/Resources/inside_base.lst").path)
        #expect(resolved1.outsideBaseListPath == appURL1.appendingPathComponent("Contents/Resources/outside_base.lst").path)
        #expect(HelperInstaller.resolveAppVersion(in: bundle1) == "1.2.9")

        // 2. Fallback .lst lookup inside Contents/Resources/mavlessok_MavlessokCore.bundle/.
        let appURL2 = tempRoot.appendingPathComponent("MavlessokBundleLists.app", isDirectory: true)
        try createCompleteMockAppBundle(at: appURL2, placeListsInsideCoreBundle: true, includePlist: false)
        let resolved2 = try HelperInstaller.resolveBundlePaths(bundleURL: appURL2)
        #expect(resolved2.insideBaseListPath == appURL2.appendingPathComponent("Contents/Resources/mavlessok_MavlessokCore.bundle/inside_base.lst").path)
        #expect(resolved2.outsideBaseListPath == appURL2.appendingPathComponent("Contents/Resources/mavlessok_MavlessokCore.bundle/outside_base.lst").path)

        // 3. Removing each artifact produces missingBundleArtifact naming that exact file.
        let requiredRelativePaths: [(name: String, relativePath: String)] = [
            ("com.mavlessok.helper", "Contents/Helpers/com.mavlessok.helper"),
            ("sing-box", "Contents/Resources/sing-box"),
            ("xray", "Contents/Resources/xray"),
            ("geosite.dat", "Contents/Resources/geosite.dat"),
            ("geoip.dat", "Contents/Resources/geoip.dat"),
            ("inside_base.lst", "Contents/Resources/inside_base.lst"),
            ("outside_base.lst", "Contents/Resources/outside_base.lst")
        ]

        for entry in requiredRelativePaths {
            let partialAppURL = tempRoot.appendingPathComponent("Missing-\(entry.name).app", isDirectory: true)
            try createCompleteMockAppBundle(at: partialAppURL, placeListsInsideCoreBundle: false)
            let target = partialAppURL.appendingPathComponent(entry.relativePath)
            try FileManager.default.removeItem(at: target)

            do {
                _ = try HelperInstaller.resolveBundlePaths(bundleURL: partialAppURL)
                Issue.record("Expected missingBundleArtifact for \(entry.name)")
            } catch let error as HelperInstallerError {
                guard case .missingBundleArtifact(let artifact, let searched) = error else {
                    Issue.record("Unexpected error case for \(entry.name): \(error)")
                    continue
                }
                #expect(artifact == entry.name)
                #expect(!searched.isEmpty)
            }
        }

        // 4. A directory at an artifact path must not satisfy regular-file resolution.
        let dirArtifactAppURL = tempRoot.appendingPathComponent("DirectoryArtifact.app", isDirectory: true)
        try createCompleteMockAppBundle(at: dirArtifactAppURL, placeListsInsideCoreBundle: false)
        let helperFile = dirArtifactAppURL.appendingPathComponent("Contents/Helpers/com.mavlessok.helper")
        try FileManager.default.removeItem(at: helperFile)
        try FileManager.default.createDirectory(at: helperFile, withIntermediateDirectories: true)

        do {
            _ = try HelperInstaller.resolveBundlePaths(bundleURL: dirArtifactAppURL)
            Issue.record("Expected missingBundleArtifact when helper path is a directory")
        } catch let error as HelperInstallerError {
            guard case .missingBundleArtifact(let artifact, _) = error else {
                Issue.record("Unexpected error case: \(error)")
                return
            }
            #expect(artifact == "com.mavlessok.helper")
        }
    }

    @Test("install and uninstall invoke osascript with administrator privileges and map cancellation/failure cleanly")
    func osascriptRunnerAndErrorHandling() async throws {
        let tempRoot = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let appURL = tempRoot.appendingPathComponent("Mavlessok 'test'.app", isDirectory: true)
        try createCompleteMockAppBundle(at: appURL)
        let bundle = try #require(Bundle(url: appURL))

        // 1. Success path for install & uninstall.
        let successRunner = MockInstallerCommandRunner { _, _, _ in
            (0, "", "")
        }
        try await HelperInstaller.install(
            bundle: bundle,
            allowedUID: 501,
            installPaths: .standard,
            commandRunner: successRunner
        )
        try await HelperInstaller.uninstall(
            installPaths: .standard,
            commandRunner: successRunner
        )

        let invocations = successRunner.invocations
        #expect(invocations.count == 2)
        #expect(invocations[0].executable == "/usr/bin/osascript")
        #expect(invocations[0].arguments.count == 2)
        #expect(invocations[0].arguments[0] == "-e")
        #expect(invocations[0].arguments[1].hasPrefix("do shell script \""))
        #expect(invocations[0].arguments[1].hasSuffix("\" with administrator privileges"))
        #expect(invocations[1].executable == "/usr/bin/osascript")
        #expect(invocations[1].arguments[1].contains("bootout"))

        // 2. User cancellation in English and localized (-128) formats maps to .userCancelled.
        for cancelOutput in [
            "0:120: execution error: User canceled. (-128)\n",
            "0:120: execution error: Пользователь отменил действие. (-128)\n"
        ] {
            let cancelRunner = MockInstallerCommandRunner { _, _, _ in
                (1, "", cancelOutput)
            }
            await #expect(throws: HelperInstallerError.userCancelled) {
                try await HelperInstaller.install(
                    bundle: bundle,
                    allowedUID: 501,
                    commandRunner: cancelRunner
                )
            }
            await #expect(throws: HelperInstallerError.userCancelled) {
                try await HelperInstaller.uninstall(commandRunner: cancelRunner)
            }
        }

        // 3. Non-zero non-cancellation failure maps to .installFailed / .uninstallFailed.
        let failureRunner = MockInstallerCommandRunner { _, _, _ in
            (1, "", "0:40: execution error: launchctl bootstrap failed (5)\n")
        }
        do {
            try await HelperInstaller.install(bundle: bundle, allowedUID: 501, commandRunner: failureRunner)
            Issue.record("Expected installFailed")
        } catch let error as HelperInstallerError {
            guard case .installFailed(let exitCode, let message) = error else {
                Issue.record("Expected installFailed, got \(error)")
                return
            }
            #expect(exitCode == 1)
            #expect(message.contains("launchctl bootstrap failed"))
        }

        do {
            try await HelperInstaller.uninstall(commandRunner: failureRunner)
            Issue.record("Expected uninstallFailed")
        } catch let error as HelperInstallerError {
            guard case .uninstallFailed(let exitCode, let message) = error else {
                Issue.record("Expected uninstallFailed, got \(error)")
                return
            }
            #expect(exitCode == 1)
            #expect(message.contains("launchctl bootstrap failed"))
        }

        // 4. Rejects unsafe install paths (traversal, redundant slashes, control chars) pre-elevation.
        let neverCalledRunner = MockInstallerCommandRunner { _, _, _ in
            Issue.record("Runner must not be invoked for unsafe paths")
            return (0, "", "")
        }

        let validBundlePaths = HelperBundlePaths(
            helperBinaryPath: "/tmp/helper",
            singBoxBinaryPath: "/tmp/sing-box",
            xrayBinaryPath: "/tmp/xray",
            geositeDataPath: "/tmp/geosite.dat",
            geoipDataPath: "/tmp/geoip.dat"
        )

        let maliciousInstallPaths = [
            "/",
            "//",
            "/.",
            "/..",
            "/com.mavlessok.helper",
            "/com.mavlessok.helper/",
            "/Library/..",
            "/tmp/../etc",
            "/tmp/./foo",
            "/Library//Application Support",
            "/tmp/bad\npath",
            "/tmp/bad\rpath",
            "/tmp/bad\0path",
            "/tmp/bad\tpath",
            "/tmp/bad\u{1B}path",
            "/tmp/bad\u{7F}path"
        ]

        for badPath in maliciousInstallPaths {
            let badPaths = HelperInstallPaths(
                helperBinaryPath: badPath
            )
            await #expect(throws: HelperInstallerError.invalidInstallPath(name: "helperBinaryPath", path: badPath)) {
                try await HelperInstaller.uninstall(installPaths: badPaths, commandRunner: neverCalledRunner)
            }
            await #expect(throws: HelperInstallerError.invalidInstallPath(name: "helperBinaryPath", path: badPath)) {
                try await HelperInstaller.install(
                    bundlePaths: validBundlePaths,
                    allowedUID: 501,
                    installPaths: badPaths,
                    commandRunner: neverCalledRunner
                )
            }

            let badBundle = HelperBundlePaths(
                helperBinaryPath: badPath,
                singBoxBinaryPath: "/tmp/sing-box",
                xrayBinaryPath: "/tmp/xray",
                geositeDataPath: "/tmp/geosite.dat",
                geoipDataPath: "/tmp/geoip.dat"
            )
            await #expect(throws: HelperInstallerError.invalidBundlePath(name: "helperBinaryPath", path: badPath)) {
                try await HelperInstaller.install(
                    bundlePaths: badBundle,
                    allowedUID: 501,
                    commandRunner: neverCalledRunner
                )
            }
        }

        // Also confirm all remaining HelperInstallPaths fields enforce traversal validation.
        let otherFieldVariants: [(name: String, badValue: String, paths: HelperInstallPaths)] = [
            ("applicationSupportDirectory", "/Library/..", HelperInstallPaths(applicationSupportDirectory: "/Library/..")),
            ("coresDirectory", "//", HelperInstallPaths(coresDirectory: "//")),
            ("stateDirectory", "/tmp/../etc", HelperInstallPaths(stateDirectory: "/tmp/../etc")),
            ("logsDirectory", "/tmp/./logs", HelperInstallPaths(logsDirectory: "/tmp/./logs")),
            ("socketDirectory", "/.", HelperInstallPaths(socketDirectory: "/.")),
            ("socketPath", "/h.sock", HelperInstallPaths(socketPath: "/h.sock")),
            ("socketPath", "/var//run/helper.sock", HelperInstallPaths(socketPath: "/var//run/helper.sock")),
            ("launchDaemonPlistPath", "/com.mavlessok.helper.plist", HelperInstallPaths(launchDaemonPlistPath: "/com.mavlessok.helper.plist")),
            ("launchDaemonPlistPath", "/Library/LaunchDaemons/..\n", HelperInstallPaths(launchDaemonPlistPath: "/Library/LaunchDaemons/..\n"))
        ]
        for variant in otherFieldVariants {
            await #expect(throws: HelperInstallerError.invalidInstallPath(name: variant.name, path: variant.badValue)) {
                try await HelperInstaller.uninstall(installPaths: variant.paths, commandRunner: neverCalledRunner)
            }
        }

        // 5. Rejects unsafe installedApplicationPrefix and allowedClientPrefixes (traversal & control chars) pre-elevation.
        let invalidPrefixes = [
            "",
            "/",
            "//",
            "/..",
            "/Applications/..",
            "/Applications//Mavlessok.app/",
            "relative/App.app/",
            "/Applications/Mavlessok.app/\n",
            "/Applications/Mavlessok.app/\r",
            "/Applications/Mavlessok.app/\0",
            "/Applications/Mavlessok.app/\t",
            "/Applications/Mavlessok.app/\u{1B}",
            "/Applications/Mavlessok.app/\u{7F}"
        ]

        for badPrefix in invalidPrefixes {
            let badInstallPrefixPaths = HelperInstallPaths(installedApplicationPrefix: badPrefix)
            await #expect(throws: HelperInstallerError.invalidInstallPath(name: "installedApplicationPrefix", path: badPrefix)) {
                try await HelperInstaller.install(
                    bundle: bundle,
                    allowedUID: 501,
                    installPaths: badInstallPrefixPaths,
                    commandRunner: neverCalledRunner
                )
            }
            await #expect(throws: HelperInstallerError.invalidInstallPath(name: "installedApplicationPrefix", path: badPrefix)) {
                try await HelperInstaller.uninstall(
                    installPaths: badInstallPrefixPaths,
                    commandRunner: neverCalledRunner
                )
            }

            await #expect(throws: HelperInstallerError.invalidInstallPath(name: "allowedClientPrefix", path: badPrefix)) {
                try await HelperInstaller.install(
                    bundlePaths: validBundlePaths,
                    allowedUID: 501,
                    allowedClientPrefixes: ["/Applications/Mavlessok.app/", badPrefix],
                    commandRunner: neverCalledRunner
                )
            }
        }

        // 6. Rejects invalid relative bundlePaths before invoking osascript.
        let invalidBundlePaths = HelperBundlePaths(
            helperBinaryPath: "relative/helper",
            singBoxBinaryPath: "/tmp/sing-box",
            xrayBinaryPath: "/tmp/xray",
            geositeDataPath: "/tmp/geosite.dat",
            geoipDataPath: "/tmp/geoip.dat"
        )
        await #expect(throws: HelperInstallerError.invalidBundlePath(name: "helperBinaryPath", path: "relative/helper")) {
            try await HelperInstaller.install(
                bundlePaths: invalidBundlePaths,
                allowedUID: 501,
                commandRunner: neverCalledRunner
            )
        }

        // 6. Propagates CancellationError directly and wraps non-cancellation runner failures.
        let cancellingRunner = MockInstallerCommandRunner { _, _, _ in
            throw CancellationError()
        }
        await #expect(throws: CancellationError.self) {
            try await HelperInstaller.install(bundle: bundle, allowedUID: 501, commandRunner: cancellingRunner)
        }
        await #expect(throws: CancellationError.self) {
            try await HelperInstaller.uninstall(commandRunner: cancellingRunner)
        }

        let timeoutRunner = MockInstallerCommandRunner { _, _, _ in
            throw POSIXError(.ETIMEDOUT)
        }
        do {
            try await HelperInstaller.install(bundle: bundle, allowedUID: 501, commandRunner: timeoutRunner)
            Issue.record("Expected installFailed on runner throw")
        } catch let error as HelperInstallerError {
            guard case .installFailed(let exitCode, _) = error else {
                Issue.record("Expected installFailed, got \(error)")
                return
            }
            #expect(exitCode == -1)
        }
    }

    @Test("isInstalled reflects executable helper binary and LaunchDaemon plist presence")
    func isInstalledChecks() throws {
        let tempRoot = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let helperURL = tempRoot.appendingPathComponent("PrivilegedHelperTools/com.mavlessok.helper")
        let plistURL = tempRoot.appendingPathComponent("LaunchDaemons/com.mavlessok.helper.plist")
        let paths = HelperInstallPaths(
            helperBinaryPath: helperURL.path,
            applicationSupportDirectory: tempRoot.appendingPathComponent("Support").path,
            coresDirectory: tempRoot.appendingPathComponent("Support/bin").path,
            stateDirectory: tempRoot.appendingPathComponent("Support").path,
            logsDirectory: tempRoot.appendingPathComponent("Logs").path,
            socketDirectory: tempRoot.appendingPathComponent("run").path,
            socketPath: tempRoot.appendingPathComponent("run/helper.sock").path,
            launchDaemonPlistPath: plistURL.path
        )

        #expect(!HelperInstaller.isInstalled(at: paths))

        try FileManager.default.createDirectory(at: helperURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: plistURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("#!/bin/sh\n".utf8).write(to: helperURL)
        try Data("<plist/>".utf8).write(to: plistURL)

        // Not executable yet -> false
        #expect(!HelperInstaller.isInstalled(at: paths))

        // Make helper executable -> true
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: helperURL.path)
        #expect(HelperInstaller.isInstalled(at: paths))

        // Directory at helperBinaryPath with 0o755 must return false (not a regular file).
        try FileManager.default.removeItem(at: helperURL)
        try FileManager.default.createDirectory(at: helperURL, withIntermediateDirectories: true)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: helperURL.path)
        #expect(!HelperInstaller.isInstalled(at: paths))
    }

    @Test("Sandboxed /bin/sh execution of generated install and uninstall scripts stages files, permissions, and valid XML plist")
    func sandboxedShellExecutionOfGeneratedScripts() async throws {
        let tempRoot = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let appURL = tempRoot.appendingPathComponent("Build Dir/Mavlessok 'dev' \"1\" $HOME.app", isDirectory: true)
        try createCompleteMockAppBundle(at: appURL)
        let bundlePaths = try HelperInstaller.resolveBundlePaths(bundleURL: appURL)

        let sandbox = tempRoot.appendingPathComponent("sandbox", isDirectory: true)
        let shortSockDir = "/tmp/mv-inst-\(UUID().uuidString.prefix(8))"
        defer { try? FileManager.default.removeItem(atPath: shortSockDir) }
        let installPaths = HelperInstallPaths(
            helperBinaryPath: sandbox.appendingPathComponent("PrivilegedHelperTools/com.mavlessok.helper").path,
            applicationSupportDirectory: sandbox.appendingPathComponent("Application Support/com.mavlessok.helper").path,
            coresDirectory: sandbox.appendingPathComponent("Application Support/com.mavlessok.helper/bin").path,
            stateDirectory: sandbox.appendingPathComponent("Application Support/com.mavlessok.helper").path,
            logsDirectory: sandbox.appendingPathComponent("Logs/mavlessok-helper").path,
            socketDirectory: shortSockDir,
            socketPath: "\(shortSockDir)/h.sock",
            launchDaemonPlistPath: sandbox.appendingPathComponent("LaunchDaemons/com.mavlessok.helper.plist").path
        )

        let rawInstallScript = HelperInstaller.buildInstallShellScript(
            bundlePaths: bundlePaths,
            allowedUID: 501,
            installPaths: installPaths,
            helperVersion: "1.2.9",
            allowedClientPrefixes: HelperInstaller.defaultAllowedClientPrefixes(for: appURL)
        )

        // Strip root-only commands (`launchctl` and `chown root:wheel`) so non-root /bin/sh executes all mkdir/rm/cp/mktemp/printf/chmod/mv steps.
        let unprivilegedInstallScript = rawInstallScript
            .split(separator: "\n", omittingEmptySubsequences: false)
            .filter { line in
                !line.hasPrefix("/bin/launchctl ") && !line.hasPrefix("/usr/sbin/chown ")
            }
            .joined(separator: "\n")

        let runner = ProcessSystemCommandRunner()
        let installResult = try await runner.run(
            "/bin/sh",
            arguments: ["-c", unprivilegedInstallScript],
            timeout: .seconds(10)
        )
        #expect(installResult.exitCode == 0, "Sandboxed install failed: \(installResult.stderr)")

        let fm = FileManager.default
        #expect(HelperInstaller.isInstalled(at: installPaths))
        #expect(fm.isExecutableFile(atPath: installPaths.installedSingBoxPath))
        #expect(fm.isExecutableFile(atPath: installPaths.installedXrayPath))
        #expect(try String(contentsOfFile: installPaths.installedInsideBaseListPath, encoding: .utf8) == "youtube.com\n")
        #expect(try String(contentsOfFile: installPaths.installedOutsideBaseListPath, encoding: .utf8) == "yandex.ru\n")
        #expect(try String(contentsOfFile: installPaths.installedGeositeDataPath, encoding: .utf8) == "geosite")
        #expect(try String(contentsOfFile: installPaths.installedGeoipDataPath, encoding: .utf8) == "geoip")

        let helperPerms = try fm.attributesOfItem(atPath: installPaths.helperBinaryPath)[.posixPermissions] as? Int
        let stateDirPerms = try fm.attributesOfItem(atPath: installPaths.stateDirectory)[.posixPermissions] as? Int
        let coresDirPerms = try fm.attributesOfItem(atPath: installPaths.coresDirectory)[.posixPermissions] as? Int
        let insidePerms = try fm.attributesOfItem(atPath: installPaths.installedInsideBaseListPath)[.posixPermissions] as? Int
        let plistPerms = try fm.attributesOfItem(atPath: installPaths.launchDaemonPlistPath)[.posixPermissions] as? Int
        #expect(helperPerms == 0o755)
        #expect(stateDirPerms == 0o700)
        #expect(coresDirPerms == 0o755)
        #expect(insidePerms == 0o644)
        #expect(plistPerms == 0o644)

        // Ensure no leftover temporary plist files remain in LaunchDaemons.
        let daemonEntries = try fm.contentsOfDirectory(atPath: installPaths.launchDaemonsDirectory)
        #expect(daemonEntries == ["com.mavlessok.helper.plist"])

        // Verify plist written to disk parses cleanly back into HelperConfiguration.
        let diskPlistData = try Data(contentsOf: URL(fileURLWithPath: installPaths.launchDaemonPlistPath))
        let plistDict = try #require(
            try PropertyListSerialization.propertyList(from: diskPlistData, options: [], format: nil) as? [String: Any]
        )
        let args = try #require(plistDict["ProgramArguments"] as? [String])
        let parsedConfig = try HelperConfiguration.parse(arguments: args, effectiveUID: 0, processUID: 0)
        #expect(parsedConfig.allowedUID == 501)
        #expect(parsedConfig.helperVersion == "1.2.9")
        #expect(parsedConfig.allowedClientExecutablePrefixes.contains("\(appURL.path)/"))

        // Run uninstall script against the sandbox and confirm complete cleanup.
        let rawUninstallScript = HelperInstaller.buildUninstallShellScript(installPaths: installPaths)
        let unprivilegedUninstallScript = rawUninstallScript
            .split(separator: "\n", omittingEmptySubsequences: false)
            .filter { !$0.hasPrefix("/bin/launchctl ") }
            .joined(separator: "\n")

        let uninstallResult = try await runner.run(
            "/bin/sh",
            arguments: ["-c", unprivilegedUninstallScript],
            timeout: .seconds(10)
        )
        #expect(uninstallResult.exitCode == 0, "Sandboxed uninstall failed: \(uninstallResult.stderr)")
        #expect(!fm.fileExists(atPath: installPaths.launchDaemonPlistPath))
        #expect(!fm.fileExists(atPath: installPaths.helperBinaryPath))
        #expect(!fm.fileExists(atPath: installPaths.applicationSupportDirectory))
        #expect(!fm.fileExists(atPath: installPaths.socketDirectory))
        #expect(!fm.fileExists(atPath: installPaths.logsDirectory))
    }

    @Test("AppleScript escaping + shellQuote round-trip adversarial characters through real /usr/bin/osascript without admin privileges")
    func appleScriptEscapingRoundTripWithRealOsascript() async throws {
        let adversarialPayload = "/Users/First Last/build/Mavlessok 'dev' \"1\" \\ $HOME `id` \tline1\nline2 Привет.app"
        let shellCommand = "printf '%s' \(HelperInstaller.shellQuote(adversarialPayload))"
        let appleScript = "do shell script \"\(HelperInstaller.escapeForAppleScriptString(shellCommand))\""

        let result = try await ProcessSystemCommandRunner().run(
            "/usr/bin/osascript",
            arguments: ["-e", appleScript],
            timeout: .seconds(5)
        )
        #expect(result.exitCode == 0, "osascript failed: \(result.stderr)")
        // Note: osascript converts \n in shell stdout to \r or appends trailing \n; normalize line endings for comparison.
        let normalizedOut = result.stdout
            .trimmingCharacters(in: CharacterSet(charactersIn: "\n"))
            .replacingOccurrences(of: "\r", with: "\n")
        #expect(normalizedOut == adversarialPayload)
    }
}
