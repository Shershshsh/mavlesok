import AppKit
import Foundation
@testable import MavlessokAppKit
import MavlessokCore
import os
import Testing

@Suite("AppLifecycle, AppQuitCoordinator, and Packaging", .serialized)
struct AppLifecycleTests {
    // MARK: - AppQuitCoordinator Tests

    @Test("AppQuitCoordinator terminates immediately when phase is .disconnected or .failed")
    @MainActor
    func quitCoordinatorTerminatesImmediatelyWhenInactive() {
        for initialPhase in [SessionPhase.disconnected, SessionPhase.failed] {
            let session = MockQuitSession(phase: initialPhase)
            var replies: [Bool] = []
            let coordinator = AppQuitCoordinator(
                session: session,
                disconnectTimeout: .milliseconds(200),
                onTerminationReady: { replies.append($0) }
            )

            let decision = coordinator.requestQuit()
            #expect(decision == .terminateNow)
            #expect(decision.appKitReply == .terminateNow)
            #expect(session.disconnectCallCount == 0)
            #expect(replies.isEmpty)
            #expect(!coordinator.isTerminating)
        }
    }

    @Test("AppQuitCoordinator calls disconnect() and waits for .disconnected across active phases")
    @MainActor
    func quitCoordinatorWaitsForDisconnectAcrossActivePhases() async throws {
        for initialPhase in [SessionPhase.ready, SessionPhase.starting, SessionPhase.degraded, SessionPhase.stopping] {
            let session = MockQuitSession(phase: initialPhase)
            session.onDisconnect = { target in
                target.phase = .stopping
                Task { @MainActor in
                    try? await Task.sleep(for: .milliseconds(30))
                    target.phase = .disconnected
                }
            }

            var replies: [Bool] = []
            let coordinator = AppQuitCoordinator(
                session: session,
                disconnectTimeout: .seconds(2),
                onTerminationReady: { replies.append($0) }
            )

            let decision = coordinator.requestQuit()
            #expect(decision == .terminateLater)
            #expect(decision.appKitReply == .terminateLater)
            #expect(coordinator.isTerminating)
            #expect(replies.isEmpty)

            try await waitUntil(timeout: .seconds(1)) {
                replies == [true]
            }
            #expect(session.disconnectCallCount == 1)
            #expect(replies == [true])
        }
    }

    @Test("AppQuitCoordinator uses bounded timeout when helper is unresponsive and coalesces duplicate quits")
    @MainActor
    func quitCoordinatorTimeoutAndDuplicateCoalescing() async throws {
        let session = MockQuitSession(phase: .ready)
        session.onDisconnect = { _ in
            // Simulates a dead/unresponsive helper where disconnect() hangs indefinitely.
            try? await Task.sleep(for: .seconds(10))
        }

        var replies: [Bool] = []
        let coordinator = AppQuitCoordinator(
            session: session,
            disconnectTimeout: .milliseconds(120),
            onTerminationReady: { replies.append($0) }
        )

        let first = coordinator.requestQuit()
        let second = coordinator.requestQuit()
        let third = coordinator.requestQuit()

        #expect(first == .terminateLater)
        #expect(second == .terminateLater)
        #expect(third == .terminateLater)
        #expect(replies.isEmpty)

        try await waitUntil(timeout: .seconds(1)) {
            replies == [true]
        }
        #expect(session.disconnectCallCount == 1)
        #expect(replies == [true])
    }

    @Test("AppQuitCoordinator drives real AppViewModel disconnect() through HelperControlling")
    @MainActor
    func quitCoordinatorIntegratesWithAppViewModel() async throws {
        let tempRoot = try makeTempDirectory(prefix: "mavlessok-quit-vm")
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let helper = LifecycleMockHelperController()
        let viewModel = makeTestAppViewModel(tempRoot: tempRoot, helper: helper)
        viewModel.applySessionStatus(
            SessionStatus(sessionID: 42, revision: 1, phase: .ready, stage: .verifiedDNS),
            allowBaselineReset: true
        )

        var replies: [Bool] = []
        let coordinator = AppQuitCoordinator(
            session: viewModel,
            disconnectTimeout: .seconds(2),
            onTerminationReady: { replies.append($0) }
        )

        let decision = coordinator.requestQuit()
        #expect(decision == .terminateLater)

        try await waitUntil(timeout: .seconds(1)) {
            replies == [true]
        }
        #expect(helper.disconnectCount == 1)
        #expect(viewModel.phase == .disconnected)
        #expect(replies == [true])
    }

    // MARK: - Embedded Resource & Bundle Layout Tests

    @Test("RussiaPackManager resolves packaged .app Resources without touching Bundle.module")
    func russiaPackSafePackagedResourceResolution() throws {
        let tempRoot = try makeTempDirectory(prefix: "mavlessok-rp-bundle")
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        // 1. Packaged .app/Contents/Resources/*.lst layout (NO .bundle at .app root)
        let appURL = tempRoot.appendingPathComponent("Mavlessok.app", isDirectory: true)
        let resourcesDir = appURL.appendingPathComponent("Contents/Resources", isDirectory: true)
        try FileManager.default.createDirectory(at: resourcesDir, withIntermediateDirectories: true)
        try Data("youtube.com\nfoo.ua\n".utf8).write(
            to: resourcesDir.appendingPathComponent("inside_base.lst")
        )
        try Data("gosuslugi.ru\n".utf8).write(
            to: resourcesDir.appendingPathComponent("outside_base.lst")
        )

        let dataDir1 = tempRoot.appendingPathComponent("data1", isDirectory: true)
        let manager1 = RussiaPackManager(
            bundleURL: appURL,
            resourceURL: resourcesDir,
            useDefaultSearchLocations: false
        )
        try manager1.ensureBase(in: dataDir1)
        #expect(try manager1.loadDomains(from: dataDir1.appendingPathComponent("inside.json")) == ["youtube.com"])
        #expect(try manager1.loadDomains(from: dataDir1.appendingPathComponent("outside.json")) == ["gosuslugi.ru"])

        // 2. Helper --cores-dir staging path via additionalSearchDirectories
        let helperBinDir = tempRoot.appendingPathComponent("helper-bin", isDirectory: true)
        try FileManager.default.createDirectory(at: helperBinDir, withIntermediateDirectories: true)
        try Data("discord.com\n".utf8).write(
            to: helperBinDir.appendingPathComponent("inside_base.lst")
        )
        try Data("yandex.ru\n".utf8).write(
            to: helperBinDir.appendingPathComponent("outside_base.lst")
        )

        let dataDir2 = tempRoot.appendingPathComponent("data2", isDirectory: true)
        let manager2 = RussiaPackManager(
            additionalSearchDirectories: [helperBinDir],
            useDefaultSearchLocations: false
        )
        try manager2.ensureBase(in: dataDir2)
        #expect(try manager2.loadDomains(from: dataDir2.appendingPathComponent("inside.json")) == ["discord.com"])
        #expect(try manager2.loadDomains(from: dataDir2.appendingPathComponent("outside.json")) == ["yandex.ru"])

        // 3. Missing resources throws RussiaPackError.missingEmbeddedResource cleanly (never fatalError)
        let emptyAppURL = tempRoot.appendingPathComponent("Empty.app", isDirectory: true)
        try FileManager.default.createDirectory(at: emptyAppURL, withIntermediateDirectories: true)
        let dataDir3 = tempRoot.appendingPathComponent("data3", isDirectory: true)
        let missingManager = RussiaPackManager(
            bundleURL: emptyAppURL,
            useDefaultSearchLocations: false
        )

        do {
            try missingManager.ensureBase(in: dataDir3)
            Issue.record("Expected RussiaPackError.missingEmbeddedResource")
        } catch let error as RussiaPackError {
            #expect(error == .missingEmbeddedResource("inside_base.lst"))
        }

        // 4. Default RussiaPackManager() in swift test continues to work
        let dataDir4 = tempRoot.appendingPathComponent("data4", isDirectory: true)
        try RussiaPackManager().ensureBase(in: dataDir4)
        #expect(!(try RussiaPackManager().loadDomains(from: dataDir4.appendingPathComponent("inside.json"))).isEmpty)
    }

    @Test("HelperInstaller.resolveBundlePaths accepts exact Task 6 Mavlessok.app layout")
    func helperInstallerAcceptsTask6BundleLayout() throws {
        let tempRoot = try makeTempDirectory(prefix: "mavlessok-task6-bundle")
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let appURL = tempRoot.appendingPathComponent("Mavlessok.app", isDirectory: true)
        let contentsDir = appURL.appendingPathComponent("Contents", isDirectory: true)
        let macOSDir = contentsDir.appendingPathComponent("MacOS", isDirectory: true)
        let helpersDir = contentsDir.appendingPathComponent("Helpers", isDirectory: true)
        let resourcesDir = contentsDir.appendingPathComponent("Resources", isDirectory: true)
        for dir in [macOSDir, helpersDir, resourcesDir] {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        }

        let executables = [
            macOSDir.appendingPathComponent("MavlessokApp"),
            helpersDir.appendingPathComponent("com.mavlessok.helper"),
            resourcesDir.appendingPathComponent("sing-box"),
            resourcesDir.appendingPathComponent("xray")
        ]
        for exe in executables {
            try Data("#!/bin/sh\nexit 0\n".utf8).write(to: exe)
            try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: exe.path)
        }
        for res in ["geosite.dat", "geoip.dat", "inside_base.lst", "outside_base.lst", "AppIcon.icns"] {
            try Data("fixture".utf8).write(to: resourcesDir.appendingPathComponent(res))
        }

        let plist: [String: Any] = [
            "CFBundleIdentifier": "com.mavlessok.app",
            "CFBundleName": "mavlessok",
            "CFBundleDisplayName": "mavlessok",
            "CFBundleExecutable": "MavlessokApp",
            "CFBundleIconFile": "AppIcon",
            "CFBundlePackageType": "APPL",
            "CFBundleShortVersionString": "1.0.0",
            "CFBundleVersion": "1",
            "LSMinimumSystemVersion": "14.0",
            "NSHighResolutionCapable": true
        ]
        let plistData = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try plistData.write(to: contentsDir.appendingPathComponent("Info.plist"))

        let bundle = try #require(Bundle(url: appURL))
        let resolved = try HelperInstaller.resolveBundlePaths(in: bundle)
        #expect(resolved.helperBinaryPath == helpersDir.appendingPathComponent("com.mavlessok.helper").path)
        #expect(resolved.singBoxBinaryPath == resourcesDir.appendingPathComponent("sing-box").path)
        #expect(resolved.xrayBinaryPath == resourcesDir.appendingPathComponent("xray").path)
        #expect(resolved.geositeDataPath == resourcesDir.appendingPathComponent("geosite.dat").path)
        #expect(resolved.geoipDataPath == resourcesDir.appendingPathComponent("geoip.dat").path)
        #expect(resolved.insideBaseListPath == resourcesDir.appendingPathComponent("inside_base.lst").path)
        #expect(resolved.outsideBaseListPath == resourcesDir.appendingPathComponent("outside_base.lst").path)
        #expect(HelperInstaller.resolveAppVersion(in: bundle) == "1.0.0")
    }

    @Test("Built build/Mavlessok.app satisfies HelperInstaller and RussiaPackManager when packaged")
    func builtAppBundleLayoutAndResourcesWhenPresent() throws {
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let builtAppURL = repoRoot.appendingPathComponent("build/Mavlessok.app", isDirectory: true)
        guard FileManager.default.fileExists(atPath: builtAppURL.path) else {
            return
        }

        let bundle = try #require(Bundle(url: builtAppURL))
        let resolved = try HelperInstaller.resolveBundlePaths(in: bundle)
        #expect(FileManager.default.isExecutableFile(atPath: resolved.helperBinaryPath))
        #expect(FileManager.default.isExecutableFile(atPath: resolved.singBoxBinaryPath))
        #expect(FileManager.default.isExecutableFile(atPath: resolved.xrayBinaryPath))
        #expect(FileManager.default.fileExists(atPath: resolved.geositeDataPath))
        #expect(FileManager.default.fileExists(atPath: resolved.geoipDataPath))
        #expect(resolved.insideBaseListPath == builtAppURL.appendingPathComponent("Contents/Resources/inside_base.lst").path)
        #expect(resolved.outsideBaseListPath == builtAppURL.appendingPathComponent("Contents/Resources/outside_base.lst").path)
        #expect(HelperInstaller.resolveAppVersion(in: bundle) == "1.0.0")
        #expect(!FileManager.default.fileExists(atPath: builtAppURL.appendingPathComponent("mavlessok_MavlessokCore.bundle").path))

        let tempDir = try makeTempDirectory(prefix: "mavlessok-real-app-rp")
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let rpManager = RussiaPackManager(bundle: bundle, useDefaultSearchLocations: false)
        try rpManager.ensureBase(in: tempDir)
        let inside = try rpManager.loadDomains(from: tempDir.appendingPathComponent("inside.json"))
        let outside = try rpManager.loadDomains(from: tempDir.appendingPathComponent("outside.json"))
        #expect(inside.count == 1165)
        #expect(outside.count == 39)
    }

    // MARK: - AppLifecycleDelegate & Menu Bar Tests

    @Test("AppLifecycleDelegate hides MainWindow on Cmd+W without disconnecting VPN and reopens on Dock click")
    @MainActor
    func mainWindowCloseHidesWithoutDisconnectAndReopens() async throws {
        let tempRoot = try makeTempDirectory(prefix: "mavlessok-lifecycle-window")
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let helper = LifecycleMockHelperController()
        let viewModel = makeTestAppViewModel(tempRoot: tempRoot, helper: helper)
        viewModel.applySessionStatus(
            SessionStatus(sessionID: 1, revision: 1, phase: .ready, stage: .verifiedDNS),
            allowBaselineReset: true
        )

        let delegate = AppLifecycleDelegate(
            appViewModel: viewModel,
            installsStatusItem: false,
            autoStartsViewModel: false
        )

        delegate.showMainWindow()
        let mainWindow = try #require(delegate.mainWindow)
        #expect(mainWindow.title == "mavlessok")
        #expect(mainWindow.contentMinSize == MavlessokTheme.Layout.mainWindowMinSize)
        #expect(mainWindow.isVisible)

        let shouldClose = delegate.windowShouldClose(mainWindow)
        #expect(!shouldClose)
        #expect(!mainWindow.isVisible)
        #expect(helper.disconnectCount == 0)
        #expect(viewModel.phase == .ready)

        let reopenHandled = delegate.applicationShouldHandleReopen(
            NSApplication.shared,
            hasVisibleWindows: false
        )
        #expect(reopenHandled)
        #expect(mainWindow.isVisible)

        delegate.openConnectionMonitor()
        let monitorWindow = try #require(delegate.monitorWindow)
        #expect(monitorWindow.title == "Монитор соединений")
        #expect(monitorWindow.contentMinSize == MavlessokTheme.Layout.monitorWindowMinSize)
        #expect(monitorWindow.isVisible)
        #expect(delegate.windowShouldClose(monitorWindow) == true)
        #expect(helper.disconnectCount == 0)
        viewModel.monitorViewModel.stopPolling()
    }

    @Test("StatusBarPresentation and MainMenu build expected items and phase colors across all states")
    @MainActor
    func statusBarPresentationAndMenus() async throws {
        let tempRoot = try makeTempDirectory(prefix: "mavlessok-lifecycle-menu")
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let helper = LifecycleMockHelperController()
        let viewModel = makeTestAppViewModel(tempRoot: tempRoot, helper: helper, helperInstalled: false)
        let profileA = try viewModel.addProfile(
            name: "NL",
            url: "vless://11111111-1111-1111-1111-111111111111@nl.example.com:443?security=tls#NL"
        )
        let profileB = try viewModel.addProfile(
            name: "DE",
            url: "vless://11111111-1111-1111-1111-111111111111@de.example.com:443?security=tls#DE"
        )

        let disconnectedDesc = StatusBarMenuDescriptor.from(appViewModel: viewModel)
        #expect(disconnectedDesc.phase == .disconnected)
        #expect(disconnectedDesc.statusTitle == "mavlessok — ОТКЛЮЧЕНО")
        #expect(disconnectedDesc.indicatorColor == MavlessokTheme.Tokens.textMuted)
        #expect(disconnectedDesc.connectActionTitle == "Подключить")
        #expect(disconnectedDesc.isConnectToggleEnabled)
        #expect(!disconnectedDesc.isProfileSwitchingDisabled)
        #expect(disconnectedDesc.showsInstallHelper)
        #expect(!disconnectedDesc.showsUpdateHelper)
        #expect(!disconnectedDesc.showsUninstallHelper)
        #expect(disconnectedDesc.profiles.map(\.id) == [profileA.id, profileB.id])
        #expect(disconnectedDesc.selectedProfileID == profileA.id)

        // Installed + ready
        let installedHelper = LifecycleHelperInstaller(installed: true)
        let readyVM = makeTestAppViewModel(
            tempRoot: tempRoot.appendingPathComponent("ready", isDirectory: true),
            helper: helper,
            helperInstaller: installedHelper
        )
        _ = try readyVM.addProfile(
            name: "FI",
            url: "vless://11111111-1111-1111-1111-111111111111@fi.example.com:443?security=tls#FI"
        )
        readyVM.applySessionStatus(
            SessionStatus(sessionID: 2, revision: 1, phase: .ready, stage: .verifiedDNS),
            allowBaselineReset: true
        )
        let readyDesc = StatusBarMenuDescriptor.from(appViewModel: readyVM)
        #expect(readyDesc.statusTitle == "mavlessok — ПОДКЛЮЧЕНО")
        #expect(readyDesc.indicatorColor == MavlessokTheme.Tokens.accent)
        #expect(readyDesc.connectActionTitle == "Отключить")
        #expect(readyDesc.isConnectToggleEnabled)
        #expect(!readyDesc.showsInstallHelper)
        #expect(readyDesc.showsUninstallHelper)

        // Starting / degraded / stopping / failed indicator colors
        for phase in [SessionPhase.starting, SessionPhase.degraded, SessionPhase.stopping] {
            readyVM.applySessionStatus(
                SessionStatus(sessionID: 2, revision: 99, phase: phase, stage: .configuration),
                allowBaselineReset: true
            )
            let desc = StatusBarMenuDescriptor.from(appViewModel: readyVM)
            #expect(desc.indicatorColor == MavlessokTheme.Tokens.warning)
        }

        readyVM.applySessionStatus(
            SessionStatus(sessionID: 2, revision: 100, phase: .failed, stage: .coreExit, detail: "boom"),
            allowBaselineReset: true
        )
        let failedDesc = StatusBarMenuDescriptor.from(appViewModel: readyVM)
        #expect(failedDesc.indicatorColor == MavlessokTheme.Tokens.danger)

        // Render status icons + build NSMenu + MainMenu without crashing
        let delegate = AppLifecycleDelegate(
            appViewModel: readyVM,
            installsStatusItem: false,
            autoStartsViewModel: false
        )
        for phase in SessionPhase.allCases {
            let icon = delegate.makeStatusBarIcon(for: phase)
            #expect(icon.size.width > 0 && icon.size.height > 0)
        }

        let statusMenu = delegate.buildStatusBarMenu()
        let titles = statusMenu.items.filter { !$0.isSeparatorItem }.map(\.title)
        #expect(titles.contains("mavlessok — СБОЙ"))
        #expect(titles.contains("FI"))
        #expect(titles.contains("Подключить"))
        #expect(titles.contains("Открыть mavlessok"))
        #expect(titles.contains("Монитор соединений"))
        #expect(titles.contains("Сброс сети"))
        #expect(titles.contains("Удалить помощник…"))
        #expect(titles.contains("Выход"))

        let mainMenu = delegate.buildMainMenu()
        #expect(mainMenu.items.count >= 3)
        let allSubmenuActions = mainMenu.items.flatMap { $0.submenu?.items ?? [] }.compactMap { $0.action }
        #expect(allSubmenuActions.contains(#selector(NSApplication.terminate(_:))))
        #expect(allSubmenuActions.contains(#selector(NSWindow.performClose(_:))))
        #expect(allSubmenuActions.contains(Selector(("undo:"))))
        #expect(allSubmenuActions.contains(Selector(("redo:"))))
        #expect(allSubmenuActions.contains(#selector(NSText.copy(_:))))
        #expect(allSubmenuActions.contains(#selector(NSText.paste(_:))))

        #expect(!delegate.applicationShouldTerminateAfterLastWindowClosed(NSApplication.shared))

        var delegateQuitReplies: [Bool] = []
        let quitDelegate = AppLifecycleDelegate(
            appViewModel: readyVM,
            quitTimeout: .seconds(1),
            installsStatusItem: false,
            autoStartsViewModel: false,
            onQuitReply: { delegateQuitReplies.append($0) }
        )
        #expect(quitDelegate.applicationShouldTerminate(NSApplication.shared) == .terminateNow)

        readyVM.applySessionStatus(
            SessionStatus(sessionID: 3, revision: 101, phase: .ready, stage: .verifiedDNS),
            allowBaselineReset: true
        )
        #expect(quitDelegate.applicationShouldTerminate(NSApplication.shared) == .terminateLater)
        try await waitUntil(timeout: .seconds(1)) {
            delegateQuitReplies == [true]
        }
        #expect(helper.disconnectCount >= 1)
    }

    @Test("AppLifecycleDelegate deallocates cleanly while status-bar observation task is suspended")
    @MainActor
    func statusBarObservationDoesNotRetainDelegateAcrossAwait() async throws {
        let tempRoot = try makeTempDirectory(prefix: "mavlessok-delegate-deinit")
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let helper = LifecycleMockHelperController()
        let viewModel = makeTestAppViewModel(tempRoot: tempRoot, helper: helper)

        weak var weakDelegate: AppLifecycleDelegate?
        do {
            let delegate = AppLifecycleDelegate(
                appViewModel: viewModel,
                installsStatusItem: false,
                autoStartsViewModel: false
            )
            weakDelegate = delegate
            delegate.startStatusBarObservation()
            await Task.yield()

            // Trigger an observation cycle and re-suspension while delegate is still alive.
            viewModel.applySessionStatus(
                SessionStatus(sessionID: 7, revision: 1, phase: .ready, stage: .verifiedDNS),
                allowBaselineReset: true
            )
            await Task.yield()
            #expect(weakDelegate != nil)
        }

        // Delegate must deallocate cleanly once the strong reference leaves scope without applicationWillTerminate.
        try await waitUntil(timeout: .seconds(2)) {
            weakDelegate == nil
        }
        #expect(weakDelegate == nil)
    }

    @Test("RussiaPackManager handles invalid/empty root .bundle directory cleanly without fatalError")
    func russiaPackEmptyRootBundleDirectoryDoesNotCrash() throws {
        let tempRoot = try makeTempDirectory(prefix: "mavlessok-rp-corrupt-bundle")
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let appURL = tempRoot.appendingPathComponent("Broken.app", isDirectory: true)
        let brokenSubBundle = appURL.appendingPathComponent("mavlessok_MavlessokCore.bundle", isDirectory: true)
        try FileManager.default.createDirectory(at: brokenSubBundle, withIntermediateDirectories: true)

        let dataDir = tempRoot.appendingPathComponent("data", isDirectory: true)
        let manager = RussiaPackManager(bundleURL: appURL, useDefaultSearchLocations: false)

        #expect(throws: RussiaPackError.missingEmbeddedResource("inside_base.lst")) {
            try manager.ensureBase(in: dataDir)
        }
    }

    // MARK: - Helpers

    private func makeTempDirectory(prefix: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    @MainActor
    private func makeTestAppViewModel(
        tempRoot: URL,
        helper: LifecycleMockHelperController,
        helperInstalled: Bool = true,
        helperInstaller: (any HelperInstalling)? = nil
    ) -> AppViewModel {
        try? FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        let profileStore = ProfileStore(
            metadataURL: tempRoot.appendingPathComponent("profiles-meta.json"),
            secretStore: LifecycleSecretStore()
        )
        let routingVM = RoutingViewModel(
            rulesFileURL: tempRoot.appendingPathComponent("routing.json"),
            processDiscovery: LifecycleProcessDiscoverer()
        )
        let monitorVM = MonitorViewModel(helperClient: helper, processDiscovery: LifecycleProcessDiscoverer())
        return AppViewModel(
            profileStore: profileStore,
            routingViewModel: routingVM,
            monitorViewModel: monitorVM,
            helperClient: helper,
            externalIPService: LifecycleIPFetcher(),
            bypassPingService: LifecyclePingService(),
            processDiscovery: LifecycleProcessDiscoverer(),
            networkMonitor: LifecycleNetworkMonitor(),
            russiaPackSync: LifecycleRussiaPackSync(),
            ruleSetSync: LifecycleRuleSetSync(),
            helperInstaller: helperInstaller ?? LifecycleHelperInstaller(installed: helperInstalled),
            dataDirectoryURL: tempRoot,
            logsDirectoryURL: tempRoot.appendingPathComponent("logs", isDirectory: true),
            appVersion: "1.0.0",
            singBoxPath: "/usr/bin/true"
        )
    }

    @MainActor
    private func waitUntil(
        timeout: Duration,
        condition: @MainActor () -> Bool
    ) async throws {
        let clock = ContinuousClock()
        let deadline = clock.now + timeout
        while !condition() {
            if clock.now >= deadline {
                Issue.record("Timed out waiting for lifecycle condition")
                return
            }
            try await Task.sleep(for: .milliseconds(10))
        }
    }
}

// MARK: - Local Test Doubles

@Observable
@MainActor
private final class MockQuitSession: QuitSessionControlling {
    var phase: SessionPhase
    private(set) var disconnectCallCount = 0
    var onDisconnect: (@MainActor (MockQuitSession) async -> Void)?

    init(phase: SessionPhase) {
        self.phase = phase
    }

    func disconnect() async {
        disconnectCallCount += 1
        if let onDisconnect {
            await onDisconnect(self)
        } else {
            phase = .disconnected
        }
    }
}

private final class LifecycleSecretStore: SecretStore, @unchecked Sendable {
    private let lock = OSAllocatedUnfairLock<[UUID: String]>(initialState: [:])
    func saveURL(_ url: String, for id: UUID) throws { lock.withLock { $0[id] = url } }
    func loadURL(for id: UUID) throws -> String? { lock.withLock { $0[id] } }
    func deleteURL(for id: UUID) throws { _ = lock.withLock { $0.removeValue(forKey: id) } }
}

private final class LifecycleMockHelperController: HelperControlling, @unchecked Sendable {
    private struct State: Sendable {
        var disconnectCount = 0
        var nextRevision: UInt64 = 1000
    }
    private let lock = OSAllocatedUnfairLock<State>(initialState: State())

    var disconnectCount: Int { lock.withLock { $0.disconnectCount } }

    var statusStream: AsyncStream<HelperPushEvent> {
        AsyncStream { $0.finish() }
    }

    func connectSocket() async throws {}
    func disconnectSocket() async {}
    func reconnect() async throws {}
    func hello(appVersion: String) async throws -> HelloReply {
        HelloReply(helperVersion: "1.0.0", coreVersions: CoreVersions(singBox: "1.13.21", xray: "26.11.9"), status: .initial)
    }
    func fetchStatus() async throws -> SessionStatus { .initial }
    func connectSession(url: String, rules: RoutingRules, dataDir: String, replace: Bool) async throws -> IPCCommandResult {
        IPCCommandResult(ok: true, status: .initial)
    }
    func refreshSession(rules: RoutingRules, dataDir: String) async throws -> IPCCommandResult {
        IPCCommandResult(ok: true, status: .initial)
    }
    func disconnectSession() async throws -> IPCCommandResult {
        let rev = lock.withLock { state -> UInt64 in
            state.disconnectCount += 1
            state.nextRevision += 1
            return state.nextRevision
        }
        return IPCCommandResult(ok: true, status: SessionStatus(sessionID: 42, revision: rev, phase: .disconnected, stage: .idle))
    }
    func resetNetwork() async throws -> IPCCommandResult {
        IPCCommandResult(ok: true, status: .initial)
    }
    func fetchConnections() async throws -> [ConnectionSnapshot] { [] }
    func fetchDiagnostics(appVersion: String) async throws -> DiagnosticExport {
        DiagnosticExport(appVersion: appVersion, events: [])
    }
    func notifyNetworkChange(_ reason: NetworkChangeReason) async {}
    func setDebugLogging(_ enabled: Bool) async throws -> IPCCommandResult {
        IPCCommandResult(ok: true, status: .initial)
    }
}

private struct LifecycleIPFetcher: ExternalIPFetching {
    func fetchCurrentIP() async -> String? { "198.51.100.10" }
}

private struct LifecyclePingService: BypassPinging {
    func measurePing(profileURL: String) async -> Int? { 20 }
}

private struct LifecycleProcessDiscoverer: ProcessDiscovering {
    func listProcesses() async -> [DiscoveredProcess] { [] }
}

private final class LifecycleNetworkMonitor: NetworkEventMonitoring, @unchecked Sendable {
    func start(onChange: @escaping @Sendable (NetworkChangeReason) -> Void) {}
    func stop() {}
}

private struct LifecycleRussiaPackSync: RussiaPackSyncing {
    func ensureBase(in dataDir: URL) throws {}
    func updateFromRemote(in dataDir: URL) async throws {}
}

private struct LifecycleRuleSetSync: RuleSetSyncing {
    func resolveRuleSets(rules: RoutingRules, dataDir: URL, now: Date) async -> RuleSetResolution {
        RuleSetResolution()
    }
    func downloadAndVerify(tags: [String], dataDir: URL, singBoxPath: String) async -> [String: Result<URL, Error>] {
        [:]
    }
}

private struct LifecycleHelperInstaller: HelperInstalling {
    let installed: Bool
    func isInstalled() -> Bool { installed }
    func install() async throws {}
    func uninstall() async throws {}
}
