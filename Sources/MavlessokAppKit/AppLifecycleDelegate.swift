import AppKit
import Foundation
import MavlessokCore
import Observation
import os
import SwiftUI

/// Internal and app-level notifications coordinating AppKit menus with SwiftUI windows.
public enum MavlessokAppNotifications {
    public static let presentHelperSheet = Notification.Name("com.mavlessok.app.presentHelperSheet")
}

/// Minimal session interface required by `AppQuitCoordinator` (`docs/04` §4 #2).
@MainActor
public protocol QuitSessionControlling: AnyObject, Sendable {
    var phase: SessionPhase { get }
    func disconnect() async
}

extension AppViewModel: QuitSessionControlling {}

/// Coordinates clean VPN teardown on `Cmd+Q` / Menu Bar Quit (`docs/04` §4 #2).
///
/// If the session is already `.disconnected` or `.failed`, quit completes immediately.
/// Otherwise, `requestQuit()` triggers `disconnect()` and waits until the phase becomes
/// `.disconnected`/`.failed` or a bounded timeout expires (guarding against unresponsive helpers)
/// before confirming termination. Duplicate quit requests while teardown is in progress coalesce cleanly.
@MainActor
public final class AppQuitCoordinator {
    public enum QuitDecision: Equatable, Sendable {
        case terminateNow
        case terminateLater

        public var appKitReply: NSApplication.TerminateReply {
            switch self {
            case .terminateNow:
                return .terminateNow
            case .terminateLater:
                return .terminateLater
            }
        }
    }

    public static let defaultDisconnectTimeout: Duration = .seconds(5)

    private weak var session: (any QuitSessionControlling)?
    private let disconnectTimeout: Duration
    private let onTerminationReady: @MainActor @Sendable (Bool) -> Void

    private var isQuitting = false
    private var didFinishQuit = false
    private let quitTaskLock = OSAllocatedUnfairLock<Task<Void, Never>?>(initialState: nil)

    public var isTerminating: Bool { isQuitting }

    public init(
        session: any QuitSessionControlling,
        disconnectTimeout: Duration = defaultDisconnectTimeout,
        onTerminationReady: @escaping @MainActor @Sendable (Bool) -> Void = { shouldTerminate in
            NSApplication.shared.reply(toApplicationShouldTerminate: shouldTerminate)
        }
    ) {
        self.session = session
        self.disconnectTimeout = max(.milliseconds(10), disconnectTimeout)
        self.onTerminationReady = onTerminationReady
    }

    deinit {
        quitTaskLock.withLock { task in
            task?.cancel()
            task = nil
        }
    }

    /// Evaluates whether the app may terminate immediately or must wait for helper session teardown.
    public func requestQuit() -> QuitDecision {
        if didFinishQuit {
            return .terminateNow
        }
        if isQuitting {
            return .terminateLater
        }
        guard let session else {
            didFinishQuit = true
            return .terminateNow
        }
        if Self.isImmediateQuitPhase(session.phase) {
            return .terminateNow
        }

        isQuitting = true
        let timeout = disconnectTimeout
        let task = Task<Void, Never> { @MainActor [weak self] in
            guard let self else { return }
            await self.performBoundedDisconnect(session: session, timeout: timeout)
        }
        quitTaskLock.withLock { $0 = task }
        return .terminateLater
    }

    private nonisolated static func isImmediateQuitPhase(_ phase: SessionPhase) -> Bool {
        phase == .disconnected || phase == .failed
    }

    private func performBoundedDisconnect(
        session: any QuitSessionControlling,
        timeout: Duration
    ) async {
        let disconnectTask = Task<Void, Never> { @MainActor in
            await session.disconnect()
        }

        await withTaskGroup(of: Void.self) { group in
            group.addTask { @Sendable [weak self] in
                guard let self else { return }
                await self.waitForTerminalPhase(of: session)
            }
            group.addTask { @Sendable in
                try? await Task.sleep(for: timeout)
            }
            await group.next()
            group.cancelAll()
        }

        disconnectTask.cancel()
        quitTaskLock.withLock { $0 = nil }
        isQuitting = false
        didFinishQuit = true
        onTerminationReady(true)
    }

    private func waitForTerminalPhase(of session: any QuitSessionControlling) async {
        while !Task.isCancelled && !Self.isImmediateQuitPhase(session.phase) {
            let waiter = ObservationWaiter()
            withObservationTracking {
                _ = session.phase
            } onChange: {
                waiter.signal()
            }

            if Task.isCancelled || Self.isImmediateQuitPhase(session.phase) {
                break
            }

            await withTaskCancellationHandler {
                await withCheckedContinuation { continuation in
                    if !waiter.attach(continuation) {
                        continuation.resume()
                    }
                }
            } onCancel: {
                waiter.cancel()
            }
        }
    }
}

/// Snapshot descriptor driving the Menu Bar icon, phase label, and menu items (`docs/04` §4 #1).
public struct StatusBarMenuDescriptor: Equatable, Sendable {
    public let phase: SessionPhase
    public let statusTitle: String
    public let indicatorColor: MavlessokColorToken
    public let profiles: [ProfileItem]
    public let selectedProfileID: UUID?
    public let isProfileSwitchingDisabled: Bool
    public let connectActionTitle: String
    public let isConnectToggleEnabled: Bool
    public let showsInstallHelper: Bool
    public let showsUpdateHelper: Bool
    public let showsUninstallHelper: Bool
    public let isInstallingHelper: Bool

    @MainActor
    public static func from(appViewModel: AppViewModel) -> StatusBarMenuDescriptor {
        let phase = appViewModel.phase
        let presentation = MavlessokStatusPresentation.presentation(for: phase)

        let indicatorColor: MavlessokColorToken
        switch phase {
        case .ready:
            indicatorColor = MavlessokTheme.Tokens.accent
        case .starting, .degraded, .stopping:
            indicatorColor = MavlessokTheme.Tokens.warning
        case .disconnected:
            indicatorColor = MavlessokTheme.Tokens.textMuted
        case .failed:
            indicatorColor = MavlessokTheme.Tokens.danger
        }

        let connectActionTitle: String
        let isConnectToggleEnabled: Bool
        switch phase {
        case .starting, .ready, .degraded:
            connectActionTitle = "Отключить"
            isConnectToggleEnabled = true
        case .stopping:
            connectActionTitle = "Отключение…"
            isConnectToggleEnabled = false
        case .disconnected, .failed:
            connectActionTitle = "Подключить"
            isConnectToggleEnabled = appViewModel.canConnect
        }

        return StatusBarMenuDescriptor(
            phase: phase,
            statusTitle: "mavlessok — \(presentation.title)",
            indicatorColor: indicatorColor,
            profiles: appViewModel.profiles,
            selectedProfileID: appViewModel.selectedProfile?.id,
            isProfileSwitchingDisabled: appViewModel.isProfilePickerDisabled,
            connectActionTitle: connectActionTitle,
            isConnectToggleEnabled: isConnectToggleEnabled,
            showsInstallHelper: !appViewModel.isHelperInstalled,
            showsUpdateHelper: appViewModel.isHelperInstalled && appViewModel.needsHelperUpdate,
            showsUninstallHelper: appViewModel.isHelperInstalled,
            isInstallingHelper: appViewModel.isInstallingHelper
        )
    }
}

/// AppKit application & window lifecycle coordinator (`Cmd+W` hide-to-tray, Dock reopen, `Cmd+Q` disconnect, Menu Bar).
@MainActor
public final class AppLifecycleDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, NSMenuDelegate {
    public let appViewModel: AppViewModel
    public let quitCoordinator: AppQuitCoordinator

    public private(set) var mainWindow: NSWindow?
    public private(set) var monitorWindow: NSWindow?
    public private(set) var statusItem: NSStatusItem?

    private let installsStatusItem: Bool
    private let autoStartsViewModel: Bool
    private var statusMenu: NSMenu?
    private var isStatusMenuOpen = false
    private let observationTaskLock = OSAllocatedUnfairLock<Task<Void, Never>?>(initialState: nil)

    public init(
        appViewModel: AppViewModel? = nil,
        quitTimeout: Duration = AppQuitCoordinator.defaultDisconnectTimeout,
        installsStatusItem: Bool = true,
        autoStartsViewModel: Bool = true,
        onQuitReply: (@MainActor @Sendable (Bool) -> Void)? = nil
    ) {
        let resolvedViewModel = appViewModel ?? AppViewModel()
        self.appViewModel = resolvedViewModel
        self.installsStatusItem = installsStatusItem
        self.autoStartsViewModel = autoStartsViewModel
        self.quitCoordinator = AppQuitCoordinator(
            session: resolvedViewModel,
            disconnectTimeout: quitTimeout,
            onTerminationReady: onQuitReply ?? { shouldTerminate in
                NSApplication.shared.reply(toApplicationShouldTerminate: shouldTerminate)
            }
        )
        super.init()
    }

    deinit {
        observationTaskLock.withLock { task in
            task?.cancel()
            task = nil
        }
    }

    // MARK: - NSApplicationDelegate

    public func applicationDidFinishLaunching(_ notification: Notification) {
        if let app = notification.object as? NSApplication {
            app.mainMenu = buildMainMenu()
        } else {
            NSApplication.shared.mainMenu = buildMainMenu()
        }

        if installsStatusItem {
            installStatusBarItemIfNeeded()
            startStatusBarObservation()
        }

        showMainWindow()
    }

    public func applicationShouldHandleReopen(
        _ sender: NSApplication,
        hasVisibleWindows flag: Bool
    ) -> Bool {
        showMainWindow()
        return true
    }

    public func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        quitCoordinator.requestQuit().appKitReply
    }

    public func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    public func applicationWillTerminate(_ notification: Notification) {
        stopStatusBarObservation()
        appViewModel.stop()
        if let statusItem {
            NSStatusBar.system.removeStatusItem(statusItem)
            self.statusItem = nil
        }
    }

    // MARK: - NSWindowDelegate

    public func windowShouldClose(_ sender: NSWindow) -> Bool {
        if sender === mainWindow {
            sender.orderOut(nil)
            return false
        }
        return true
    }

    public func windowWillClose(_ notification: Notification) {
        guard let closedWindow = notification.object as? NSWindow else { return }
        if closedWindow === monitorWindow {
            appViewModel.monitorViewModel.stopPolling()
            monitorWindow = nil
        }
    }

    // MARK: - NSMenuDelegate

    public func menuNeedsUpdate(_ menu: NSMenu) {
        if menu === statusMenu {
            syncStatusBarUI()
        }
    }

    public func menuWillOpen(_ menu: NSMenu) {
        if menu === statusMenu {
            isStatusMenuOpen = true
        }
    }

    public func menuDidClose(_ menu: NSMenu) {
        if menu === statusMenu {
            isStatusMenuOpen = false
            syncStatusBarUI()
        }
    }

    // MARK: - Window Presentation

    public func showMainWindow() {
        let window = ensureMainWindow()
        if window.isMiniaturized {
            window.deminiaturize(nil)
        }
        window.makeKeyAndOrderFront(nil)
        activateAppIfRunning()
    }

    public func openConnectionMonitor() {
        let window = ensureMonitorWindow()
        if window.isMiniaturized {
            window.deminiaturize(nil)
        }
        window.makeKeyAndOrderFront(nil)
        appViewModel.monitorViewModel.startPolling()
        activateAppIfRunning()
    }

    public func presentHelperInstallSheet() {
        showMainWindow()
        appViewModel.requestHelperSheetPresentation()
        NotificationCenter.default.post(
            name: MavlessokAppNotifications.presentHelperSheet,
            object: appViewModel
        )
    }

    // MARK: - Main Menu & Menu Bar Construction

    public func buildMainMenu() -> NSMenu {
        let mainMenu = NSMenu(title: "MainMenu")

        // Application Menu
        let appMenuItem = NSMenuItem()
        let appSubmenu = NSMenu(title: "mavlessok")
        appSubmenu.addItem(
            NSMenuItem(
                title: "О программе mavlessok",
                action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)),
                keyEquivalent: ""
            )
        )
        appSubmenu.addItem(.separator())

        let openMainItem = NSMenuItem(
            title: "Открыть mavlessok",
            action: #selector(openMainWindowAction(_:)),
            keyEquivalent: ""
        )
        openMainItem.target = self
        appSubmenu.addItem(openMainItem)

        let openMonitorItem = NSMenuItem(
            title: "Монитор соединений",
            action: #selector(openMonitorAction(_:)),
            keyEquivalent: ""
        )
        openMonitorItem.target = self
        appSubmenu.addItem(openMonitorItem)

        appSubmenu.addItem(.separator())
        appSubmenu.addItem(
            NSMenuItem(
                title: "Скрыть mavlessok",
                action: #selector(NSApplication.hide(_:)),
                keyEquivalent: "h"
            )
        )
        let hideOthersItem = NSMenuItem(
            title: "Скрыть остальные",
            action: #selector(NSApplication.hideOtherApplications(_:)),
            keyEquivalent: "h"
        )
        hideOthersItem.keyEquivalentModifierMask = [.command, .option]
        appSubmenu.addItem(hideOthersItem)
        appSubmenu.addItem(
            NSMenuItem(
                title: "Показать все",
                action: #selector(NSApplication.unhideAllApplications(_:)),
                keyEquivalent: ""
            )
        )
        appSubmenu.addItem(.separator())
        appSubmenu.addItem(
            NSMenuItem(
                title: "Выход из mavlessok",
                action: #selector(NSApplication.terminate(_:)),
                keyEquivalent: "q"
            )
        )
        appMenuItem.submenu = appSubmenu
        mainMenu.addItem(appMenuItem)

        // Edit Menu (supports native NSTextView editing; RoutingUndoRedoMonitor checks !(firstResponder is NSText) first)
        let editMenuItem = NSMenuItem()
        let editSubmenu = NSMenu(title: "Правка")
        editSubmenu.addItem(NSMenuItem(title: "Отменить", action: Selector(("undo:")), keyEquivalent: "z"))
        let redoItem = NSMenuItem(title: "Повторить", action: Selector(("redo:")), keyEquivalent: "z")
        redoItem.keyEquivalentModifierMask = [.command, .shift]
        editSubmenu.addItem(redoItem)
        editSubmenu.addItem(.separator())
        editSubmenu.addItem(NSMenuItem(title: "Вырезать", action: #selector(NSText.cut(_:)), keyEquivalent: "x"))
        editSubmenu.addItem(NSMenuItem(title: "Скопировать", action: #selector(NSText.copy(_:)), keyEquivalent: "c"))
        editSubmenu.addItem(NSMenuItem(title: "Вставить", action: #selector(NSText.paste(_:)), keyEquivalent: "v"))
        editSubmenu.addItem(NSMenuItem(title: "Выделить всё", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a"))
        editMenuItem.submenu = editSubmenu
        mainMenu.addItem(editMenuItem)

        // Window Menu
        let windowMenuItem = NSMenuItem()
        let windowSubmenu = NSMenu(title: "Окно")
        windowSubmenu.addItem(
            NSMenuItem(
                title: "Закрыть окно",
                action: #selector(NSWindow.performClose(_:)),
                keyEquivalent: "w"
            )
        )
        windowSubmenu.addItem(
            NSMenuItem(
                title: "Свернуть",
                action: #selector(NSWindow.performMiniaturize(_:)),
                keyEquivalent: "m"
            )
        )
        windowSubmenu.addItem(.separator())
        let windowMainItem = NSMenuItem(
            title: "mavlessok",
            action: #selector(openMainWindowAction(_:)),
            keyEquivalent: "1"
        )
        windowMainItem.target = self
        windowSubmenu.addItem(windowMainItem)
        let windowMonitorItem = NSMenuItem(
            title: "Монитор соединений",
            action: #selector(openMonitorAction(_:)),
            keyEquivalent: "2"
        )
        windowMonitorItem.target = self
        windowSubmenu.addItem(windowMonitorItem)
        windowMenuItem.submenu = windowSubmenu
        mainMenu.addItem(windowMenuItem)

        return mainMenu
    }

    public func buildStatusBarMenu() -> NSMenu {
        let menu = NSMenu(title: "mavlessok")
        menu.autoenablesItems = false
        menu.delegate = self
        populateStatusBarMenu(menu, descriptor: StatusBarMenuDescriptor.from(appViewModel: appViewModel))
        return menu
    }

    public func makeStatusBarIcon(for phase: SessionPhase) -> NSImage {
        let dotColor = statusIndicatorColor(for: phase).nsColor
        let size = NSSize(width: 22, height: 18)

        let image = NSImage(size: size, flipped: false) { _ in
            let symbolRect = NSRect(x: 1, y: 1, width: 15, height: 15)
            if let baseSymbol = NSImage(
                systemSymbolName: "shield.lefthalf.filled",
                accessibilityDescription: "mavlessok"
            ) {
                let configured = baseSymbol.withSymbolConfiguration(
                    NSImage.SymbolConfiguration(paletteColors: [.labelColor])
                ) ?? baseSymbol
                configured.draw(in: symbolRect)
            } else {
                let fallbackPath = NSBezierPath(roundedRect: NSRect(x: 3, y: 3, width: 11, height: 12), xRadius: 3, yRadius: 3)
                fallbackPath.lineWidth = 1.5
                NSColor.labelColor.setStroke()
                fallbackPath.stroke()
            }

            let dotRect = NSRect(x: 14.5, y: 2.0, width: 6.5, height: 6.5)
            let haloRect = dotRect.insetBy(dx: -0.75, dy: -0.75)
            NSColor.windowBackgroundColor.withAlphaComponent(0.75).setFill()
            NSBezierPath(ovalIn: haloRect).fill()

            dotColor.setFill()
            NSBezierPath(ovalIn: dotRect).fill()
            return true
        }
        image.isTemplate = false
        return image
    }

    // MARK: - Private Window & Status Bar Helpers

    private func ensureMainWindow() -> NSWindow {
        if let mainWindow {
            return mainWindow
        }

        let rootView = MainWindowView(
            viewModel: appViewModel,
            autoStart: autoStartsViewModel,
            onOpenMonitor: { [weak self] in
                self?.openConnectionMonitor()
            }
        )
        let hostingController = NSHostingController(rootView: rootView)
        let window = NSWindow(contentViewController: hostingController)
        window.title = "mavlessok"
        window.styleMask = [.titled, .closable, .miniaturizable, .resizable]
        window.appearance = NSAppearance(named: .darkAqua)
        window.backgroundColor = MavlessokTheme.Tokens.bg.nsColor
        window.setContentSize(MavlessokTheme.Layout.mainWindowDefaultSize)
        window.contentMinSize = MavlessokTheme.Layout.mainWindowMinSize
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.center()

        self.mainWindow = window
        return window
    }

    private func ensureMonitorWindow() -> NSWindow {
        if let monitorWindow {
            return monitorWindow
        }

        let rootView = ConnectionMonitorView(viewModel: appViewModel.monitorViewModel)
        let hostingController = NSHostingController(rootView: rootView)
        let window = NSWindow(contentViewController: hostingController)
        window.title = "Монитор соединений"
        window.styleMask = [.titled, .closable, .miniaturizable, .resizable]
        window.appearance = NSAppearance(named: .darkAqua)
        window.backgroundColor = MavlessokTheme.Tokens.bg.nsColor
        window.setContentSize(MavlessokTheme.Layout.monitorWindowDefaultSize)
        window.contentMinSize = MavlessokTheme.Layout.monitorWindowMinSize
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.center()

        self.monitorWindow = window
        return window
    }

    private func installStatusBarItemIfNeeded() {
        guard statusItem == nil else { return }
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        let menu = NSMenu(title: "mavlessok")
        menu.autoenablesItems = false
        menu.delegate = self
        item.menu = menu
        self.statusItem = item
        self.statusMenu = menu
        syncStatusBarUI()
    }

    internal func startStatusBarObservation() {
        stopStatusBarObservation()
        let task = Task<Void, Never> { @MainActor [weak self] in
            while !Task.isCancelled {
                let waiter = ObservationWaiter()
                let shouldWait: Bool = {
                    guard let self else { return false }
                    return self.registerStatusBarObservationStep(waiter: waiter)
                }()
                guard shouldWait else { break }

                await withTaskCancellationHandler {
                    await withCheckedContinuation { continuation in
                        if !waiter.attach(continuation) {
                            continuation.resume()
                        }
                    }
                } onCancel: {
                    waiter.cancel()
                }
            }
        }
        observationTaskLock.withLock { $0 = task }
    }

    @MainActor
    private func registerStatusBarObservationStep(waiter: ObservationWaiter) -> Bool {
        withObservationTracking {
            syncStatusBarUI()
        } onChange: {
            waiter.signal()
        }
        return !Task.isCancelled
    }

    private func stopStatusBarObservation() {
        let task = observationTaskLock.withLock { current -> Task<Void, Never>? in
            let existing = current
            current = nil
            return existing
        }
        task?.cancel()
    }

    private func syncStatusBarUI() {
        let descriptor = StatusBarMenuDescriptor.from(appViewModel: appViewModel)
        if let button = statusItem?.button {
            button.image = makeStatusBarIcon(for: descriptor.phase)
            button.imagePosition = .imageOnly
            button.toolTip = descriptor.statusTitle
        }
        if let statusMenu, !isStatusMenuOpen {
            populateStatusBarMenu(statusMenu, descriptor: descriptor)
        }
    }

    private func populateStatusBarMenu(_ menu: NSMenu, descriptor: StatusBarMenuDescriptor) {
        menu.removeAllItems()

        let statusHeaderItem = NSMenuItem(title: descriptor.statusTitle, action: nil, keyEquivalent: "")
        statusHeaderItem.isEnabled = false
        menu.addItem(statusHeaderItem)
        menu.addItem(.separator())

        if descriptor.profiles.isEmpty {
            let emptyItem = NSMenuItem(title: "Нет профилей", action: nil, keyEquivalent: "")
            emptyItem.isEnabled = false
            menu.addItem(emptyItem)
        } else {
            let profilesHeader = NSMenuItem(title: "Профили", action: nil, keyEquivalent: "")
            profilesHeader.isEnabled = false
            menu.addItem(profilesHeader)

            for profile in descriptor.profiles {
                let profileItem = NSMenuItem(
                    title: profile.name,
                    action: #selector(selectProfileMenuAction(_:)),
                    keyEquivalent: ""
                )
                profileItem.target = self
                profileItem.representedObject = profile.id
                profileItem.state = (profile.id == descriptor.selectedProfileID) ? .on : .off
                profileItem.isEnabled = !descriptor.isProfileSwitchingDisabled
                menu.addItem(profileItem)
            }
        }

        menu.addItem(.separator())

        let toggleItem = NSMenuItem(
            title: descriptor.connectActionTitle,
            action: #selector(toggleConnectionMenuAction(_:)),
            keyEquivalent: ""
        )
        toggleItem.target = self
        toggleItem.isEnabled = descriptor.isConnectToggleEnabled
        menu.addItem(toggleItem)

        menu.addItem(.separator())

        let openItem = NSMenuItem(
            title: "Открыть mavlessok",
            action: #selector(openMainWindowAction(_:)),
            keyEquivalent: ""
        )
        openItem.target = self
        menu.addItem(openItem)

        let monitorItem = NSMenuItem(
            title: "Монитор соединений",
            action: #selector(openMonitorAction(_:)),
            keyEquivalent: ""
        )
        monitorItem.target = self
        menu.addItem(monitorItem)

        let resetNetworkItem = NSMenuItem(
            title: "Сброс сети",
            action: #selector(resetNetworkMenuAction(_:)),
            keyEquivalent: ""
        )
        resetNetworkItem.target = self
        menu.addItem(resetNetworkItem)

        menu.addItem(.separator())

        if descriptor.showsInstallHelper {
            let installItem = NSMenuItem(
                title: "Установить помощник…",
                action: #selector(installOrUpdateHelperMenuAction(_:)),
                keyEquivalent: ""
            )
            installItem.target = self
            installItem.isEnabled = !descriptor.isInstallingHelper
            menu.addItem(installItem)
        } else {
            if descriptor.showsUpdateHelper {
                let updateItem = NSMenuItem(
                    title: "Обновить помощник…",
                    action: #selector(installOrUpdateHelperMenuAction(_:)),
                    keyEquivalent: ""
                )
                updateItem.target = self
                updateItem.isEnabled = !descriptor.isInstallingHelper
                menu.addItem(updateItem)
            }

            if descriptor.showsUninstallHelper {
                let uninstallItem = NSMenuItem(
                    title: "Удалить помощник…",
                    action: #selector(uninstallHelperMenuAction(_:)),
                    keyEquivalent: ""
                )
                uninstallItem.target = self
                uninstallItem.isEnabled = !descriptor.isInstallingHelper
                menu.addItem(uninstallItem)
            }
        }

        menu.addItem(.separator())

        let quitItem = NSMenuItem(
            title: "Выход",
            action: #selector(NSApplication.terminate(_:)),
            keyEquivalent: "q"
        )
        menu.addItem(quitItem)
    }

    private func statusIndicatorColor(for phase: SessionPhase) -> MavlessokColorToken {
        switch phase {
        case .ready:
            return MavlessokTheme.Tokens.accent
        case .starting, .degraded, .stopping:
            return MavlessokTheme.Tokens.warning
        case .disconnected:
            return MavlessokTheme.Tokens.textMuted
        case .failed:
            return MavlessokTheme.Tokens.danger
        }
    }

    private func activateAppIfRunning() {
        if NSRunningApplication.current.activationPolicy == .regular {
            NSApplication.shared.activate()
        }
    }

    // MARK: - Menu Actions

    @objc private func openMainWindowAction(_ sender: Any?) {
        showMainWindow()
    }

    @objc private func openMonitorAction(_ sender: Any?) {
        openConnectionMonitor()
    }

    @objc private func selectProfileMenuAction(_ sender: NSMenuItem) {
        guard let profileID = sender.representedObject as? UUID else { return }
        Task { @MainActor [weak self] in
            await self?.appViewModel.selectProfile(id: profileID)
        }
    }

    @objc private func toggleConnectionMenuAction(_ sender: Any?) {
        let shouldDisconnect = (appViewModel.phase == .starting || appViewModel.phase == .ready || appViewModel.phase == .degraded)
        if shouldDisconnect {
            Task { @MainActor [weak self] in
                await self?.appViewModel.disconnect()
            }
        } else if !appViewModel.isHelperInstalled {
            presentHelperInstallSheet()
        } else {
            Task { @MainActor [weak self] in
                await self?.appViewModel.connect()
            }
        }
    }

    @objc private func resetNetworkMenuAction(_ sender: Any?) {
        activateAppIfRunning()
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.window.appearance = NSAppearance(named: .darkAqua)
        alert.messageText = "Сбросить сетевые настройки?"
        alert.informativeText = "Активное подключение будет остановлено, системный DNS восстановлен к исходным параметрам и сброшен DNS-кэш."
        alert.addButton(withTitle: "Отмена")
        let confirmButton = alert.addButton(withTitle: "Сбросить")
        confirmButton.hasDestructiveAction = true

        if alert.runModal() == .alertSecondButtonReturn {
            Task { @MainActor [weak self] in
                await self?.appViewModel.resetNetwork()
            }
        }
    }

    @objc private func installOrUpdateHelperMenuAction(_ sender: Any?) {
        presentHelperInstallSheet()
    }

    @objc private func uninstallHelperMenuAction(_ sender: Any?) {
        activateAppIfRunning()
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.window.appearance = NSAppearance(named: .darkAqua)
        alert.messageText = "Удалить системный помощник?"
        alert.informativeText = "Активный туннель будет остановлен, а LaunchDaemon и защищённые бинарники ядер будут удалены из системы."
        alert.addButton(withTitle: "Отмена")
        let confirmButton = alert.addButton(withTitle: "Удалить")
        confirmButton.hasDestructiveAction = true

        if alert.runModal() == .alertSecondButtonReturn {
            Task { @MainActor [weak self] in
                guard let self else { return }
                await self.appViewModel.uninstallHelper()
                if self.appViewModel.helperInstallError != nil {
                    self.presentHelperInstallSheet()
                }
            }
        }
    }
}

/// Thread-safe single-shot continuation bridge between `withObservationTracking` and structured cancellation.
private final class ObservationWaiter: @unchecked Sendable {
    private struct State: Sendable {
        var isCancelled = false
        var didSignal = false
        var continuation: CheckedContinuation<Void, Never>?
        var didResume = false
    }

    private let lock = OSAllocatedUnfairLock<State>(initialState: State())

    func attach(_ continuation: CheckedContinuation<Void, Never>) -> Bool {
        lock.withLock { state in
            if state.isCancelled || state.didSignal || state.didResume {
                state.didResume = true
                return false
            }
            state.continuation = continuation
            return true
        }
    }

    func signal() {
        let cont = lock.withLock { state -> CheckedContinuation<Void, Never>? in
            state.didSignal = true
            guard !state.didResume else { return nil }
            if let existing = state.continuation {
                state.didResume = true
                state.continuation = nil
                return existing
            }
            return nil
        }
        cont?.resume()
    }

    func cancel() {
        let cont = lock.withLock { state -> CheckedContinuation<Void, Never>? in
            state.isCancelled = true
            guard !state.didResume else { return nil }
            if let existing = state.continuation {
                state.didResume = true
                state.continuation = nil
                return existing
            }
            return nil
        }
        cont?.resume()
    }
}
