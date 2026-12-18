import AppKit
import Foundation
@testable import MavlessokAppKit
import MavlessokCore
import os
import SwiftUI
import Testing

@Suite("Views, Theme, and Presentation Helpers")
struct ViewsAndThemeTests {
    @Test("MavlessokTheme color tokens match docs/04 §1 exact hex and RGBA palette")
    func themeColorTokensMatchSpec() {
        #expect(MavlessokTheme.Tokens.bg == MavlessokColorToken(hex: "#0b0f17", red: 0x0b, green: 0x0f, blue: 0x17))
        #expect(MavlessokTheme.Tokens.bgElevated == MavlessokColorToken(hex: "#111827", red: 0x11, green: 0x18, blue: 0x27))
        #expect(MavlessokTheme.Tokens.bgCard == MavlessokColorToken(hex: "#131b2b", red: 0x13, green: 0x1b, blue: 0x2b))
        #expect(MavlessokTheme.Tokens.bgInput == MavlessokColorToken(hex: "#0c1220", red: 0x0c, green: 0x12, blue: 0x20))
        #expect(MavlessokTheme.Tokens.bgHover == MavlessokColorToken(hex: "#1a2438", red: 0x1a, green: 0x24, blue: 0x38))

        #expect(MavlessokTheme.Tokens.text == MavlessokColorToken(hex: "#e6edf7", red: 0xe6, green: 0xed, blue: 0xf7))
        #expect(MavlessokTheme.Tokens.textSecondary == MavlessokColorToken(hex: "#94a3b8", red: 0x94, green: 0xa3, blue: 0xb8))
        #expect(MavlessokTheme.Tokens.textMuted == MavlessokColorToken(hex: "#64748b", red: 0x64, green: 0x74, blue: 0x8b))

        #expect(MavlessokTheme.Tokens.accent == MavlessokColorToken(hex: "#34d399", red: 0x34, green: 0xd3, blue: 0x99))
        #expect(MavlessokTheme.Tokens.direct == MavlessokTheme.Tokens.accent)
        #expect(MavlessokTheme.Tokens.accentStrong == MavlessokColorToken(hex: "#10b981", red: 0x10, green: 0xb9, blue: 0x81))
        #expect(MavlessokTheme.Tokens.warning == MavlessokColorToken(hex: "#f59e0b", red: 0xf5, green: 0x9e, blue: 0x0b))
        #expect(MavlessokTheme.Tokens.danger == MavlessokColorToken(hex: "#f87171", red: 0xf8, green: 0x71, blue: 0x71))
        #expect(MavlessokTheme.Tokens.dangerStrong == MavlessokColorToken(hex: "#ef4444", red: 0xef, green: 0x44, blue: 0x44))
        #expect(MavlessokTheme.Tokens.vpn == MavlessokColorToken(hex: "#a78bfa", red: 0xa7, green: 0x8b, blue: 0xfa))

        #expect(MavlessokTheme.Tokens.border.alpha == 0.14)
        #expect(MavlessokTheme.Tokens.borderStrong.alpha == 0.28)
        #expect(MavlessokTheme.Tokens.allTokens.count == 17)
    }

    @Test("Status pill presentation maps all 6 SessionPhase states and pulsing flags")
    func statusPresentationMapsAllPhases() {
        let disconnected = MavlessokStatusPresentation.presentation(for: .disconnected)
        #expect(disconnected.title == "ОТКЛЮЧЕНО")
        #expect(disconnected.tone == .danger)
        #expect(!disconnected.isPulsing)

        let starting = MavlessokStatusPresentation.presentation(for: .starting)
        #expect(starting.title == "ПОДКЛЮЧЕНИЕ…")
        #expect(starting.tone == .warning)
        #expect(starting.isPulsing)

        let ready = MavlessokStatusPresentation.presentation(for: .ready)
        #expect(ready.title == "ПОДКЛЮЧЕНО")
        #expect(ready.tone == .accent)
        #expect(ready.isPulsing)

        let degraded = MavlessokStatusPresentation.presentation(for: .degraded)
        #expect(degraded.title == "НЕСТАБИЛЬНО")
        #expect(degraded.tone == .warning)
        #expect(degraded.isPulsing)

        let stopping = MavlessokStatusPresentation.presentation(for: .stopping)
        #expect(stopping.title == "ОТКЛЮЧЕНИЕ…")
        #expect(stopping.tone == .warning)
        #expect(stopping.isPulsing)

        let failed = MavlessokStatusPresentation.presentation(for: .failed)
        #expect(failed.title == "СБОЙ")
        #expect(failed.tone == .danger)
        #expect(!failed.isPulsing)
    }

    @Test("TUN badge hides below 415 pt and shows at or above 415 pt")
    func tunBadgeResponsiveThreshold() {
        #expect(!MavlessokTheme.shouldShowTUNBadge(forWindowWidth: 380))
        #expect(!MavlessokTheme.shouldShowTUNBadge(forWindowWidth: 414.9))
        #expect(MavlessokTheme.shouldShowTUNBadge(forWindowWidth: 415))
        #expect(MavlessokTheme.shouldShowTUNBadge(forWindowWidth: 460))
    }

    @Test("RoutingSectionView multiline paste detector distinguishes single-line vs multi-line input")
    func multilinePasteDetection() {
        #expect(!RoutingSectionView.shouldAutoSubmitMultilinePaste(""))
        #expect(!RoutingSectionView.shouldAutoSubmitMultilinePaste("   \n  "))
        #expect(!RoutingSectionView.shouldAutoSubmitMultilinePaste("youtube.com"))
        #expect(!RoutingSectionView.shouldAutoSubmitMultilinePaste("https://youtube.com/watch?v=1\n"))
        #expect(RoutingSectionView.shouldAutoSubmitMultilinePaste("youtube.com\ntwitch.tv"))
        #expect(RoutingSectionView.shouldAutoSubmitMultilinePaste("https://a.example\r\nhttps://b.example"))
    }

    @Test("ProfileEditorSheet auto-fills blank profile name from URL-decoded remark only for supported prefixes")
    @MainActor
    func profileEditorAutoFillsRemark() {
        let vlessWithRemark = "vless://11111111-1111-1111-1111-111111111111@vpn.example.com:443?security=tls#%D0%A4%D1%80%D0%B0%D0%BD%D0%BA%D1%84%D1%83%D1%80%D1%82%2001"
        #expect(
            ProfileEditorSheet.autoFilledNameIfNeeded(currentName: "", url: vlessWithRemark)
                == "Франкфурт 01"
        )
        #expect(
            ProfileEditorSheet.autoFilledNameIfNeeded(currentName: "Custom Name", url: vlessWithRemark)
                == nil
        )
        #expect(
            ProfileEditorSheet.autoFilledNameIfNeeded(currentName: "", url: "https://example.com#Ignored")
                == nil
        )
        #expect(
            ProfileEditorSheet.autoFilledNameIfNeeded(currentName: "   ", url: "hy2://pass@host.example:443#NL%20Fast")
                == "NL Fast"
        )
    }

    @Test("ConnectionMonitorView sort indicators and MonitorViewModel duration/byte formatting match docs/04 §3")
    func connectionMonitorIndicatorsAndFormatting() {
        #expect(ConnectionMonitorView.sortIndicator(for: .time, activeKey: .time, direction: .desc) == "↓")
        #expect(ConnectionMonitorView.sortIndicator(for: .time, activeKey: .time, direction: .asc) == "↑")
        #expect(ConnectionMonitorView.sortIndicator(for: .time, activeKey: .time, direction: .none) == nil)
        #expect(ConnectionMonitorView.sortIndicator(for: .traffic, activeKey: .time, direction: .desc) == nil)

        let now = Date(timeIntervalSince1970: 1_700_000_000)
        #expect(MonitorViewModel.formatDuration(from: now.addingTimeInterval(-12), now: now) == "12s")
        #expect(MonitorViewModel.formatDuration(from: now.addingTimeInterval(-190), now: now) == "3m 10s")
        #expect(MonitorViewModel.formatDuration(from: now.addingTimeInterval(-3900), now: now) == "1h 05m")
        #expect(MonitorViewModel.formatBytes(512) == "512 B")
        #expect(MonitorViewModel.formatBytes(2048) == "2.0 KB")
    }

    @Test("All SwiftUI screens and modal sheets instantiate and host cleanly without runtime traps")
    @MainActor
    func allPublicViewsInstantiateAndHost() async throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("mavlessok-views-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let iconImage = NSImage(size: NSSize(width: 24, height: 24))
        iconImage.lockFocus()
        NSColor.systemGreen.setFill()
        NSRect(x: 0, y: 0, width: 24, height: 24).fill()
        iconImage.unlockFocus()
        let pngData = ProcessDiscoveryService.pngData(from: iconImage, pixelSize: 24)
        #expect(pngData != nil)
        #expect(pngData.flatMap { NSImage(data: $0) } != nil)

        let processDiscoverer = PreviewProcessDiscoverer(iconPNG: pngData)
        let helper = PreviewHelperController()
        let profileStore = ProfileStore(
            metadataURL: tempRoot.appendingPathComponent("profiles-meta.json"),
            secretStore: PreviewSecretStore()
        )
        let routingVM = RoutingViewModel(
            rulesFileURL: tempRoot.appendingPathComponent("routing.json"),
            processDiscovery: processDiscoverer
        )
        let monitorVM = MonitorViewModel(helperClient: helper, processDiscovery: processDiscoverer)
        let appVM = AppViewModel(
            profileStore: profileStore,
            routingViewModel: routingVM,
            monitorViewModel: monitorVM,
            helperClient: helper,
            externalIPService: PreviewIPFetcher(),
            bypassPingService: PreviewPingService(),
            processDiscovery: processDiscoverer,
            networkMonitor: PreviewNetworkMonitor(),
            russiaPackSync: PreviewRussiaPackSync(),
            ruleSetSync: PreviewRuleSetSync(),
            helperInstaller: PreviewHelperInstaller(),
            dataDirectoryURL: tempRoot,
            logsDirectoryURL: tempRoot.appendingPathComponent("logs", isDirectory: true),
            appVersion: "1.2.9",
            singBoxPath: "/usr/bin/true"
        )
        await routingVM.refreshProcesses()

        let sampleProfile = ProfileItem(
            name: "NL",
            url: "vless://11111111-1111-1111-1111-111111111111@nl.example.com:443?security=tls#NL"
        )
        _ = try appVM.addProfile(name: sampleProfile.name, url: sampleProfile.url)
        _ = routingVM.addDomains(fromMultilineText: "youtube.com\ntwitch.tv")
        _ = routingVM.setPreset(.telegramCombo, enabled: true)
        _ = routingVM.addProcess("Telegram")
        appVM.appendLog(level: .info, message: "Состояние обновлено")
        appVM.appendLog(level: .success, message: "Подключено")
        appVM.applySessionStatus(
            SessionStatus(sessionID: 1, revision: 1, phase: .ready, stage: .verifiedDNS),
            allowBaselineReset: true
        )
        monitorVM.applyConnections(
            [
                ConnectionSnapshot(
                    id: "c1",
                    startDate: Date().addingTimeInterval(-75),
                    upload: 1200,
                    download: 48000,
                    chains: ["proxy"],
                    rule: "domain_suffix:youtube.com",
                    metadata: ConnectionMetadata(
                        network: "tcp",
                        host: "youtube.com",
                        destinationIP: "142.250.74.14",
                        destinationPort: 443,
                        processPath: "/Applications/Safari.app/Contents/MacOS/Safari"
                    )
                ),
                ConnectionSnapshot(
                    id: "c2",
                    startDate: Date().addingTimeInterval(-12),
                    upload: 300,
                    download: 900,
                    chains: ["direct"],
                    rule: "final",
                    metadata: ConnectionMetadata(
                        network: "udp",
                        host: "",
                        destinationIP: "1.1.1.1",
                        destinationPort: 443,
                        processPath: ""
                    )
                )
            ],
            sessionID: 1,
            regularProcessIDs: ["Safari"]
        )

        let hostedViews: [AnyView] = [
            AnyView(MainWindowView(viewModel: appVM, autoStart: false, onOpenMonitor: {})),
            AnyView(RoutingSectionView(viewModel: routingVM, hasPendingRules: true)),
            AnyView(ProfileEditorSheet(mode: .add) { _, _ in }),
            AnyView(ProfileEditorSheet(mode: .edit(sampleProfile), canEditURL: false) { _, _ in }),
            AnyView(BulkImportSheet(kind: .domains, routingViewModel: routingVM)),
            AnyView(BulkImportSheet(kind: .geoRules, routingViewModel: routingVM)),
            AnyView(BulkImportSheet(kind: .processes, routingViewModel: routingVM)),
            AnyView(ProcessPickerSheet(routingViewModel: routingVM)),
            AnyView(HelperInstallSheet(viewModel: appVM)),
            AnyView(ConnectionMonitorView(viewModel: monitorVM))
        ]

        for view in hostedViews {
            let hosting = NSHostingView(rootView: view)
            hosting.frame = NSRect(x: 0, y: 0, width: 460, height: 660)
            hosting.layoutSubtreeIfNeeded()
        }

        #expect(monitorVM.vpnCount == 1)
        #expect(monitorVM.directCount == 1)
        #expect(MavlessokTone.direct == .accent)
        monitorVM.stopPolling()
    }

    @Test("Round 1: ConnectionMonitorView toolbar fits within 400x440 minimum size without horizontal overflow")
    @MainActor
    func round1ConnectionMonitorFitsMinimumWidth() throws {
        let helper = PreviewHelperController()
        let monitorVM = MonitorViewModel(helperClient: helper, processDiscovery: PreviewProcessDiscoverer())
        monitorVM.applyConnections(
            [
                ConnectionSnapshot(
                    id: "c1",
                    startDate: Date().addingTimeInterval(-30),
                    upload: 512,
                    download: 4096,
                    chains: ["proxy"],
                    rule: "domain_suffix:youtube.com",
                    metadata: ConnectionMetadata(
                        network: "tcp",
                        host: "youtube.com",
                        destinationIP: "142.250.74.14",
                        destinationPort: 443,
                        processPath: "/Applications/Safari.app/Contents/MacOS/Safari"
                    )
                )
            ],
            sessionID: 1,
            regularProcessIDs: ["Safari"]
        )

        let hosting = NSHostingView(rootView: ConnectionMonitorView(viewModel: monitorVM))
        hosting.translatesAutoresizingMaskIntoConstraints = false
        let container = NSView(frame: NSRect(x: 0, y: 0, width: 400, height: 440))
        container.addSubview(hosting)
        NSLayoutConstraint.activate([
            hosting.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            hosting.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            hosting.topAnchor.constraint(equalTo: container.topAnchor),
            hosting.bottomAnchor.constraint(equalTo: container.bottomAnchor)
        ])
        container.layoutSubtreeIfNeeded()

        #expect(hosting.bounds.width <= 400.5)
        #expect(hosting.bounds.height >= 440)
        #expect(maxSubtreeRightEdge(in: hosting) <= 401.0)
        monitorVM.stopPolling()
    }

    @Test("Round 1: PasteInterceptingTextField dismantles cleanly without synchronous state mutation and clears stale focus")
    @MainActor
    func round1PasteInterceptingTextFieldDismantleSafety() async throws {
        var textValue = ""
        var isFocused = false
        var synchronousWrites = 0

        let field = PasteInterceptingTextField(
            placeholder: "youtube.com",
            text: Binding(get: { textValue }, set: { textValue = $0 }),
            isFocused: Binding(
                get: { isFocused },
                set: {
                    isFocused = $0
                    synchronousWrites += 1
                }
            ),
            onSubmit: {},
            onMultilinePaste: { _ in }
        )

        let coordinator = field.makeCoordinator()
        let nsView = PasteInterceptingNSTextField()
        field.installCallbacks(on: nsView, coordinator: coordinator)

        // Focus begins editing -> updates asynchronously without mutating synchronously inside AppKit callback.
        coordinator.controlTextDidBeginEditing(
            Notification(name: NSControl.textDidBeginEditingNotification, object: nsView)
        )
        #expect(synchronousWrites == 0)
        try await Task.sleep(for: .milliseconds(30))
        #expect(isFocused == true)
        #expect(coordinator.lastReportedFocus == true)

        // Dismantle clears delegate/callbacks immediately and resets stale focus asynchronously.
        let writesBeforeDismantle = synchronousWrites
        PasteInterceptingTextField.dismantleNSView(nsView, coordinator: coordinator)
        #expect(coordinator.isDismantled == true)
        #expect(nsView.delegate == nil)
        #expect(nsView.onMultilinePaste == nil)
        #expect(nsView.onFocusChange == nil)
        #expect(synchronousWrites == writesBeforeDismantle)

        try await Task.sleep(for: .milliseconds(30))
        #expect(isFocused == false)

        // Late AppKit notifications after dismantle must be ignored.
        coordinator.controlTextDidBeginEditing(
            Notification(name: NSControl.textDidBeginEditingNotification, object: nsView)
        )
        try await Task.sleep(for: .milliseconds(30))
        #expect(isFocused == false)
    }

    @Test("Round 1: RoutingSectionView survives hosting mode switches (.rule -> .global -> .rule) cleanly")
    @MainActor
    func round1RoutingSectionModeSwitchHosting() async throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("mavlessok-routing-r1-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let routingVM = RoutingViewModel(
            rulesFileURL: tempRoot.appendingPathComponent("routing.json"),
            processDiscovery: PreviewProcessDiscoverer()
        )
        #expect(routingVM.routingMode == .rule)

        let hosting = NSHostingView(rootView: RoutingSectionView(viewModel: routingVM))
        hosting.frame = NSRect(x: 0, y: 0, width: 432, height: 420)
        hosting.layoutSubtreeIfNeeded()

        #expect(routingVM.setRoutingMode(.global))
        hosting.layoutSubtreeIfNeeded()
        try await Task.sleep(for: .milliseconds(20))

        #expect(routingVM.setRoutingMode(.rule))
        hosting.layoutSubtreeIfNeeded()
        hosting.removeFromSuperview()
    }

    @Test("Round 3: PasteInterceptingNSTextField is editable/selectable/enabled, disables smart substitutions, and Undo monitor ignores CapsLock")
    @MainActor
    func round3DomainInputEditabilityAndUndoMonitorCapsLock() throws {
        let field = PasteInterceptingNSTextField()
        #expect(field.isEditable == true)
        #expect(field.isSelectable == true)
        #expect(field.isEnabled == true)

        let cell = try #require(field.cell as? NSTextFieldCell)
        let editor = try #require(cell.fieldEditor(for: field))
        #expect(editor.isAutomaticQuoteSubstitutionEnabled == false)
        #expect(editor.isAutomaticDashSubstitutionEnabled == false)
        #expect(editor.isAutomaticSpellingCorrectionEnabled == false)
        #expect(editor.isContinuousSpellCheckingEnabled == false)
        #expect(editor.isAutomaticTextReplacementEnabled == false)

        let capsUndoEvent = try #require(
            NSEvent.keyEvent(
                with: .keyDown,
                location: .zero,
                modifierFlags: [.command, .capsLock],
                timestamp: 0,
                windowNumber: 0,
                context: nil,
                characters: "z",
                charactersIgnoringModifiers: "z",
                isARepeat: false,
                keyCode: 6
            )
        )
        #expect(RoutingUndoRedoMonitor.undoRedoDirection(for: capsUndoEvent) == false)

        let capsRedoEvent = try #require(
            NSEvent.keyEvent(
                with: .keyDown,
                location: .zero,
                modifierFlags: [.command, .shift, .capsLock],
                timestamp: 0,
                windowNumber: 0,
                context: nil,
                characters: "Z",
                charactersIgnoringModifiers: "z",
                isARepeat: false,
                keyCode: 6
            )
        )
        #expect(RoutingUndoRedoMonitor.undoRedoDirection(for: capsRedoEvent) == true)

        let optionUndoEvent = try #require(
            NSEvent.keyEvent(
                with: .keyDown,
                location: .zero,
                modifierFlags: [.command, .option],
                timestamp: 0,
                windowNumber: 0,
                context: nil,
                characters: "z",
                charactersIgnoringModifiers: "z",
                isARepeat: false,
                keyCode: 6
            )
        )
        #expect(RoutingUndoRedoMonitor.undoRedoDirection(for: optionUndoEvent) == nil)
    }

    @MainActor
    private func maxSubtreeRightEdge(in view: NSView, relativeTo root: NSView? = nil) -> CGFloat {
        let originRoot = root ?? view
        var maxX = originRoot.convert(view.bounds, from: view).maxX
        for subview in view.subviews {
            maxX = max(maxX, maxSubtreeRightEdge(in: subview, relativeTo: originRoot))
        }
        return maxX
    }
}

// MARK: - Minimal Test Doubles

private final class PreviewSecretStore: SecretStore, @unchecked Sendable {
    private let lock = OSAllocatedUnfairLock<[UUID: String]>(initialState: [:])
    func saveURL(_ url: String, for id: UUID) throws {
        lock.withLock { $0[id] = url }
    }
    func loadURL(for id: UUID) throws -> String? {
        lock.withLock { $0[id] }
    }
    func deleteURL(for id: UUID) throws {
        _ = lock.withLock { $0.removeValue(forKey: id) }
    }
}

private final class PreviewHelperController: HelperControlling, @unchecked Sendable {
    var statusStream: AsyncStream<HelperPushEvent> {
        AsyncStream { $0.finish() }
    }

    func connectSocket() async throws {}
    func disconnectSocket() async {}
    func reconnect() async throws {}
    func hello(appVersion: String) async throws -> HelloReply {
        HelloReply(helperVersion: "1.2.9", coreVersions: CoreVersions(singBox: "1.13.21", xray: "26.11.9"), status: .initial)
    }
    func fetchStatus() async throws -> SessionStatus { .initial }
    func connectSession(url: String, rules: RoutingRules, dataDir: String, replace: Bool) async throws -> IPCCommandResult {
        IPCCommandResult(ok: true, status: .initial)
    }
    func refreshSession(rules: RoutingRules, dataDir: String) async throws -> IPCCommandResult {
        IPCCommandResult(ok: true, status: .initial)
    }
    func disconnectSession() async throws -> IPCCommandResult {
        IPCCommandResult(ok: true, status: .initial)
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

private struct PreviewIPFetcher: ExternalIPFetching {
    func fetchCurrentIP() async -> String? { "198.51.100.10" }
}

private struct PreviewPingService: BypassPinging {
    func measurePing(profileURL: String) async -> Int? { 21 }
}

private struct PreviewProcessDiscoverer: ProcessDiscovering {
    let iconPNG: Data?

    init(iconPNG: Data? = nil) {
        self.iconPNG = iconPNG
    }

    func listProcesses() async -> [DiscoveredProcess] {
        [
            DiscoveredProcess(id: "Safari", name: "Safari", isRegularApp: true, iconPNG: iconPNG),
            DiscoveredProcess(id: "Telegram", name: "Telegram", isRegularApp: true, iconPNG: iconPNG),
            DiscoveredProcess(id: "curl", name: "curl", isRegularApp: false)
        ]
    }
}

private final class PreviewNetworkMonitor: NetworkEventMonitoring, @unchecked Sendable {
    func start(onChange: @escaping @Sendable (NetworkChangeReason) -> Void) {}
    func stop() {}
}

private struct PreviewRussiaPackSync: RussiaPackSyncing {
    func ensureBase(in dataDir: URL) throws {}
    func updateFromRemote(in dataDir: URL) async throws {}
}

private struct PreviewRuleSetSync: RuleSetSyncing {
    func resolveRuleSets(rules: RoutingRules, dataDir: URL, now: Date) async -> RuleSetResolution {
        RuleSetResolution()
    }
    func downloadAndVerify(tags: [String], dataDir: URL, singBoxPath: String) async -> [String: Result<URL, Error>] {
        [:]
    }
}

private struct PreviewHelperInstaller: HelperInstalling {
    func isInstalled() -> Bool { true }
    func install() async throws {}
    func uninstall() async throws {}
}
