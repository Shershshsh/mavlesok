import AppKit
import MavlessokCore
import SwiftUI
import UniformTypeIdentifiers

private struct WindowWidthPreferenceKey: PreferenceKey {
    static let defaultValue: CGFloat = MavlessokTheme.Layout.mainWindowDefaultSize.width

    static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) {
        value = nextValue()
    }
}

private enum ProfileEditorSheetTarget: Identifiable {
    case add
    case edit(ProfileItem)

    var id: String {
        switch self {
        case .add:
            return "add"
        case .edit(let item):
            return "edit-\(item.id.uuidString)"
        }
    }

    var mode: ProfileEditorMode {
        switch self {
        case .add:
            return .add
        case .edit(let item):
            return .edit(item)
        }
    }
}

/// Primary `mavlessok` application window (`docs/04` §2).
public struct MainWindowView: View {
    @Bindable private var viewModel: AppViewModel
    private let onOpenMonitor: @MainActor () -> Void
    private let autoStart: Bool

    @State private var windowWidth: CGFloat = MavlessokTheme.Layout.mainWindowDefaultSize.width
    @State private var editorTarget: ProfileEditorSheetTarget?
    @State private var isShowingHelperSheet = false
    @State private var hasAutoPromptedHelperSheet = false
    @State private var isConfirmingDeleteProfile = false
    @State private var isConfirmingResetNetwork = false
    @State private var actionErrorMessage: String?

    public init(
        viewModel: AppViewModel,
        autoStart: Bool = true,
        onOpenMonitor: @escaping @MainActor () -> Void = {}
    ) {
        self.viewModel = viewModel
        self.autoStart = autoStart
        self.onOpenMonitor = onOpenMonitor
    }

    private var showsTUNBadge: Bool {
        MavlessokTheme.shouldShowTUNBadge(forWindowWidth: windowWidth)
    }

    private var selectedProfileBinding: Binding<UUID?> {
        Binding(
            get: { viewModel.selectedProfileID },
            set: { nextID in
                Task { @MainActor in
                    await viewModel.selectProfile(id: nextID)
                }
            }
        )
    }

    private var debugLoggingBinding: Binding<Bool> {
        Binding(
            get: { viewModel.debugLoggingEnabled },
            set: { enabled in
                Task { @MainActor in
                    await viewModel.setDebugLoggingEnabled(enabled)
                }
            }
        )
    }

    public var body: some View {
        VStack(spacing: 0) {
            headerBar
                .padding(.horizontal, 14)
                .padding(.top, 12)
                .padding(.bottom, 10)

            Divider()
                .overlay(MavlessokTheme.Colors.border)

            ScrollView {
                VStack(spacing: MavlessokTheme.Layout.sectionSpacing) {
                    helperStatusBannerIfNeeded

                    if let actionErrorMessage {
                        MavlessokBanner(
                            message: actionErrorMessage,
                            tone: .danger,
                            systemImage: "xmark.octagon.fill",
                            onDismiss: { self.actionErrorMessage = nil }
                        )
                    }

                    profileAndSessionCard

                    RoutingSectionView(
                        viewModel: viewModel.routingViewModel,
                        hasPendingRules: viewModel.hasPendingRules
                    )

                    eventLogCard
                }
                .padding(14)
            }

            Divider()
                .overlay(MavlessokTheme.Colors.border)

            footerBar
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
        }
        .frame(
            minWidth: MavlessokTheme.Layout.mainWindowMinSize.width,
            minHeight: MavlessokTheme.Layout.mainWindowMinSize.height
        )
        .background(MavlessokTheme.Colors.bg)
        .background(
            GeometryReader { proxy in
                Color.clear.preference(key: WindowWidthPreferenceKey.self, value: proxy.size.width)
            }
        )
        .onPreferenceChange(WindowWidthPreferenceKey.self) { width in
            if width > 0 {
                windowWidth = width
            }
        }
        .preferredColorScheme(.dark)
        .task {
            if autoStart {
                await viewModel.start()
            }
            if viewModel.shouldPromptHelperSheet && !hasAutoPromptedHelperSheet {
                hasAutoPromptedHelperSheet = true
                isShowingHelperSheet = true
            }
        }
        .onChange(of: viewModel.shouldPromptHelperSheet) { _, shouldPrompt in
            if shouldPrompt && !hasAutoPromptedHelperSheet {
                hasAutoPromptedHelperSheet = true
                isShowingHelperSheet = true
            }
        }
        .onReceive(
            NotificationCenter.default.publisher(
                for: MavlessokAppNotifications.presentHelperSheet,
                object: viewModel
            )
        ) { _ in
            isShowingHelperSheet = true
        }
        .sheet(item: $editorTarget) { target in
            let canEditURL: Bool = {
                switch target {
                case .add:
                    return true
                case .edit(let profile):
                    return profile.id != viewModel.selectedProfileID || viewModel.canEditSelectedProfile
                }
            }()

            ProfileEditorSheet(mode: target.mode, canEditURL: canEditURL) { name, url in
                switch target {
                case .add:
                    _ = try viewModel.addProfile(name: name, url: url)
                case .edit(let profile):
                    _ = try await viewModel.updateProfile(id: profile.id, name: name, url: url)
                }
            }
        }
        .sheet(isPresented: $isShowingHelperSheet) {
            HelperInstallSheet(viewModel: viewModel)
        }
        .alert("Удалить профиль?", isPresented: $isConfirmingDeleteProfile) {
            Button("Отмена", role: .cancel) {}
            Button("Удалить", role: .destructive) {
                deleteSelectedProfile()
            }
        } message: {
            if let profile = viewModel.selectedProfile {
                Text("Профиль «\(profile.name)» и его ссылка в Keychain будут удалены.")
            } else {
                Text("Выбранный профиль будет удалён.")
            }
        }
        .alert("Сбросить сетевые настройки?", isPresented: $isConfirmingResetNetwork) {
            Button("Отмена", role: .cancel) {}
            Button("Сбросить", role: .destructive) {
                Task { @MainActor in
                    await viewModel.resetNetwork()
                }
            }
        } message: {
            Text(
                "Активное подключение будет остановлено, системный DNS восстановлен к исходным параметрам и сброшен DNS-кэш."
            )
        }
    }

    // MARK: - Header

    private var headerBar: some View {
        HStack(spacing: 8) {
            HStack(spacing: 8) {
                Text("mavlessok")
                    .font(MavlessokTheme.Typography.appTitle)
                    .foregroundStyle(MavlessokTheme.Colors.text)

                if showsTUNBadge {
                    MavlessokBadge("TUN", tone: .accent)
                        .transition(.opacity)
                }
            }

            Spacer(minLength: 6)

            Button {
                isShowingHelperSheet = true
            } label: {
                Image(systemName: helperStatusIcon)
            }
            .buttonStyle(
                MavlessokSquareIconButtonStyle(
                    size: 26,
                    tone: viewModel.shouldPromptHelperSheet ? .warning : .neutral
                )
            )
            .help("Системный помощник (установка / версия / удаление)")
            .accessibilityLabel("Системный помощник")

            MavlessokStatusPill(phase: viewModel.phase)
        }
    }

    private var helperStatusIcon: String {
        if !viewModel.isHelperInstalled || viewModel.needsHelperUpdate {
            return "exclamationmark.shield"
        }
        return viewModel.isHelperConnected ? "checkmark.shield" : "shield"
    }

    @ViewBuilder
    private var helperStatusBannerIfNeeded: some View {
        if viewModel.needsHelperInstall {
            MavlessokBanner(
                message: "Системный помощник не установлен. Для работы туннеля и DNS требуется установка.",
                tone: .warning,
                systemImage: "shield.slash.fill",
                actionTitle: "Установить",
                onAction: { isShowingHelperSheet = true }
            )
        } else if viewModel.needsHelperUpdate {
            MavlessokBanner(
                message: "Версия системного помощника (\(viewModel.helperVersion ?? "—")) отличается от v\(viewModel.expectedHelperVersion).",
                tone: .warning,
                systemImage: "arrow.triangle.2.circlepath.circle.fill",
                actionTitle: "Обновить",
                onAction: { isShowingHelperSheet = true }
            )
        } else if viewModel.isHelperInstalled && !viewModel.isHelperConnected {
            MavlessokBanner(
                message: "Нет соединения с системным помощником.",
                tone: .warning,
                systemImage: "bolt.horizontal.circle.fill",
                actionTitle: "Подключить",
                onAction: {
                    Task { @MainActor in
                        do {
                            try await viewModel.reconnectHelper()
                        } catch {
                            actionErrorMessage = error.localizedDescription
                        }
                    }
                }
            )
        }
    }

    // MARK: - Profile & Session Control

    private var profileAndSessionCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Профиль")
                .font(MavlessokTheme.Typography.sectionTitle)
                .foregroundStyle(MavlessokTheme.Colors.textSecondary)

            HStack(spacing: 6) {
                Picker("Профиль", selection: selectedProfileBinding) {
                    if viewModel.profiles.isEmpty {
                        Text("Нет профилей").tag(UUID?.none)
                    } else {
                        ForEach(viewModel.profiles) { profile in
                            Text(profile.name).tag(Optional(profile.id))
                        }
                    }
                }
                .pickerStyle(.menu)
                .labelsHidden()
                .frame(maxWidth: .infinity, alignment: .leading)
                .disabled(viewModel.isProfilePickerDisabled || viewModel.profiles.isEmpty)

                Button {
                    editorTarget = .add
                } label: {
                    Image(systemName: "plus")
                }
                .buttonStyle(MavlessokSquareIconButtonStyle(size: 28))
                .help("Добавить профиль")
                .accessibilityLabel("Добавить профиль")

                Button {
                    if let profile = viewModel.selectedProfile {
                        editorTarget = .edit(profile)
                    }
                } label: {
                    Image(systemName: "pencil")
                }
                .buttonStyle(MavlessokSquareIconButtonStyle(size: 28))
                .disabled(viewModel.selectedProfile == nil)
                .help("Редактировать профиль")
                .accessibilityLabel("Редактировать профиль")

                Button {
                    isConfirmingDeleteProfile = true
                } label: {
                    Image(systemName: "trash")
                }
                .buttonStyle(MavlessokSquareIconButtonStyle(size: 28, tone: .danger))
                .disabled(viewModel.selectedProfile == nil || !viewModel.canEditSelectedProfile)
                .help("Удалить профиль")
                .accessibilityLabel("Удалить профиль")
            }

            if let profile = viewModel.selectedProfile,
               let secretError = viewModel.secretError(for: profile.id) ?? (profile.url.isEmpty ? "Ссылка профиля отсутствует в Keychain." : nil)
            {
                MavlessokBanner(
                    message: "Профиль «\(profile.name)»: \(secretError)",
                    tone: .warning,
                    systemImage: "key.slash.fill",
                    actionTitle: "Исправить",
                    onAction: { editorTarget = .edit(profile) }
                )
            }

            HStack(spacing: 8) {
                Button("Подключить") {
                    Task { @MainActor in
                        if !viewModel.isHelperInstalled {
                            isShowingHelperSheet = true
                        } else {
                            await viewModel.connect()
                        }
                    }
                }
                .buttonStyle(MavlessokActionButtonStyle(variant: .primary, fullWidth: true))
                .disabled(!viewModel.canConnect)

                Button("Отключить") {
                    Task { @MainActor in
                        await viewModel.disconnect()
                    }
                }
                .buttonStyle(MavlessokActionButtonStyle(variant: .danger, fullWidth: true))
                .disabled(!viewModel.canDisconnect)
            }

            if (viewModel.phase == .starting || viewModel.phase == .stopping || viewModel.phase == .failed),
               !viewModel.statusDetail.isEmpty
            {
                Text(viewModel.statusDetail)
                    .font(MavlessokTheme.Typography.caption)
                    .foregroundStyle(viewModel.phase == .failed ? MavlessokTheme.Colors.danger : MavlessokTheme.Colors.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if viewModel.phase == .ready || viewModel.phase == .degraded {
                sessionMetricsGrid
            }
        }
        .mavlessokCard()
    }

    private var sessionMetricsGrid: some View {
        let columns = [
            GridItem(.flexible(), spacing: 8),
            GridItem(.flexible(), spacing: 8)
        ]

        return LazyVGrid(columns: columns, spacing: 8) {
            metricCell(title: "Состояние") {
                Text(viewModel.connectionHealthDisplay)
                    .font(MavlessokTheme.Typography.bodyMedium)
                    .foregroundStyle(
                        viewModel.phase == .ready ? MavlessokTheme.Colors.accent : MavlessokTheme.Colors.warning
                    )
                    .lineLimit(1)
            }

            metricCell(title: "Ваш IP") {
                Text(viewModel.externalIPDisplay)
                    .mavlessokTabularMono(MavlessokTheme.Typography.monoMedium)
                    .foregroundStyle(MavlessokTheme.Colors.text)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
            }

            metricCell(title: "Сервер") {
                Text(viewModel.serverHostDisplay)
                    .mavlessokTabularMono(MavlessokTheme.Typography.monoMedium)
                    .foregroundStyle(MavlessokTheme.Colors.text)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
            }

            metricCell(title: "Пинг") {
                HStack(spacing: 6) {
                    Text(viewModel.pingDisplay)
                        .mavlessokTabularMono(MavlessokTheme.Typography.monoMedium)
                        .foregroundStyle(MavlessokTheme.Colors.text)
                        .lineLimit(1)

                    Spacer(minLength: 2)

                    Button {
                        viewModel.refreshPing()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(MavlessokTheme.Colors.textSecondary)
                    }
                    .buttonStyle(.plain)
                    .disabled(viewModel.isPinging)
                    .help("Обновить пинг")
                    .accessibilityLabel("Обновить пинг")
                }
            }
        }
    }

    private func metricCell<Content: View>(
        title: String,
        @ViewBuilder content: () -> Content
    ) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title)
                .font(MavlessokTheme.Typography.caption)
                .foregroundStyle(MavlessokTheme.Colors.textMuted)
            content()
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: MavlessokTheme.Layout.inputCornerRadius, style: .continuous)
                .fill(MavlessokTheme.Colors.bgInput)
        )
        .overlay(
            RoundedRectangle(cornerRadius: MavlessokTheme.Layout.inputCornerRadius, style: .continuous)
                .stroke(MavlessokTheme.Colors.border, lineWidth: 1)
        )
    }

    // MARK: - Event Log

    private var eventLogCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Text("Журнал событий")
                    .font(MavlessokTheme.Typography.sectionTitle)
                    .foregroundStyle(MavlessokTheme.Colors.textSecondary)

                Text("\(viewModel.logs.count)/\(AppViewModel.maxLogEntries)")
                    .mavlessokTabularMono(MavlessokTheme.Typography.monoCaption)
                    .foregroundStyle(MavlessokTheme.Colors.textMuted)

                Spacer()

                Button("Экспорт") {
                    Task { @MainActor in
                        await exportDiagnosticsWithSavePanel()
                    }
                }
                .buttonStyle(MavlessokActionButtonStyle(variant: .secondary))

                Button("Очистить") {
                    viewModel.clearLogs()
                }
                .buttonStyle(MavlessokActionButtonStyle(variant: .secondary))
                .disabled(viewModel.logs.isEmpty)
            }

            Group {
                if viewModel.logs.isEmpty {
                    Text("Событий пока нет.")
                        .font(MavlessokTheme.Typography.caption)
                        .foregroundStyle(MavlessokTheme.Colors.textMuted)
                        .frame(maxWidth: .infinity, minHeight: 112)
                } else {
                    ScrollViewReader { proxy in
                        ScrollView {
                            LazyVStack(alignment: .leading, spacing: 3) {
                                ForEach(viewModel.logs) { entry in
                                    Text(entry.formattedLine)
                                        .mavlessokTabularMono(MavlessokTheme.Typography.monoSmall)
                                        .foregroundStyle(logColor(for: entry.level))
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .textSelection(.enabled)
                                        .id(entry.id)
                                }
                            }
                            .padding(8)
                        }
                        .frame(minHeight: 112, maxHeight: 150)
                        .onChange(of: viewModel.logs.last?.id) { _, lastID in
                            if let lastID {
                                withAnimation(.easeOut(duration: 0.15)) {
                                    proxy.scrollTo(lastID, anchor: .bottom)
                                }
                            }
                        }
                    }
                }
            }
            .background(
                RoundedRectangle(cornerRadius: MavlessokTheme.Layout.inputCornerRadius, style: .continuous)
                    .fill(MavlessokTheme.Colors.bgInput)
            )
            .overlay(
                RoundedRectangle(cornerRadius: MavlessokTheme.Layout.inputCornerRadius, style: .continuous)
                    .stroke(MavlessokTheme.Colors.border, lineWidth: 1)
            )
        }
        .mavlessokCard()
    }

    private func logColor(for level: AppLogLevel) -> Color {
        switch level {
        case .info:
            return MavlessokTheme.Colors.textSecondary
        case .success:
            return MavlessokTheme.Colors.accent
        case .warn:
            return MavlessokTheme.Colors.warning
        case .error:
            return MavlessokTheme.Colors.danger
        }
    }

    // MARK: - Footer

    private var footerBar: some View {
        HStack(spacing: 10) {
            Button {
                isShowingHelperSheet = true
            } label: {
                Text("v\(viewModel.appVersion)")
                    .mavlessokTabularMono(MavlessokTheme.Typography.monoCaption)
                    .foregroundStyle(MavlessokTheme.Colors.textMuted)
            }
            .buttonStyle(.plain)
            .help(versionTooltip)

            Toggle("Дебаг-логи", isOn: debugLoggingBinding)
                .toggleStyle(.checkbox)
                .font(MavlessokTheme.Typography.caption)
                .foregroundStyle(MavlessokTheme.Colors.textSecondary)

            Spacer(minLength: 4)

            Button("Монитор") {
                onOpenMonitor()
            }
            .buttonStyle(MavlessokActionButtonStyle(variant: .secondary))

            Button("Сброс сети") {
                isConfirmingResetNetwork = true
            }
            .buttonStyle(MavlessokActionButtonStyle(variant: .secondary))
        }
    }

    private var versionTooltip: String {
        var parts = ["Приложение: v\(viewModel.appVersion)"]
        if let helperVersion = viewModel.helperVersion {
            parts.append("Помощник: v\(helperVersion)")
        }
        if let cores = viewModel.coreVersions {
            if let sb = cores.singBox {
                parts.append("sing-box: \(sb)")
            }
            if let xr = cores.xray {
                parts.append("xray: \(xr)")
            }
        }
        return parts.joined(separator: " • ")
    }

    // MARK: - Actions

    private func deleteSelectedProfile() {
        guard let profile = viewModel.selectedProfile else { return }
        Task { @MainActor in
            do {
                try await viewModel.deleteProfile(id: profile.id)
            } catch {
                actionErrorMessage = error.localizedDescription
            }
        }
    }

    @MainActor
    private func exportDiagnosticsWithSavePanel() async {
        let panel = NSSavePanel()
        panel.title = "Экспорт диагностики"
        panel.nameFieldStringValue = "mavlessok-diagnostics.json"
        panel.allowedContentTypes = [.json]
        panel.canCreateDirectories = true

        let response = await panel.begin()
        guard response == .OK, let destinationURL = panel.url else {
            return
        }

        do {
            let data = try await viewModel.exportDiagnostics()
            try data.write(to: destinationURL, options: .atomic)
            viewModel.appendLog(level: .success, message: "Диагностика экспортирована: \(destinationURL.lastPathComponent)")
        } catch {
            let message = "Не удалось экспортировать диагностику: \(error.localizedDescription)"
            actionErrorMessage = message
            viewModel.appendLog(level: .error, message: message)
        }
    }
}
