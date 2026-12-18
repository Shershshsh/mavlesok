import AppKit
import SwiftUI

/// Modal process picker sheet showing running macOS GUI apps (with native icons) and background processes (`docs/04` §2.3).
public struct ProcessPickerSheet: View {
    @Bindable private var routingViewModel: RoutingViewModel

    @Environment(\.dismiss) private var dismiss
    @FocusState private var isSearchFocused: Bool
    @State private var selectionError: String?

    public init(routingViewModel: RoutingViewModel) {
        self.routingViewModel = routingViewModel
    }

    public var body: some View {
        let regularApps = routingViewModel.availableRegularProcesses
        let backgroundProcesses = routingViewModel.availableBackgroundProcesses

        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Text("Диспетчер процессов")
                    .font(MavlessokTheme.Typography.sheetTitle)
                    .foregroundStyle(MavlessokTheme.Colors.text)

                Spacer()

                Button {
                    Task { await routingViewModel.refreshProcesses() }
                } label: {
                    if routingViewModel.isLoadingProcesses {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Image(systemName: "arrow.clockwise")
                    }
                }
                .buttonStyle(MavlessokSquareIconButtonStyle(size: 28))
                .disabled(routingViewModel.isLoadingProcesses)
                .help("Обновить список процессов")
            }

            HStack(spacing: 8) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 12))
                    .foregroundStyle(MavlessokTheme.Colors.textMuted)

                TextField("Поиск (например: telegram)...", text: $routingViewModel.processSearchQuery)
                    .textFieldStyle(.plain)
                    .font(MavlessokTheme.Typography.body)
                    .foregroundStyle(MavlessokTheme.Colors.text)
                    .autocorrectionDisabled()
                    .focused($isSearchFocused)

                if !routingViewModel.processSearchQuery.isEmpty {
                    Button {
                        routingViewModel.processSearchQuery = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 12))
                            .foregroundStyle(MavlessokTheme.Colors.textMuted)
                            .padding(4)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Очистить поиск")
                }
            }
            .mavlessokInputSurface(isHighlighted: isSearchFocused)
            .contentShape(Rectangle())
            .onTapGesture {
                isSearchFocused = true
            }

            if let selectionError {
                MavlessokBanner(
                    message: selectionError,
                    tone: .danger,
                    systemImage: "xmark.octagon.fill"
                )
            }

            Group {
                if routingViewModel.isLoadingProcesses && routingViewModel.discoveredProcesses.isEmpty {
                    VStack(spacing: 8) {
                        ProgressView()
                        Text("Загрузка процессов…")
                            .font(MavlessokTheme.Typography.caption)
                            .foregroundStyle(MavlessokTheme.Colors.textSecondary)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if regularApps.isEmpty && backgroundProcesses.isEmpty {
                    VStack(spacing: 6) {
                        Text("Подходящие процессы не найдены.")
                            .font(MavlessokTheme.Typography.body)
                            .foregroundStyle(MavlessokTheme.Colors.textSecondary)
                        Text("Уже добавленные в правила процессы скрыты.")
                            .font(MavlessokTheme.Typography.caption)
                            .foregroundStyle(MavlessokTheme.Colors.textMuted)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 12) {
                            if !regularApps.isEmpty {
                                processGroupSection(title: "Приложения", processes: regularApps)
                            }
                            if !backgroundProcesses.isEmpty {
                                processGroupSection(title: "Фоновые процессы", processes: backgroundProcesses)
                            }
                        }
                        .padding(2)
                    }
                }
            }
            .frame(height: 310)
            .padding(8)
            .background(
                RoundedRectangle(cornerRadius: MavlessokTheme.Layout.inputCornerRadius, style: .continuous)
                    .fill(MavlessokTheme.Colors.bgInput)
            )
            .overlay(
                RoundedRectangle(cornerRadius: MavlessokTheme.Layout.inputCornerRadius, style: .continuous)
                    .stroke(MavlessokTheme.Colors.border, lineWidth: 1)
            )

            HStack {
                Text("Клик по процессу добавляет точное имя исполняемого файла с учётом регистра.")
                    .font(MavlessokTheme.Typography.caption)
                    .foregroundStyle(MavlessokTheme.Colors.textMuted)
                Spacer()
                Button("Закрыть") {
                    dismiss()
                }
                .buttonStyle(MavlessokActionButtonStyle(variant: .secondary))
                .keyboardShortcut(.cancelAction)
            }
        }
        .padding(18)
        .frame(width: 460)
        .background(MavlessokTheme.Colors.bgElevated)
        .preferredColorScheme(.dark)
        .task {
            await routingViewModel.refreshProcesses()
        }
        .onDisappear {
            routingViewModel.processSearchQuery = ""
        }
    }

    private func processGroupSection(title: String, processes: [DiscoveredProcess]) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(MavlessokTheme.Typography.sectionTitle)
                .foregroundStyle(MavlessokTheme.Colors.textSecondary)
                .padding(.horizontal, 4)

            VStack(spacing: 4) {
                ForEach(processes) { process in
                    ProcessPickerRow(process: process) {
                        selectProcess(process)
                    }
                }
            }
        }
    }

    private func selectProcess(_ process: DiscoveredProcess) {
        selectionError = nil
        let result = routingViewModel.addDiscoveredProcess(process)
        if result.saveFailed || !result.errors.isEmpty {
            selectionError = routingViewModel.lastError ?? result.errors.first ?? "Не удалось сохранить правило процесса."
            return
        }
        dismiss()
    }
}

private struct ProcessPickerRow: View {
    let process: DiscoveredProcess
    let onSelect: () -> Void

    @State private var isHovered = false

    var body: some View {
        Button(action: onSelect) {
            HStack(spacing: 10) {
                ProcessIconThumbnail(process: process)

                VStack(alignment: .leading, spacing: 2) {
                    Text(process.name)
                        .font(MavlessokTheme.Typography.bodyMedium)
                        .foregroundStyle(MavlessokTheme.Colors.text)
                        .lineLimit(1)

                    if process.id != process.name || !process.isRegularApp {
                        Text(process.id)
                            .mavlessokTabularMono(MavlessokTheme.Typography.monoSmall)
                            .foregroundStyle(MavlessokTheme.Colors.textMuted)
                            .lineLimit(1)
                    }
                }

                Spacer()

                Image(systemName: "plus.circle")
                    .font(.system(size: 13))
                    .foregroundStyle(isHovered ? MavlessokTheme.Colors.accent : MavlessokTheme.Colors.textMuted)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 6)
            .background(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .fill(isHovered ? MavlessokTheme.Colors.bgHover : Color.clear)
            )
            .contentShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
        }
        .buttonStyle(.plain)
        .onHover { hovering in
            isHovered = hovering
        }
    }
}

private struct ProcessIconThumbnail: View {
    let process: DiscoveredProcess

    var body: some View {
        Group {
            if let iconData = process.iconPNG, let nsImage = NSImage(data: iconData) {
                Image(nsImage: nsImage)
                    .resizable()
                    .interpolation(.high)
                    .aspectRatio(contentMode: .fit)
                    .frame(width: 22, height: 22)
                    .clipShape(RoundedRectangle(cornerRadius: 5, style: .continuous))
            } else {
                Image(systemName: process.isRegularApp ? "app.fill" : "gearshape")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(process.isRegularApp ? MavlessokTheme.Colors.accent : MavlessokTheme.Colors.textSecondary)
                    .frame(width: 22, height: 22)
                    .background(
                        RoundedRectangle(cornerRadius: 5, style: .continuous)
                            .fill(MavlessokTheme.Colors.bgCard)
                    )
            }
        }
    }
}
