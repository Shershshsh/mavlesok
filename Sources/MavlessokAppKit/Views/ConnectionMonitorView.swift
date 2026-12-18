import SwiftUI

/// Live Connection Monitor window (`docs/04` §3).
public struct ConnectionMonitorView: View {
    @Bindable private var viewModel: MonitorViewModel
    @FocusState private var isSearchFocused: Bool

    public init(viewModel: MonitorViewModel) {
        self.viewModel = viewModel
    }

    /// Returns the sort direction indicator (`↓`, `↑`, or `nil`) for the given sort column (`docs/04` §3).
    nonisolated public static func sortIndicator(
        for key: MonitorSortKey,
        activeKey: MonitorSortKey,
        direction: MonitorSortDirection
    ) -> String? {
        guard key == activeKey else { return nil }
        switch direction {
        case .desc:
            return "↓"
        case .asc:
            return "↑"
        case .none:
            return nil
        }
    }

    public var body: some View {
        VStack(spacing: 0) {
            headerBar
                .padding(.horizontal, 14)
                .padding(.vertical, 12)
                .background(MavlessokTheme.Colors.bgElevated)

            Divider()
                .overlay(MavlessokTheme.Colors.border)

            toolbarPanel
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
                .background(MavlessokTheme.Colors.bgElevated)

            Divider()
                .overlay(MavlessokTheme.Colors.border)

            if let bannerMessage = viewModel.bannerMessage {
                MavlessokBanner(
                    message: bannerMessage,
                    tone: .warning,
                    systemImage: viewModel.isHelperReachable ? "pause.circle.fill" : "exclamationmark.triangle.fill"
                )
                .padding(.horizontal, 14)
                .padding(.top, 10)
            }

            connectionsList
        }
        .frame(
            minWidth: MavlessokTheme.Layout.monitorWindowMinSize.width,
            minHeight: MavlessokTheme.Layout.monitorWindowMinSize.height
        )
        .background(MavlessokTheme.Colors.bg)
        .preferredColorScheme(.dark)
        .onAppear {
            viewModel.startPolling()
        }
        .onDisappear {
            viewModel.stopPolling()
        }
    }

    // MARK: - Header

    private var headerBar: some View {
        HStack(spacing: 10) {
            Text("Монитор соединений")
                .font(MavlessokTheme.Typography.appTitle)
                .foregroundStyle(MavlessokTheme.Colors.text)

            Spacer()

            HStack(spacing: 6) {
                Text("VPN: \(viewModel.vpnCount)")
                    .mavlessokTabularMono(MavlessokTheme.Typography.monoSmall)
                    .foregroundStyle(MavlessokTheme.Colors.vpn)
                Text("|")
                    .mavlessokTabularMono(MavlessokTheme.Typography.monoSmall)
                    .foregroundStyle(MavlessokTheme.Colors.textMuted)
                Text("DIRECT: \(viewModel.directCount)")
                    .mavlessokTabularMono(MavlessokTheme.Typography.monoSmall)
                    .foregroundStyle(MavlessokTheme.Colors.direct)
            }
            .accessibilityLabel(viewModel.countsSummary)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(
                RoundedRectangle(cornerRadius: MavlessokTheme.Layout.inputCornerRadius, style: .continuous)
                    .fill(MavlessokTheme.Colors.bgInput)
            )
            .overlay(
                RoundedRectangle(cornerRadius: MavlessokTheme.Layout.inputCornerRadius, style: .continuous)
                    .stroke(MavlessokTheme.Colors.border, lineWidth: 1)
            )
        }
    }

    // MARK: - Filters & Sort Toolbar

    private var toolbarPanel: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 12))
                        .foregroundStyle(MavlessokTheme.Colors.textMuted)

                    TextField("Поиск по домену или IP…", text: $viewModel.searchQuery)
                        .textFieldStyle(.plain)
                        .mavlessokTabularMono(MavlessokTheme.Typography.monoBody)
                        .foregroundStyle(MavlessokTheme.Colors.text)
                        .autocorrectionDisabled()
                        .focused($isSearchFocused)

                    if !viewModel.searchQuery.isEmpty {
                        Button {
                            viewModel.searchQuery = ""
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
                .mavlessokInputSurface(isHighlighted: isSearchFocused, horizontalPadding: 9, verticalPadding: 6)
                .contentShape(Rectangle())
                .onTapGesture {
                    isSearchFocused = true
                }

                Picker("Процесс", selection: $viewModel.selectedProcessFilter) {
                    Text("Все процессы").tag(String?.none)
                    ForEach(viewModel.observedProcesses, id: \.self) { processName in
                        Text(processName).tag(Optional(processName))
                    }
                }
                .pickerStyle(.menu)
                .labelsHidden()
                .frame(minWidth: 120, idealWidth: 150, maxWidth: 155)
            }

            if !viewModel.observedProcesses.isEmpty {
                observedProcessChips
            }

            ViewThatFits(in: .horizontal) {
                HStack(spacing: 8) {
                    routeFilterPicker
                        .fixedSize(horizontal: true, vertical: false)

                    Spacer(minLength: 4)

                    sortButtonsRow
                        .fixedSize(horizontal: true, vertical: false)
                }

                VStack(alignment: .leading, spacing: 8) {
                    routeFilterPicker
                        .frame(maxWidth: .infinity, alignment: .leading)

                    HStack(spacing: 4) {
                        sortButtonsRow
                        Spacer(minLength: 0)
                    }
                }
            }
        }
    }

    private var routeFilterPicker: some View {
        Picker("Маршрут", selection: $viewModel.routeFilter) {
            ForEach(MonitorRouteFilter.allCases) { filter in
                Text(filter.title).tag(filter)
            }
        }
        .pickerStyle(.segmented)
        .labelsHidden()
    }

    private var sortButtonsRow: some View {
        HStack(spacing: 4) {
            ForEach(MonitorSortKey.allCases) { key in
                sortButton(for: key)
            }
        }
    }

    private var observedProcessChips: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                processChip(title: "Все", isSelected: viewModel.selectedProcessFilter == nil) {
                    viewModel.selectedProcessFilter = nil
                }

                ForEach(viewModel.observedProcesses, id: \.self) { processName in
                    processChip(
                        title: processName,
                        isSelected: viewModel.selectedProcessFilter == processName
                    ) {
                        viewModel.selectedProcessFilter = (viewModel.selectedProcessFilter == processName) ? nil : processName
                    }
                }
            }
            .padding(.vertical, 1)
        }
    }

    private func processChip(title: String, isSelected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(MavlessokTheme.Typography.captionMedium)
                .foregroundStyle(isSelected ? MavlessokTheme.Colors.accent : MavlessokTheme.Colors.textSecondary)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(
                    Capsule(style: .continuous)
                        .fill(isSelected ? MavlessokTheme.Colors.accent.opacity(0.14) : MavlessokTheme.Colors.bgInput)
                )
                .overlay(
                    Capsule(style: .continuous)
                        .stroke(
                            isSelected ? MavlessokTheme.Colors.accent.opacity(0.45) : MavlessokTheme.Colors.border,
                            lineWidth: 1
                        )
                )
                .contentShape(Capsule())
        }
        .buttonStyle(.plain)
    }

    private func sortButton(for key: MonitorSortKey) -> some View {
        let indicator = Self.sortIndicator(
            for: key,
            activeKey: viewModel.sortKey,
            direction: viewModel.sortDirection
        )
        let isActive = indicator != nil

        return Button {
            viewModel.toggleSort(by: key)
        } label: {
            HStack(spacing: 3) {
                Text(key.title)
                if let indicator {
                    Text(indicator)
                }
            }
            .font(MavlessokTheme.Typography.captionMedium)
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
            .foregroundStyle(isActive ? MavlessokTheme.Colors.accent : MavlessokTheme.Colors.textSecondary)
            .padding(.horizontal, 8)
            .padding(.vertical, 5)
            .background(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .fill(isActive ? MavlessokTheme.Colors.accent.opacity(0.12) : MavlessokTheme.Colors.bgInput)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .stroke(
                        isActive ? MavlessokTheme.Colors.accent.opacity(0.42) : MavlessokTheme.Colors.border,
                        lineWidth: 1
                    )
            )
            .contentShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
        }
        .buttonStyle(.plain)
    }

    // MARK: - Connections List

    private var connectionsList: some View {
        let items = viewModel.connections

        return Group {
            if items.isEmpty {
                VStack(spacing: 6) {
                    Text(
                        viewModel.isSessionActive
                            ? "Нет активных соединений по текущим фильтрам."
                            : "Нет активных соединений."
                    )
                    .font(MavlessokTheme.Typography.body)
                    .foregroundStyle(MavlessokTheme.Colors.textSecondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                TimelineView(.periodic(from: .now, by: 1.0)) { context in
                    ScrollView {
                        LazyVStack(spacing: 8) {
                            ForEach(items) { item in
                                ConnectionCardRow(item: item, now: context.date)
                            }
                        }
                        .padding(14)
                    }
                }
            }
        }
    }
}

private struct ConnectionCardRow: View {
    let item: MonitorConnectionItem
    let now: Date

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            // Line 1: <host or destinationIP>:<port>    <duration>
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(item.destinationDisplay)
                    .mavlessokTabularMono(MavlessokTheme.Typography.monoMedium)
                    .foregroundStyle(MavlessokTheme.Colors.text)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)

                Spacer(minLength: 6)

                Text(item.formattedDuration(at: now))
                    .mavlessokTabularMono(MavlessokTheme.Typography.monoSmall)
                    .foregroundStyle(MavlessokTheme.Colors.textMuted)
            }

            // Line 2: [TCP/UDP] <processName>    ↓ <download>  ↑ <upload>
            HStack(alignment: .center, spacing: 8) {
                HStack(spacing: 5) {
                    Text("[\(item.network)] \(item.processName)")
                        .mavlessokTabularMono(MavlessokTheme.Typography.monoSmall)
                        .foregroundStyle(item.isRegularApp ? MavlessokTheme.Colors.text : MavlessokTheme.Colors.textSecondary)
                        .lineLimit(1)
                        .truncationMode(.tail)

                    if item.connectionCount > 1 {
                        Text("×\(item.connectionCount)")
                            .mavlessokTabularMono(MavlessokTheme.Typography.monoCaption)
                            .foregroundStyle(MavlessokTheme.Colors.textMuted)
                    }
                }

                Spacer(minLength: 6)

                Text(
                    "↓ \(MonitorViewModel.formatBytes(item.download))  ↑ \(MonitorViewModel.formatBytes(item.upload))"
                )
                .mavlessokTabularMono(MavlessokTheme.Typography.monoSmall)
                .foregroundStyle(MavlessokTheme.Colors.textSecondary)
            }

            // Line 3: rule=<rule>    VPN / DIRECT badge
            HStack(alignment: .center, spacing: 8) {
                Text("rule=\(item.rule)")
                    .mavlessokTabularMono(MavlessokTheme.Typography.monoSmall)
                    .foregroundStyle(MavlessokTheme.Colors.textMuted)
                    .lineLimit(1)
                    .truncationMode(.tail)

                Spacer(minLength: 6)

                MavlessokBadge(item.isVPN ? "VPN" : "DIRECT", tone: item.isVPN ? .vpn : .accent)
            }
        }
        .mavlessokCard(padding: 10)
    }
}
