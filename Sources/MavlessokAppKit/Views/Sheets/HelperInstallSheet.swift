import SwiftUI

/// Modal sheet for installing, updating, and uninstalling the privileged `LaunchDaemon` helper (`docs/04` §4, `docs/05` §6.1).
public struct HelperInstallSheet: View {
    @Bindable private var viewModel: AppViewModel

    @Environment(\.dismiss) private var dismiss
    @State private var isConfirmingUninstall = false

    public init(viewModel: AppViewModel) {
        self.viewModel = viewModel
    }

    private var primaryButtonTitle: String {
        if viewModel.isInstallingHelper {
            return "Выполняется…"
        }
        if viewModel.needsHelperUpdate && viewModel.isHelperInstalled {
            return "Обновить помощник"
        }
        if viewModel.isHelperInstalled {
            return "Переустановить помощник"
        }
        return "Установить помощник"
    }

    private var statusBadgeTitle: String {
        if !viewModel.isHelperInstalled {
            return "НЕ УСТАНОВЛЕН"
        }
        if viewModel.needsHelperUpdate {
            return "ТРЕБУЕТСЯ ОБНОВЛЕНИЕ"
        }
        return viewModel.isHelperConnected ? "ПОДКЛЮЧЁН" : "УСТАНОВЛЕН"
    }

    private var statusBadgeTone: MavlessokTone {
        if !viewModel.isHelperInstalled {
            return .danger
        }
        if viewModel.needsHelperUpdate {
            return .warning
        }
        return viewModel.isHelperConnected ? .accent : .warning
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                Image(systemName: "shield.lefthalf.filled")
                    .font(.system(size: 20, weight: .semibold))
                    .foregroundStyle(MavlessokTheme.Colors.accent)

                VStack(alignment: .leading, spacing: 2) {
                    Text("Системный помощник mavlessok")
                        .font(MavlessokTheme.Typography.sheetTitle)
                        .foregroundStyle(MavlessokTheme.Colors.text)
                    Text("LaunchDaemon (root)")
                        .font(MavlessokTheme.Typography.caption)
                        .foregroundStyle(MavlessokTheme.Colors.textMuted)
                }

                Spacer()

                MavlessokBadge(statusBadgeTitle, tone: statusBadgeTone)
            }

            Text(
                "Для создания системного туннеля (utun) и управления DNS требуется один раз установить системный помощник mavlessok. macOS запросит пароль или Touch ID."
            )
            .font(MavlessokTheme.Typography.body)
            .foregroundStyle(MavlessokTheme.Colors.textSecondary)
            .fixedSize(horizontal: false, vertical: true)

            VStack(spacing: 8) {
                infoRow(label: "Версия приложения", value: "v\(viewModel.appVersion)")
                infoRow(
                    label: "Версия помощника",
                    value: viewModel.helperVersion.map { "v\($0)" } ?? "—"
                )
                infoRow(label: "Ожидаемая версия", value: "v\(viewModel.expectedHelperVersion)")

                if let coreVersions = viewModel.coreVersions {
                    let singBoxText = coreVersions.singBox ?? "—"
                    let xrayText = coreVersions.xray ?? "—"
                    infoRow(label: "Ядра", value: "sing-box \(singBoxText) / xray \(xrayText)")
                }
            }
            .mavlessokCard(backgroundColor: MavlessokTheme.Colors.bgInput, padding: 10)

            if let helperInstallError = viewModel.helperInstallError {
                MavlessokBanner(
                    message: helperInstallError,
                    tone: .danger,
                    systemImage: "xmark.octagon.fill"
                )
            }

            HStack(spacing: 8) {
                if viewModel.isHelperInstalled {
                    Button("Удалить помощник") {
                        isConfirmingUninstall = true
                    }
                    .buttonStyle(MavlessokActionButtonStyle(variant: .danger))
                    .disabled(viewModel.isInstallingHelper)
                }

                Spacer()

                Button("Закрыть") {
                    dismiss()
                }
                .buttonStyle(MavlessokActionButtonStyle(variant: .secondary))
                .keyboardShortcut(.cancelAction)
                .disabled(viewModel.isInstallingHelper)

                Button(primaryButtonTitle) {
                    Task { @MainActor in
                        await viewModel.installHelper()
                        if viewModel.isHelperInstalled && !viewModel.needsHelperUpdate && viewModel.helperInstallError == nil {
                            dismiss()
                        }
                    }
                }
                .buttonStyle(MavlessokActionButtonStyle(variant: .primary))
                .disabled(viewModel.isInstallingHelper)
            }
        }
        .padding(18)
        .frame(width: 450)
        .background(MavlessokTheme.Colors.bgElevated)
        .preferredColorScheme(.dark)
        .alert("Удалить системный помощник?", isPresented: $isConfirmingUninstall) {
            Button("Отмена", role: .cancel) {}
            Button("Удалить", role: .destructive) {
                Task { @MainActor in
                    await viewModel.uninstallHelper()
                }
            }
        } message: {
            Text(
                "Активный туннель будет остановлен, а LaunchDaemon и защищённые бинарники ядер будут удалены из системы."
            )
        }
    }

    private func infoRow(label: String, value: String) -> some View {
        HStack {
            Text(label)
                .font(MavlessokTheme.Typography.caption)
                .foregroundStyle(MavlessokTheme.Colors.textSecondary)
            Spacer()
            Text(value)
                .mavlessokTabularMono(MavlessokTheme.Typography.monoSmall)
                .foregroundStyle(MavlessokTheme.Colors.text)
                .lineLimit(1)
                .truncationMode(.middle)
        }
    }
}
