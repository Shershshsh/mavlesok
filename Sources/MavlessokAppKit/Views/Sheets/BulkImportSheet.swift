import SwiftUI

/// Rule category imported via `BulkImportSheet` (`docs/04` §2.3).
public enum BulkImportKind: String, Identifiable, Equatable, Hashable, Sendable {
    case domains
    case geoRules
    case processes

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .domains:
            return "Импорт доменов списком"
        case .geoRules:
            return "Импорт Geo-правил списком"
        case .processes:
            return "Импорт процессов списком"
        }
    }

    public var subtitle: String {
        switch self {
        case .domains:
            return "Введите по одному домену или URL на строку. Ссылки нормализуются автоматически."
        case .geoRules:
            return "Введите по одному правилу на строку (например: geosite:netflix, geoip:ru, russia_pack)."
        case .processes:
            return "Введите по одному имени исполняемого файла на строку с учётом регистра (например: Telegram)."
        }
    }

    public var placeholder: String {
        switch self {
        case .domains:
            return "youtube.com\nhttps://discord.com/app\ntwitch.tv"
        case .geoRules:
            return "geosite:netflix\ngeoip:telegram"
        case .processes:
            return "Telegram\nDiscord"
        }
    }
}

/// Modal sheet for multiline bulk import of domains, Geo rules, or process names (`docs/04` §2.3).
public struct BulkImportSheet: View {
    public let kind: BulkImportKind
    @Bindable private var routingViewModel: RoutingViewModel

    @Environment(\.dismiss) private var dismiss
    @State private var rawText = ""
    @State private var statusBanner: (message: String, tone: MavlessokTone)?

    public init(kind: BulkImportKind, routingViewModel: RoutingViewModel) {
        self.kind = kind
        self.routingViewModel = routingViewModel
    }

    private var hasInput: Bool {
        !rawText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(kind.title)
                .font(MavlessokTheme.Typography.sheetTitle)
                .foregroundStyle(MavlessokTheme.Colors.text)

            Text(kind.subtitle)
                .font(MavlessokTheme.Typography.caption)
                .foregroundStyle(MavlessokTheme.Colors.textSecondary)
                .fixedSize(horizontal: false, vertical: true)

            ZStack(alignment: .topLeading) {
                TextEditor(text: $rawText)
                    .font(MavlessokTheme.Typography.monoBody)
                    .foregroundStyle(MavlessokTheme.Colors.text)
                    .autocorrectionDisabled()
                    .scrollContentBackground(.hidden)
                    .padding(6)

                if rawText.isEmpty {
                    Text(kind.placeholder)
                        .font(MavlessokTheme.Typography.monoBody)
                        .foregroundStyle(MavlessokTheme.Colors.textMuted)
                        .padding(.horizontal, 11)
                        .padding(.vertical, 9)
                        .allowsHitTesting(false)
                }
            }
            .frame(height: 170)
            .background(
                RoundedRectangle(cornerRadius: MavlessokTheme.Layout.inputCornerRadius, style: .continuous)
                    .fill(MavlessokTheme.Colors.bgInput)
            )
            .overlay(
                RoundedRectangle(cornerRadius: MavlessokTheme.Layout.inputCornerRadius, style: .continuous)
                    .stroke(MavlessokTheme.Colors.border, lineWidth: 1)
            )

            if let statusBanner {
                MavlessokBanner(
                    message: statusBanner.message,
                    tone: statusBanner.tone,
                    systemImage: statusBanner.tone == .danger ? "xmark.octagon.fill" : "exclamationmark.triangle.fill"
                )
            }

            HStack {
                Spacer()
                Button("Отмена") {
                    dismiss()
                }
                .buttonStyle(MavlessokActionButtonStyle(variant: .secondary))
                .keyboardShortcut(.cancelAction)

                Button("Добавить") {
                    submitImport()
                }
                .buttonStyle(MavlessokActionButtonStyle(variant: .primary))
                .disabled(!hasInput)
            }
        }
        .padding(18)
        .frame(width: 440)
        .background(MavlessokTheme.Colors.bgElevated)
        .preferredColorScheme(.dark)
        .onDisappear {
            routingViewModel.clearError()
        }
    }

    private func submitImport() {
        let result: RoutingBulkAddResult
        switch kind {
        case .domains:
            result = routingViewModel.addDomains(fromMultilineText: rawText)
        case .geoRules:
            result = routingViewModel.addGeoRules(fromMultilineText: rawText)
        case .processes:
            result = routingViewModel.addProcesses(fromMultilineText: rawText)
        }

        if result.saveFailed {
            let errorMessage = result.errors.joined(separator: "\n")
            statusBanner = (errorMessage.isEmpty ? "Не удалось сохранить правила." : errorMessage, .danger)
            return
        }

        if result.errors.isEmpty {
            if !result.added.isEmpty {
                dismiss()
            } else if !result.skippedDuplicates.isEmpty {
                statusBanner = (
                    "Все указанные записи уже добавлены (\(result.skippedDuplicates.count)).",
                    .warning
                )
            }
            return
        }

        var parts: [String] = []
        if !result.added.isEmpty {
            parts.append("Добавлено: \(result.added.count).")
        }
        parts.append(result.errors.joined(separator: "\n"))
        statusBanner = (parts.joined(separator: "\n"), result.added.isEmpty ? .danger : .warning)
    }
}
