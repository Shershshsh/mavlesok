import MavlessokCore
import SwiftUI

/// Mode for `ProfileEditorSheet` (`docs/04` §2.2).
public enum ProfileEditorMode: Equatable, Sendable {
    case add
    case edit(ProfileItem)

    public var title: String {
        switch self {
        case .add:
            return "Новый профиль"
        case .edit:
            return "Редактирование профиля"
        }
    }
}

/// Modal sheet for creating or editing a VPN profile (`docs/04` §2.2).
public struct ProfileEditorSheet: View {
    private static let validURLPrefixes = ["vless://", "hy2://", "hysteria2://", "hysteria://"]

    public let mode: ProfileEditorMode
    public let canEditURL: Bool
    private let onSave: @MainActor (_ name: String, _ url: String) async throws -> Void

    private enum Field: Hashable {
        case name
        case url
    }

    @Environment(\.dismiss) private var dismiss
    @FocusState private var focusedField: Field?
    @State private var name: String
    @State private var url: String
    @State private var validationError: String?
    @State private var saveError: String?
    @State private var isSaving = false

    public init(
        mode: ProfileEditorMode,
        canEditURL: Bool = true,
        onSave: @escaping @MainActor (_ name: String, _ url: String) async throws -> Void
    ) {
        self.mode = mode
        self.canEditURL = canEditURL
        self.onSave = onSave

        switch mode {
        case .add:
            _name = State(initialValue: "")
            _url = State(initialValue: "")
            _validationError = State(initialValue: nil)
        case .edit(let profile):
            _name = State(initialValue: profile.name)
            _url = State(initialValue: profile.url)
            let trimmed = profile.url.trimmingCharacters(in: .whitespacesAndNewlines)
            _validationError = State(
                initialValue: trimmed.isEmpty ? nil : AppViewModel.validateProfileURL(trimmed)
            )
        }
    }

    /// Auto-fills an empty profile name from a URL-decoded `#remark` when a supported URL prefix is entered (`docs/04` §2.2).
    public static func autoFilledNameIfNeeded(currentName: String, url: String) -> String? {
        guard currentName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return nil
        }
        let trimmedURL = url.trimmingCharacters(in: .whitespacesAndNewlines)
        let lowercased = trimmedURL.lowercased()
        guard validURLPrefixes.contains(where: { lowercased.hasPrefix($0) }) else {
            return nil
        }
        guard let remark = AppViewModel.extractProfileRemark(trimmedURL)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
              !remark.isEmpty
        else {
            return nil
        }
        return remark
    }

    private var trimmedURL: String {
        url.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var canSave: Bool {
        !trimmedURL.isEmpty && validationError == nil && !isSaving
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text(mode.title)
                    .font(MavlessokTheme.Typography.sheetTitle)
                    .foregroundStyle(MavlessokTheme.Colors.text)
                Spacer()
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("Имя профиля")
                    .font(MavlessokTheme.Typography.captionMedium)
                    .foregroundStyle(MavlessokTheme.Colors.textSecondary)

                TextField("Например: NL Reality (оставьте пустым для автоимени)", text: $name)
                    .textFieldStyle(.plain)
                    .font(MavlessokTheme.Typography.body)
                    .foregroundStyle(MavlessokTheme.Colors.text)
                    .focused($focusedField, equals: .name)
                    .mavlessokInputSurface(isHighlighted: focusedField == .name)
                    .contentShape(Rectangle())
                    .onTapGesture {
                        if !isSaving {
                            focusedField = .name
                        }
                    }
                    .disabled(isSaving)
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("Ссылка подключения (VLESS / Hysteria)")
                    .font(MavlessokTheme.Typography.captionMedium)
                    .foregroundStyle(MavlessokTheme.Colors.textSecondary)

                TextField("vless://… или hy2://…", text: $url, axis: .vertical)
                    .textFieldStyle(.plain)
                    .lineLimit(2...5)
                    .mavlessokTabularMono(MavlessokTheme.Typography.monoBody)
                    .foregroundStyle(canEditURL ? MavlessokTheme.Colors.text : MavlessokTheme.Colors.textMuted)
                    .autocorrectionDisabled()
                    .focused($focusedField, equals: .url)
                    .mavlessokInputSurface(isHighlighted: validationError != nil || focusedField == .url)
                    .contentShape(Rectangle())
                    .onTapGesture {
                        if canEditURL && !isSaving {
                            focusedField = .url
                        }
                    }
                    .disabled(!canEditURL || isSaving)
                    .onChange(of: url) { _, newValue in
                        handleURLChange(newValue)
                    }

                if !canEditURL {
                    Text("Смена ссылки активного профиля заблокирована во время запуска или остановки туннеля.")
                        .font(MavlessokTheme.Typography.caption)
                        .foregroundStyle(MavlessokTheme.Colors.warning)
                        .fixedSize(horizontal: false, vertical: true)
                }

                if let validationError {
                    Text(validationError)
                        .font(MavlessokTheme.Typography.caption)
                        .foregroundStyle(MavlessokTheme.Colors.danger)
                        .fixedSize(horizontal: false, vertical: true)
                } else if trimmedURL.isEmpty {
                    Text("Поддерживаются схемы vless://, hy2://, hysteria2://, hysteria://")
                        .font(MavlessokTheme.Typography.caption)
                        .foregroundStyle(MavlessokTheme.Colors.textMuted)
                }
            }

            if let saveError {
                MavlessokBanner(
                    message: saveError,
                    tone: .danger,
                    systemImage: "xmark.octagon.fill"
                )
            }

            HStack {
                Spacer()
                Button("Отмена") {
                    dismiss()
                }
                .buttonStyle(MavlessokActionButtonStyle(variant: .secondary))
                .keyboardShortcut(.cancelAction)
                .disabled(isSaving)

                Button(isSaving ? "Сохранение…" : "Сохранить") {
                    saveProfile()
                }
                .buttonStyle(MavlessokActionButtonStyle(variant: .primary))
                .keyboardShortcut(.defaultAction)
                .disabled(!canSave)
            }
        }
        .padding(18)
        .frame(width: 460)
        .background(MavlessokTheme.Colors.bgElevated)
        .preferredColorScheme(.dark)
    }

    private func handleURLChange(_ newValue: String) {
        saveError = nil
        let trimmed = newValue.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            validationError = nil
            return
        }

        if let autoName = Self.autoFilledNameIfNeeded(currentName: name, url: newValue) {
            name = autoName
        }

        validationError = AppViewModel.validateProfileURL(trimmed)
    }

    private func saveProfile() {
        let trimmed = trimmedURL
        if let error = AppViewModel.validateProfileURL(trimmed) {
            validationError = error
            return
        }

        isSaving = true
        saveError = nil
        let targetName = name
        Task { @MainActor in
            do {
                try await onSave(targetName, trimmed)
                isSaving = false
                dismiss()
            } catch {
                saveError = error.localizedDescription
                isSaving = false
            }
        }
    }
}
