import AppKit
import MavlessokCore
import SwiftUI

/// Active tab inside the Split Tunneling rule editor (`docs/04` §2.3).
public enum RoutingTab: String, CaseIterable, Identifiable, Sendable {
    case domains
    case geo
    case processes

    public var id: String { rawValue }

    public func title(for rules: RoutingRules) -> String {
        switch self {
        case .domains:
            return "Домены (\(rules.domains.count))"
        case .geo:
            return "Geo (\(rules.geoRules.count))"
        case .processes:
            return "Процессы (\(rules.processes.count))"
        }
    }
}

/// Split Tunneling configuration card (`Глобально` / `Правила`, 3 tabs, 4 Geo presets, multiline paste, Undo/Redo) (`docs/04` §2.3).
public struct RoutingSectionView: View {
    private enum TextInputField: Hashable {
        case geo
        case process
    }

    @Bindable private var viewModel: RoutingViewModel
    private let hasPendingRules: Bool

    @FocusState private var focusedField: TextInputField?
    @State private var isDomainInputFocused = false
    @State private var domainFocusRequestID = 0
    @State private var selectedTab: RoutingTab = .domains
    @State private var domainInput = ""
    @State private var geoInput = ""
    @State private var processInput = ""
    @State private var bulkImportKind: BulkImportKind?
    @State private var isShowingProcessPicker = false
    @State private var clearTargetTab: RoutingTab?

    public init(viewModel: RoutingViewModel, hasPendingRules: Bool = false) {
        self.viewModel = viewModel
        self.hasPendingRules = hasPendingRules
    }

    /// Returns `true` when pasted text spans multiple non-empty lines and should trigger batch addition (`docs/04` §2.3).
    nonisolated public static func shouldAutoSubmitMultilinePaste(_ rawText: String) -> Bool {
        let trimmed = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        return trimmed.contains(where: \.isNewline)
    }

    private var isAnyTextInputFocused: Bool {
        focusedField != nil || isDomainInputFocused
    }

    private var isModalOpen: Bool {
        bulkImportKind != nil || isShowingProcessPicker || clearTargetTab != nil
    }

    private var modeBinding: Binding<RoutingMode> {
        Binding(
            get: { viewModel.routingMode },
            set: { newMode in
                _ = viewModel.setRoutingMode(newMode)
            }
        )
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            headerRow

            if viewModel.routingMode == .rule {
                ruleEditorContent
            } else {
                Text("Весь трафик направляется через выбранный VPN-сервер.")
                    .font(MavlessokTheme.Typography.caption)
                    .foregroundStyle(MavlessokTheme.Colors.textSecondary)
            }
        }
        .mavlessokCard()
        .background(
            RoutingUndoRedoMonitor(
                isEnabled: !isAnyTextInputFocused && !isModalOpen,
                onUndo: { viewModel.undo() },
                onRedo: { viewModel.redo() }
            )
            .frame(width: 0, height: 0)
        )
        .onChange(of: selectedTab) { _, newTab in
            if newTab != .domains {
                isDomainInputFocused = false
            }
        }
        .onChange(of: viewModel.routingMode) { _, newMode in
            if newMode != .rule {
                isDomainInputFocused = false
                focusedField = nil
            }
        }
        .onDisappear {
            isDomainInputFocused = false
            focusedField = nil
        }
        .sheet(item: $bulkImportKind) { kind in
            BulkImportSheet(kind: kind, routingViewModel: viewModel)
        }
        .sheet(isPresented: $isShowingProcessPicker) {
            ProcessPickerSheet(routingViewModel: viewModel)
        }
        .alert(
            clearAlertTitle,
            isPresented: Binding(
                get: { clearTargetTab != nil },
                set: { if !$0 { clearTargetTab = nil } }
            )
        ) {
            Button("Отмена", role: .cancel) {
                clearTargetTab = nil
            }
            Button("Очистить", role: .destructive) {
                confirmClearTarget()
            }
        } message: {
            Text(clearAlertMessage)
        }
    }

    private var headerRow: some View {
        HStack(spacing: 8) {
            Text("Маршрутизация")
                .font(MavlessokTheme.Typography.sectionTitle)
                .foregroundStyle(MavlessokTheme.Colors.textSecondary)

            Spacer()

            if viewModel.routingMode == .rule {
                HStack(spacing: 4) {
                    Button {
                        _ = viewModel.undo()
                    } label: {
                        Image(systemName: "arrow.uturn.backward")
                    }
                    .buttonStyle(MavlessokSquareIconButtonStyle(size: 26))
                    .disabled(!viewModel.canUndo)
                    .help("Отменить (⌘Z)")

                    Button {
                        _ = viewModel.redo()
                    } label: {
                        Image(systemName: "arrow.uturn.forward")
                    }
                    .buttonStyle(MavlessokSquareIconButtonStyle(size: 26))
                    .disabled(!viewModel.canRedo)
                    .help("Повторить (⌘⇧Z)")
                }
            }

            Picker("Режим маршрутизации", selection: modeBinding) {
                Text("Глобально").tag(RoutingMode.global)
                Text("Правила").tag(RoutingMode.rule)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .frame(width: 170)
        }
    }

    private var ruleEditorContent: some View {
        VStack(alignment: .leading, spacing: 10) {
            if viewModel.isRuleModeWithoutEntries {
                MavlessokBanner(
                    message: "В режиме «Правила» без записей весь трафик идёт мимо VPN.",
                    tone: .warning,
                    systemImage: "exclamationmark.triangle.fill"
                )
            }

            if hasPendingRules {
                MavlessokBanner(
                    message: "Списки Geo загружаются в фоне — отложенные правила применятся автоматически.",
                    tone: .warning,
                    systemImage: "arrow.down.circle.fill"
                )
            }

            if let errorMessage = viewModel.lastError {
                MavlessokBanner(
                    message: errorMessage,
                    tone: .danger,
                    systemImage: "xmark.octagon.fill",
                    onDismiss: { viewModel.clearError() }
                )
            }

            tabBar

            switch selectedTab {
            case .domains:
                domainsTabContent
            case .geo:
                geoTabContent
            case .processes:
                processesTabContent
            }
        }
    }

    private var tabBar: some View {
        HStack(spacing: 6) {
            ForEach(RoutingTab.allCases) { tab in
                let isSelected = (selectedTab == tab)
                Button {
                    selectedTab = tab
                } label: {
                    Text(tab.title(for: viewModel.rules))
                        .font(MavlessokTheme.Typography.captionMedium)
                        .foregroundStyle(isSelected ? MavlessokTheme.Colors.accent : MavlessokTheme.Colors.textSecondary)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 6)
                        .background(
                            RoundedRectangle(cornerRadius: 7, style: .continuous)
                                .fill(isSelected ? MavlessokTheme.Colors.accent.opacity(0.14) : MavlessokTheme.Colors.bgInput)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 7, style: .continuous)
                                .stroke(
                                    isSelected ? MavlessokTheme.Colors.accent.opacity(0.45) : MavlessokTheme.Colors.border,
                                    lineWidth: 1
                                )
                        )
                        .contentShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                }
                .buttonStyle(.plain)
            }
        }
    }

    // MARK: - Domains Tab

    private var domainsTabContent: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                PasteInterceptingTextField(
                    placeholder: "youtube.com",
                    text: $domainInput,
                    isFocused: $isDomainInputFocused,
                    focusRequestID: domainFocusRequestID,
                    onSubmit: submitDomainInput,
                    onMultilinePaste: handleMultilineDomainPaste
                )
                .frame(height: 20)
                .mavlessokInputSurface(isHighlighted: isDomainInputFocused)
                .contentShape(Rectangle())
                .onTapGesture {
                    domainFocusRequestID &+= 1
                }
                .onChange(of: domainInput) { _, newValue in
                    if Self.shouldAutoSubmitMultilinePaste(newValue) {
                        handleMultilineDomainPaste(newValue)
                    }
                }

                Button("Добавить", action: submitDomainInput)
                    .buttonStyle(MavlessokActionButtonStyle(variant: .secondary))
                    .disabled(domainInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }

            HStack(spacing: 8) {
                Text("Можно вставлять ссылки целиком — формат нормализуется сам.")
                    .font(MavlessokTheme.Typography.caption)
                    .foregroundStyle(MavlessokTheme.Colors.textMuted)
                    .lineLimit(2)

                Spacer()

                Button("Списком") {
                    bulkImportKind = .domains
                }
                .buttonStyle(MavlessokActionButtonStyle(variant: .secondary))

                Button("Очистить") {
                    clearTargetTab = .domains
                }
                .buttonStyle(MavlessokActionButtonStyle(variant: .secondary))
                .disabled(viewModel.rules.domains.isEmpty)
            }

            rulesList(
                entries: viewModel.rules.domains,
                emptyText: "Список доменов пуст.",
                onRemove: { domain in
                    _ = viewModel.removeDomain(domain)
                }
            )
        }
        .onDisappear {
            isDomainInputFocused = false
        }
    }

    // MARK: - Geo Tab

    private var geoTabContent: some View {
        VStack(alignment: .leading, spacing: 8) {
            VStack(alignment: .leading, spacing: 5) {
                ForEach(GeoPreset.allCases) { preset in
                    Toggle(
                        preset.title,
                        isOn: Binding(
                            get: { viewModel.isPresetEnabled(preset) },
                            set: { enabled in
                                _ = viewModel.setPreset(preset, enabled: enabled)
                            }
                        )
                    )
                    .toggleStyle(.checkbox)
                    .font(MavlessokTheme.Typography.caption)
                    .foregroundStyle(MavlessokTheme.Colors.text)
                }
            }
            .padding(8)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: MavlessokTheme.Layout.inputCornerRadius, style: .continuous)
                    .fill(MavlessokTheme.Colors.bgInput)
            )
            .overlay(
                RoundedRectangle(cornerRadius: MavlessokTheme.Layout.inputCornerRadius, style: .continuous)
                    .stroke(MavlessokTheme.Colors.border, lineWidth: 1)
            )

            HStack(spacing: 6) {
                TextField("geosite:netflix", text: $geoInput)
                    .textFieldStyle(.plain)
                    .mavlessokTabularMono(MavlessokTheme.Typography.monoBody)
                    .foregroundStyle(MavlessokTheme.Colors.text)
                    .autocorrectionDisabled()
                    .focused($focusedField, equals: .geo)
                    .onSubmit(submitGeoInput)
                    .mavlessokInputSurface(isHighlighted: focusedField == .geo)
                    .contentShape(Rectangle())
                    .onTapGesture {
                        focusedField = .geo
                    }

                Button("Добавить", action: submitGeoInput)
                    .buttonStyle(MavlessokActionButtonStyle(variant: .secondary))
                    .disabled(geoInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }

            HStack(spacing: 8) {
                Spacer()

                Button("Списком") {
                    bulkImportKind = .geoRules
                }
                .buttonStyle(MavlessokActionButtonStyle(variant: .secondary))

                Button("Очистить") {
                    clearTargetTab = .geo
                }
                .buttonStyle(MavlessokActionButtonStyle(variant: .secondary))
                .disabled(viewModel.rules.geoRules.isEmpty)
            }

            rulesList(
                entries: viewModel.rules.geoRules,
                emptyText: "Список Geo-правил пуст.",
                onRemove: { rule in
                    _ = viewModel.removeGeoRule(rule)
                }
            )
        }
    }

    // MARK: - Processes Tab

    private var processesTabContent: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                TextField("Telegram", text: $processInput)
                    .textFieldStyle(.plain)
                    .mavlessokTabularMono(MavlessokTheme.Typography.monoBody)
                    .foregroundStyle(MavlessokTheme.Colors.text)
                    .autocorrectionDisabled()
                    .focused($focusedField, equals: .process)
                    .onSubmit(submitProcessInput)
                    .mavlessokInputSurface(isHighlighted: focusedField == .process)
                    .contentShape(Rectangle())
                    .onTapGesture {
                        focusedField = .process
                    }

                Button("Добавить", action: submitProcessInput)
                    .buttonStyle(MavlessokActionButtonStyle(variant: .secondary))
                    .disabled(processInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }

            HStack(spacing: 8) {
                Button("Выбрать процесс") {
                    isShowingProcessPicker = true
                }
                .buttonStyle(MavlessokActionButtonStyle(variant: .secondary))

                Spacer()

                Button("Списком") {
                    bulkImportKind = .processes
                }
                .buttonStyle(MavlessokActionButtonStyle(variant: .secondary))

                Button("Очистить") {
                    clearTargetTab = .processes
                }
                .buttonStyle(MavlessokActionButtonStyle(variant: .secondary))
                .disabled(viewModel.rules.processes.isEmpty)
            }

            rulesList(
                entries: viewModel.rules.processes,
                emptyText: "Список процессов пуст.",
                onRemove: { process in
                    _ = viewModel.removeProcess(process)
                }
            )
        }
    }

    // MARK: - Shared Rule List

    private func rulesList(
        entries: [String],
        emptyText: String,
        onRemove: @escaping (String) -> Void
    ) -> some View {
        Group {
            if entries.isEmpty {
                Text(emptyText)
                    .font(MavlessokTheme.Typography.caption)
                    .foregroundStyle(MavlessokTheme.Colors.textMuted)
                    .frame(maxWidth: .infinity, minHeight: 54)
            } else {
                ScrollView {
                    LazyVStack(spacing: 4) {
                        ForEach(entries, id: \.self) { entry in
                            HStack(spacing: 8) {
                                Text(entry)
                                    .mavlessokTabularMono(MavlessokTheme.Typography.monoSmall)
                                    .foregroundStyle(MavlessokTheme.Colors.text)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                    .textSelection(.enabled)

                                Spacer(minLength: 4)

                                Button {
                                    onRemove(entry)
                                } label: {
                                    Image(systemName: "xmark")
                                        .font(.system(size: 10, weight: .bold))
                                        .foregroundStyle(MavlessokTheme.Colors.textSecondary)
                                        .padding(4)
                                        .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                                .help("Удалить правило")
                                .accessibilityLabel("Удалить \(entry)")
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .fill(MavlessokTheme.Colors.bgCard)
                            )
                        }
                    }
                    .padding(6)
                }
                .frame(minHeight: 74, maxHeight: 130)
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

    // MARK: - Actions

    private func submitDomainInput() {
        let trimmed = domainInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        let result = viewModel.addDomains(fromMultilineText: trimmed)
        if result.didModifyRules || result.errors.isEmpty {
            domainInput = ""
        }
    }

    private func handleMultilineDomainPaste(_ rawText: String) {
        let result = viewModel.addDomains(fromMultilineText: rawText)
        if result.didModifyRules {
            domainInput = ""
        }
    }

    private func submitGeoInput() {
        let trimmed = geoInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        let result = viewModel.addGeoRule(trimmed)
        if result.didModifyRules || result.errors.isEmpty {
            geoInput = ""
        }
    }

    private func submitProcessInput() {
        let trimmed = processInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        let result = viewModel.addProcess(trimmed)
        if result.didModifyRules || result.errors.isEmpty {
            processInput = ""
        }
    }

    private var clearAlertTitle: String {
        switch clearTargetTab {
        case .domains:
            return "Очистить список доменов?"
        case .geo:
            return "Очистить список Geo-правил?"
        case .processes:
            return "Очистить список процессов?"
        case nil:
            return ""
        }
    }

    private var clearAlertMessage: String {
        switch clearTargetTab {
        case .domains:
            return "Все добавленные домены будут удалены из правил маршрутизации."
        case .geo:
            return "Все выбранные пресеты и Geo-правила будут удалены."
        case .processes:
            return "Все добавленные процессы будут удалены из правил маршрутизации."
        case nil:
            return ""
        }
    }

    private func confirmClearTarget() {
        guard let target = clearTargetTab else { return }
        clearTargetTab = nil
        switch target {
        case .domains:
            _ = viewModel.clearDomains()
        case .geo:
            _ = viewModel.clearGeoRules()
        case .processes:
            _ = viewModel.clearProcesses()
        }
    }
}

// MARK: - AppKit Multiline Paste TextField

internal struct PasteInterceptingTextField: NSViewRepresentable {
    let placeholder: String
    @Binding var text: String
    @Binding var isFocused: Bool
    var focusRequestID: Int = 0
    let onSubmit: () -> Void
    let onMultilinePaste: (String) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(parent: self)
    }

    func makeNSView(context: Context) -> PasteInterceptingNSTextField {
        let field = PasteInterceptingNSTextField()
        installCallbacks(on: field, coordinator: context.coordinator)
        configureAppearance(field)
        field.stringValue = text
        return field
    }

    func updateNSView(_ nsView: PasteInterceptingNSTextField, context: Context) {
        context.coordinator.parent = self
        installCallbacks(on: nsView, coordinator: context.coordinator)

        if nsView.stringValue != text {
            nsView.stringValue = text
            if let editor = nsView.currentEditor() {
                editor.string = text
            }
        }

        if context.coordinator.lastHandledFocusRequestID != focusRequestID {
            context.coordinator.lastHandledFocusRequestID = focusRequestID
            DispatchQueue.main.async { [weak nsView] in
                guard let nsView, let window = nsView.window, window.firstResponder !== nsView.currentEditor() else {
                    return
                }
                window.makeFirstResponder(nsView)
            }
        }
    }

    static func dismantleNSView(_ nsView: PasteInterceptingNSTextField, coordinator: Coordinator) {
        coordinator.isDismantled = true
        nsView.delegate = nil
        nsView.onMultilinePaste = nil
        nsView.onFocusChange = nil
        nsView.clearFieldEditorCallbacks()

        if coordinator.lastReportedFocus {
            coordinator.lastReportedFocus = false
            let isFocusedBinding = coordinator.parent.$isFocused
            DispatchQueue.main.async {
                if isFocusedBinding.wrappedValue {
                    isFocusedBinding.wrappedValue = false
                }
            }
        }
    }

    func installCallbacks(on field: PasteInterceptingNSTextField, coordinator: Coordinator) {
        coordinator.isDismantled = false
        field.delegate = coordinator
        field.onMultilinePaste = { [weak coordinator] pasted in
            guard let coordinator, !coordinator.isDismantled else { return }
            coordinator.parent.onMultilinePaste(pasted)
        }
        field.onFocusChange = { [weak coordinator] focused in
            coordinator?.handleFocusChange(focused)
        }
    }

    private func configureAppearance(_ field: PasteInterceptingNSTextField) {
        let monoFont = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
        field.isEditable = true
        field.isSelectable = true
        field.isEnabled = true
        field.isBordered = false
        field.isBezeled = false
        field.drawsBackground = false
        field.focusRingType = .none
        field.font = monoFont
        field.textColor = MavlessokTheme.Tokens.text.nsColor
        field.lineBreakMode = .byClipping
        field.usesSingleLineMode = true
        field.maximumNumberOfLines = 1
        field.cell?.isScrollable = true
        field.setContentHuggingPriority(.defaultLow, for: .horizontal)
        field.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        field.placeholderAttributedString = NSAttributedString(
            string: placeholder,
            attributes: [
                .foregroundColor: MavlessokTheme.Tokens.textMuted.nsColor,
                .font: monoFont
            ]
        )
    }

    @MainActor
    final class Coordinator: NSObject, NSTextFieldDelegate {
        var parent: PasteInterceptingTextField
        var isDismantled = false
        var lastReportedFocus = false
        var lastHandledFocusRequestID = 0

        init(parent: PasteInterceptingTextField) {
            self.parent = parent
        }

        func handleFocusChange(_ focused: Bool) {
            scheduleFocusUpdate(focused)
        }

        func controlTextDidBeginEditing(_ obj: Notification) {
            scheduleFocusUpdate(true)
        }

        func controlTextDidEndEditing(_ obj: Notification) {
            scheduleFocusUpdate(false)
        }

        func controlTextDidChange(_ obj: Notification) {
            guard !isDismantled, let field = obj.object as? NSTextField else { return }
            let updated = field.stringValue
            if RoutingSectionView.shouldAutoSubmitMultilinePaste(updated) {
                field.stringValue = ""
                field.currentEditor()?.string = ""
                parent.text = ""
                parent.onMultilinePaste(updated)
            } else {
                parent.text = updated
            }
        }

        func control(
            _ control: NSControl,
            textView: NSTextView,
            doCommandBy commandSelector: Selector
        ) -> Bool {
            guard !isDismantled else { return false }
            if commandSelector == #selector(NSResponder.insertNewline(_:)) {
                parent.onSubmit()
                return true
            }
            return false
        }

        private func scheduleFocusUpdate(_ focused: Bool) {
            guard !isDismantled, lastReportedFocus != focused else { return }
            lastReportedFocus = focused
            let isFocusedBinding = parent.$isFocused
            DispatchQueue.main.async { [weak self] in
                guard let self, !self.isDismantled else { return }
                if isFocusedBinding.wrappedValue != focused {
                    isFocusedBinding.wrappedValue = focused
                }
            }
        }
    }
}

internal final class PasteInterceptingNSTextField: NSTextField {
    var onMultilinePaste: ((String) -> Void)?
    var onFocusChange: ((Bool) -> Void)?

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        self.cell = PasteInterceptingTextFieldCell(textCell: "")
        // Custom NSTextFieldCell(textCell:) defaults to static label flags; re-enable editing and selection immediately.
        self.isEditable = true
        self.isSelectable = true
        self.isEnabled = true
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func becomeFirstResponder() -> Bool {
        let accepted = super.becomeFirstResponder()
        if accepted {
            onFocusChange?(true)
        }
        return accepted
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        if window == nil {
            onFocusChange?(false)
        }
    }

    func clearFieldEditorCallbacks() {
        (cell as? PasteInterceptingTextFieldCell)?.clearCallbacks()
    }
}

private final class PasteInterceptingTextFieldCell: NSTextFieldCell {
    private var customFieldEditor: PasteInterceptingFieldEditor?

    override func fieldEditor(for controlView: NSView) -> NSTextView? {
        let editor = customFieldEditor ?? makeFieldEditor()
        customFieldEditor = editor
        if let field = controlView as? PasteInterceptingNSTextField {
            editor.onMultilinePaste = field.onMultilinePaste
        } else {
            editor.onMultilinePaste = nil
        }
        editor.insertionPointColor = MavlessokTheme.Tokens.text.nsColor
        return editor
    }

    func clearCallbacks() {
        customFieldEditor?.onMultilinePaste = nil
    }

    private func makeFieldEditor() -> PasteInterceptingFieldEditor {
        let editor = PasteInterceptingFieldEditor(frame: .zero)
        editor.isFieldEditor = true
        editor.isRichText = false
        editor.importsGraphics = false
        editor.allowsUndo = true
        editor.isAutomaticQuoteSubstitutionEnabled = false
        editor.isAutomaticDashSubstitutionEnabled = false
        editor.isAutomaticSpellingCorrectionEnabled = false
        editor.isContinuousSpellCheckingEnabled = false
        editor.isAutomaticTextReplacementEnabled = false
        return editor
    }
}

private final class PasteInterceptingFieldEditor: NSTextView {
    var onMultilinePaste: ((String) -> Void)?

    override func paste(_ sender: Any?) {
        if let pasted = NSPasteboard.general.string(forType: .string),
           RoutingSectionView.shouldAutoSubmitMultilinePaste(pasted)
        {
            onMultilinePaste?(pasted)
            return
        }
        super.paste(sender)
    }
}

// MARK: - AppKit Undo/Redo Monitor (Only Active When No Text Input Is Focused)

internal struct RoutingUndoRedoMonitor: NSViewRepresentable {
    let isEnabled: Bool
    let onUndo: () -> Bool
    let onRedo: () -> Bool

    /// Returns `false` for Undo, `true` for Redo, or `nil` when the key event is unrelated.
    static func undoRedoDirection(for event: NSEvent) -> Bool? {
        let flags = event.modifierFlags.intersection([.command, .shift, .option, .control])
        let chars = event.charactersIgnoringModifiers?.lowercased()
        let isZKey = (chars == "z") || (event.keyCode == 6 && chars == "я")
        guard isZKey, flags == .command || flags == [.command, .shift] else {
            return nil
        }
        return flags == [.command, .shift]
    }

    func makeCoordinator() -> Coordinator {
        Coordinator(parent: self)
    }

    func makeNSView(context: Context) -> MonitorHostView {
        let view = MonitorHostView(frame: .zero)
        view.coordinator = context.coordinator
        context.coordinator.hostView = view
        context.coordinator.installMonitorIfNeeded()
        return view
    }

    func updateNSView(_ nsView: MonitorHostView, context: Context) {
        context.coordinator.parent = self
        context.coordinator.hostView = nsView
        context.coordinator.installMonitorIfNeeded()
    }

    static func dismantleNSView(_ nsView: MonitorHostView, coordinator: Coordinator) {
        coordinator.removeMonitor()
    }

    @MainActor
    final class Coordinator {
        var parent: RoutingUndoRedoMonitor
        weak var hostView: MonitorHostView?
        private var monitorToken: Any?

        init(parent: RoutingUndoRedoMonitor) {
            self.parent = parent
        }

        func installMonitorIfNeeded() {
            guard monitorToken == nil else { return }
            monitorToken = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
                guard let isRedo = RoutingUndoRedoMonitor.undoRedoDirection(for: event) else {
                    return event
                }
                let eventWindowNumber = event.windowNumber
                let consumed = MainActor.assumeIsolated {
                    guard let self else { return false }
                    return self.handleUndoRedoKey(windowNumber: eventWindowNumber, isRedo: isRedo)
                }
                return consumed ? nil : event
            }
        }

        func removeMonitor() {
            if let monitorToken {
                NSEvent.removeMonitor(monitorToken)
                self.monitorToken = nil
            }
        }

        private func handleUndoRedoKey(windowNumber: Int, isRedo: Bool) -> Bool {
            guard parent.isEnabled,
                  let window = hostView?.window,
                  window.windowNumber == windowNumber,
                  window.isKeyWindow,
                  window.attachedSheet == nil,
                  !(window.firstResponder is NSText)
            else {
                return false
            }

            return isRedo ? parent.onRedo() : parent.onUndo()
        }
    }

    final class MonitorHostView: NSView {
        weak var coordinator: Coordinator?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if window == nil {
                coordinator?.removeMonitor()
            } else {
                coordinator?.installMonitorIfNeeded()
            }
        }
    }
}
