import AppKit
import MavlessokCore
import SwiftUI

/// Immutable sRGB color token preserving exact hex metadata for deterministic testing.
public struct MavlessokColorToken: Equatable, Hashable, Sendable {
    public let hex: String
    public let red: Double
    public let green: Double
    public let blue: Double
    public let alpha: Double

    public init(hex: String, red: UInt8, green: UInt8, blue: UInt8, alpha: Double = 1.0) {
        self.hex = hex
        self.red = Double(red) / 255.0
        self.green = Double(green) / 255.0
        self.blue = Double(blue) / 255.0
        self.alpha = alpha
    }

    public var color: Color {
        Color(.sRGB, red: red, green: green, blue: blue, opacity: alpha)
    }

    public var nsColor: NSColor {
        NSColor(srgbRed: red, green: green, blue: blue, alpha: alpha)
    }
}

/// Visual tone for status pills, badges, and alert banners (`docs/04` §1–2).
public enum MavlessokTone: String, Equatable, Hashable, Sendable {
    case accent
    case warning
    case danger
    case vpn
    case neutral

    public static let direct: MavlessokTone = .accent

    public var color: Color {
        switch self {
        case .accent:
            return MavlessokTheme.Colors.accent
        case .warning:
            return MavlessokTheme.Colors.warning
        case .danger:
            return MavlessokTheme.Colors.danger
        case .vpn:
            return MavlessokTheme.Colors.vpn
        case .neutral:
            return MavlessokTheme.Colors.textSecondary
        }
    }
}

/// Status pill presentation metadata mapped from `SessionPhase` (`docs/04` §2.1).
public struct MavlessokStatusPresentation: Equatable, Hashable, Sendable {
    public let phase: SessionPhase
    public let title: String
    public let tone: MavlessokTone
    public let isPulsing: Bool

    public var color: Color {
        tone.color
    }

    public static func presentation(for phase: SessionPhase) -> MavlessokStatusPresentation {
        switch phase {
        case .disconnected:
            return MavlessokStatusPresentation(
                phase: phase,
                title: "ОТКЛЮЧЕНО",
                tone: .danger,
                isPulsing: false
            )
        case .starting:
            return MavlessokStatusPresentation(
                phase: phase,
                title: "ПОДКЛЮЧЕНИЕ…",
                tone: .warning,
                isPulsing: true
            )
        case .ready:
            return MavlessokStatusPresentation(
                phase: phase,
                title: "ПОДКЛЮЧЕНО",
                tone: .accent,
                isPulsing: true
            )
        case .degraded:
            return MavlessokStatusPresentation(
                phase: phase,
                title: "НЕСТАБИЛЬНО",
                tone: .warning,
                isPulsing: true
            )
        case .stopping:
            return MavlessokStatusPresentation(
                phase: phase,
                title: "ОТКЛЮЧЕНИЕ…",
                tone: .warning,
                isPulsing: true
            )
        case .failed:
            return MavlessokStatusPresentation(
                phase: phase,
                title: "СБОЙ",
                tone: .danger,
                isPulsing: false
            )
        }
    }
}

/// Design system tokens, typography, cards, buttons, and status indicators (`docs/04` §1).
public enum MavlessokTheme {
    /// Exact RGB/RGBA color tokens matching `docs/04` §1 (`styles.css` / `connections.css`).
    public enum Tokens {
        public static let bg = MavlessokColorToken(hex: "#0b0f17", red: 0x0b, green: 0x0f, blue: 0x17)
        public static let bgElevated = MavlessokColorToken(hex: "#111827", red: 0x11, green: 0x18, blue: 0x27)
        public static let bgCard = MavlessokColorToken(hex: "#131b2b", red: 0x13, green: 0x1b, blue: 0x2b)
        public static let bgInput = MavlessokColorToken(hex: "#0c1220", red: 0x0c, green: 0x12, blue: 0x20)
        public static let bgHover = MavlessokColorToken(hex: "#1a2438", red: 0x1a, green: 0x24, blue: 0x38)

        public static let text = MavlessokColorToken(hex: "#e6edf7", red: 0xe6, green: 0xed, blue: 0xf7)
        public static let textSecondary = MavlessokColorToken(hex: "#94a3b8", red: 0x94, green: 0xa3, blue: 0xb8)
        public static let textMuted = MavlessokColorToken(hex: "#64748b", red: 0x64, green: 0x74, blue: 0x8b)

        public static let accent = MavlessokColorToken(hex: "#34d399", red: 0x34, green: 0xd3, blue: 0x99)
        public static let accentStrong = MavlessokColorToken(hex: "#10b981", red: 0x10, green: 0xb9, blue: 0x81)
        public static let direct = accent

        public static let warning = MavlessokColorToken(hex: "#f59e0b", red: 0xf5, green: 0x9e, blue: 0x0b)
        public static let danger = MavlessokColorToken(hex: "#f87171", red: 0xf8, green: 0x71, blue: 0x71)
        public static let dangerStrong = MavlessokColorToken(hex: "#ef4444", red: 0xef, green: 0x44, blue: 0x44)
        public static let vpn = MavlessokColorToken(hex: "#a78bfa", red: 0xa7, green: 0x8b, blue: 0xfa)

        public static let border = MavlessokColorToken(
            hex: "rgba(148, 163, 184, 0.14)",
            red: 148,
            green: 163,
            blue: 184,
            alpha: 0.14
        )
        public static let borderStrong = MavlessokColorToken(
            hex: "rgba(148, 163, 184, 0.28)",
            red: 148,
            green: 163,
            blue: 184,
            alpha: 0.28
        )

        public static let allTokens: [String: MavlessokColorToken] = [
            "bg": bg,
            "bg-elevated": bgElevated,
            "bg-card": bgCard,
            "bg-input": bgInput,
            "bg-hover": bgHover,
            "text": text,
            "text-secondary": textSecondary,
            "text-muted": textMuted,
            "accent": accent,
            "accent-strong": accentStrong,
            "direct": direct,
            "warning": warning,
            "danger": danger,
            "danger-strong": dangerStrong,
            "vpn-color": vpn,
            "border": border,
            "border-strong": borderStrong
        ]
    }

    /// SwiftUI `Color` palette derived from `Tokens`.
    public enum Colors {
        public static let bg = Tokens.bg.color
        public static let bgElevated = Tokens.bgElevated.color
        public static let bgCard = Tokens.bgCard.color
        public static let bgInput = Tokens.bgInput.color
        public static let bgHover = Tokens.bgHover.color

        public static let text = Tokens.text.color
        public static let textSecondary = Tokens.textSecondary.color
        public static let textMuted = Tokens.textMuted.color

        public static let accent = Tokens.accent.color
        public static let accentStrong = Tokens.accentStrong.color
        public static let direct = Tokens.direct.color

        public static let warning = Tokens.warning.color
        public static let danger = Tokens.danger.color
        public static let dangerStrong = Tokens.dangerStrong.color
        public static let vpn = Tokens.vpn.color

        public static let border = Tokens.border.color
        public static let borderStrong = Tokens.borderStrong.color
    }

    /// Layout constants aligned with `docs/04` §2–3.
    public enum Layout {
        public static let mainWindowDefaultSize = CGSize(width: 460, height: 660)
        public static let mainWindowMinSize = CGSize(width: 420, height: 540)
        public static let monitorWindowDefaultSize = CGSize(width: 680, height: 600)
        public static let monitorWindowMinSize = CGSize(width: 400, height: 440)
        public static let tunBadgeHideThreshold: CGFloat = 415

        public static let cardCornerRadius: CGFloat = 12
        public static let inputCornerRadius: CGFloat = 8
        public static let badgeCornerRadius: CGFloat = 6
        public static let cardPadding: CGFloat = 12
        public static let sectionSpacing: CGFloat = 12
    }

    /// Typography presets (`SF Pro` UI + `SF Mono` with `tabular-nums` for technical fields).
    public enum Typography {
        public static let appTitle = Font.system(size: 18, weight: .bold)
        public static let sheetTitle = Font.system(size: 16, weight: .semibold)
        public static let sectionTitle = Font.system(size: 12, weight: .semibold)
        public static let body = Font.system(size: 13, weight: .regular)
        public static let bodyMedium = Font.system(size: 13, weight: .medium)
        public static let caption = Font.system(size: 11, weight: .regular)
        public static let captionMedium = Font.system(size: 11, weight: .medium)
        public static let badge = Font.system(size: 10, weight: .bold)

        public static let monoBody = Font.system(size: 12, weight: .regular, design: .monospaced)
        public static let monoMedium = Font.system(size: 12, weight: .medium, design: .monospaced)
        public static let monoSmall = Font.system(size: 11, weight: .regular, design: .monospaced)
        public static let monoCaption = Font.system(size: 10.5, weight: .medium, design: .monospaced)
        public static let monoMetric = Font.system(size: 13, weight: .semibold, design: .monospaced)
    }

    /// Responsive rule hiding the `TUN` badge below `415 pt` (`docs/04` §2.1).
    public static func shouldShowTUNBadge(forWindowWidth width: CGFloat) -> Bool {
        width >= Layout.tunBadgeHideThreshold
    }
}

// MARK: - View Modifiers

public struct MavlessokCardModifier: ViewModifier {
    private let backgroundColor: Color
    private let borderColor: Color
    private let cornerRadius: CGFloat
    private let padding: CGFloat

    public init(
        backgroundColor: Color = MavlessokTheme.Colors.bgCard,
        borderColor: Color = MavlessokTheme.Colors.border,
        cornerRadius: CGFloat = MavlessokTheme.Layout.cardCornerRadius,
        padding: CGFloat = MavlessokTheme.Layout.cardPadding
    ) {
        self.backgroundColor = backgroundColor
        self.borderColor = borderColor
        self.cornerRadius = cornerRadius
        self.padding = padding
    }

    public func body(content: Content) -> some View {
        content
            .padding(padding)
            .background(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(backgroundColor)
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .stroke(borderColor, lineWidth: 1)
            )
    }
}

public struct MavlessokInputSurfaceModifier: ViewModifier {
    private let isHighlighted: Bool
    private let cornerRadius: CGFloat
    private let horizontalPadding: CGFloat
    private let verticalPadding: CGFloat

    public init(
        isHighlighted: Bool = false,
        cornerRadius: CGFloat = MavlessokTheme.Layout.inputCornerRadius,
        horizontalPadding: CGFloat = 10,
        verticalPadding: CGFloat = 7
    ) {
        self.isHighlighted = isHighlighted
        self.cornerRadius = cornerRadius
        self.horizontalPadding = horizontalPadding
        self.verticalPadding = verticalPadding
    }

    public func body(content: Content) -> some View {
        content
            .padding(.horizontal, horizontalPadding)
            .padding(.vertical, verticalPadding)
            .background(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(MavlessokTheme.Colors.bgInput)
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .stroke(
                        isHighlighted ? MavlessokTheme.Colors.borderStrong : MavlessokTheme.Colors.border,
                        lineWidth: 1
                    )
            )
    }
}

public struct MavlessokTabularMonoModifier: ViewModifier {
    private let font: Font

    public init(font: Font = MavlessokTheme.Typography.monoBody) {
        self.font = font
    }

    public func body(content: Content) -> some View {
        content
            .font(font)
            .monospacedDigit()
    }
}

public extension View {
    func mavlessokCard(
        backgroundColor: Color = MavlessokTheme.Colors.bgCard,
        borderColor: Color = MavlessokTheme.Colors.border,
        cornerRadius: CGFloat = MavlessokTheme.Layout.cardCornerRadius,
        padding: CGFloat = MavlessokTheme.Layout.cardPadding
    ) -> some View {
        modifier(
            MavlessokCardModifier(
                backgroundColor: backgroundColor,
                borderColor: borderColor,
                cornerRadius: cornerRadius,
                padding: padding
            )
        )
    }

    func mavlessokInputSurface(
        isHighlighted: Bool = false,
        cornerRadius: CGFloat = MavlessokTheme.Layout.inputCornerRadius,
        horizontalPadding: CGFloat = 10,
        verticalPadding: CGFloat = 7
    ) -> some View {
        modifier(
            MavlessokInputSurfaceModifier(
                isHighlighted: isHighlighted,
                cornerRadius: cornerRadius,
                horizontalPadding: horizontalPadding,
                verticalPadding: verticalPadding
            )
        )
    }

    func mavlessokTabularMono(_ font: Font = MavlessokTheme.Typography.monoBody) -> some View {
        modifier(MavlessokTabularMonoModifier(font: font))
    }
}

// MARK: - Button Styles

public struct MavlessokActionButtonStyle: ButtonStyle {
    public enum Variant: Sendable {
        case primary
        case danger
        case secondary
        case ghost
    }

    private let variant: Variant
    private let fullWidth: Bool

    public init(variant: Variant = .secondary, fullWidth: Bool = false) {
        self.variant = variant
        self.fullWidth = fullWidth
    }

    public func makeBody(configuration: Configuration) -> some View {
        ButtonContent(
            configuration: configuration,
            variant: variant,
            fullWidth: fullWidth
        )
    }

    private struct ButtonContent: View {
        let configuration: Configuration
        let variant: Variant
        let fullWidth: Bool

        @Environment(\.isEnabled) private var isEnabled
        @State private var isHovered = false

        var body: some View {
            configuration.label
                .font(.system(size: 12.5, weight: .semibold))
                .lineLimit(1)
                .foregroundStyle(foregroundColor)
                .padding(.horizontal, 12)
                .padding(.vertical, 7)
                .frame(maxWidth: fullWidth ? .infinity : nil)
                .background(
                    RoundedRectangle(cornerRadius: MavlessokTheme.Layout.inputCornerRadius, style: .continuous)
                        .fill(backgroundColor)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: MavlessokTheme.Layout.inputCornerRadius, style: .continuous)
                        .stroke(borderColor, lineWidth: 1)
                )
                .opacity(isEnabled ? (configuration.isPressed ? 0.85 : 1.0) : 0.42)
                .contentShape(RoundedRectangle(cornerRadius: MavlessokTheme.Layout.inputCornerRadius, style: .continuous))
                .onHover { hovering in
                    isHovered = hovering
                }
        }

        private var foregroundColor: Color {
            switch variant {
            case .primary:
                return Color(.sRGB, red: 0.03, green: 0.14, blue: 0.10, opacity: 1.0)
            case .danger:
                return Color(.sRGB, red: 0.99, green: 0.95, blue: 0.95, opacity: 1.0)
            case .secondary, .ghost:
                return MavlessokTheme.Colors.text
            }
        }

        private var backgroundColor: Color {
            switch variant {
            case .primary:
                return (isHovered && isEnabled)
                    ? MavlessokTheme.Colors.accent
                    : MavlessokTheme.Colors.accentStrong
            case .danger:
                return (isHovered && isEnabled)
                    ? MavlessokTheme.Colors.danger
                    : MavlessokTheme.Colors.dangerStrong
            case .secondary:
                return (isHovered && isEnabled)
                    ? MavlessokTheme.Colors.bgHover
                    : MavlessokTheme.Colors.bgInput
            case .ghost:
                return (isHovered && isEnabled)
                    ? MavlessokTheme.Colors.bgHover
                    : Color.clear
            }
        }

        private var borderColor: Color {
            switch variant {
            case .primary:
                return MavlessokTheme.Colors.accent.opacity(0.45)
            case .danger:
                return MavlessokTheme.Colors.danger.opacity(0.45)
            case .secondary:
                return (isHovered && isEnabled)
                    ? MavlessokTheme.Colors.borderStrong
                    : MavlessokTheme.Colors.border
            case .ghost:
                return (isHovered && isEnabled)
                    ? MavlessokTheme.Colors.border
                    : Color.clear
            }
        }
    }
}

public struct MavlessokSquareIconButtonStyle: ButtonStyle {
    private let size: CGFloat
    private let tone: MavlessokTone

    public init(size: CGFloat = 28, tone: MavlessokTone = .neutral) {
        self.size = size
        self.tone = tone
    }

    public func makeBody(configuration: Configuration) -> some View {
        SquareContent(configuration: configuration, size: size, tone: tone)
    }

    private struct SquareContent: View {
        let configuration: Configuration
        let size: CGFloat
        let tone: MavlessokTone

        @Environment(\.isEnabled) private var isEnabled
        @State private var isHovered = false

        var body: some View {
            configuration.label
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(foregroundColor)
                .frame(width: size, height: size)
                .background(
                    RoundedRectangle(cornerRadius: MavlessokTheme.Layout.inputCornerRadius, style: .continuous)
                        .fill((isHovered && isEnabled) ? MavlessokTheme.Colors.bgHover : MavlessokTheme.Colors.bgInput)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: MavlessokTheme.Layout.inputCornerRadius, style: .continuous)
                        .stroke((isHovered && isEnabled) ? MavlessokTheme.Colors.borderStrong : MavlessokTheme.Colors.border, lineWidth: 1)
                )
                .opacity(isEnabled ? (configuration.isPressed ? 0.85 : 1.0) : 0.42)
                .contentShape(RoundedRectangle(cornerRadius: MavlessokTheme.Layout.inputCornerRadius, style: .continuous))
                .onHover { hovering in
                    isHovered = hovering
                }
        }

        private var foregroundColor: Color {
            switch tone {
            case .danger:
                return (isHovered && isEnabled) ? MavlessokTheme.Colors.danger : MavlessokTheme.Colors.textSecondary
            case .accent:
                return MavlessokTheme.Colors.accent
            case .warning:
                return MavlessokTheme.Colors.warning
            case .vpn:
                return MavlessokTheme.Colors.vpn
            case .neutral:
                return MavlessokTheme.Colors.text
            }
        }
    }
}

// MARK: - Reusable Status & Banner Components

/// Pulsing status indicator dot used in the header status pill (`docs/04` §2.1).
public struct MavlessokPulsingDot: View {
    private let color: Color
    private let isPulsing: Bool
    private let size: CGFloat

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var pulseActive = false

    public init(color: Color, isPulsing: Bool, size: CGFloat = 8) {
        self.color = color
        self.isPulsing = isPulsing
        self.size = size
    }

    public var body: some View {
        ZStack {
            if isPulsing && !reduceMotion {
                Circle()
                    .fill(color.opacity(pulseActive ? 0.0 : 0.55))
                    .frame(width: size, height: size)
                    .scaleEffect(pulseActive ? 2.1 : 1.0)
                    .animation(
                        .easeOut(duration: 1.4).repeatForever(autoreverses: false),
                        value: pulseActive
                    )
            }

            Circle()
                .fill(color)
                .frame(width: size, height: size)
        }
        .frame(width: size * 2.1, height: size * 2.1)
        .onAppear {
            updatePulseState()
        }
        .onChange(of: isPulsing) { _, _ in
            updatePulseState()
        }
        .onChange(of: reduceMotion) { _, _ in
            updatePulseState()
        }
    }

    private func updatePulseState() {
        if isPulsing && !reduceMotion {
            pulseActive = false
            Task { @MainActor in
                pulseActive = true
            }
        } else {
            pulseActive = false
        }
    }
}

/// Header status pill reflecting `SessionPhase` (`docs/04` §2.1).
public struct MavlessokStatusPill: View {
    private let phase: SessionPhase

    public init(phase: SessionPhase) {
        self.phase = phase
    }

    public var body: some View {
        let presentation = MavlessokStatusPresentation.presentation(for: phase)
        HStack(spacing: 5) {
            MavlessokPulsingDot(color: presentation.color, isPulsing: presentation.isPulsing, size: 7)
            Text(presentation.title)
                .font(MavlessokTheme.Typography.badge)
                .lineLimit(1)
                .tracking(0.4)
                .foregroundStyle(presentation.color)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
        .background(
            Capsule(style: .continuous)
                .fill(presentation.color.opacity(0.12))
        )
        .overlay(
            Capsule(style: .continuous)
                .stroke(presentation.color.opacity(0.32), lineWidth: 1)
        )
    }
}

/// Compact pill badge used for `TUN`, `VPN`, `DIRECT`, and status tags.
public struct MavlessokBadge: View {
    private let title: String
    private let tone: MavlessokTone

    public init(_ title: String, tone: MavlessokTone = .neutral) {
        self.title = title
        self.tone = tone
    }

    public var body: some View {
        Text(title)
            .font(MavlessokTheme.Typography.badge)
            .lineLimit(1)
            .foregroundStyle(tone.color)
            .padding(.horizontal, 7)
            .padding(.vertical, 2.5)
            .background(
                RoundedRectangle(cornerRadius: MavlessokTheme.Layout.badgeCornerRadius, style: .continuous)
                    .fill(tone.color.opacity(0.14))
            )
            .overlay(
                RoundedRectangle(cornerRadius: MavlessokTheme.Layout.badgeCornerRadius, style: .continuous)
                    .stroke(tone.color.opacity(0.32), lineWidth: 1)
            )
    }
}

/// Tinted alert banner used for warnings, errors, and action prompts.
public struct MavlessokBanner: View {
    private let message: String
    private let tone: MavlessokTone
    private let systemImage: String
    private let actionTitle: String?
    private let onAction: (() -> Void)?
    private let onDismiss: (() -> Void)?

    public init(
        message: String,
        tone: MavlessokTone = .warning,
        systemImage: String = "exclamationmark.triangle.fill",
        actionTitle: String? = nil,
        onAction: (() -> Void)? = nil,
        onDismiss: (() -> Void)? = nil
    ) {
        self.message = message
        self.tone = tone
        self.systemImage = systemImage
        self.actionTitle = actionTitle
        self.onAction = onAction
        self.onDismiss = onDismiss
    }

    public var body: some View {
        HStack(alignment: .center, spacing: 8) {
            Image(systemName: systemImage)
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(tone.color)

            Text(message)
                .font(MavlessokTheme.Typography.caption)
                .foregroundStyle(MavlessokTheme.Colors.text)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)

            if let actionTitle, let onAction {
                Button(action: onAction) {
                    Text(actionTitle)
                        .font(MavlessokTheme.Typography.captionMedium)
                        .lineLimit(1)
                        .foregroundStyle(tone.color)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(
                            RoundedRectangle(cornerRadius: 6, style: .continuous)
                                .fill(tone.color.opacity(0.16))
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 6, style: .continuous)
                                .stroke(tone.color.opacity(0.35), lineWidth: 1)
                        )
                        .contentShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                }
                .buttonStyle(.plain)
            }

            if let onDismiss {
                Button(action: onDismiss) {
                    Image(systemName: "xmark")
                        .font(.system(size: 10, weight: .bold))
                        .foregroundStyle(MavlessokTheme.Colors.textSecondary)
                        .padding(4)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Скрыть сообщение")
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(
            RoundedRectangle(cornerRadius: MavlessokTheme.Layout.inputCornerRadius, style: .continuous)
                .fill(tone.color.opacity(0.10))
        )
        .overlay(
            RoundedRectangle(cornerRadius: MavlessokTheme.Layout.inputCornerRadius, style: .continuous)
                .stroke(tone.color.opacity(0.28), lineWidth: 1)
        )
    }
}
