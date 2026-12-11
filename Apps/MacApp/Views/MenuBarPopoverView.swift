import SharedKit
import SwiftUI

struct MenuBarPopoverView: View {
    @Bindable var state: MacAppState
    @Environment(\.openSettings) private var openSettings
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            // Header
            HStack(alignment: .center, spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("porin")
                        .font(.headline)
                        .fontWeight(.semibold)

                    if let peer = state.pairedPeers.first {
                        Text("\(peer.name) · Relay (\(tunnelShortLabel))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        Text("No paired device · Settings → Devices")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                Spacer(minLength: 8)

                StatusBadge(state: state.tunnelState)
            }

            Divider()

            // Routing Section
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .firstTextBaseline) {
                    Text("Routing")
                        .font(.caption)
                        .fontWeight(.medium)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text(compactStatusText)
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                }

                RoutingSegmentedControl(selection: $state.routingMode)
            }

            Divider()

            // Active Localhost Ports
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("Active Localhost (\(state.scannedPorts.ports.count))")
                        .font(.caption)
                        .fontWeight(.medium)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button {
                        state.refreshPortsAndPresence()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .help("Refresh Active Ports")
                }

                if state.scannedPorts.ports.isEmpty {
                    Text("No active localhost servers detected")
                        .font(.caption)
                        .foregroundStyle(.tertiary)
                } else {
                    VStack(spacing: 4) {
                        ForEach(state.scannedPorts.ports.prefix(6), id: \.port) { item in
                            HStack(spacing: 8) {
                                Text(":\(String(item.port))")
                                    .font(.system(.caption, design: .monospaced))
                                    .fontWeight(.semibold)
                                Text(item.processName)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                Spacer()
                                PortSendButton {
                                    state.sendLocalPortToPhone(item)
                                }
                            }
                            .padding(.vertical, 1)
                        }
                    }
                }
            }

            Button {
                state.sendClipboardURLToPhone()
            } label: {
                Label("Send Clipboard URL to iPhone", systemImage: "iphone.and.arrow.forward")
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 2)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.regular)

            if let banner = state.lastBannerMessage {
                Text(banner)
                    .font(.caption2)
                    .foregroundStyle(.orange)
                    .lineLimit(2)
            }

            Divider()

            // Balanced 3-column Footer
            HStack(spacing: 6) {
                FooterActionButton(title: "Diagnostics", systemImage: "waveform.path.ecg") {
                    openWindow(id: "diagnostics")
                    NSApp.activate(ignoringOtherApps: true)
                }

                FooterActionButton(title: "Settings", systemImage: "gearshape") {
                    openSettings()
                    NSApp.activate(ignoringOtherApps: true)
                }

                FooterActionButton(title: "Quit", systemImage: "power", isDestructive: true) {
                    NSApp.terminate(nil)
                }
            }
        }
        .padding(14)
        .frame(width: 320)
    }

    private var tunnelShortLabel: String {
        switch state.tunnelState {
        case .ready: return "Ready"
        case .reconnecting: return "Reconnecting"
        case .connecting, .handshaking: return "Connecting"
        default: return "Standby"
        }
    }

    private var compactStatusText: String {
        if state.liveSnapshot.onlineAwakeDisplayCount == 0 {
            return "Headless · Force Phone"
        }
        if state.liveSnapshot.isScreenLocked {
            return "Screen Locked · Phone"
        }
        let idle = Int(state.liveSnapshot.hidIdleSeconds)
        return "\(state.presenceDecision == .remotePhone ? "Away" : "Active") · \(idle)s idle"
    }
}

private struct RoutingSegmentedControl: View {
    @Binding var selection: RoutingMode
    @State private var hoveredMode: RoutingMode?

    private let options: [(mode: RoutingMode, title: String, systemImage: String)] = [
        (.auto, "Auto", "sparkles"),
        (.phone, "Phone", "iphone"),
        (.mac, "Mac", "laptopcomputer"),
    ]

    var body: some View {
        HStack(spacing: 4) {
            ForEach(options, id: \.mode) { option in
                let isSelected = selection == option.mode
                let isHovered = hoveredMode == option.mode
                Button {
                    withAnimation(.snappy(duration: 0.18)) {
                        selection = option.mode
                    }
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: option.systemImage)
                            .font(.system(size: 11, weight: isSelected ? .semibold : .medium))
                        Text(option.title)
                            .font(.caption)
                            .fontWeight(isSelected ? .semibold : .medium)
                    }
                    .foregroundStyle(isSelected ? .primary : .secondary)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 6)
                    .background {
                        RoundedRectangle(cornerRadius: 6.5, style: .continuous)
                            .fill(
                                isSelected
                                    ? Color.primary.opacity(0.16)
                                    : (isHovered ? Color.primary.opacity(0.06) : Color.clear)
                            )
                            .overlay {
                                if isSelected {
                                    RoundedRectangle(cornerRadius: 6.5, style: .continuous)
                                        .stroke(Color.primary.opacity(0.20), lineWidth: 0.5)
                                }
                            }
                    }
                    .contentShape(RoundedRectangle(cornerRadius: 6.5, style: .continuous))
                }
                .buttonStyle(.plain)
                .onHover { hovering in
                    hoveredMode = hovering ? option.mode : (hoveredMode == option.mode ? nil : hoveredMode)
                }
            }
        }
        .padding(3)
        .background {
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .fill(Color.primary.opacity(0.06))
                .overlay {
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .stroke(Color.primary.opacity(0.10), lineWidth: 0.5)
                }
        }
    }
}

private struct PortSendButton: View {
    let action: () -> Void
    @State private var isHovered = false

    var body: some View {
        Button(action: action) {
            HStack(spacing: 3) {
                Image(systemName: "arrow.up.right")
                    .font(.system(size: 9.5, weight: .semibold))
                Text("Send")
                    .font(.caption2)
                    .fontWeight(.medium)
            }
            .foregroundStyle(isHovered ? .primary : .secondary)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background {
                Capsule(style: .continuous)
                    .fill(Color.primary.opacity(isHovered ? 0.14 : 0.08))
                    .overlay {
                        Capsule(style: .continuous)
                            .stroke(Color.primary.opacity(isHovered ? 0.22 : 0.12), lineWidth: 0.5)
                    }
            }
            .contentShape(Capsule(style: .continuous))
        }
        .buttonStyle(.plain)
        .onHover { isHovered = $0 }
    }
}

private struct FooterActionButton: View {
    let title: String
    let systemImage: String
    var isDestructive = false
    let action: () -> Void
    @State private var isHovered = false

    var body: some View {
        Button(action: action) {
            HStack(spacing: 4) {
                Image(systemName: systemImage)
                    .font(.system(size: 11, weight: .medium))
                Text(title)
                    .font(.caption)
                    .fontWeight(.medium)
                    .lineLimit(1)
            }
            .foregroundStyle(isHovered ? (isDestructive ? Color.red : Color.primary) : Color.secondary)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 5)
            .background {
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .fill(
                        isHovered
                            ? (isDestructive ? Color.red.opacity(0.12) : Color.primary.opacity(0.08))
                            : Color.clear
                    )
            }
            .contentShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
        }
        .buttonStyle(.plain)
        .onHover { isHovered = $0 }
    }
}

private struct StatusBadge: View {
    let state: TunnelConnectionState

    var body: some View {
        HStack(spacing: 4) {
            Circle()
                .fill(color)
                .frame(width: 7, height: 7)
            Text(label)
                .font(.caption2)
                .fontWeight(.medium)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(.ultraThinMaterial, in: Capsule())
    }

    private var color: Color {
        switch state {
        case .ready: return .green
        case .connecting, .handshaking, .reconnecting: return .orange
        default: return .secondary
        }
    }

    private var label: String {
        switch state {
        case .ready: return "Connected"
        case .connecting, .handshaking: return "Connecting"
        case .reconnecting: return "Reconnecting"
        default: return "Standby"
        }
    }
}
