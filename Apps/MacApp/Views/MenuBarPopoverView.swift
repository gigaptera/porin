import SharedKit
import SwiftUI

struct MenuBarPopoverView: View {
    @Bindable var state: MacAppState
    @Environment(\.openSettings) private var openSettings
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            // Header
            HStack {
                Text("porin")
                    .font(.headline)
                    .fontWeight(.semibold)
                Spacer()
                StatusBadge(state: state.tunnelState)
            }

            if let peer = state.pairedPeers.first {
                Text("\(peer.name) · Relay (\(tunnelShortLabel))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                Text("No paired device (add in Settings -> Devices)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Divider()

            // Routing Picker
            VStack(alignment: .leading, spacing: 6) {
                Picker("Routing", selection: $state.routingMode) {
                    Text("Auto").tag(RoutingMode.auto)
                    Text("Phone").tag(RoutingMode.phone)
                    Text("Mac").tag(RoutingMode.mac)
                }
                .pickerStyle(.segmented)

                Text(statusSummaryText)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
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
                    }
                    .buttonStyle(.plain)
                }

                if state.scannedPorts.ports.isEmpty {
                    Text("No active localhost servers detected")
                        .font(.caption)
                        .foregroundStyle(.tertiary)
                } else {
                    ForEach(state.scannedPorts.ports.prefix(6), id: \.port) { item in
                        HStack {
                            Text(":\(String(item.port))")
                                .font(.system(.caption, design: .monospaced))
                                .fontWeight(.semibold)
                            Text(item.processName)
                                .font(.caption)
                                .lineLimit(1)
                            Spacer()
                            Button("Send") {
                                state.sendLocalPortToPhone(item)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                        }
                    }
                }
            }

            Button {
                state.sendClipboardURLToPhone()
            } label: {
                Label("Send Clipboard URL to iPhone", systemImage: "iphone.and.arrow.forward")
                    .frame(maxWidth: .infinity)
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

            HStack {
                Button("Diagnostics...") {
                    openWindow(id: "diagnostics")
                    NSApp.activate(ignoringOtherApps: true)
                }
                .buttonStyle(.plain)
                .font(.caption)

                Spacer()

                Button("Settings...") {
                    openSettings()
                    NSApp.activate(ignoringOtherApps: true)
                }
                .buttonStyle(.plain)
                .font(.caption)

                Button("Quit") {
                    NSApp.terminate(nil)
                }
                .buttonStyle(.plain)
                .font(.caption)
                .foregroundStyle(.secondary)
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

    private var statusSummaryText: String {
        if state.liveSnapshot.onlineAwakeDisplayCount == 0 {
            return "Status: Headless (Force Phone)"
        }
        if state.liveSnapshot.isScreenLocked {
            return "Status: Screen Locked (Phone)"
        }
        let idle = Int(state.liveSnapshot.hidIdleSeconds)
        return "Status: \(state.presenceDecision == .remotePhone ? "Away" : "Active") (Idle \(idle)s)"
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
