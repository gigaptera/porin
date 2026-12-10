import SharedKit
import SwiftUI

struct HomeView: View {
    @Bindable var state: PorinIOSAppState
    @AppStorage(AppearanceMode.storageKey) private var appearanceRaw: String = AppearanceMode.system.rawValue

    private var appearance: AppearanceMode {
        AppearanceMode(rawValue: appearanceRaw) ?? .system
    }

    var body: some View {
        let capturedPreLaunch = state.preLaunchConfirmation
        let capturedSafari = state.activeSafariPresentation
        let capturedPostDismiss = state.postDismissRequest

        NavigationStack {
            List {
                // Status Pill & Mode Segmented Control
                Section {
                    HStack(spacing: 10) {
                        Circle()
                            .fill(statusColor)
                            .frame(width: 9, height: 9)
                        Text(statusHeaderText)
                            .font(.subheadline)
                            .fontWeight(.medium)
                        Spacer()
                    }

                    Picker("Routing Mode", selection: Binding(
                        get: { state.routingMode },
                        set: { state.syncRoutingMode($0) }
                    )) {
                        Text("Auto").tag(RoutingMode.auto)
                        Text("Phone").tag(RoutingMode.phone)
                        Text("Mac").tag(RoutingMode.mac)
                    }
                    .pickerStyle(.segmented)
                    .sensoryFeedback(.selection, trigger: state.routingMode)
                }

                // Pending & Recent Handoffs
                Section("Pending & Recent") {
                    if state.recentRequests.isEmpty {
                        Text("No handoffs yet")
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(state.recentRequests) { item in
                            Button {
                                state.beginFlow(for: item, requirePreLaunchConfirm: true)
                            } label: {
                                HStack {
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text(item.payload.title ?? item.payload.url.verifiedHost)
                                            .font(.body)
                                            .fontWeight(.medium)
                                            .foregroundStyle(.primary)
                                        Text(item.payload.url.verifiedHost)
                                            .font(.system(.caption, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    if let port = item.payload.bindPlan.allowedPorts.first {
                                        Text(":\(String(port.rawValue))")
                                            .font(.system(.caption, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                        }
                    }
                }

                // Active Localhost Display List
                Section {
                    if state.activePorts.isEmpty {
                        Text("No active localhost servers")
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(state.activePorts, id: \.port) { item in
                            Button {
                                state.openLocalhostPort(item)
                            } label: {
                                HStack {
                                    Image(systemName: symbolName(for: item.kind))
                                        .foregroundStyle(.tint)
                                        .frame(width: 24)
                                    Text(":\(String(item.port))")
                                        .font(.system(.body, design: .monospaced))
                                        .fontWeight(.semibold)
                                    Text(item.processName)
                                        .foregroundStyle(.primary)
                                    Spacer()
                                    Image(systemName: "chevron.right")
                                        .font(.caption)
                                        .foregroundStyle(.tertiary)
                                }
                            }
                        }
                    }
                } header: {
                    Text("Active Localhost")
                }

                Section("Appearance") {
                    Picker("Appearance", selection: $appearanceRaw) {
                        ForEach(AppearanceMode.allCases) { mode in
                            Text(mode.label).tag(mode.rawValue)
                        }
                    }
                    .pickerStyle(.segmented)
                    .sensoryFeedback(.selection, trigger: appearanceRaw)
                }

                Section {
                    NavigationLink {
                        DiagnosticsView(state: state)
                    } label: {
                        Label("Diagnostics & Tunnel Metrics", systemImage: "waveform.path.ecg")
                    }
                }
            }
            .listStyle(.insetGrouped)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        state.isShowingPairingSheet = true
                    } label: {
                        Image(systemName: "plus")
                    }
                }
            }
            .overlay(alignment: .top) {
                if let toast = state.toastMessage {
                    ToastBanner(toast: toast) {
                        state.toastMessage = nil
                    }
                    .padding(.top, 8)
                    .transition(.move(edge: .top).combined(with: .opacity))
                }
            }
            .sensoryFeedback(.success, trigger: state.toastMessage?.id)
            .sheet(isPresented: $state.isShowingPairingSheet) {
                QRScannerView(state: state)
                    .preferredColorScheme(appearance.colorScheme)
            }
            .sheet(item: Binding(
                get: { state.preLaunchConfirmation },
                set: { if $0 == nil, let current = capturedPreLaunch { state.cancelPreLaunch(current) } }
            )) { confirmation in
                PreLaunchConfirmView(
                    request: confirmation.payload,
                    peerName: confirmation.peerName,
                    onConfirm: { state.confirmAndLaunchSafari(for: confirmation) },
                    onCancel: { state.cancelPreLaunch(confirmation) }
                )
                .preferredColorScheme(appearance.colorScheme)
            }
            .fullScreenCover(item: Binding(
                get: { state.activeSafariPresentation },
                set: { newValue in
                    if newValue == nil, let dismissed = capturedSafari {
                        state.safariDidDismiss(for: dismissed.launchToken)
                    }
                }
            )) { presented in
                SafariSheetView(
                    url: presented.validatedDestination.destinationURL.url,
                    copyCode: presented.payload.copyCode,
                    onFinish: { state.safariDidDismiss(for: presented.launchToken) }
                )
                .ignoresSafeArea()
            }
            .sheet(item: Binding(
                get: { state.postDismissRequest },
                set: { if $0 == nil, let current = capturedPostDismiss { state.dismissPostDismissAsCancelled(current) } }
            )) { wrapped in
                PostDismissView(
                    request: wrapped.payload,
                    isSubmitting: state.isSubmittingPostDismiss
                ) { status in
                    state.submitPostDismiss(status: status)
                }
                .preferredColorScheme(appearance.colorScheme)
                .interactiveDismissDisabled(state.isSubmittingPostDismiss)
            }
            .alert(
                "Pair with Mac?",
                isPresented: Binding(
                    get: { state.pendingPairingTicket != nil },
                    set: { if !$0, let current = state.pendingPairingTicket { state.cancelPendingPairing(current) } }
                ),
                presenting: state.pendingPairingTicket
            ) { ticket in
                Button("Pair") {
                    state.confirmPendingPairing(ticket)
                }
                Button("Cancel", role: .cancel) {
                    state.cancelPendingPairing(ticket)
                }
            } message: { ticket in
                let name = ticket.macName ?? "Mac (\(ticket.macPublicKey.shortID))"
                let replacing = state.pairedPeers.isEmpty
                    ? ""
                    : "\nThis will make \(name) your active primary Mac."
                Text("Mac: \(name)\nKey ID: \(ticket.macPublicKey.shortID)\nRelay: \(ticket.relayHost)\(replacing)")
            }
        }
    }

    private var statusColor: Color {
        switch state.tunnelState {
        case .ready: return .green
        case .connecting, .handshaking, .reconnecting: return .orange
        default: return .secondary
        }
    }

    private var statusHeaderText: String {
        let macName = state.pairedPeers.first?.name ?? "Not Paired"
        switch state.tunnelState {
        case .ready: return "\(macName) · Connected"
        case .reconnecting: return "\(macName) · Reconnecting..."
        case .connecting, .handshaking: return "\(macName) · Connecting..."
        default: return "\(macName) · Standby"
        }
    }

    private func symbolName(for kind: String) -> String {
        switch kind {
        case "node": return "server.rack"
        case "vite": return "bolt.fill"
        case "python": return "chevron.left.forwardslash.chevron.right"
        case "go": return "cube.fill"
        default: return "globe"
        }
    }
}

private struct ToastBanner: View {
    let toast: ToastMessage
    let onDismiss: () -> Void

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: toast.isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                .foregroundStyle(toast.isError ? .orange : .green)
            Text(toast.text)
                .font(.footnote)
                .fontWeight(.medium)
            Button(action: onDismiss) {
                Image(systemName: "xmark")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
        .background(.ultraThinMaterial, in: Capsule())
        .shadow(radius: 6, y: 2)
        .task {
            try? await Task.sleep(nanoseconds: 3_500_000_000)
            onDismiss()
        }
    }
}
