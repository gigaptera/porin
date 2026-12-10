import SwiftUI

struct DiagnosticsView: View {
    let state: MacAppState

    var body: some View {
        Form {
            Section("Identity & Relay") {
                LabeledContent("Mac Short ID") {
                    Text(state.identity.publicKey.shortID)
                        .font(.system(.body, design: .monospaced))
                }
                LabeledContent("Relay Host") {
                    Text(state.relayHost)
                        .font(.system(.body, design: .monospaced))
                }
                LabeledContent("Tunnel State") {
                    Text(String(describing: state.tunnelState))
                        .font(.system(.body, design: .monospaced))
                }
            }

            Section("Presence Snapshot") {
                LabeledContent("Online Awake Displays") {
                    Text("\(state.liveSnapshot.onlineAwakeDisplayCount)")
                }
                LabeledContent("Screen Locked") {
                    Text(state.liveSnapshot.isScreenLocked ? "Yes" : "No")
                }
                LabeledContent("HID Idle") {
                    Text("\(Int(state.liveSnapshot.hidIdleSeconds))s")
                }
                LabeledContent("Port Scan Scope") {
                    Text("\(state.scannedPorts.observationScope.rawValue) (skipped \(state.scannedPorts.skippedCount))")
                }
            }
        }
        .formStyle(.grouped)
        .padding(16)
        .frame(width: 420, height: 320)
    }
}
