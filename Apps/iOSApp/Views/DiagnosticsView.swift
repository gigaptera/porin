import SwiftUI

struct DiagnosticsView: View {
    let state: PorinIOSAppState

    var body: some View {
        List {
            Section("Local Identity") {
                LabeledContent("iOS Short ID") {
                    Text(state.identity.publicKey.shortID)
                        .font(.system(.body, design: .monospaced))
                }
                LabeledContent("Tunnel State") {
                    Text(String(describing: state.tunnelState))
                        .font(.system(.body, design: .monospaced))
                }
            }

            Section("Paired Macs") {
                if state.pairedPeers.isEmpty {
                    Text("Not Paired")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(state.pairedPeers, id: \.id) { peer in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(peer.name)
                                .fontWeight(.medium)
                            Text("\(peer.ed25519PublicKey.shortID) · \(peer.relayHost)")
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }

            Section("Port Observation") {
                LabeledContent("Scope") {
                    Text(state.portObservationScope.rawValue)
                        .font(.system(.caption, design: .monospaced))
                }
                LabeledContent("Skipped Protected PIDs") {
                    Text("\(state.portSkippedCount)")
                }
            }
        }
        .navigationTitle("Diagnostics")
        .navigationBarTitleDisplayMode(.inline)
    }
}
