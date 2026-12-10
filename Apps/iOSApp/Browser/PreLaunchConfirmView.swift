import SharedKit
import SwiftUI

struct PreLaunchConfirmView: View {
    let request: OpenUrlPayload
    let peerName: String
    let onConfirm: () -> Void
    let onCancel: () -> Void

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack {
                        Text("Destination")
                            .foregroundStyle(.secondary)
                        Spacer()
                        Label(peerName, systemImage: "checkmark.seal.fill")
                            .foregroundStyle(.green)
                    }
                    HStack {
                        Text("Source")
                            .foregroundStyle(.secondary)
                        Spacer()
                        Text(request.sourceApp ?? "CLI")
                    }
                    HStack {
                        Text("Host")
                            .foregroundStyle(.secondary)
                        Spacer()
                        Text(request.url.verifiedHost)
                            .font(.system(.body, design: .monospaced))
                            .fontWeight(.semibold)
                    }
                } header: {
                    Text(request.title ?? "Confirm Auth Request")
                } footer: {
                    if request.url.isPunycodeIDN {
                        Label(
                            "Internationalized domain (Punycode) detected. Verify the actual hostname before continuing.",
                            systemImage: "exclamationmark.triangle.fill"
                        )
                        .foregroundStyle(.orange)
                    }
                }

                if let note = request.note, !note.isEmpty {
                    Section("Note") {
                        Text(note)
                    }
                }

                if let code = request.copyCode, !code.isEmpty {
                    Section("Verification Code (Auto-Copied · 5 min)") {
                        HStack {
                            Text(code)
                                .font(.system(.title3, design: .monospaced))
                                .fontWeight(.bold)
                            Spacer()
                            Label("Local Only", systemImage: "lock.shield")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .navigationTitle("Confirm Before Opening")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: onCancel)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Open in Browser", action: onConfirm)
                        .fontWeight(.semibold)
                }
            }
        }
        .presentationDetents([.medium])
    }
}
