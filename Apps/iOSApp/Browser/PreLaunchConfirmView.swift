import SharedKit
import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct PreLaunchConfirmView: View {
    let request: OpenUrlPayload
    let peerName: String
    let onConfirm: () -> Void
    let onCancel: () -> Void

    @State private var copiedCode = false
    @State private var resetCopiedTask: Task<Void, Never>?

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
                    Section("Verification Code (Copies on Open · 5 min)") {
                        Button {
                            copyCodeNow(code)
                        } label: {
                            HStack {
                                Text(code)
                                    .font(.system(.title3, design: .monospaced))
                                    .fontWeight(.bold)
                                    .foregroundStyle(.primary)
                                Spacer()
                                if copiedCode {
                                    Label("Copied", systemImage: "checkmark.circle.fill")
                                        .font(.caption)
                                        .fontWeight(.medium)
                                        .foregroundStyle(.green)
                                } else {
                                    Label("Tap to Copy", systemImage: "doc.on.doc")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            .navigationTitle("Confirm")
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
            .onDisappear {
                resetCopiedTask?.cancel()
                resetCopiedTask = nil
            }
        }
        .presentationDetents([.medium])
    }

    private func copyCodeNow(_ code: String) {
        UIPasteboard.general.setItems(
            [[UTType.plainText.identifier: code]],
            options: [
                .localOnly: true,
                .expirationDate: Date().addingTimeInterval(300),
            ]
        )
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
        copiedCode = true
        resetCopiedTask?.cancel()
        resetCopiedTask = Task {
            try? await Task.sleep(nanoseconds: 2_000_000_000)
            guard !Task.isCancelled else { return }
            copiedCode = false
        }
    }
}
