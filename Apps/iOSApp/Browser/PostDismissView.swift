import SharedKit
import SwiftUI

struct PostDismissView: View {
    let request: OpenUrlPayload
    var isSubmitting: Bool = false
    let onSubmit: (CompletionStatus) -> Void

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack {
                        Text("Host")
                            .foregroundStyle(.secondary)
                        Spacer()
                        Text(request.url.verifiedHost)
                            .font(.system(.body, design: .monospaced))
                            .fontWeight(.semibold)
                    }
                    if let title = request.title {
                        HStack {
                            Text("Request")
                                .foregroundStyle(.secondary)
                            Spacer()
                            Text(title)
                        }
                    }
                } header: {
                    Text("Confirm Completion")
                } footer: {
                    Text("Tapping \"Complete & Continue\" notifies the waiting command on your Mac.")
                }

                Section {
                    Button {
                        onSubmit(.completed)
                    } label: {
                        HStack {
                            if isSubmitting {
                                ProgressView()
                                    .controlSize(.small)
                            }
                            Label(
                                isSubmitting ? "Confirming with Mac..." : "Complete & Continue",
                                systemImage: "checkmark.circle.fill"
                            )
                        }
                        .frame(maxWidth: .infinity)
                        .fontWeight(.semibold)
                    }
                    .disabled(isSubmitting)
                    .tint(.accentColor)

                    Button(role: .destructive) {
                        onSubmit(.cancelled)
                    } label: {
                        Text("Cancel")
                            .frame(maxWidth: .infinity)
                    }
                    .disabled(isSubmitting)
                }
            }
            .navigationTitle("Confirm")
            .navigationBarTitleDisplayMode(.inline)
        }
        .presentationDetents([.medium])
    }
}
