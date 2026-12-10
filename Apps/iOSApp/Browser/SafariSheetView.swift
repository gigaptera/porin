import SafariServices
import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// Clean modal `SFSafariViewController` wrapper with zero overlaid custom views or windows.
struct SafariSheetView: UIViewControllerRepresentable {
    let url: URL
    let copyCode: String?
    let onFinish: @MainActor () -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(copyCode: copyCode, onFinish: onFinish)
    }

    func makeUIViewController(context: Context) -> SFSafariViewController {
        let controller = SFSafariViewController(url: url)
        controller.dismissButtonStyle = .done
        controller.delegate = context.coordinator
        return controller
    }

    func updateUIViewController(_ uiViewController: SFSafariViewController, context: Context) {}

    @MainActor
    final class Coordinator: NSObject, SFSafariViewControllerDelegate {
        nonisolated let copyCode: String?
        let onFinish: @MainActor () -> Void

        init(copyCode: String?, onFinish: @escaping @MainActor () -> Void) {
            self.copyCode = copyCode
            self.onFinish = onFinish
        }

        nonisolated func safariViewControllerDidFinish(_ controller: SFSafariViewController) {
            MainActor.assumeIsolated {
                self.onFinish()
            }
        }

        nonisolated func safariViewController(
            _ controller: SFSafariViewController,
            excludedActivityTypesFor URL: URL,
            title: String?
        ) -> [UIActivity.ActivityType] {
            []
        }

        nonisolated func safariViewController(
            _ controller: SFSafariViewController,
            activityItemsFor URL: URL,
            title: String?
        ) -> [UIActivity] {
            guard let copyCode, !copyCode.isEmpty else { return [] }
            return [CopyCodeActivity(code: copyCode)]
        }
    }
}

private final class CopyCodeActivity: UIActivity {
    private let code: String

    init(code: String) {
        self.code = code
        super.init()
    }

    override var activityTitle: String? { "Copy Code Again" }
    override var activityImage: UIImage? { UIImage(systemName: "doc.on.doc") }
    override var activityType: UIActivity.ActivityType? { UIActivity.ActivityType("com.gigaptera.porin.copyCode") }

    override func canPerform(withActivityItems activityItems: [Any]) -> Bool { true }

    override func perform() {
        UIPasteboard.general.setItems(
            [[UTType.plainText.identifier: code]],
            options: [
                .localOnly: true,
                .expirationDate: Date().addingTimeInterval(300),
            ]
        )
        activityDidFinish(true)
    }
}
