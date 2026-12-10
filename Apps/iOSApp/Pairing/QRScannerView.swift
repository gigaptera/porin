import AVFoundation
import SwiftUI
import UIKit

struct QRScannerView: View {
    @Bindable var state: PorinIOSAppState
    @Environment(\.dismiss) private var dismiss
    @State private var pasteError: String?

    var body: some View {
        NavigationStack {
            VStack(spacing: 20) {
                QRCameraPreview { scanned in
                    state.pairUsingTicketString(scanned)
                }
                .frame(height: 280)
                .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 20, style: .continuous)
                        .stroke(.secondary.opacity(0.3), lineWidth: 1)
                )
                .padding(.horizontal, 24)

                Text("Scan the QR code from the Mac menu bar or `porin pair`.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 24)

                Button {
                    if let pasted = UIPasteboard.general.string {
                        state.pairUsingTicketString(pasted)
                    } else {
                        pasteError = "No pairing ticket found in the clipboard."
                    }
                } label: {
                    Label("Paste Pairing Ticket", systemImage: "doc.on.clipboard")
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                }
                .buttonStyle(.borderedProminent)
                .padding(.horizontal, 24)

                if let pasteError {
                    Text(pasteError)
                        .font(.caption)
                        .foregroundStyle(.red)
                }

                Spacer()
            }
            .padding(.top, 20)
            .navigationTitle("Pair a Mac")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
    }
}

private struct QRCameraPreview: UIViewRepresentable {
    let onScanned: @MainActor @Sendable (String) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(onScanned: onScanned)
    }

    func makeUIView(context: Context) -> CameraContainerView {
        let view = CameraContainerView()
        context.coordinator.configure(in: view)
        return view
    }

    func updateUIView(_ uiView: CameraContainerView, context: Context) {}

    @MainActor
    final class Coordinator: NSObject, AVCaptureMetadataOutputObjectsDelegate {
        private let onScanned: @MainActor @Sendable (String) -> Void
        private var session: AVCaptureSession?
        private var didEmit = false

        init(onScanned: @escaping @MainActor @Sendable (String) -> Void) {
            self.onScanned = onScanned
        }

        func configure(in container: CameraContainerView) {
            guard let device = AVCaptureDevice.default(for: .video),
                  let input = try? AVCaptureDeviceInput(device: device)
            else {
                container.showUnavailablePlaceholder()
                return
            }

            let session = AVCaptureSession()
            guard session.canAddInput(input) else {
                container.showUnavailablePlaceholder()
                return
            }
            session.addInput(input)

            let output = AVCaptureMetadataOutput()
            guard session.canAddOutput(output) else {
                container.showUnavailablePlaceholder()
                return
            }
            session.addOutput(output)
            output.setMetadataObjectsDelegate(self, queue: .main)
            output.metadataObjectTypes = [.qr]

            let preview = AVCaptureVideoPreviewLayer(session: session)
            preview.videoGravity = .resizeAspectFill
            container.attachPreviewLayer(preview)

            self.session = session
            nonisolated(unsafe) let capturedSession = session
            Task.detached {
                capturedSession.startRunning()
            }
        }

        nonisolated func metadataOutput(
            _ output: AVCaptureMetadataOutput,
            didOutput metadataObjects: [AVMetadataObject],
            from connection: AVCaptureConnection
        ) {
            guard let obj = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
                  obj.type == .qr,
                  let text = obj.stringValue
            else {
                return
            }
            Task { @MainActor in
                guard !self.didEmit else { return }
                self.didEmit = true
                self.onScanned(text)
            }
        }
    }
}

private final class CameraContainerView: UIView {
    private weak var previewLayer: AVCaptureVideoPreviewLayer?

    override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = .secondarySystemBackground
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    func attachPreviewLayer(_ layerToAttach: AVCaptureVideoPreviewLayer) {
        previewLayer?.removeFromSuperlayer()
        layerToAttach.frame = bounds
        layer.addSublayer(layerToAttach)
        previewLayer = layerToAttach
    }

    func showUnavailablePlaceholder() {
        let label = UILabel()
        label.text = "Camera unavailable — use Paste Pairing Ticket below"
        label.textColor = .secondaryLabel
        label.font = .preferredFont(forTextStyle: .footnote)
        label.numberOfLines = 0
        label.textAlignment = .center
        label.translatesAutoresizingMaskIntoConstraints = false
        addSubview(label)
        NSLayoutConstraint.activate([
            label.centerXAnchor.constraint(equalTo: centerXAnchor),
            label.centerYAnchor.constraint(equalTo: centerYAnchor),
            label.leadingAnchor.constraint(greaterThanOrEqualTo: leadingAnchor, constant: 16),
            label.trailingAnchor.constraint(lessThanOrEqualTo: trailingAnchor, constant: -16),
        ])
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        previewLayer?.frame = bounds
    }
}
