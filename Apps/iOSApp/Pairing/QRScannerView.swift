import AVFoundation
import SwiftUI
import UIKit

struct QRScannerView: View {
    @Bindable var state: PorinIOSAppState
    @Environment(\.dismiss) private var dismiss
    @State private var pasteError: String?
    @State private var errorHapticTrigger = 0
    @State private var rescanNonce = 0

    private var isPairing: Bool {
        if case .pairing = state.pairingSheetPhase {
            return true
        }
        return false
    }

    private var pairingMacName: String? {
        if case let .pairing(macName) = state.pairingSheetPhase {
            return macName
        }
        return nil
    }

    private var inlineErrorMessage: String? {
        if let pasteError {
            return pasteError
        }
        if case let .failed(message) = state.pairingSheetPhase {
            return message
        }
        return nil
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 18) {
                ZStack {
                    QRCameraPreview(
                        phase: state.pairingSheetPhase,
                        rescanNonce: rescanNonce
                    ) { scanned in
                        pasteError = nil
                        state.pairUsingTicketString(scanned)
                    }

                    ViewfinderReticle()
                        .opacity(isPairing ? 0.35 : 0.95)
                        .allowsHitTesting(false)

                    if isPairing {
                        ZStack {
                            Rectangle()
                                .fill(.ultraThinMaterial)

                            VStack(spacing: 12) {
                                ProgressView()
                                    .controlSize(.large)
                                Text("Pairing with \(pairingMacName ?? "Mac")…")
                                    .font(.headline)
                                Text("Verifying keys over end-to-end encrypted relay")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .multilineTextAlignment(.center)
                            }
                            .padding(.horizontal, 24)
                        }
                        .transition(.opacity)
                    }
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

                if let errorMessage = inlineErrorMessage {
                    HStack(alignment: .center, spacing: 10) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                        Text(errorMessage)
                            .font(.caption)
                            .foregroundStyle(.primary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        Button("Scan Again") {
                            pasteError = nil
                            rescanNonce += 1
                            state.resetPairingSheetState()
                        }
                        .font(.caption)
                        .fontWeight(.semibold)
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    .padding(12)
                    .background(Color.red.opacity(0.12), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .stroke(Color.red.opacity(0.28), lineWidth: 1)
                    )
                    .padding(.horizontal, 24)
                    .transition(.opacity.combined(with: .move(edge: .top)))
                }

                Button {
                    pasteError = nil
                    if let pasted = UIPasteboard.general.string {
                        state.pairUsingTicketString(pasted)
                    } else {
                        pasteError = "No pairing ticket found in the clipboard."
                    }
                } label: {
                    Label(
                        isPairing ? "Pairing…" : "Paste Pairing Ticket",
                        systemImage: "doc.on.clipboard"
                    )
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 10)
                }
                .buttonStyle(.borderedProminent)
                .disabled(isPairing)
                .padding(.horizontal, 24)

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
            .onAppear {
                state.resetPairingSheetState()
            }
            .onDisappear {
                state.cancelActivePairingIfNeeded()
            }
            .onChange(of: state.pairingSheetPhase) { _, newPhase in
                if case .failed = newPhase {
                    errorHapticTrigger += 1
                }
            }
            .sensoryFeedback(.error, trigger: errorHapticTrigger)
            .animation(.snappy(duration: 0.2), value: state.pairingSheetPhase)
        }
    }
}

private struct ViewfinderReticle: View {
    private let accent = Color(red: 0.24, green: 1.0, blue: 0.85)
    private let cornerLength: CGFloat = 24
    private let cornerRadius: CGFloat = 12
    private let inset: CGFloat = 28

    var body: some View {
        GeometryReader { proxy in
            let side = max(60, min(proxy.size.width, proxy.size.height) - inset * 2)
            let minX = (proxy.size.width - side) / 2
            let minY = (proxy.size.height - side) / 2
            let maxX = minX + side
            let maxY = minY + side

            Path { path in
                // Top-left
                path.move(to: CGPoint(x: minX, y: minY + cornerLength))
                path.addLine(to: CGPoint(x: minX, y: minY + cornerRadius))
                path.addQuadCurve(
                    to: CGPoint(x: minX + cornerRadius, y: minY),
                    control: CGPoint(x: minX, y: minY)
                )
                path.addLine(to: CGPoint(x: minX + cornerLength, y: minY))

                // Top-right
                path.move(to: CGPoint(x: maxX - cornerLength, y: minY))
                path.addLine(to: CGPoint(x: maxX - cornerRadius, y: minY))
                path.addQuadCurve(
                    to: CGPoint(x: maxX, y: minY + cornerRadius),
                    control: CGPoint(x: maxX, y: minY)
                )
                path.addLine(to: CGPoint(x: maxX, y: minY + cornerLength))

                // Bottom-right
                path.move(to: CGPoint(x: maxX, y: maxY - cornerLength))
                path.addLine(to: CGPoint(x: maxX, y: maxY - cornerRadius))
                path.addQuadCurve(
                    to: CGPoint(x: maxX - cornerRadius, y: maxY),
                    control: CGPoint(x: maxX, y: maxY)
                )
                path.addLine(to: CGPoint(x: maxX - cornerLength, y: maxY))

                // Bottom-left
                path.move(to: CGPoint(x: minX + cornerLength, y: maxY))
                path.addLine(to: CGPoint(x: minX + cornerRadius, y: maxY))
                path.addQuadCurve(
                    to: CGPoint(x: minX, y: maxY - cornerRadius),
                    control: CGPoint(x: minX, y: maxY)
                )
                path.addLine(to: CGPoint(x: minX, y: maxY - cornerLength))
            }
            .stroke(accent, style: StrokeStyle(lineWidth: 3, lineCap: .round, lineJoin: .round))
        }
    }
}

private struct QRCameraPreview: UIViewRepresentable {
    let phase: PairingSheetPhase
    let rescanNonce: Int
    let onScanned: @MainActor @Sendable (String) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(onScanned: onScanned)
    }

    func makeUIView(context: Context) -> CameraContainerView {
        let view = CameraContainerView()
        context.coordinator.startAuthorizationAndConfigure(in: view)
        return view
    }

    func updateUIView(_ uiView: CameraContainerView, context: Context) {
        context.coordinator.syncPhase(phase, rescanNonce: rescanNonce)
    }

    static func dismantleUIView(_ uiView: CameraContainerView, coordinator: Coordinator) {
        coordinator.teardown()
    }

    @MainActor
    final class Coordinator: NSObject, AVCaptureMetadataOutputObjectsDelegate {
        private let onScanned: @MainActor @Sendable (String) -> Void
        private var session: AVCaptureSession?
        private weak var containerView: CameraContainerView?
        private var isDismantled = false
        private var didEmit = false
        private var lastPhase: PairingSheetPhase = .scanning
        private var lastRescanNonce = 0
        private var lastEmittedPayload: String?
        private var lastRejectedPayload: String?
        private var lastRejectedAt: Date?

        init(onScanned: @escaping @MainActor @Sendable (String) -> Void) {
            self.onScanned = onScanned
        }

        func startAuthorizationAndConfigure(in container: CameraContainerView) {
            self.containerView = container
            let authStatus = AVCaptureDevice.authorizationStatus(for: .video)
            switch authStatus {
            case .authorized:
                configureSession(in: container)
            case .notDetermined:
                container.showPlaceholder("Requesting camera access…")
                Task { [weak self, weak container] in
                    let granted = await AVCaptureDevice.requestAccess(for: .video)
                    guard let self, let container, !self.isDismantled else { return }
                    if granted {
                        self.configureSession(in: container)
                    } else {
                        container.showPlaceholder(
                            "Camera access is disabled — enable it in Settings or paste a pairing ticket below."
                        )
                    }
                }
            case .denied, .restricted:
                container.showPlaceholder(
                    "Camera access is disabled — enable it in Settings or paste a pairing ticket below."
                )
            @unknown default:
                container.showPlaceholder("Camera unavailable — use Paste Pairing Ticket below.")
            }
        }

        private func configureSession(in container: CameraContainerView) {
            guard !isDismantled, session == nil else { return }
            guard let device = AVCaptureDevice.default(for: .video),
                  let input = try? AVCaptureDeviceInput(device: device)
            else {
                container.showPlaceholder("Camera unavailable — use Paste Pairing Ticket below.")
                return
            }

            let newSession = AVCaptureSession()
            guard newSession.canAddInput(input) else {
                container.showPlaceholder("Camera unavailable — use Paste Pairing Ticket below.")
                return
            }
            newSession.addInput(input)

            let output = AVCaptureMetadataOutput()
            guard newSession.canAddOutput(output) else {
                container.showPlaceholder("Camera unavailable — use Paste Pairing Ticket below.")
                return
            }
            newSession.addOutput(output)
            output.setMetadataObjectsDelegate(self, queue: .main)
            output.metadataObjectTypes = [.qr]

            let preview = AVCaptureVideoPreviewLayer(session: newSession)
            preview.videoGravity = .resizeAspectFill
            container.clearPlaceholder()
            container.attachPreviewLayer(preview)

            self.session = newSession
            if case .pairing = lastPhase {
                return
            }
            resumeCaptureSession(newSession)
        }

        func syncPhase(_ phase: PairingSheetPhase, rescanNonce: Int) {
            if rescanNonce != lastRescanNonce {
                lastRescanNonce = rescanNonce
                lastRejectedPayload = nil
                lastRejectedAt = nil
            }

            guard phase != lastPhase else { return }
            lastPhase = phase

            switch phase {
            case .scanning:
                didEmit = false
                if let session {
                    resumeCaptureSession(session)
                }
            case .pairing:
                didEmit = true
                if let session {
                    pauseCaptureSession(session)
                }
            case .failed:
                if let lastEmittedPayload {
                    lastRejectedPayload = lastEmittedPayload
                    lastRejectedAt = Date()
                }
                didEmit = false
                if let session {
                    resumeCaptureSession(session)
                }
            }
        }

        func teardown() {
            isDismantled = true
            guard let activeSession = session else { return }
            session = nil
            nonisolated(unsafe) let captured = activeSession
            Task.detached {
                if captured.isRunning {
                    captured.stopRunning()
                }
            }
        }

        private func resumeCaptureSession(_ activeSession: AVCaptureSession) {
            guard !isDismantled else { return }
            nonisolated(unsafe) let captured = activeSession
            Task.detached {
                if !captured.isRunning {
                    captured.startRunning()
                }
            }
        }

        private func pauseCaptureSession(_ activeSession: AVCaptureSession) {
            nonisolated(unsafe) let captured = activeSession
            Task.detached {
                if captured.isRunning {
                    captured.stopRunning()
                }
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
                guard !self.isDismantled, !self.didEmit else { return }
                if case .pairing = self.lastPhase { return }
                if let rejected = self.lastRejectedPayload,
                   rejected == text,
                   let rejectedAt = self.lastRejectedAt,
                   Date().timeIntervalSince(rejectedAt) < 3.5
                {
                    return
                }
                self.didEmit = true
                self.lastEmittedPayload = text
                if let session = self.session {
                    self.pauseCaptureSession(session)
                }
                UIImpactFeedbackGenerator(style: .medium).impactOccurred()
                self.onScanned(text)
            }
        }
    }
}

private final class CameraContainerView: UIView {
    private weak var previewLayer: AVCaptureVideoPreviewLayer?
    private weak var placeholderLabel: UILabel?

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

    func clearPlaceholder() {
        placeholderLabel?.removeFromSuperview()
        placeholderLabel = nil
    }

    func showPlaceholder(_ message: String) {
        if let existing = placeholderLabel {
            existing.text = message
            return
        }
        let label = UILabel()
        label.text = message
        label.textColor = .secondaryLabel
        label.font = .preferredFont(forTextStyle: .footnote)
        label.numberOfLines = 0
        label.textAlignment = .center
        label.translatesAutoresizingMaskIntoConstraints = false
        addSubview(label)
        NSLayoutConstraint.activate([
            label.centerXAnchor.constraint(equalTo: centerXAnchor),
            label.centerYAnchor.constraint(equalTo: centerYAnchor),
            label.leadingAnchor.constraint(greaterThanOrEqualTo: leadingAnchor, constant: 18),
            label.trailingAnchor.constraint(lessThanOrEqualTo: trailingAnchor, constant: -18),
        ])
        placeholderLabel = label
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        previewLayer?.frame = bounds
    }
}
