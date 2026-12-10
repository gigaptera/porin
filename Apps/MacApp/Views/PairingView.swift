import CoreImage.CIFilterBuiltins
import SwiftUI

struct PairingView: View {
    @Bindable var state: MacAppState
    @State private var copiedTicket = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("Paired Devices")
                    .font(.headline)
                Spacer()
                Button("+ New Pairing QR") {
                    _ = state.generatePairingTicket()
                    copiedTicket = false
                }
                .buttonStyle(.borderedProminent)
            }

            if let ticket = state.activePairingTicket {
                HStack(alignment: .top, spacing: 16) {
                    if let qr = makeQRCode(from: ticket.formattedURL().absoluteString) {
                        Image(nsImage: qr)
                            .interpolation(.none)
                            .resizable()
                            .scaledToFit()
                            .frame(width: 120, height: 120)
                            .padding(6)
                            .background(Color.white, in: RoundedRectangle(cornerRadius: 8))
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Valid for 5 minutes (Ed25519 pinned)")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        Text(ticket.formattedURL().absoluteString)
                            .font(.system(.caption2, design: .monospaced))
                            .lineLimit(3)
                            .textSelection(.enabled)

                        Button(copiedTicket ? "Copied" : "Copy Ticket (porin pair)") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(ticket.formattedURL().absoluteString, forType: .string)
                            copiedTicket = true
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
            }

            List {
                if state.pairedPeers.isEmpty {
                    Text("No paired iPhone")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(state.pairedPeers, id: \.id) { peer in
                        HStack {
                            VStack(alignment: .leading) {
                                Text(peer.name)
                                    .fontWeight(.medium)
                                Text(peer.ed25519PublicKey.shortID)
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Revoke", role: .destructive) {
                                state.revokePeer(peer)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }
                }
            }
        }
    }

    private func makeQRCode(from text: String) -> NSImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 8, y: 8)) else {
            return nil
        }
        let rep = NSCIImageRep(ciImage: output)
        let image = NSImage(size: rep.size)
        image.addRepresentation(rep)
        return image
    }
}
