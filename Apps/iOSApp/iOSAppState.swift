import Foundation
import Observation
import PorinCrypto
import SharedKit
import SwiftUI
import UIKit
import UniformTypeIdentifiers

public struct ToastMessage: Sendable, Equatable, Identifiable {
    public let id = UUID()
    public let text: String
    public let isError: Bool
}

public enum PairingSheetPhase: Equatable, Sendable {
    case scanning
    case pairing(macName: String?)
    case failed(String)
}

@MainActor
@Observable
public final class PorinIOSAppState {
    public private(set) var identity: Ed25519IdentityKeyPair
    public private(set) var pairedPeers: [PairedPeer] = []
    public var routingMode: RoutingMode = .auto
    public private(set) var tunnelState: TunnelConnectionState = .disconnected
    public private(set) var recentRequests: [PeerBoundHandoff] = []
    public private(set) var activePorts: [DiscoveredPort] = []
    public private(set) var portObservationScope: PortObservationScope = .currentUserPartial
    public private(set) var portSkippedCount: Int = 0

    // Presentation states (strictly sequential — never overlaid on SFSafariViewController)
    private var presentation = HandoffPresentationState()
    public var preLaunchConfirmation: PreLaunchConfirmation? {
        presentation.preLaunchConfirmation
    }
    public var preLaunchRequest: PeerBoundHandoff? {
        presentation.preLaunchRequest
    }
    public var activeSafariPresentation: PresentedSafariHandoff? {
        presentation.activeSafariPresentation
    }
    public var activeSafariRequest: PeerBoundHandoff? {
        presentation.activeSafariRequest
    }
    public var postDismissRequest: PeerBoundHandoff? {
        get { presentation.postDismissRequest }
        set { presentation.postDismissRequest = newValue }
    }
    private var postDismissSubmission = PostDismissSubmissionState()
    public var isSubmittingPostDismiss: Bool {
        postDismissSubmission.isSubmitting
    }
    public var pendingPairingTicket: PairingTicket?
    public var isShowingPairingSheet = false
    public private(set) var pairingSheetPhase: PairingSheetPhase = .scanning
    public var toastMessage: ToastMessage?
    public private(set) var pendingHandoff: PendingHandoffTarget?

    private struct ActiveRelaySession {
        let token: UUID
        let peer: PairedPeer
        let session: E2EMultiplexedSession
    }

    private struct ManagedStream {
        let sessionToken: UUID
        let proxyOwnerToken: UUID
        let handle: StreamHandle
        let connection: LoopbackTCPConnection
        let writer: LoopbackStreamWriter
        var localReadEOF = false
        var remoteWriteEOF = false
    }

    private struct PendingCancellationEntry {
        let peerKey: Ed25519PublicKey
        let expiresAt: Date
        var nextRetryAt: Date
        var attemptCount: Int
    }

    private let keyStore: AppKeyStore
    private let peerStoreCoordinator: PeerStoreCoordinator
    private let proxy = DualStackLoopbackProxy(holdTimeoutSeconds: 8.0)
    private var identityBootstrapped = false
    private var peerStoreRevision: UInt64 = 0
    private var currentRelaySession: ActiveRelaySession?
    private var relayTask: Task<Void, Never>?
    private var backgroundTaskID: UIBackgroundTaskIdentifier = .invalid
    private var nextStreamId: UInt32 = 1
    private var activeStreams: [UInt32: ManagedStream] = [:]
    private var activePairingAttemptToken: PairingAttemptToken?
    private var pairingTask: Task<Void, Never>?
    private var pendingLauncherPort: UInt16?
    private var actionAckTimeoutTask: Task<Void, Never>?
    private var handoffInbox = PhoneHandoffInbox<PeerBoundHandoff>(maxActiveCapacity: 64, maxTerminalHistoryCount: 20)
    private var pendingFetchQueue = PendingFetchQueue(maxCapacity: 32)
    private var isPumpingFetches = false
    private var needsAnotherFetchPump = false
    private var callbackCompletedRequestIDs: Set<String> = []
    private var callbackCompletedOrder: [String] = []
    private var pendingCancellations: [String: PendingCancellationEntry] = [:]
    private var isPumpingCancellations = false
    private var needsAnotherCancellationPump = false
    private var cancellationRetryTask: Task<Void, Never>?

    public init() {
        self.identity = Ed25519IdentityKeyPair()
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory())
        let storeDir = appSupport.appendingPathComponent("porin-ios-keys", isDirectory: true)
        let serviceID = Bundle.main.bundleIdentifier ?? "com.gigaptera.porin"
        let store = AppKeyStore(
            service: serviceID,
            fallbackDirectoryURL: storeDir,
            preferKeychain: true
        )
        self.keyStore = store
        self.peerStoreCoordinator = PeerStoreCoordinator(store: store)

        Task {
            await bootstrap()
        }
    }

    private func bootstrap() async {
        do {
            if let loaded = try await keyStore.loadIdentity() {
                self.identity = loaded
            } else {
                try await keyStore.saveIdentity(identity)
            }
            let snapshot = try await peerStoreCoordinator.recoverAndLoadPeers()
            applyPeerSnapshot(snapshot)
            self.identityBootstrapped = true
        } catch {
            self.identityBootstrapped = false
            showToast("Key store initialization failed: \(error.localizedDescription)", isError: true)
            return
        }
        reconnectIfPaired()
    }

    public func handleIncomingURL(_ url: URL) {
        let scheme = url.scheme?.lowercased()
        let host = url.host?.lowercased()

        // Pairing link: porin://pair?macPub=...&secret=...&relay=...
        // Always require explicit user confirmation in-app before altering trusted Mac pairing.
        if scheme == "porin", host == "pair" {
            do {
                pendingPairingTicket = try PairingTicket(url: url)
            } catch {
                showToast("Invalid pairing ticket", isError: true)
            }
            return
        }

        // Universal Link: https://<host>/r/<macShort>/<reqId>
        if scheme == "https" {
            let parts = url.pathComponents.filter { $0 != "/" }
            if parts.count == 3, parts[0] == "r" {
                enqueuePendingHandoff(macShortId: parts[1], requestId: parts[2])
                return
            }
        }

        // Custom Scheme Fallback: porin://r/<macShort>/<reqId>
        if scheme == "porin", host == "r" {
            let parts = url.pathComponents.filter { $0 != "/" }
            if parts.count == 2 {
                enqueuePendingHandoff(macShortId: parts[0], requestId: parts[1])
                return
            }
        }
    }

    public func confirmPendingPairing(_ ticket: PairingTicket) {
        if pendingPairingTicket == ticket {
            pendingPairingTicket = nil
        }
        startPairing(with: ticket)
    }

    public func cancelPendingPairing(_ ticket: PairingTicket) {
        if pendingPairingTicket == ticket {
            pendingPairingTicket = nil
        }
    }

    private func enqueuePendingHandoff(macShortId: String, requestId: String) {
        let target = PendingHandoffTarget(macShortId: macShortId, requestId: requestId)
        if !pendingFetchQueue.enqueue(target) {
            showToast("Too many pending handoff links queued", isError: true)
            return
        }
        pendingHandoff = pendingFetchQueue.firstTarget
        schedulePendingFetchPump()
    }

    private func schedulePendingFetchPump() {
        needsAnotherFetchPump = true
        guard !isPumpingFetches else { return }
        isPumpingFetches = true
        Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                self.isPumpingFetches = false
                self.pendingHandoff = self.pendingFetchQueue.firstTarget
                if self.needsAnotherFetchPump, self.tunnelState == .ready, self.currentRelaySession != nil {
                    self.schedulePendingFetchPump()
                }
            }
            while self.needsAnotherFetchPump {
                self.needsAnotherFetchPump = false
                guard self.tunnelState == .ready,
                      let current = self.currentRelaySession
                else {
                    break
                }
                let sessionToken = current.token
                let primaryShortId = current.peer.ed25519PublicKey.shortID
                let mismatched = self.pendingFetchQueue.removeMismatchedTargets(forPrimaryMacShortId: primaryShortId)
                self.pendingHandoff = self.pendingFetchQueue.firstTarget
                if let firstMismatch = mismatched.first {
                    self.showToast(
                        "Link belongs to Mac \(firstMismatch.macShortId), not paired \(current.peer.name)",
                        isError: true
                    )
                }
                let queuedTargets = self.pendingFetchQueue.nextQueuedTargets(forMacShortId: primaryShortId)
                for target in queuedTargets {
                    guard self.tunnelState == .ready,
                          self.currentRelaySession?.token == sessionToken,
                          self.pendingFetchQueue.markInFlight(target, sessionToken: sessionToken)
                    else {
                        break
                    }
                    do {
                        try await current.session.sendControl(.getRequest(requestId: target.requestId))
                    } catch {
                        self.pendingFetchQueue.restoreQueuedIfMatching(target, sessionToken: sessionToken)
                        self.pendingHandoff = self.pendingFetchQueue.firstTarget
                        self.showToast("Failed to fetch handoff: \(error.localizedDescription)", isError: true)
                        break
                    }
                }
            }
        }
    }

    private func applyPeerSnapshot(_ snapshot: PeerStoreSnapshot) {
        guard snapshot.revision >= peerStoreRevision else { return }
        let oldPrimaryPeerId = pairedPeers.first?.ed25519PublicKey
        peerStoreRevision = snapshot.revision
        pairedPeers = snapshot.peers
        handlePrimaryPeerTransition(from: oldPrimaryPeerId, to: snapshot.peers.first?.ed25519PublicKey)
    }

    private func handlePrimaryPeerTransition(from oldPeerId: Ed25519PublicKey?, to newPeerId: Ed25519PublicKey?) {
        handoffInbox.bindPeer(newPeerId)
        recentRequests = handoffInbox.displayPayloads()
        guard oldPeerId != newPeerId else { return }

        let (_, _, newEpoch) = presentation.rebindPrimaryPeerReturningStaleProxyOwner(from: oldPeerId, to: newPeerId)
        pendingLauncherPort = nil
        actionAckTimeoutTask?.cancel()
        actionAckTimeoutTask = nil
        _ = postDismissSubmission.clearAll()

        let streams = activeStreams
        activeStreams.removeAll()
        for (_, stream) in streams {
            stream.connection.close()
            let writer = stream.writer
            Task { await writer.cancel() }
        }
        Task {
            await proxy.invalidateThroughEpoch(newEpoch)
        }

        if let newPeerId {
            for (reqId, entry) in pendingCancellations where entry.peerKey != newPeerId {
                pendingCancellations.removeValue(forKey: reqId)
            }
            _ = pendingFetchQueue.removeMismatchedTargets(forPrimaryMacShortId: newPeerId.shortID)
        } else {
            pendingCancellations.removeAll()
            pendingFetchQueue.removeAll()
        }
        if pendingCancellations.isEmpty {
            cancellationRetryTask?.cancel()
            cancellationRetryTask = nil
        }
        pendingHandoff = pendingFetchQueue.firstTarget
        callbackCompletedRequestIDs.removeAll()
        callbackCompletedOrder.removeAll()
        activePorts.removeAll()
    }

    public func pairUsingTicketString(_ raw: String) {
        do {
            let ticket = try PairingTicket(rawString: raw)
            startPairing(with: ticket)
        } catch {
            failPairing(Self.pairingFailureMessage(for: error))
        }
    }

    public func resetPairingSheetState() {
        if case .pairing = pairingSheetPhase {
            return
        }
        pairingSheetPhase = .scanning
    }

    public func cancelActivePairingIfNeeded() {
        guard case .pairing = pairingSheetPhase else {
            if case .failed = pairingSheetPhase {
                pairingSheetPhase = .scanning
            }
            return
        }
        pairingTask?.cancel()
        pairingTask = nil
        activePairingAttemptToken = nil
        pairingSheetPhase = .scanning
        if !pairedPeers.isEmpty {
            reconnectIfPaired()
        } else {
            tunnelState = .disconnected
        }
    }

    private func failPairing(_ message: String) {
        pairingSheetPhase = .failed(message)
        if !isShowingPairingSheet {
            showToast(message, isError: true)
        }
    }

    private static func pairingFailureMessage(for error: Error) -> String {
        if error is PairingTicketError {
            return "Invalid pairing ticket — scan a fresh QR code from your Mac."
        }
        if let transport = error as? TransportError {
            switch transport {
            case .invalidRelayHost:
                return "Invalid relay host in pairing ticket."
            case .notConnected:
                return "Could not reach your Mac's pairing session. Refresh the QR code and try again."
            case .handshakeTimeout:
                return "Pairing timed out. Refresh the QR code on your Mac and try again."
            case let .pairingRejected(reason):
                let trimmed = reason.trimmingCharacters(in: .whitespacesAndNewlines)
                return trimmed.isEmpty
                    ? "Pairing was rejected by the Mac (the ticket may have expired)."
                    : "Pairing rejected: \(trimmed)"
            case .invalidHandshakeFrame, .invalidControlJSON:
                return "Unexpected pairing response from Mac. Refresh the QR code and try again."
            }
        }
        if error is PeerStoreError {
            return "Failed to save paired Mac securely: \(error.localizedDescription)"
        }
        return "Pairing failed: \(error.localizedDescription)"
    }

    private func teardownActiveSession() {
        relayTask?.cancel()
        relayTask = nil
        let oldSessionToken = currentRelaySession?.token
        let oldSession = currentRelaySession?.session
        currentRelaySession = nil
        if let oldSessionToken {
            pendingFetchQueue.requeueInFlight(sessionToken: oldSessionToken)
            pendingHandoff = pendingFetchQueue.firstTarget
        }

        for (_, stream) in activeStreams {
            stream.connection.close()
            let writer = stream.writer
            Task { await writer.cancel() }
        }
        activeStreams.removeAll()
        pendingLauncherPort = nil

        if let oldSessionToken,
           let clearedSub = postDismissSubmission.clearIfMatching(sessionToken: oldSessionToken)
        {
            actionAckTimeoutTask?.cancel()
            actionAckTimeoutTask = nil
            if postDismissRequest?.requestId == clearedSub.requestId {
                showToast("Disconnected before Mac confirmed — retry when reconnected", isError: true)
            }
        }

        tunnelState = .disconnected

        if let oldSession {
            Task {
                await oldSession.close()
            }
        }
    }

    private func startPairing(with ticket: PairingTicket) {
        guard identityBootstrapped else {
            failPairing("Key store unavailable; cannot pair")
            return
        }
        guard let attemptToken = peerStoreCoordinator.tryBeginPairingAttempt() else {
            failPairing("Finishing pairing save — try again")
            return
        }

        pairingTask?.cancel()
        teardownActiveSession()
        activePairingAttemptToken = attemptToken
        pairingSheetPhase = .pairing(macName: ticket.macName)
        let expectedRevocationSeq = peerStoreCoordinator.revocationSequence(for: ticket.macPublicKey)

        let localId = identity
        let deviceName = UIDevice.current.name
        tunnelState = .connecting

        pairingTask = Task { [weak self] in
            let wsURL: URL
            do {
                wsURL = try RelayAuthToken.signedWebSocketURL(
                    relayHost: ticket.relayHost,
                    role: .ios,
                    macPublicKey: ticket.macPublicKey,
                    clientIdentity: localId,
                    mode: .pair,
                    peerPublicKey: ticket.macPublicKey,
                    pairAttemptId: ticket.pairAttemptId
                )
            } catch {
                await MainActor.run {
                    guard let self, self.activePairingAttemptToken == attemptToken else { return }
                    self.activePairingAttemptToken = nil
                    self.tunnelState = .disconnected
                    self.failPairing("Invalid relay host in pairing ticket.")
                }
                return
            }

            let wsChannel = WebSocketTransportChannel(url: wsURL)
            await wsChannel.start()
            do {
                let confirmedName = try await PairingWireSession.performClientPairing(
                    channel: wsChannel,
                    localIdentity: localId,
                    ticket: ticket,
                    deviceName: deviceName,
                    timeoutSeconds: 30.0
                )
                await wsChannel.close()

                guard let self, self.activePairingAttemptToken == attemptToken else { return }
                let peer = PairedPeer(
                    name: confirmedName,
                    ed25519PublicKey: ticket.macPublicKey,
                    relayHost: ticket.relayHost
                )
                do {
                    let commitResult = try await self.peerStoreCoordinator.commitPairingPeer(
                        peer,
                        makePrimary: true,
                        attemptToken: attemptToken,
                        expectedRevocationSequence: expectedRevocationSeq,
                        holdFinalizationUntilReleased: true
                    )
                    defer {
                        self.peerStoreCoordinator.finishFinalizingPairingAttempt(attemptToken)
                    }
                    guard self.activePairingAttemptToken == attemptToken else {
                        if let restored = try await self.peerStoreCoordinator.rollbackPairingCommit(
                            receipt: commitResult.rollbackReceipt
                        ) {
                            self.applyPeerSnapshot(restored)
                        }
                        return
                    }
                    self.activePairingAttemptToken = nil
                    self.pairingSheetPhase = .scanning
                    self.applyPeerSnapshot(commitResult.snapshot)
                    self.isShowingPairingSheet = false
                    self.showToast("Paired with \(peer.name)", isError: false)
                    self.reconnectIfPaired()
                } catch {
                    let isActive = (self.activePairingAttemptToken == attemptToken)
                    if isActive {
                        self.activePairingAttemptToken = nil
                    }
                    if error is PeerStoreError {
                        self.tunnelState = .restartRequired(reason: "Peer store recovery failed")
                    }
                    if error is PeerStoreError || isActive {
                        self.failPairing(Self.pairingFailureMessage(for: error))
                    }
                    if isActive && !(error is PeerStoreError) {
                        if !self.pairedPeers.isEmpty {
                            self.reconnectIfPaired()
                        } else {
                            self.tunnelState = .disconnected
                        }
                    }
                }
            } catch {
                await wsChannel.close()
                guard let self, self.activePairingAttemptToken == attemptToken else { return }
                self.activePairingAttemptToken = nil
                self.failPairing(Self.pairingFailureMessage(for: error))
                if !self.pairedPeers.isEmpty {
                    self.reconnectIfPaired()
                } else {
                    self.tunnelState = .disconnected
                }
            }
        }
    }

    public func reconnectIfPaired() {
        teardownActiveSession()
        guard identityBootstrapped else {
            tunnelState = .disconnected
            return
        }
        guard let primaryPeer = pairedPeers.first else {
            tunnelState = .disconnected
            return
        }
        let localId = identity
        let deviceName = UIDevice.current.name

        tunnelState = .connecting
        relayTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { break }
                guard self.pairedPeers.first?.id == primaryPeer.id else { break }

                let sessionToken = UUID()
                var sessionToClose: E2EMultiplexedSession?

                do {
                    let wsURL = try RelayAuthToken.signedWebSocketURL(
                        relayHost: primaryPeer.relayHost,
                        role: .ios,
                        macPublicKey: primaryPeer.ed25519PublicKey,
                        clientIdentity: localId,
                        mode: .session,
                        peerPublicKey: primaryPeer.ed25519PublicKey
                    )
                    let wsChannel = WebSocketTransportChannel(url: wsURL)
                    await wsChannel.start()
                    let session = E2EMultiplexedSession(
                        channel: wsChannel,
                        role: .ios,
                        localIdentity: localId,
                        pinnedPeerIdentity: primaryPeer.ed25519PublicKey
                    )
                    sessionToClose = session

                    guard !Task.isCancelled, self.pairedPeers.first?.id == primaryPeer.id else {
                        await session.close()
                        break
                    }
                    self.currentRelaySession = ActiveRelaySession(
                        token: sessionToken,
                        peer: primaryPeer,
                        session: session
                    )
                    self.tunnelState = .handshaking

                    let inboxGeneration = self.handoffInbox.inboxGeneration
                    try await session.establishAndRun(onEstablished: { [weak self] established in
                        try? await established.sendControl(
                            .hello(
                                protocolVersion: 1,
                                deviceName: deviceName,
                                capabilities: ["dualstack", "link"],
                                inboxGeneration: inboxGeneration
                            )
                        )
                        await MainActor.run {
                            guard let self, self.currentRelaySession?.token == sessionToken else { return }
                            self.tunnelState = .ready
                            Task {
                                await self.markProxyReadyNow()
                            }
                            self.schedulePendingFetchPump()
                            self.schedulePendingCancellationPump()
                        }
                    }, onControlQueueSpaceAvailable: { [weak self] in
                        await MainActor.run {
                            self?.schedulePendingFetchPump()
                            self?.schedulePendingCancellationPump()
                        }
                    }) { [weak self] frame in
                        await self?.handleIncomingFrame(frame, session: session, sessionToken: sessionToken)
                    }
                } catch {
                    // Handled below via session cleanup & reconnect loop.
                }

                if let sessionToClose {
                    await sessionToClose.close()
                }
                self.cleanupSessionScopedStreams(sessionToken: sessionToken)
                if Task.isCancelled || self.pairedPeers.first?.id != primaryPeer.id {
                    break
                }
                self.tunnelState = .reconnecting
                await self.proxy.markTunnelReconnecting()
                try? await Task.sleep(nanoseconds: 1_500_000_000)
            }
        }
    }

    private func cleanupSessionScopedStreams(sessionToken: UUID) {
        if currentRelaySession?.token == sessionToken {
            currentRelaySession = nil
        }
        pendingFetchQueue.requeueInFlight(sessionToken: sessionToken)
        pendingHandoff = pendingFetchQueue.firstTarget
        for (sid, stream) in activeStreams where stream.sessionToken == sessionToken {
            stream.connection.close()
            activeStreams.removeValue(forKey: sid)
            let writer = stream.writer
            Task { await writer.cancel() }
        }
        if let clearedSub = postDismissSubmission.clearIfMatching(sessionToken: sessionToken) {
            actionAckTimeoutTask?.cancel()
            actionAckTimeoutTask = nil
            if postDismissRequest?.requestId == clearedSub.requestId {
                showToast("Connection lost before Mac confirmed — retry when reconnected", isError: true)
            }
        }
    }

    public func handleScenePhaseChange(_ newPhase: ScenePhase) {
        let hasActiveFlow = activeSafariRequest != nil || preLaunchRequest != nil
        switch newPhase {
        case .background:
            guard hasActiveFlow else { return }
            if backgroundTaskID == .invalid {
                backgroundTaskID = UIApplication.shared.beginBackgroundTask(withName: "porin-2fa-grace") { [weak self] in
                    Task { @MainActor in
                        await self?.proxy.markTunnelReconnecting()
                        self?.endBackgroundTaskIfNeeded()
                    }
                }
            }
            Task {
                await proxy.markTunnelReconnecting()
            }
        case .active:
            endBackgroundTaskIfNeeded()
            if hasActiveFlow {
                if tunnelState != .ready {
                    reconnectIfPaired()
                } else {
                    Task {
                        await markProxyReadyNow()
                    }
                }
            }
        default:
            break
        }
    }

    private func endBackgroundTaskIfNeeded() {
        if backgroundTaskID != .invalid {
            UIApplication.shared.endBackgroundTask(backgroundTaskID)
            backgroundTaskID = .invalid
        }
    }

    public func syncRoutingMode(_ mode: RoutingMode) {
        routingMode = mode
        guard let session = currentRelaySession?.session else { return }
        Task {
            try? await session.sendControl(.setRoutingMode(mode: mode))
        }
    }

    public func openLocalhostPort(_ discovered: DiscoveredPort) {
        let unpriv: UnprivilegedPort
        do {
            unpriv = try PortPolicy.validateLoopbackPort(discovered.port, isCompanion: true)
        } catch {
            showToast("Port :\(discovered.port) cannot be opened", isError: true)
            return
        }
        guard tunnelState == .ready, let session = currentRelaySession?.session else {
            showToast("Connect to your Mac before opening localhost ports", isError: true)
            return
        }
        pendingLauncherPort = unpriv.rawValue
        Task {
            do {
                try await session.sendControl(.requestLocalhostPreview(port: unpriv.rawValue))
            } catch {
                self.pendingLauncherPort = nil
                showToast("Failed to request localhost forwarding: \(error.localizedDescription)", isError: true)
            }
        }
    }

    private func presentNextQueuedHandoffIfIdle() {
        guard presentation.isIdle else {
            recentRequests = handoffInbox.displayPayloads()
            return
        }
        if let next = handoffInbox.claimNextToPresent() {
            _ = presentation.selectForPreLaunch(next)
        }
        recentRequests = handoffInbox.displayPayloads()
    }

    public func beginFlow(for bound: PeerBoundHandoff, requirePreLaunchConfirm: Bool = true) {
        guard pairedPeers.first?.ed25519PublicKey == bound.peerId else {
            return
        }
        let idle = (presentation.isIdle && handoffInbox.currentlyPresentedRequestId == nil)
        if idle {
            guard handoffInbox.acceptAndSelectIfIdle(
                requestId: bound.requestId,
                peerId: bound.peerId,
                expiresAt: bound.payload.expiresAt,
                payload: bound
            ) else {
                recentRequests = handoffInbox.displayPayloads()
                return
            }
        } else {
            _ = handoffInbox.acceptPush(
                requestId: bound.requestId,
                peerId: bound.peerId,
                expiresAt: bound.payload.expiresAt,
                payload: bound
            )
            recentRequests = handoffInbox.displayPayloads()
            return
        }
        recentRequests = handoffInbox.displayPayloads()

        if !requirePreLaunchConfirm,
           let directAuth = DirectLoopbackLaunchAuthorization(handoff: bound)
        {
            directLaunchSafari(authorizing: directAuth)
        } else {
            _ = presentation.selectForPreLaunch(bound)
        }
    }

    public func cancelPreLaunch(_ confirmation: PreLaunchConfirmation) {
        guard let cancelled = presentation.cancelPreLaunch(matching: confirmation.confirmationToken) else {
            return
        }
        handoffInbox.markTerminal(requestId: cancelled.requestId, fallbackPayload: cancelled)
        recentRequests = handoffInbox.displayPayloads()
        enqueuePendingCancellation(for: cancelled)
        presentNextQueuedHandoffIfIdle()
    }

    public func dismissPostDismissAsCancelled(_ bound: PeerBoundHandoff) {
        guard postDismissRequest?.requestId == bound.requestId, !isSubmittingPostDismiss else { return }
        postDismissRequest = nil
        handoffInbox.markTerminal(requestId: bound.requestId, fallbackPayload: bound)
        recentRequests = handoffInbox.displayPayloads()
        enqueuePendingCancellation(for: bound)
        presentNextQueuedHandoffIfIdle()
    }

    private func enqueuePendingCancellation(for bound: PeerBoundHandoff) {
        guard pairedPeers.first?.ed25519PublicKey == bound.peerId,
              bound.payload.expiresAt > Date()
        else {
            return
        }
        if pendingCancellations[bound.requestId] == nil,
           pendingCancellations.count >= 64,
           let oldest = pendingCancellations.min(by: { $0.value.expiresAt < $1.value.expiresAt })?.key
        {
            pendingCancellations.removeValue(forKey: oldest)
        }
        pendingCancellations[bound.requestId] = PendingCancellationEntry(
            peerKey: bound.peerId,
            expiresAt: bound.payload.expiresAt,
            nextRetryAt: Date(),
            attemptCount: 0
        )
        schedulePendingCancellationPump()
    }

    private func schedulePendingCancellationPump() {
        needsAnotherCancellationPump = true
        guard !isPumpingCancellations else { return }
        isPumpingCancellations = true
        Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                self.isPumpingCancellations = false
                if self.needsAnotherCancellationPump,
                   self.tunnelState == .ready,
                   self.currentRelaySession != nil
                {
                    self.schedulePendingCancellationPump()
                } else {
                    self.scheduleNextCancellationRetryIfNeeded()
                }
            }
            while self.needsAnotherCancellationPump {
                self.needsAnotherCancellationPump = false
                let now = Date()
                let primaryPeerKey = self.pairedPeers.first?.ed25519PublicKey
                for (reqId, entry) in self.pendingCancellations {
                    if entry.expiresAt <= now || (primaryPeerKey != nil && entry.peerKey != primaryPeerKey) {
                        self.pendingCancellations.removeValue(forKey: reqId)
                    }
                }
                guard self.tunnelState == .ready,
                      let current = self.currentRelaySession
                else {
                    break
                }
                let sessionToken = current.token
                let dueIDs = self.pendingCancellations.compactMap { (reqId, entry) -> String? in
                    entry.nextRetryAt <= now ? reqId : nil
                }
                for reqId in dueIDs {
                    guard self.tunnelState == .ready,
                          self.currentRelaySession?.token == sessionToken,
                          var entry = self.pendingCancellations[reqId]
                    else {
                        break
                    }
                    guard entry.peerKey == current.peer.ed25519PublicKey else {
                        self.pendingCancellations.removeValue(forKey: reqId)
                        continue
                    }
                    do {
                        try await current.session.sendControl(
                            .actionCompleted(requestId: reqId, status: .cancelled, secretPayload: nil)
                        )
                        if var latest = self.pendingCancellations[reqId] {
                            latest.attemptCount += 1
                            let delay = min(5.0, Double(1 << min(latest.attemptCount, 3)))
                            latest.nextRetryAt = Date().addingTimeInterval(delay)
                            self.pendingCancellations[reqId] = latest
                        }
                    } catch {
                        if var latest = self.pendingCancellations[reqId] {
                            latest.nextRetryAt = Date().addingTimeInterval(0.25)
                            self.pendingCancellations[reqId] = latest
                        }
                        break
                    }
                }
            }
        }
    }

    private func scheduleNextCancellationRetryIfNeeded() {
        cancellationRetryTask?.cancel()
        cancellationRetryTask = nil
        guard !pendingCancellations.isEmpty,
              tunnelState == .ready,
              currentRelaySession != nil,
              let earliest = pendingCancellations.values.map(\.nextRetryAt).min()
        else {
            return
        }
        let delay = max(0.25, min(5.0, earliest.timeIntervalSinceNow))
        cancellationRetryTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
            guard !Task.isCancelled else { return }
            self?.schedulePendingCancellationPump()
        }
    }

    @discardableResult
    private func recordBoundedID(
        _ requestId: String,
        into set: inout Set<String>,
        order: inout [String],
        maxCount: Int = 256
    ) -> Bool {
        guard set.insert(requestId).inserted else {
            return false
        }
        order.append(requestId)
        while order.count > maxCount {
            let evicted = order.removeFirst()
            set.remove(evicted)
        }
        return true
    }

    public func confirmAndLaunchSafari(for confirmation: PreLaunchConfirmation) {
        guard pairedPeers.first?.ed25519PublicKey == confirmation.peerId else {
            _ = presentation.cancelPreLaunch(matching: confirmation.confirmationToken)
            return
        }
        let bound = confirmation.handoff
        let request = bound.payload
        guard request.expiresAt > Date() else {
            _ = presentation.cancelPreLaunch(matching: confirmation.confirmationToken)
            handoffInbox.markTerminal(requestId: request.requestId, fallbackPayload: bound)
            recentRequests = handoffInbox.displayPayloads()
            showToast("This handoff link has expired", isError: true)
            presentNextQueuedHandoffIfIdle()
            return
        }

        let maybeDestination: ValidatedLaunchDestination?
        do {
            maybeDestination = try presentation.beginLaunch(
                confirming: confirmation,
                activePrimaryPeerId: pairedPeers.first?.ed25519PublicKey,
                localRecipientIdentity: identity.publicKey
            )
        } catch {
            handoffInbox.markTerminal(requestId: request.requestId, fallbackPayload: bound)
            recentRequests = handoffInbox.displayPayloads()
            showToast("Invalid Mac forwarding grant for this request", isError: true)
            presentNextQueuedHandoffIfIdle()
            return
        }
        guard let destination = maybeDestination else {
            return
        }
        if let code = request.copyCode, !code.isEmpty {
            UIPasteboard.general.setItems(
                [[UTType.plainText.identifier: code]],
                options: [
                    .localOnly: true,
                    .expirationDate: Date().addingTimeInterval(300),
                ]
            )
        }
        executeValidatedLaunch(destination: destination, handoff: bound)
    }

    private func directLaunchSafari(authorizing authorization: DirectLoopbackLaunchAuthorization) {
        let bound = authorization.handoff
        guard pairedPeers.first?.ed25519PublicKey == bound.peerId else {
            return
        }
        let request = bound.payload
        guard request.expiresAt > Date() else {
            handoffInbox.markTerminal(requestId: request.requestId, fallbackPayload: bound)
            recentRequests = handoffInbox.displayPayloads()
            showToast("This handoff link has expired", isError: true)
            presentNextQueuedHandoffIfIdle()
            return
        }

        let maybeDestination: ValidatedLaunchDestination?
        do {
            maybeDestination = try presentation.beginDirectLaunch(
                authorizing: authorization,
                activePrimaryPeerId: pairedPeers.first?.ed25519PublicKey,
                localRecipientIdentity: identity.publicKey
            )
        } catch {
            handoffInbox.markTerminal(requestId: request.requestId, fallbackPayload: bound)
            recentRequests = handoffInbox.displayPayloads()
            showToast("Invalid Mac forwarding grant for this request", isError: true)
            presentNextQueuedHandoffIfIdle()
            return
        }
        guard let destination = maybeDestination else {
            return
        }
        executeValidatedLaunch(destination: destination, handoff: bound)
    }

    private func executeValidatedLaunch(
        destination: ValidatedLaunchDestination,
        handoff: PeerBoundHandoff
    ) {
        let launchToken = destination.launchToken
        let bindOwnership = ProxyOwnership.owned(token: launchToken.ownerToken, epoch: launchToken.epoch)

        Task {
            do {
                _ = try await proxy.bind(
                    plan: destination.bindPlan,
                    ownership: bindOwnership
                )
                guard self.presentation.commitSafariLaunch(
                    destination,
                    activePrimaryPeerId: self.pairedPeers.first?.ed25519PublicKey
                ) else {
                    self.closeStreamsAndStopProxy(forOwnerToken: launchToken.ownerToken)
                    if destination.effectiveExpiresAt <= Date(),
                       self.presentation.isIdle,
                       self.handoffInbox.currentlyPresentedRequestId == handoff.requestId
                    {
                        self.handoffInbox.markTerminal(requestId: handoff.requestId, fallbackPayload: handoff)
                        self.recentRequests = self.handoffInbox.displayPayloads()
                        self.showToast("This handoff link has expired", isError: true)
                        self.presentNextQueuedHandoffIfIdle()
                    }
                    return
                }
                if let authority = destination.forwardingAuthority {
                    await markProxyReadyNow(authority: authority)
                }
            } catch {
                self.closeStreamsAndStopProxy(forOwnerToken: launchToken.ownerToken)
                guard self.presentation.failSafariLaunch(
                    token: launchToken,
                    activePrimaryPeerId: self.pairedPeers.first?.ed25519PublicKey
                ) else {
                    return
                }
                self.handoffInbox.markTerminal(requestId: handoff.requestId, fallbackPayload: handoff)
                self.recentRequests = self.handoffInbox.displayPayloads()
                self.showToast("Failed to bind local port: \(error)", isError: true)
                self.presentNextQueuedHandoffIfIdle()
            }
        }
    }

    private func closeStreamsAndStopProxy(forOwnerToken ownerToken: UUID) {
        let activeRelay = currentRelaySession?.session
        let currentToken = currentRelaySession?.token
        for (sid, stream) in activeStreams where stream.proxyOwnerToken == ownerToken {
            activeStreams.removeValue(forKey: sid)
            stream.connection.close()
            let writer = stream.writer
            Task { await writer.cancel() }
            if let activeRelay, stream.sessionToken == currentToken {
                Task { await activeRelay.abortStream(handle: stream.handle, errorCode: 200) }
            }
        }
        Task {
            await proxy.stopAll(ifOwnerMatches: ownerToken)
        }
    }

    public func safariDidDismiss(for token: LaunchToken, completedViaCallback: Bool = false) {
        guard let dismissed = presentation.clearActiveSafariForDismiss(matching: token) else {
            return
        }
        let finished = dismissed.handoff
        closeStreamsAndStopProxy(forOwnerToken: dismissed.launchToken.ownerToken)
        let isStillPrimaryPeer = (pairedPeers.first?.ed25519PublicKey == finished.peerId)
        let didCompleteViaCallback = completedViaCallback || callbackCompletedRequestIDs.contains(finished.requestId)
        if !didCompleteViaCallback && isStillPrimaryPeer {
            if finished.payload.requiresAck {
                postDismissRequest = finished
            } else {
                handoffInbox.markTerminal(requestId: finished.requestId, fallbackPayload: finished)
                recentRequests = handoffInbox.displayPayloads()
                enqueuePendingCancellation(for: finished)
                presentNextQueuedHandoffIfIdle()
            }
        } else {
            handoffInbox.markTerminal(requestId: finished.requestId, fallbackPayload: finished)
            recentRequests = handoffInbox.displayPayloads()
            presentNextQueuedHandoffIfIdle()
        }
    }

    public func submitPostDismiss(status: CompletionStatus) {
        guard !isSubmittingPostDismiss, let bound = postDismissRequest else { return }
        guard pairedPeers.first?.ed25519PublicKey == bound.peerId else {
            postDismissRequest = nil
            handoffInbox.markTerminal(requestId: bound.requestId, fallbackPayload: bound)
            recentRequests = handoffInbox.displayPayloads()
            showToast("Paired Mac changed — old handoff discarded", isError: true)
            presentNextQueuedHandoffIfIdle()
            return
        }
        guard tunnelState == .ready,
              let current = currentRelaySession,
              presentation.canSubmitAction(
                  for: bound,
                  activeSessionPeerId: current.peer.ed25519PublicKey,
                  activePrimaryPeerId: pairedPeers.first?.ed25519PublicKey
              )
        else {
            showToast("Not connected to \(bound.peerName) — retry when reconnected", isError: true)
            return
        }
        guard let submission = postDismissSubmission.beginSubmission(
            sessionToken: current.token,
            requestId: bound.requestId,
            status: status
        ) else {
            return
        }
        let session = current.session
        let submissionId = submission.submissionId

        actionAckTimeoutTask?.cancel()
        actionAckTimeoutTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 5_000_000_000)
            guard !Task.isCancelled else { return }
            await MainActor.run {
                guard let self,
                      self.postDismissSubmission.clearIfMatching(submissionId: submissionId) != nil
                else {
                    return
                }
                self.actionAckTimeoutTask = nil
                self.showToast("Mac did not confirm yet — tap again to retry", isError: true)
            }
        }

        Task {
            do {
                try await session.sendControl(
                    .actionCompleted(requestId: bound.requestId, status: status, secretPayload: nil)
                )
            } catch {
                guard self.postDismissSubmission.clearIfMatching(submissionId: submissionId) != nil else {
                    return
                }
                self.actionAckTimeoutTask?.cancel()
                self.actionAckTimeoutTask = nil
                showToast("Failed to send status: \(error.localizedDescription)", isError: true)
            }
        }
    }

    private func canClaimStream(
        authority: LaunchForwardingAuthority,
        sessionToken: UUID
    ) -> Bool {
        guard currentRelaySession?.token == sessionToken,
              currentRelaySession?.peer.ed25519PublicKey == authority.peerId,
              activeStreams.count < MuxConstants.maxConcurrentStreams
        else {
            return false
        }
        return presentation.canClaimForwardingStream(
            authority: authority,
            activePrimaryPeerId: pairedPeers.first?.ed25519PublicKey
        )
    }

    private func markProxyReadyNow(
        authority explicitAuthority: LaunchForwardingAuthority? = nil
    ) async {
        guard let relay = currentRelaySession,
              let authority = explicitAuthority ?? presentation.activeForwardingAuthority,
              relay.peer.ed25519PublicKey == authority.peerId,
              presentation.canClaimForwardingStream(
                  authority: authority,
                  activePrimaryPeerId: pairedPeers.first?.ed25519PublicKey
              )
        else {
            return
        }
        let session = relay.session
        let sessionToken = relay.token
        await proxy.markTunnelReady(
            for: .owned(token: authority.ownerToken, epoch: authority.ownerEpoch)
        ) { [weak self] port, localConn in
            guard let self else {
                localConn.close()
                return
            }
            await self.bridgeLocalConnection(
                localConn,
                port: port,
                authority: authority,
                session: session,
                sessionToken: sessionToken
            )
        }
    }

    private func bridgeLocalConnection(
        _ localConn: LoopbackTCPConnection,
        port: UnprivilegedPort,
        authority: LaunchForwardingAuthority,
        session: E2EMultiplexedSession,
        sessionToken: UUID
    ) async {
        var createdWriter: LoopbackStreamWriter?
        guard let claimed = await LoopbackStreamBridge.reserveAndClaimStream(
            localConnection: localConn,
            port: port,
            authority: authority,
            session: session,
            allocateStreamId: {
                let sid = self.nextStreamId
                self.nextStreamId &+= 2
                if self.nextStreamId == 0 { self.nextStreamId = 1 }
                return sid
            },
            canClaim: {
                self.canClaimStream(authority: authority, sessionToken: sessionToken)
            },
            registerClaimed: { streamId, handle in
                let writer = LoopbackStreamWriter(
                    connection: localConn,
                    onBytesWritten: { delta in
                        await session.sendWindowUpdate(handle: handle, creditDelta: delta)
                    },
                    onWriteFinished: { [weak self] in
                        let retiredHandle: StreamHandle? = await MainActor.run {
                            guard let self,
                                  self.currentRelaySession?.token == sessionToken,
                                  var stream = self.activeStreams[streamId],
                                  stream.handle == handle
                            else {
                                return nil
                            }
                            stream.remoteWriteEOF = true
                            let shouldRetireNow = stream.localReadEOF
                            if shouldRetireNow {
                                self.activeStreams.removeValue(forKey: streamId)
                                stream.connection.close()
                                return handle
                            } else {
                                self.activeStreams[streamId] = stream
                                return nil
                            }
                        }
                        if let retiredHandle {
                            await session.retireStreamAfterDrain(retiredHandle)
                        }
                    },
                    onWriteFailed: { [weak self] _ in
                        await MainActor.run {
                            guard let self,
                                  let removed = self.activeStreams[streamId],
                                  removed.handle == handle
                            else {
                                return
                            }
                            self.activeStreams.removeValue(forKey: streamId)
                            removed.connection.close()
                            Task {
                                await session.abortStream(handle: handle, errorCode: 502)
                            }
                        }
                    }
                )
                createdWriter = writer
                self.activeStreams[streamId] = ManagedStream(
                    sessionToken: sessionToken,
                    proxyOwnerToken: authority.ownerToken,
                    handle: handle,
                    connection: localConn,
                    writer: writer
                )
            }
        ), let writer = createdWriter else {
            return
        }

        let streamId = claimed.streamId
        let handle = claimed.handle
        do {
            try await session.sendStreamOpen(handle: handle, payload: claimed.openPayload)

            for await chunk in localConn.startReading() {
                guard !Task.isCancelled,
                      currentRelaySession?.token == sessionToken,
                      activeStreams[streamId]?.handle == handle
                else {
                    break
                }
                try await session.sendStreamData(handle: handle, data: chunk)
            }

            guard currentRelaySession?.token == sessionToken,
                  var stream = activeStreams[streamId],
                  stream.handle == handle
            else {
                return
            }
            stream.localReadEOF = true
            let shouldRetireNow = stream.remoteWriteEOF
            if shouldRetireNow {
                activeStreams.removeValue(forKey: streamId)
                stream.connection.close()
            } else {
                activeStreams[streamId] = stream
            }
            await session.sendStreamFin(handle: handle)
            if shouldRetireNow {
                await writer.cancel()
                await session.retireStreamAfterDrain(handle)
            }
        } catch {
            if activeStreams[streamId]?.handle == handle {
                activeStreams.removeValue(forKey: streamId)
            }
            localConn.close()
            await writer.cancel()
            await session.abortStream(handle: handle, errorCode: 500)
        }
    }

    private func handleIncomingFrame(
        _ frame: MuxFrame,
        session: E2EMultiplexedSession,
        sessionToken: UUID
    ) async {
        guard currentRelaySession?.token == sessionToken else {
            return
        }

        switch frame.frameType {
        case .control:
            guard let msg = try? JSONDecoder().decode(ControlMessage.self, from: frame.payload) else {
                return
            }
            switch msg {
            case .hello:
                tunnelState = .ready
                await markProxyReadyNow()
                schedulePendingFetchPump()
                schedulePendingCancellationPump()
            case let .openUrl(payload):
                guard let sessionPeer = currentRelaySession?.peer else {
                    return
                }
                let sessionPeerKey = sessionPeer.ed25519PublicKey
                if pendingFetchQueue.resolve(requestId: payload.requestId, macShortId: sessionPeerKey.shortID) != nil {
                    pendingHandoff = pendingFetchQueue.firstTarget
                }
                let bound = PeerBoundHandoff(peerId: sessionPeerKey, peerName: sessionPeer.name, payload: payload)
                let acceptResult = handoffInbox.acceptPush(
                    requestId: payload.requestId,
                    peerId: sessionPeerKey,
                    expiresAt: payload.expiresAt,
                    payload: bound
                )
                recentRequests = handoffInbox.displayPayloads()
                switch acceptResult {
                case .accepted:
                    try? await session.sendControl(.openUrlAck(requestId: payload.requestId))
                    let idle = (presentation.isIdle && handoffInbox.currentlyPresentedRequestId == nil)
                    if idle,
                       payload.sourceApp == "iOSLauncher",
                       let pendingPort = pendingLauncherPort,
                       let expectedPort = try? UnprivilegedPort(pendingPort),
                       let directAuth = DirectLoopbackLaunchAuthorization(handoff: bound, expectedPort: expectedPort),
                       handoffInbox.selectForPresentation(requestId: payload.requestId)
                    {
                        pendingLauncherPort = nil
                        directLaunchSafari(authorizing: directAuth)
                    } else {
                        presentNextQueuedHandoffIfIdle()
                    }
                case .duplicate:
                    try? await session.sendControl(.openUrlAck(requestId: payload.requestId))
                case .peerMismatch, .capacityExceeded:
                    return
                }
            case let .requestDetails(requestId, status, openUrl):
                let sessionPeer = currentRelaySession?.peer
                _ = pendingFetchQueue.resolve(
                    requestId: requestId,
                    macShortId: sessionPeer?.ed25519PublicKey.shortID
                )
                pendingHandoff = pendingFetchQueue.firstTarget
                switch status {
                case .ok:
                    if let openUrl, let sessionPeer {
                        let bound = PeerBoundHandoff(
                            peerId: sessionPeer.ed25519PublicKey,
                            peerName: sessionPeer.name,
                            payload: openUrl
                        )
                        beginFlow(for: bound, requirePreLaunchConfirm: true)
                    }
                case .expired:
                    showToast("Link (\(requestId)) has expired", isError: true)
                case .unknown:
                    showToast("Request (\(requestId)) not found", isError: true)
                }
            case let .portList(ports, scope, skipped):
                activePorts = ports
                portObservationScope = scope
                portSkippedCount = skipped
            case let .callbackObserved(requestId, _, _, hasOAuthError, statusCode, outcome):
                guard let sessionPeerKey = currentRelaySession?.peer.ed25519PublicKey else {
                    return
                }
                let resolvedOutcome: CallbackOutcomeKind = outcome ?? (
                    hasOAuthError ? .oauthDenied : ((statusCode ?? 200) >= 400 ? .httpError : .succeeded)
                )
                switch presentation.resolveCallbackObserved(
                    requestId: requestId,
                    fromPeer: sessionPeerKey,
                    outcome: resolvedOutcome
                ) {
                case .ignore:
                    if (resolvedOutcome == .succeeded || resolvedOutcome == .oauthDenied),
                       let queued = handoffInbox.activePayload(for: requestId),
                       queued.peerId == sessionPeerKey
                    {
                        recordBoundedID(
                            requestId,
                            into: &callbackCompletedRequestIDs,
                            order: &callbackCompletedOrder
                        )
                        handoffInbox.markTerminal(requestId: requestId, fallbackPayload: queued)
                        recentRequests = handoffInbox.displayPayloads()
                    }
                case .showHttpError:
                    showToast("Callback server returned HTTP \(statusCode ?? 500)", isError: true)
                case let .cancelInFlightLaunch(token, bound, isError):
                    recordBoundedID(
                        requestId,
                        into: &callbackCompletedRequestIDs,
                        order: &callbackCompletedOrder
                    )
                    closeStreamsAndStopProxy(forOwnerToken: token.ownerToken)
                    handoffInbox.markTerminal(requestId: requestId, fallbackPayload: bound)
                    recentRequests = handoffInbox.displayPayloads()
                    showToast(isError ? "Authentication cancelled" : "Auth callback sent to Mac", isError: isError)
                    presentNextQueuedHandoffIfIdle()
                case let .completeActiveSafari(presented, isError):
                    // Record terminal callback synchronously BEFORE sleeping so early Done taps skip PostDismissView.
                    recordBoundedID(
                        requestId,
                        into: &callbackCompletedRequestIDs,
                        order: &callbackCompletedOrder
                    )
                    let delayNs: UInt64 = isError ? 350_000_000 : 500_000_000
                    let toastText = isError ? "Authentication cancelled" : "Auth callback sent to Mac"
                    Task { [weak self] in
                        try? await Task.sleep(nanoseconds: delayNs)
                        await MainActor.run {
                            guard let self,
                                  self.activeSafariPresentation?.launchToken == presented.launchToken,
                                  self.activeSafariPresentation?.peerId == sessionPeerKey
                            else {
                                return
                            }
                            self.safariDidDismiss(for: presented.launchToken, completedViaCallback: true)
                            self.showToast(toastText, isError: isError)
                        }
                    }
                case let .completePostDismiss(bound, isError):
                    recordBoundedID(
                        requestId,
                        into: &callbackCompletedRequestIDs,
                        order: &callbackCompletedOrder
                    )
                    if postDismissSubmission.clearIfMatching(requestId: requestId) != nil {
                        actionAckTimeoutTask?.cancel()
                        actionAckTimeoutTask = nil
                    }
                    pendingCancellations.removeValue(forKey: requestId)
                    if pendingCancellations.isEmpty {
                        cancellationRetryTask?.cancel()
                        cancellationRetryTask = nil
                    }
                    handoffInbox.markTerminal(requestId: requestId, fallbackPayload: bound)
                    recentRequests = handoffInbox.displayPayloads()
                    showToast(isError ? "Authentication cancelled" : "Auth callback sent to Mac", isError: isError)
                    presentNextQueuedHandoffIfIdle()
                case let .completePreLaunch(bound, isError):
                    recordBoundedID(
                        requestId,
                        into: &callbackCompletedRequestIDs,
                        order: &callbackCompletedOrder
                    )
                    handoffInbox.markTerminal(requestId: requestId, fallbackPayload: bound)
                    recentRequests = handoffInbox.displayPayloads()
                    showToast(isError ? "Authentication cancelled" : "Auth callback sent to Mac", isError: isError)
                    presentNextQueuedHandoffIfIdle()
                }
            case let .actionAck(requestId, finalStatus):
                guard let sessionPeerKey = currentRelaySession?.peer.ed25519PublicKey else {
                    return
                }
                pendingCancellations.removeValue(forKey: requestId)
                if pendingCancellations.isEmpty {
                    cancellationRetryTask?.cancel()
                    cancellationRetryTask = nil
                }
                let fallback = [activeSafariRequest, presentation.inFlightHandoff, preLaunchRequest, postDismissRequest]
                    .compactMap { $0 }
                    .first { $0.requestId == requestId && $0.peerId == sessionPeerKey }
                if handoffInbox.activePayload(for: requestId)?.peerId == sessionPeerKey || fallback != nil {
                    handoffInbox.markTerminal(requestId: requestId, fallbackPayload: fallback)
                    recentRequests = handoffInbox.displayPayloads()
                }

                var handled = false
                if let activeSafari = activeSafariPresentation,
                   activeSafari.requestId == requestId,
                   activeSafari.peerId == sessionPeerKey
                {
                    recordBoundedID(requestId, into: &callbackCompletedRequestIDs, order: &callbackCompletedOrder)
                    safariDidDismiss(for: activeSafari.launchToken, completedViaCallback: true)
                    handled = true
                } else if let cancelled = presentation.consumeInFlightLaunch(
                    matchingRequestId: requestId,
                    peerId: sessionPeerKey
                ) {
                    recordBoundedID(requestId, into: &callbackCompletedRequestIDs, order: &callbackCompletedOrder)
                    closeStreamsAndStopProxy(forOwnerToken: cancelled.token.ownerToken)
                    handled = true
                } else if presentation.clearPreLaunchIfMatching(requestId: requestId, peerId: sessionPeerKey) != nil {
                    handled = true
                }
                if postDismissSubmission.clearIfMatching(requestId: requestId) != nil
                    || (postDismissRequest?.requestId == requestId && postDismissRequest?.peerId == sessionPeerKey)
                {
                    actionAckTimeoutTask?.cancel()
                    actionAckTimeoutTask = nil
                    if postDismissRequest?.requestId == requestId && postDismissRequest?.peerId == sessionPeerKey {
                        postDismissRequest = nil
                    }
                    handled = true
                }
                if handled {
                    switch finalStatus {
                    case .completed:
                        showToast("Completion confirmed by Mac", isError: false)
                    case .cancelled:
                        showToast("Cancellation confirmed by Mac", isError: false)
                    case .expired:
                        showToast("Request expired on Mac", isError: true)
                    }
                    presentNextQueuedHandoffIfIdle()
                }
            case let .setRoutingMode(mode):
                routingMode = mode
            default:
                break
            }
        case .streamData:
            let streamId = frame.streamId
            guard let stream = activeStreams[streamId], stream.sessionToken == sessionToken else {
                return
            }
            let enqueued = await stream.writer.enqueueData(frame.payload)
            if !enqueued {
                if activeStreams[streamId]?.handle == stream.handle {
                    activeStreams.removeValue(forKey: streamId)
                }
                stream.connection.close()
                await stream.writer.cancel()
                await session.abortStream(handle: stream.handle, errorCode: 502)
            }
        case .streamFin:
            let streamId = frame.streamId
            guard let stream = activeStreams[streamId], stream.sessionToken == sessionToken else {
                return
            }
            await stream.writer.enqueueFinishWrite()
        case .streamRst:
            let streamId = frame.streamId
            if let removed = activeStreams.removeValue(forKey: streamId) {
                removed.connection.close()
                await removed.writer.cancel()
                await session.closeStream(removed.handle)
            }
        default:
            break
        }
    }

    public func showToast(_ text: String, isError: Bool) {
        toastMessage = ToastMessage(text: text, isError: isError)
    }
}
