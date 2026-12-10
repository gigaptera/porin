import AppKit
import CryptoKit
import Foundation
import Observation
import PorinCrypto
import SharedKit

@MainActor
@Observable
public final class MacAppState {
    public static let shared = MacAppState()

    public private(set) var identity: Ed25519IdentityKeyPair
    public private(set) var pairedPeers: [PairedPeer] = []
    public var relayHost: String = "porin.gigaptera.com"
    public var routingMode: RoutingMode = .auto
    public var idleThresholdSeconds: TimeInterval = PresenceEvaluator.defaultIdleThresholdSeconds
    public var preferredBrowserBundleID: String = "com.google.Chrome"
    public private(set) var installedBrowsers: [FallbackBrowser] = []
    public private(set) var defaultHandlerBundleID: String?
    public private(set) var tunnelState: TunnelConnectionState = .disconnected
    public private(set) var scannedPorts: PortScanResult = PortScanResult(ports: [], skippedCount: 0)
    public private(set) var liveSnapshot: PresenceSnapshot
    public private(set) var activePairingTicket: PairingTicket?
    public private(set) var pairingExpiresAt: Date?
    public private(set) var lastBannerMessage: String?

    public var effectiveRelayHost: String {
        pairedPeers.first?.relayHost ?? relayHost
    }

    private struct ActiveRelaySession {
        let token: UUID
        let peer: PairedPeer
        let session: E2EMultiplexedSession
        var peerHelloReceived: Bool = false
        var peerInboxGeneration: String? = nil
    }

    private struct ManagedStream {
        let sessionToken: UUID
        let dialId: UUID
        let handle: StreamHandle
        let requestId: String
        let connection: LoopbackTCPConnection
        let writer: LoopbackStreamWriter
        var localReadEOF = false
        var remoteWriteEOF = false
        var drainTask: Task<Void, Never>?
    }

    private struct PendingStreamOpen {
        let dialId: UUID
        let sessionToken: UUID
        let handle: StreamHandle
        let requestId: String?
        let writer: LoopbackStreamWriter
        var clientPrefix: Data = Data()
        let task: Task<Void, Never>
    }

    private struct TerminalReceipt {
        let recipientPeerId: Ed25519PublicKey
        let finalStatus: AuthoritativeRequestStatus
    }

    private struct ActiveTapState {
        let requestId: String
        let port: UInt16
        let tap: NonMutatingHttpTap
        var clientPrefix = Data()
        var serverPrefix = Data()
        var emitted = false
    }

    private let keyStore: AppKeyStore
    private let peerStoreCoordinator: PeerStoreCoordinator
    private let grantStore = ForwardGrantStore()
    private let stateMachine = RequestStateMachine()
    private var identityBootstrapped = false
    private var peerStoreRevision: UInt64 = 0
    private var inFlightRevocations: [Ed25519PublicKey: Int] = [:]
    private var peerRevocationCount: [Ed25519PublicKey: UInt64] = [:]
    private var urlQueue = ColdStartURLQueue()
    private var urlDrainTask: Task<Void, Never>?

    private static let maxPendingRequests = 32
    private var pendingHandoffs = PendingPushQueue<OpenUrlPayload>(maxCapacity: MacAppState.maxPendingRequests)
    private var pendingRequestDetailsReplies = PendingControlReplyQueue(maxCapacity: 64)
    private var requestExpiryTasks: [String: Task<Void, Never>] = [:]
    private var terminalReceipts: [String: TerminalReceipt] = [:]
    private var terminalReceiptOrder: [String] = []
    @ObservationIgnored
    private lazy var pushPump = BackpressurePumpDriver { [weak self] in
        await self?.stepPendingPushPump() ?? .drained
    }
    @ObservationIgnored
    private lazy var requestDetailsReplyPump = BackpressurePumpDriver { [weak self] in
        await self?.stepPendingRequestDetailsReply() ?? .drained
    }
    private var activePairingAttemptToken: PairingAttemptToken?
    private var activePairingSecret: String?
    private var pairingTask: Task<Void, Never>?
    private var socketServer: LocalSocketServer?
    private var relayTask: Task<Void, Never>?
    private var currentRelaySession: ActiveRelaySession?
    private var portPollTask: Task<Void, Never>?
    private var activeStreams: [UInt32: ManagedStream] = [:]
    private var pendingStreamOpens: [UInt32: PendingStreamOpen] = [:]
    private var activeTaps: [UInt32: ActiveTapState] = [:]

    public init() {
        let initialIdentity = Ed25519IdentityKeyPair()
        self.identity = initialIdentity
        let serviceID = Bundle.main.bundleIdentifier ?? "com.gigaptera.porin.mac"
        let store = AppKeyStore(
            service: serviceID,
            fallbackDirectoryURL: ControlSocketEndpoint.defaultKeyStoreURL(),
            preferKeychain: true
        )
        self.keyStore = store
        self.peerStoreCoordinator = PeerStoreCoordinator(store: store)
        if let configuredHost = (Bundle.main.object(forInfoDictionaryKey: "PorinRelayHost") as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !configuredHost.isEmpty,
           !configuredHost.contains("$(")
        {
            self.relayHost = configuredHost
        }

        let snapshot = PresenceEvaluator.captureLiveSnapshot()
        self.liveSnapshot = snapshot
        if snapshot.onlineAwakeDisplayCount == 0 {
            self.routingMode = .phone
        }
        self.installedBrowsers = DefaultBrowserRouter.installedFallbackBrowsers()
        if let first = installedBrowsers.first {
            self.preferredBrowserBundleID = first.bundleIdentifier
        }
        self.defaultHandlerBundleID = DefaultBrowserRouter.currentSystemDefaultHTTPHandlerBundleID()

        Task {
            await bootstrap()
        }
    }

    public var isDefaultHTTPBrowser: Bool {
        guard let selfID = Bundle.main.bundleIdentifier else { return false }
        return defaultHandlerBundleID == selfID
    }

    public var selectedFallbackBrowser: FallbackBrowser? {
        installedBrowsers.first { $0.bundleIdentifier == preferredBrowserBundleID }
            ?? installedBrowsers.first
    }

    public var presenceDecision: RoutingDestination {
        PresenceEvaluator.evaluate(
            mode: routingMode,
            snapshot: liveSnapshot,
            idleThresholdSeconds: idleThresholdSeconds
        )
    }

    private func applyPeerSnapshot(_ snapshot: PeerStoreSnapshot) {
        guard snapshot.revision >= peerStoreRevision else { return }
        peerStoreRevision = snapshot.revision
        pairedPeers = snapshot.peers.filter { inFlightRevocations[$0.ed25519PublicKey, default: 0] == 0 }
    }

    private func bootstrap() async {
        do {
            if let existing = try await keyStore.loadIdentity() {
                self.identity = existing
            } else {
                try await keyStore.saveIdentity(identity)
            }
            let snapshot = try await peerStoreCoordinator.recoverAndLoadPeers()
            applyPeerSnapshot(snapshot)
            self.identityBootstrapped = true
            if let primaryRelay = pairedPeers.first?.relayHost, !primaryRelay.isEmpty {
                self.relayHost = primaryRelay
            }
        } catch {
            self.identityBootstrapped = false
            self.lastBannerMessage = "KeyStore error: \(error.localizedDescription)"
        }

        startLocalSocketServer()
        refreshPortsAndPresence()
        startPortPollingLoop()
        if identityBootstrapped {
            reconnectRelayIfPaired()
        }

        urlQueue.markReady()
        drainOSURLQueueIfNeeded()
    }

    private func startLocalSocketServer() {
        let server = LocalSocketServer { [weak self] request in
            guard let self else {
                return IPCResponse(ok: false, status: "hostNotReady", error: "App shutting down")
            }
            return await self.handleIPCRequest(request)
        }
        do {
            try server.start()
            self.socketServer = server
        } catch {
            self.lastBannerMessage = "IPC socket failed: \(error.localizedDescription)"
        }
    }

    private func startPortPollingLoop() {
        portPollTask?.cancel()
        portPollTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 5_000_000_000)
                self?.refreshPortsAndPresence()
            }
        }
    }

    public func refreshPortsAndPresence() {
        scannedPorts = LibprocPortScanner.scanLoopbackListeners()
        liveSnapshot = PresenceEvaluator.captureLiveSnapshot()
        defaultHandlerBundleID = DefaultBrowserRouter.currentSystemDefaultHTTPHandlerBundleID()
        installedBrowsers = DefaultBrowserRouter.installedFallbackBrowsers()

        if let session = currentRelaySession?.session {
            let ports = scannedPorts
            Task {
                try? await session.sendControl(
                    .portList(
                        ports: ports.ports,
                        observationScope: ports.observationScope,
                        skippedCount: ports.skippedCount
                    )
                )
            }
        }
    }

    public func generatePairingTicket(
        relayOverride: String? = nil,
        macNameOverride: String? = nil
    ) -> PairingTicket? {
        guard identityBootstrapped else {
            lastBannerMessage = "Identity key store unavailable; cannot issue pairing ticket"
            return nil
        }
        var bytes = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            return nil
        }
        let hex = bytes.map { String(format: "%02x", $0) }.joined()
        let host = (relayOverride?.isEmpty == false) ? relayOverride! : relayHost
        let name = (macNameOverride?.isEmpty == false) ? macNameOverride! : Host.current().localizedName ?? "Mac"

        let expiresAt = Date().addingTimeInterval(300)
        guard (try? PairingTicket(
            macPublicKey: identity.publicKey,
            pairingSecret: hex,
            relayHost: host,
            macName: name
        )) != nil else {
            return nil
        }
        guard let attemptToken = peerStoreCoordinator.tryBeginPairingAttempt() else {
            lastBannerMessage = "Finalizing previous pairing save — try again"
            return nil
        }
        guard let ticket = try? PairingTicket(
            macPublicKey: identity.publicKey,
            pairingSecret: hex,
            relayHost: host,
            macName: name,
            pairAttemptId: attemptToken.wireAttemptId
        ) else {
            return nil
        }
        let baselineRevocations = peerRevocationCount
        self.activePairingAttemptToken = attemptToken
        self.activePairingSecret = hex
        self.activePairingTicket = ticket
        self.pairingExpiresAt = expiresAt
        startPairingListener(
            attemptToken: attemptToken,
            ticket: ticket,
            expectedSecret: hex,
            expiresAt: expiresAt,
            baselineRevocations: baselineRevocations
        )
        return ticket
    }

    private func teardownActiveSession() {
        relayTask?.cancel()
        relayTask = nil

        let oldSessionToken = currentRelaySession?.token
        let oldSession = currentRelaySession?.session
        currentRelaySession = nil

        for (_, pending) in pendingStreamOpens {
            pending.task.cancel()
            let writer = pending.writer
            Task { await writer.cancel() }
        }
        pendingStreamOpens.removeAll()

        for (_, stream) in activeStreams {
            stream.drainTask?.cancel()
            stream.connection.close()
            let writer = stream.writer
            Task { await writer.cancel() }
        }
        activeStreams.removeAll()
        activeTaps.removeAll()

        tunnelState = .disconnected
        if let oldSessionToken {
            pushPump.resetSession(matching: oldSessionToken)
            requestDetailsReplyPump.resetSession(matching: oldSessionToken)
            pendingHandoffs.requeueUnacknowledged(sessionToken: oldSessionToken)
            pendingRequestDetailsReplies.removeAll(forSession: oldSessionToken)
        }

        if let oldSession {
            Task {
                await oldSession.close()
            }
        }
    }

    private func startPairingListener(
        attemptToken: PairingAttemptToken,
        ticket: PairingTicket,
        expectedSecret: String,
        expiresAt: Date,
        baselineRevocations: [Ed25519PublicKey: UInt64]
    ) {
        pairingTask?.cancel()
        teardownActiveSession()

        let localId = identity
        let macName = ticket.macName ?? Host.current().localizedName ?? "Mac"
        let relayHost = ticket.relayHost

        pairingTask = Task { [weak self] in
            let wsURL: URL
            do {
                wsURL = try RelayAuthToken.signedWebSocketURL(
                    relayHost: relayHost,
                    role: .mac,
                    macPublicKey: localId.publicKey,
                    clientIdentity: localId,
                    mode: .pair,
                    peerPublicKey: nil,
                    pairAttemptId: ticket.pairAttemptId
                )
            } catch {
                await MainActor.run {
                    self?.finishPairingAttempt(
                        attemptToken: attemptToken,
                        expectedSecret: expectedSecret,
                        bannerMessage: "Pairing relay error: \(error.localizedDescription)",
                        wasCancelled: Task.isCancelled
                    )
                }
                return
            }

            let wsChannel = WebSocketTransportChannel(url: wsURL)
            await wsChannel.start()
            do {
                let accepted = try await PairingWireSession.acceptSinglePairing(
                    channel: wsChannel,
                    localIdentity: localId,
                    expectedSecret: expectedSecret,
                    macName: macName,
                    expiresAt: expiresAt,
                    onVerifyAndCommit: { [weak self] peerPublicKey, deviceName in
                        guard let self else {
                            return .failure(TransportError.pairingRejected("Host shutting down"))
                        }
                        return await self.verifyAndCommitPairing(
                            attemptToken: attemptToken,
                            expectedSecret: expectedSecret,
                            peerPublicKey: peerPublicKey,
                            deviceName: deviceName,
                            relayHost: relayHost,
                            baselineRevocations: baselineRevocations
                        )
                    }
                )
                if accepted != nil {
                    try? await Task.sleep(nanoseconds: 150_000_000)
                }
                await wsChannel.close()

                guard let self else { return }
                let banner: String? = (accepted == nil && self.lastBannerMessage == nil)
                    ? "Pairing ticket expired or rejected"
                    : nil
                self.finishPairingAttempt(
                    attemptToken: attemptToken,
                    expectedSecret: expectedSecret,
                    bannerMessage: banner,
                    wasCancelled: Task.isCancelled
                )
            } catch {
                await wsChannel.close()
                guard let self else { return }
                let banner: String?
                if !Task.isCancelled, case TransportError.pairingRejected = error {
                    banner = "Pairing ticket expired or rejected"
                } else {
                    banner = nil
                }
                self.finishPairingAttempt(
                    attemptToken: attemptToken,
                    expectedSecret: expectedSecret,
                    bannerMessage: banner,
                    wasCancelled: Task.isCancelled
                )
            }
        }
    }

    private func finishPairingAttempt(
        attemptToken: PairingAttemptToken,
        expectedSecret: String,
        bannerMessage: String?,
        wasCancelled: Bool
    ) {
        guard activePairingAttemptToken == attemptToken, activePairingSecret == expectedSecret else {
            return
        }
        clearPairingTicketIfMatching(attemptToken: attemptToken, expectedSecret: expectedSecret)
        if let bannerMessage {
            lastBannerMessage = bannerMessage
        }
        if !wasCancelled && !pairedPeers.isEmpty {
            reconnectRelayIfPaired()
        }
    }

    private func verifyAndCommitPairing(
        attemptToken: PairingAttemptToken,
        expectedSecret: String,
        peerPublicKey: Ed25519PublicKey,
        deviceName: String,
        relayHost: String,
        baselineRevocations: [Ed25519PublicKey: UInt64]
    ) async -> Result<Void, Error> {
        guard activePairingAttemptToken == attemptToken,
              activePairingSecret == expectedSecret
        else {
            return .failure(TransportError.pairingRejected("Pairing attempt superseded"))
        }
        let expectedRevocationSeq = baselineRevocations[peerPublicKey, default: 0]
        guard inFlightRevocations[peerPublicKey, default: 0] == 0,
              peerRevocationCount[peerPublicKey, default: 0] == expectedRevocationSeq
        else {
            return .failure(TransportError.pairingRejected("Peer was revoked"))
        }

        let peer = PairedPeer(
            name: deviceName,
            ed25519PublicKey: peerPublicKey,
            relayHost: relayHost
        )
        let commitResult: PeerStoreCommitResult
        do {
            commitResult = try await peerStoreCoordinator.commitPairingPeer(
                peer,
                makePrimary: true,
                attemptToken: attemptToken,
                expectedRevocationSequence: expectedRevocationSeq,
                holdFinalizationUntilReleased: true
            )
        } catch {
            if error is PeerStoreError || (activePairingAttemptToken == attemptToken && activePairingSecret == expectedSecret) {
                lastBannerMessage = "Failed to save paired peer: \(error.localizedDescription)"
            }
            return .failure(error)
        }
        defer {
            peerStoreCoordinator.finishFinalizingPairingAttempt(attemptToken)
        }
        guard peerRevocationCount[peerPublicKey, default: 0] == expectedRevocationSeq,
              inFlightRevocations[peerPublicKey, default: 0] == 0
        else {
            do {
                let removed = try await peerStoreCoordinator.removePeer(
                    publicKey: peerPublicKey,
                    recordRevocation: false
                )
                applyPeerSnapshot(removed)
            } catch {
                lastBannerMessage = "Peer store recovery failed after revocation: \(error.localizedDescription)"
                tunnelState = .restartRequired(reason: "Peer revocation recovery failed")
                return .failure(PeerStoreError.rollbackRecoveryFailed(
                    reason: "Peer revoked during pairing",
                    underlyingDescription: error.localizedDescription
                ))
            }
            return .failure(TransportError.pairingRejected("Peer revoked during pairing"))
        }
        guard activePairingAttemptToken == attemptToken,
              activePairingSecret == expectedSecret
        else {
            do {
                if let restored = try await peerStoreCoordinator.rollbackPairingCommit(
                    receipt: commitResult.rollbackReceipt
                ) {
                    applyPeerSnapshot(restored)
                }
            } catch {
                lastBannerMessage = "Peer store recovery failed after supersession: \(error.localizedDescription)"
                tunnelState = .restartRequired(reason: "Peer store recovery failed")
                return .failure(PeerStoreError.rollbackRecoveryFailed(
                    reason: "Pairing attempt superseded",
                    underlyingDescription: error.localizedDescription
                ))
            }
            return .failure(TransportError.pairingRejected("Pairing attempt superseded"))
        }
        applyPeerSnapshot(commitResult.snapshot)
        self.relayHost = relayHost
        lastBannerMessage = nil
        return .success(())
    }

    private func clearPairingTicketIfMatching(attemptToken: PairingAttemptToken, expectedSecret: String) {
        guard activePairingAttemptToken == attemptToken, activePairingSecret == expectedSecret else { return }
        activePairingAttemptToken = nil
        activePairingSecret = nil
        activePairingTicket = nil
        pairingExpiresAt = nil
    }

    public func revokePeer(_ peer: PairedPeer) {
        let peerKey = peer.ed25519PublicKey
        inFlightRevocations[peerKey, default: 0] += 1
        let revocationSeq = peerStoreCoordinator.beginPeerRevocation(publicKey: peerKey)
        peerRevocationCount[peerKey] = revocationSeq
        pairedPeers.removeAll { $0.ed25519PublicKey == peerKey }

        let revokedReceiptIDs = terminalReceipts.compactMap { (reqId, receipt) in
            receipt.recipientPeerId == peerKey ? reqId : nil
        }
        for reqId in revokedReceiptIDs {
            terminalReceipts.removeValue(forKey: reqId)
        }
        let revokedReceiptSet = Set(revokedReceiptIDs)
        terminalReceiptOrder.removeAll { revokedReceiptSet.contains($0) }

        let revokedEntries = pendingHandoffs.removeAll(forPeerId: peerKey)
        pendingRequestDetailsReplies.removeAll(forPeerId: peerKey)
        let revokedReqIDs = Set(revokedEntries.map(\.requestId))
        for reqId in revokedReqIDs {
            requestExpiryTasks.removeValue(forKey: reqId)?.cancel()
        }

        if currentRelaySession?.peer.ed25519PublicKey == peerKey {
            teardownActiveSession()
        } else {
            for (sid, pending) in pendingStreamOpens where pending.requestId.map({ revokedReqIDs.contains($0) }) == true {
                pendingStreamOpens.removeValue(forKey: sid)
                pending.task.cancel()
                let writer = pending.writer
                Task { await writer.cancel() }
                let handle = pending.handle
                if let current = currentRelaySession, current.token == pending.sessionToken {
                    Task { await current.session.abortStream(handle: handle, errorCode: 403) }
                }
            }
            for (sid, stream) in activeStreams where revokedReqIDs.contains(stream.requestId) {
                activeStreams.removeValue(forKey: sid)
                activeTaps.removeValue(forKey: sid)
                stream.drainTask?.cancel()
                stream.connection.close()
                let writer = stream.writer
                Task { await writer.cancel() }
                let handle = stream.handle
                if let current = currentRelaySession, current.token == stream.sessionToken {
                    Task { await current.session.abortStream(handle: handle, errorCode: 200) }
                }
            }
        }

        Task { [weak self] in
            guard let self else { return }
            let grantReqIDs = await self.grantStore.revokeAll(forPeerId: peerKey)
            for reqId in revokedReqIDs.union(grantReqIDs) {
                self.requestExpiryTasks.removeValue(forKey: reqId)?.cancel()
                _ = await self.stateMachine.tryCancel(requestId: reqId)
            }
            do {
                let snapshot = try await self.peerStoreCoordinator.removePeer(
                    publicKey: peerKey,
                    revocationSequence: revocationSeq,
                    recordRevocation: true,
                    fromTrackedRevocation: true
                )
                let remaining = (self.inFlightRevocations[peerKey] ?? 1) - 1
                if remaining <= 0 {
                    self.inFlightRevocations.removeValue(forKey: peerKey)
                } else {
                    self.inFlightRevocations[peerKey] = remaining
                }
                self.applyPeerSnapshot(snapshot)
            } catch {
                self.lastBannerMessage = "Failed to persist peer revocation: \(error.localizedDescription)"
                self.tunnelState = .restartRequired(reason: "Peer revocation save failed")
            }
        }

        if currentRelaySession == nil && !pairedPeers.isEmpty {
            reconnectRelayIfPaired()
        }
    }

    public func reconnectRelayIfPaired() {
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
        let host = primaryPeer.relayHost

        tunnelState = .connecting
        relayTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { break }
                guard self.pairedPeers.first?.id == primaryPeer.id else { break }

                let sessionToken = UUID()
                var sessionToClose: E2EMultiplexedSession?

                do {
                    let wsURL = try RelayAuthToken.signedWebSocketURL(
                        relayHost: host,
                        role: .mac,
                        macPublicKey: localId.publicKey,
                        clientIdentity: localId,
                        mode: .session,
                        peerPublicKey: primaryPeer.ed25519PublicKey
                    )
                    let wsChannel = WebSocketTransportChannel(url: wsURL)
                    await wsChannel.start()
                    let session = E2EMultiplexedSession(
                        channel: wsChannel,
                        role: .mac,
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
                    self.pushPump.activateSession(sessionToken)
                    self.requestDetailsReplyPump.activateSession(sessionToken)
                    self.tunnelState = .handshaking

                    let macName = Host.current().localizedName ?? "Mac"
                    try await session.establishAndRun(onEstablished: { [weak self] establishedSession in
                        await MainActor.run {
                            guard let self, self.currentRelaySession?.token == sessionToken else { return }
                            self.tunnelState = .ready
                            Task {
                                try? await establishedSession.sendControl(
                                    .hello(protocolVersion: 1, deviceName: macName, capabilities: ["dualstack", "link"])
                                )
                                try? await establishedSession.sendControl(
                                    .portList(
                                        ports: self.scannedPorts.ports,
                                        observationScope: self.scannedPorts.observationScope,
                                        skippedCount: self.scannedPorts.skippedCount
                                    )
                                )
                            }
                        }
                    }, onControlQueueSpaceAvailable: { [weak self] in
                        await MainActor.run {
                            self?.requestDetailsReplyPump.notifyQueueSpaceAvailable(forSession: sessionToken)
                            self?.pushPump.notifyQueueSpaceAvailable(forSession: sessionToken)
                        }
                    }) { [weak self] frame in
                        await self?.handleIncomingFrame(
                            frame,
                            peer: primaryPeer,
                            session: session,
                            sessionToken: sessionToken
                        )
                    }
                } catch {
                    // Handled below in shared cleanup & backoff.
                }

                if let sessionToClose {
                    await sessionToClose.close()
                }
                self.cleanupSessionScopedState(sessionToken: sessionToken)
                if Task.isCancelled || self.pairedPeers.first?.id != primaryPeer.id {
                    break
                }
                self.tunnelState = .reconnecting
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }
    }

    private func cleanupSessionScopedState(sessionToken: UUID) {
        if currentRelaySession?.token == sessionToken {
            currentRelaySession = nil
        }
        pushPump.resetSession(matching: sessionToken)
        requestDetailsReplyPump.resetSession(matching: sessionToken)
        pendingHandoffs.requeueUnacknowledged(sessionToken: sessionToken)
        pendingRequestDetailsReplies.removeAll(forSession: sessionToken)
        for (sid, pending) in pendingStreamOpens where pending.sessionToken == sessionToken {
            pending.task.cancel()
            pendingStreamOpens.removeValue(forKey: sid)
            let writer = pending.writer
            Task { await writer.cancel() }
        }
        for (sid, stream) in activeStreams where stream.sessionToken == sessionToken {
            stream.drainTask?.cancel()
            stream.connection.close()
            activeStreams.removeValue(forKey: sid)
            activeTaps.removeValue(forKey: sid)
            let writer = stream.writer
            Task { await writer.cancel() }
        }
    }

    public func handleIncomingOSURLs(_ urls: [URL]) {
        urlQueue.enqueue(urls)
        drainOSURLQueueIfNeeded()
    }

    private func drainOSURLQueueIfNeeded() {
        guard urlQueue.isReadyForDispatch, urlDrainTask == nil else { return }
        urlDrainTask = Task { [weak self] in
            defer { self?.urlDrainTask = nil }
            while let self, !Task.isCancelled, let url = self.urlQueue.popNext() {
                await self.routeIncomingOSURL(url)
            }
        }
    }

    private func routeIncomingOSURL(_ url: URL) async {
        liveSnapshot = PresenceEvaluator.captureLiveSnapshot()
        let destination = presenceDecision
        if destination == .desktopBrowser {
            do {
                try await DefaultBrowserRouter.openLocally(url: url, preferred: selectedFallbackBrowser)
            } catch {
                lastBannerMessage = "Local browser open failed: \(error.localizedDescription)"
            }
            return
        }

        let res = await createAndDispatchRequest(
            rawURL: url.absoluteString,
            title: url.host(),
            note: nil,
            copyCode: nil,
            companionPorts: [],
            sourceApp: "BrowserRouter",
            requiresAck: false,
            secretPrompt: nil,
            pushToPeer: true
        )
        if !res.ok {
            lastBannerMessage = res.error ?? "Phone handoff failed"
        }
    }

    public func sendLocalPortToPhone(_ portItem: DiscoveredPort) {
        let raw = "http://localhost:\(portItem.port)"
        Task {
            let res = await createAndDispatchRequest(
                rawURL: raw,
                title: portItem.processName,
                note: nil,
                copyCode: nil,
                companionPorts: [],
                sourceApp: "MenuBar",
                requiresAck: false,
                secretPrompt: nil,
                pushToPeer: true
            )
            if !res.ok {
                lastBannerMessage = res.error ?? "Failed to send localhost preview"
            }
        }
    }

    public func sendClipboardURLToPhone() {
        guard let str = NSPasteboard.general.string(forType: .string)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !str.isEmpty
        else {
            lastBannerMessage = "No URL in clipboard"
            return
        }
        Task {
            let res = await createAndDispatchRequest(
                rawURL: str,
                title: "Clipboard URL",
                note: nil,
                copyCode: nil,
                companionPorts: [],
                sourceApp: "Clipboard",
                requiresAck: false,
                secretPrompt: nil,
                pushToPeer: true
            )
            if !res.ok {
                lastBannerMessage = res.error ?? "URL validation failed"
            }
        }
    }

    private func handleIPCRequest(_ req: IPCRequest) async -> IPCResponse {
        switch req.action {
        case .status:
            return IPCResponse(
                ok: true,
                status: identityBootstrapped ? "ready" : "keyStoreError",
                macShortId: identity.publicKey.shortID,
                macPublicKey: identity.publicKey.base64URL,
                relayHost: effectiveRelayHost,
                routingMode: routingMode,
                tunnelState: String(describing: tunnelState)
            )
        case .ports:
            refreshPortsAndPresence()
            return IPCResponse(
                ok: true,
                status: "ok",
                ports: scannedPorts.ports,
                observationScope: scannedPorts.observationScope,
                skippedCount: scannedPorts.skippedCount
            )
        case .pair:
            guard let ticket = generatePairingTicket(relayOverride: req.relayHost, macNameOverride: req.macName) else {
                return IPCResponse(ok: false, status: "error", error: "Failed to generate pairing ticket")
            }
            return IPCResponse(
                ok: true,
                status: "pairingOpen",
                expiresAt: pairingExpiresAt,
                pairingTicket: ticket.formattedURL().absoluteString,
                macShortId: identity.publicKey.shortID,
                macPublicKey: identity.publicKey.base64URL,
                relayHost: ticket.relayHost
            )
        case .link, .open:
            guard let rawURL = req.url else {
                return IPCResponse(ok: false, status: "badRequest", error: "Missing url")
            }
            if let rawTimeout = req.timeoutSeconds, IPCBounds.validatedTimeoutSeconds(rawTimeout) == nil {
                return IPCResponse(
                    ok: false,
                    status: "badArguments",
                    error: "Invalid timeoutSeconds (must be \(IPCBounds.minTimeoutSeconds)...\(IPCBounds.maxTimeoutSeconds))"
                )
            }
            let shouldPush = (req.action == .open) ? true : (req.push ?? false)
            let created = await createAndDispatchRequest(
                rawURL: rawURL,
                title: req.title,
                note: req.note,
                copyCode: req.copyCode,
                companionPorts: req.companionPorts ?? [],
                sourceApp: "CLI",
                requiresAck: req.wait ?? false,
                secretPrompt: nil,
                pushToPeer: shouldPush
            )
            guard created.ok, let reqId = created.requestId else {
                return created
            }
            if req.wait == true {
                let boundedTimeout = IPCBounds.validatedTimeoutSeconds(req.timeoutSeconds ?? IPCBounds.defaultTimeoutSeconds)
                    ?? IPCBounds.defaultTimeoutSeconds
                let waitResult = await stateMachine.waitForTerminal(requestId: reqId, timeoutSeconds: boundedTimeout)
                return ipcResponse(
                    for: waitResult,
                    requestId: reqId,
                    link: created.link,
                    deepLink: created.deepLink,
                    expiresAt: created.expiresAt
                )
            }
            return created
        case .wait:
            guard let reqId = req.requestId else {
                return IPCResponse(ok: false, status: "badRequest", error: "Missing requestId")
            }
            if let rawTimeout = req.timeoutSeconds, IPCBounds.validatedTimeoutSeconds(rawTimeout) == nil {
                return IPCResponse(
                    ok: false,
                    status: "badArguments",
                    error: "Invalid timeoutSeconds (must be \(IPCBounds.minTimeoutSeconds)...\(IPCBounds.maxTimeoutSeconds))"
                )
            }
            let boundedTimeout = IPCBounds.validatedTimeoutSeconds(req.timeoutSeconds ?? IPCBounds.defaultTimeoutSeconds)
                ?? IPCBounds.defaultTimeoutSeconds
            let waitResult = await stateMachine.waitForTerminal(requestId: reqId, timeoutSeconds: boundedTimeout)
            return ipcResponse(for: waitResult, requestId: reqId)
        }
    }

    private func createAndDispatchRequest(
        rawURL: String,
        title: String?,
        note: String?,
        copyCode: String?,
        companionPorts: [UInt16],
        sourceApp: String?,
        requiresAck: Bool,
        secretPrompt: String?,
        pushToPeer: Bool
    ) async -> IPCResponse {
        await pruneExpiredRequests()
        let activeCandidate = currentRelaySession?.peer.ed25519PublicKey
        let recipientPeer: PairedPeer?
        if let activeCandidate,
           inFlightRevocations[activeCandidate, default: 0] == 0,
           let matched = pairedPeers.first(where: { $0.ed25519PublicKey == activeCandidate })
        {
            recipientPeer = matched
        } else {
            recipientPeer = pairedPeers.first { inFlightRevocations[$0.ed25519PublicKey, default: 0] == 0 }
        }
        guard let recipientPeer else {
            return IPCResponse(ok: false, status: "notPaired", error: "No paired iPhone; run porin pair first")
        }
        guard pendingHandoffs.totalOccupancy < Self.maxPendingRequests else {
            return IPCResponse(ok: false, status: "rateLimited", error: "Too many active requests")
        }

        let validated: ValidatedHandoffURL
        do {
            validated = try ValidatedHandoffURL(rawURL)
        } catch {
            return IPCResponse(ok: false, status: "rejectedURL", error: "URL rejected: \(error)")
        }

        let bindPlan: ProxyBindPlan
        var expectedCallbackPaths: [UInt16: String] = [:]

        do {
            if validated.isLoopback, let primary = validated.loopbackPort {
                var companions = Set<UnprivilegedPort>()
                for raw in companionPorts {
                    companions.insert(try PortPolicy.validateLoopbackPort(raw, isCompanion: true))
                }
                bindPlan = .localhostPreview(primary: primary, explicitCompanions: companions)
            } else {
                let extracted = try RedirectUriPortExtractor.extract(from: validated.url)
                let ports = Set(extracted.map(\.port))
                for item in extracted {
                    expectedCallbackPaths[item.port.rawValue] = item.path
                }
                bindPlan = .externalAuth(callbackPorts: ports)
            }
        } catch {
            return IPCResponse(ok: false, status: "rejectedPort", error: "Port rejected: \(error)")
        }

        let reqId = "req_" + UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(16).lowercased()
        let expiresAt = Date().addingTimeInterval(900) // 15 min TTL
        let recipientKey = recipientPeer.ed25519PublicKey

        var grant: ForwardGrant?
        if !bindPlan.allowedPorts.isEmpty {
            grant = try? ForwardGrant(
                peerId: recipientKey,
                requestId: reqId,
                bindPlan: bindPlan,
                expectedCallbackPaths: expectedCallbackPaths,
                expiresAt: expiresAt
            )
        }

        let payload = OpenUrlPayload(
            requestId: reqId,
            url: validated,
            bindPlan: bindPlan,
            grant: grant,
            sourceApp: sourceApp,
            title: title,
            note: note,
            copyCode: copyCode,
            requiresAck: requiresAck,
            secretPrompt: secretPrompt,
            expiresAt: expiresAt
        )

        do {
            try ControlMessage.validateOpenUrlEnvelopeSizes(payload)
        } catch {
            return IPCResponse(ok: false, status: "payloadTooLarge", error: "Handoff payload exceeds control frame limit")
        }

        guard pendingHandoffs.reserveSlot(requestId: reqId) else {
            return IPCResponse(ok: false, status: "rateLimited", error: "Too many active requests")
        }
        var committedToQueue = false
        defer {
            if !committedToQueue {
                pendingHandoffs.releaseReservation(requestId: reqId)
            }
        }

        if let grant {
            await grantStore.register(grant)
        }
        await stateMachine.register(requestId: reqId, expiresAt: expiresAt)

        // Re-verify recipient trust after suspensions before making the request deliverable.
        guard inFlightRevocations[recipientKey, default: 0] == 0,
              pairedPeers.contains(where: { $0.ed25519PublicKey == recipientKey })
        else {
            await grantStore.revokeAll(forRequestId: reqId)
            _ = await stateMachine.tryCancel(requestId: reqId)
            return IPCResponse(ok: false, status: "peerRevoked", error: "Recipient peer was revoked")
        }

        let expiryTask = Task { [weak self] in
            let delaySec = max(0.05, expiresAt.timeIntervalSinceNow)
            try? await Task.sleep(nanoseconds: UInt64(delaySec * 1_000_000_000))
            guard !Task.isCancelled else { return }
            await self?.terminateRequest(reqId, markCancelled: false, markExpired: true)
        }

        _ = pendingHandoffs.register(
            requestId: reqId,
            recipientPeerId: recipientKey,
            expiresAt: expiresAt,
            payload: payload,
            pushToPeer: pushToPeer
        )
        committedToQueue = true
        requestExpiryTasks[reqId] = expiryTask

        if pushToPeer {
            schedulePendingPushPump()
        }

        let shortID = identity.publicKey.shortID
        let linkHost = recipientPeer.relayHost
        let universalLink = "https://\(linkHost)/r/\(shortID)/\(reqId)"
        let deepLink = "porin://r/\(shortID)/\(reqId)"

        return IPCResponse(
            ok: true,
            status: "issued",
            requestId: reqId,
            link: universalLink,
            deepLink: deepLink,
            expiresAt: expiresAt,
            macShortId: shortID
        )
    }

    private func schedulePendingPushPump() {
        pushPump.schedule()
    }

    private func stepPendingPushPump() async -> BackpressurePumpDriver.StepOutcome {
        guard tunnelState == .ready,
              let current = currentRelaySession,
              current.peerHelloReceived
        else {
            return .drained
        }
        let sessionToken = current.token
        let peerKey = current.peer.ed25519PublicKey
        guard let reqId = pendingHandoffs.deliverableRequestIDs(for: peerKey).first,
              let entry = pendingHandoffs.claimForPush(
                  requestId: reqId,
                  sessionPeer: peerKey,
                  sessionToken: sessionToken
              )
        else {
            return .drained
        }
        do {
            try await current.session.sendControl(.openUrl(entry.payload))
            return .sent
        } catch let error as MuxFrameError {
            if case .payloadTooLarge = error {
                await terminateRequest(reqId, markCancelled: true)
                return .sent
            }
            pendingHandoffs.restoreQueuedIfMatching(requestId: reqId, sessionToken: sessionToken)
            return .backpressure
        } catch is EncodingError {
            await terminateRequest(reqId, markCancelled: true)
            return .sent
        } catch {
            pendingHandoffs.restoreQueuedIfMatching(requestId: reqId, sessionToken: sessionToken)
            return .backpressure
        }
    }

    private func schedulePendingRequestDetailsPump() {
        requestDetailsReplyPump.schedule()
    }

    private func stepPendingRequestDetailsReply() async -> BackpressurePumpDriver.StepOutcome {
        guard tunnelState == .ready,
              let current = currentRelaySession
        else {
            return .drained
        }
        let sessionToken = current.token
        let peerKey = current.peer.ed25519PublicKey
        guard let replyTarget = pendingRequestDetailsReplies.popNext(forSession: sessionToken) else {
            return .drained
        }
        guard replyTarget.peerId == peerKey else {
            return .sent
        }

        let now = Date()
        let response: ControlMessage
        if let entry = pendingHandoffs.entry(for: replyTarget.requestId, recipientPeer: peerKey) {
            if entry.expiresAt > now {
                response = .requestDetails(requestId: replyTarget.requestId, status: .ok, openUrl: entry.payload)
            } else {
                await terminateRequest(replyTarget.requestId, markCancelled: false, markExpired: true)
                response = .requestDetails(requestId: replyTarget.requestId, status: .expired, openUrl: nil)
            }
        } else if let receipt = terminalReceipts[replyTarget.requestId],
                  receipt.recipientPeerId == peerKey,
                  receipt.finalStatus == .expired
        {
            response = .requestDetails(requestId: replyTarget.requestId, status: .expired, openUrl: nil)
        } else {
            response = .requestDetails(requestId: replyTarget.requestId, status: .unknown, openUrl: nil)
        }

        do {
            try await current.session.sendControl(response)
            return .sent
        } catch let error as MuxFrameError {
            if case .payloadTooLarge = error {
                await terminateRequest(replyTarget.requestId, markCancelled: true)
                do {
                    try await current.session.sendControl(
                        .requestDetails(requestId: replyTarget.requestId, status: .unknown, openUrl: nil)
                    )
                    return .sent
                } catch {
                    return .backpressure
                }
            }
            if currentRelaySession?.token == sessionToken {
                pendingRequestDetailsReplies.requeueFront(replyTarget)
            }
            return .backpressure
        } catch is EncodingError {
            await terminateRequest(replyTarget.requestId, markCancelled: true)
            do {
                try await current.session.sendControl(
                    .requestDetails(requestId: replyTarget.requestId, status: .unknown, openUrl: nil)
                )
                return .sent
            } catch {
                return .backpressure
            }
        } catch {
            if currentRelaySession?.token == sessionToken {
                pendingRequestDetailsReplies.requeueFront(replyTarget)
            }
            return .backpressure
        }
    }

    private func authoritativeStatus(for outcome: HandoffOutcome) -> AuthoritativeRequestStatus {
        outcomeStatusIsSuccess(outcome) ? .completed : .cancelled
    }

    private func authoritativeStatus(for state: RequestLifecycleState) -> AuthoritativeRequestStatus {
        switch state {
        case let .completed(outcome):
            return authoritativeStatus(for: outcome)
        case .cancelled:
            return .cancelled
        case .pending, .expired:
            return .expired
        }
    }

    private func recordTerminalReceipt(
        requestId: String,
        peerId: Ed25519PublicKey,
        finalStatus: AuthoritativeRequestStatus
    ) {
        terminalReceipts[requestId] = TerminalReceipt(recipientPeerId: peerId, finalStatus: finalStatus)
        if !terminalReceiptOrder.contains(requestId) {
            terminalReceiptOrder.append(requestId)
        }
        while terminalReceiptOrder.count > RequestStateMachine.maxRetainedTerminalEntries {
            let evicted = terminalReceiptOrder.removeFirst()
            terminalReceipts.removeValue(forKey: evicted)
        }
    }

    private func terminateRequest(
        _ requestId: String,
        markCancelled: Bool,
        markExpired: Bool = false,
        drainingCallbackStreamId: UInt32? = nil
    ) async {
        let removedEntry = pendingHandoffs.remove(requestId: requestId)
        requestExpiryTasks.removeValue(forKey: requestId)?.cancel()

        var terminalStatus: AuthoritativeRequestStatus?
        if markCancelled {
            switch await stateMachine.tryCancel(requestId: requestId) {
            case .transitioned:
                terminalStatus = .cancelled
            case let .alreadyTerminated(existing):
                terminalStatus = authoritativeStatus(for: existing)
            case .unknownRequest:
                break
            }
        } else if markExpired {
            switch await stateMachine.tryExpire(requestId: requestId) {
            case .transitioned:
                terminalStatus = .expired
            case let .alreadyTerminated(existing):
                terminalStatus = authoritativeStatus(for: existing)
            case .unknownRequest:
                break
            }
        }
        if let peerId = removedEntry?.recipientPeerId, let terminalStatus {
            recordTerminalReceipt(
                requestId: requestId,
                peerId: peerId,
                finalStatus: terminalStatus
            )
        }
        await grantStore.revokeAll(forRequestId: requestId)

        // Synchronously snapshot and remove owned dials/streams BEFORE any suspension point.
        var handlesToAbort: [(sessionToken: UUID, handle: StreamHandle)] = []
        var writersToCancel: [LoopbackStreamWriter] = []
        for (sid, pending) in pendingStreamOpens where pending.requestId == requestId {
            pendingStreamOpens.removeValue(forKey: sid)
            pending.task.cancel()
            writersToCancel.append(pending.writer)
            handlesToAbort.append((pending.sessionToken, pending.handle))
        }

        var drainingTarget: (sessionToken: UUID, handle: StreamHandle)?
        for (sid, stream) in activeStreams where stream.requestId == requestId {
            if let drainingCallbackStreamId, sid == drainingCallbackStreamId {
                if stream.drainTask == nil {
                    var updated = stream
                    let expectedToken = stream.sessionToken
                    let expectedDialId = stream.dialId
                    let expectedHandle = stream.handle
                    updated.drainTask = Task { [weak self] in
                        try? await Task.sleep(nanoseconds: 1_000_000_000)
                        guard !Task.isCancelled, let self else { return }
                        if self.activeStreams[sid]?.sessionToken == expectedToken,
                           self.activeStreams[sid]?.dialId == expectedDialId
                        {
                            await self.closeManagedStream(
                                streamId: sid,
                                resetErrorCode: 200,
                                expectedDialId: expectedDialId
                            )
                        }
                    }
                    activeStreams[sid] = updated
                    drainingTarget = (stream.sessionToken, expectedHandle)
                }
            } else {
                activeStreams.removeValue(forKey: sid)
                activeTaps.removeValue(forKey: sid)
                stream.drainTask?.cancel()
                stream.connection.close()
                writersToCancel.append(stream.writer)
                handlesToAbort.append((stream.sessionToken, stream.handle))
            }
        }

        for writer in writersToCancel {
            await writer.cancel()
        }

        if let current = currentRelaySession {
            for item in handlesToAbort where item.sessionToken == current.token {
                await current.session.abortStream(handle: item.handle, errorCode: 200)
            }
            if let drainingTarget, drainingTarget.sessionToken == current.token {
                await current.session.setStreamDrainDeadline(
                    handle: drainingTarget.handle,
                    timeoutNanoseconds: 1_000_000_000
                )
            }
        }
    }

    private func closeManagedStream(
        streamId: UInt32,
        resetErrorCode: UInt16?,
        explicitSession: E2EMultiplexedSession? = nil,
        expectedDialId: UUID? = nil
    ) async {
        var handleToClose: StreamHandle?
        var writersToCancel: [LoopbackStreamWriter] = []
        if let expectedDialId {
            if pendingStreamOpens[streamId]?.dialId == expectedDialId,
               let pending = pendingStreamOpens.removeValue(forKey: streamId)
            {
                pending.task.cancel()
                writersToCancel.append(pending.writer)
                handleToClose = pending.handle
            }
            if activeStreams[streamId]?.dialId == expectedDialId,
               let stream = activeStreams.removeValue(forKey: streamId)
            {
                stream.drainTask?.cancel()
                stream.connection.close()
                writersToCancel.append(stream.writer)
                activeTaps.removeValue(forKey: streamId)
                handleToClose = stream.handle
            }
        } else {
            if let pending = pendingStreamOpens.removeValue(forKey: streamId) {
                pending.task.cancel()
                writersToCancel.append(pending.writer)
                handleToClose = pending.handle
            }
            activeTaps.removeValue(forKey: streamId)
            if let stream = activeStreams.removeValue(forKey: streamId) {
                stream.drainTask?.cancel()
                stream.connection.close()
                writersToCancel.append(stream.writer)
                handleToClose = stream.handle
            }
        }
        for writer in writersToCancel {
            await writer.cancel()
        }
        guard let handleToClose else { return }
        let targetSession = explicitSession ?? currentRelaySession?.session
        if let targetSession {
            if let code = resetErrorCode {
                await targetSession.abortStream(handle: handleToClose, errorCode: code)
            } else {
                await targetSession.closeStream(handleToClose)
            }
        }
    }

    private func ipcResponse(
        for waitResult: RequestWaitResult,
        requestId: String,
        link: String? = nil,
        deepLink: String? = nil,
        expiresAt: Date? = nil
    ) -> IPCResponse {
        switch waitResult {
        case let .completed(outcome):
            let completed = outcomeStatusIsSuccess(outcome)
            return IPCResponse(
                ok: completed,
                status: completed ? "completed" : "cancelled",
                requestId: requestId,
                link: link,
                deepLink: deepLink,
                expiresAt: expiresAt,
                outcome: outcome
            )
        case .cancelled:
            return IPCResponse(
                ok: false,
                status: "cancelled",
                requestId: requestId,
                link: link,
                deepLink: deepLink,
                error: "Request was cancelled"
            )
        case .expired:
            return IPCResponse(
                ok: false,
                status: "expired",
                requestId: requestId,
                link: link,
                deepLink: deepLink,
                error: "Request has expired"
            )
        case .unknownRequest:
            return IPCResponse(ok: false, status: "unknownRequest", requestId: requestId, error: "Unknown requestId")
        case .timedOut:
            return IPCResponse(
                ok: false,
                status: "timeout",
                requestId: requestId,
                link: link,
                deepLink: deepLink,
                expiresAt: expiresAt,
                error: "Timed out waiting for iPhone completion"
            )
        }
    }

    private func outcomeStatusIsSuccess(_ outcome: HandoffOutcome) -> Bool {
        CallbackDecision.outcomeStatusIsSuccess(outcome)
    }

    private func handleIncomingFrame(
        _ frame: MuxFrame,
        peer: PairedPeer,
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
            case let .hello(_, _, _, inboxGeneration):
                if var sessionState = currentRelaySession, sessionState.token == sessionToken {
                    sessionState.peerHelloReceived = true
                    sessionState.peerInboxGeneration = inboxGeneration
                    currentRelaySession = sessionState
                }
                tunnelState = .ready
                _ = pendingHandoffs.reconcilePeerInboxGeneration(
                    peerId: peer.ed25519PublicKey,
                    inboxGeneration: inboxGeneration
                )
                schedulePendingPushPump()
            case let .openUrlAck(requestId):
                _ = pendingHandoffs.acknowledgeReceipt(
                    requestId: requestId,
                    fromPeer: peer.ed25519PublicKey,
                    inboxGeneration: currentRelaySession?.peerInboxGeneration
                )
            case let .getRequest(requestId):
                _ = pendingRequestDetailsReplies.enqueue(
                    requestId: requestId,
                    sessionToken: sessionToken,
                    peerId: peer.ed25519PublicKey
                )
                schedulePendingRequestDetailsPump()
            case let .actionCompleted(requestId, status, _):
                if let entry = pendingHandoffs.entry(for: requestId, recipientPeer: peer.ed25519PublicKey) {
                    let outcome = HandoffOutcome.userConfirmed(status: status)
                    let res = await stateMachine.tryComplete(requestId: requestId, outcome: outcome)
                    let finalStatus: AuthoritativeRequestStatus
                    switch res {
                    case .transitioned:
                        finalStatus = authoritativeStatus(for: outcome)
                        recordTerminalReceipt(
                            requestId: requestId,
                            peerId: entry.recipientPeerId,
                            finalStatus: finalStatus
                        )
                        await terminateRequest(requestId, markCancelled: false)
                    case let .alreadyTerminated(existing):
                        finalStatus = authoritativeStatus(for: existing)
                        recordTerminalReceipt(
                            requestId: requestId,
                            peerId: entry.recipientPeerId,
                            finalStatus: finalStatus
                        )
                    case .unknownRequest:
                        return
                    }
                    try? await session.sendControl(.actionAck(requestId: requestId, finalStatus: finalStatus))
                } else if let receipt = terminalReceipts[requestId], receipt.recipientPeerId == peer.ed25519PublicKey {
                    // Authoritative idempotent retry ack for already-terminated request owned by this peer.
                    try? await session.sendControl(.actionAck(requestId: requestId, finalStatus: receipt.finalStatus))
                }
            case let .requestLocalhostPreview(port):
                guard (try? PortPolicy.validateLoopbackPort(port, isCompanion: true)) != nil else {
                    return
                }
                let matchedName = scannedPorts.ports.first(where: { $0.port == port })?.processName ?? "localhost:\(port)"
                _ = await createAndDispatchRequest(
                    rawURL: "http://localhost:\(port)",
                    title: matchedName,
                    note: nil,
                    copyCode: nil,
                    companionPorts: [],
                    sourceApp: "iOSLauncher",
                    requiresAck: false,
                    secretPrompt: nil,
                    pushToPeer: true
                )
            case let .setRoutingMode(mode):
                routingMode = mode
            case let .ping(sentAtMs):
                try? await session.sendControl(.pong(sentAtMs: sentAtMs))
            default:
                break
            }
        case .streamOpen:
            let streamId = frame.streamId
            guard activeStreams[streamId] == nil, pendingStreamOpens[streamId] == nil else {
                return
            }
            guard activeStreams.count + pendingStreamOpens.count < MuxConstants.maxConcurrentStreams else {
                await session.rejectUnregisteredStream(streamId, errorCode: 429)
                return
            }
            guard let open = try? StreamOpenPayload.decode(frame.payload) else {
                await session.rejectUnregisteredStream(streamId, errorCode: 400)
                return
            }
            let streamHandle: StreamHandle
            do {
                streamHandle = try await session.reserveStreamSlot(streamId)
            } catch {
                await session.rejectUnregisteredStream(streamId, errorCode: 429)
                return
            }

            let resolvedRequestId = await grantStore.requestId(forGrantId: open.grantId)
            guard currentRelaySession?.token == sessionToken else {
                await session.abortStream(handle: streamHandle, errorCode: 409)
                return
            }
            guard activeStreams[streamId] == nil, pendingStreamOpens[streamId] == nil else {
                await session.abortStream(handle: streamHandle, errorCode: 409)
                return
            }

            let dialId = UUID()
            let writer = LoopbackStreamWriter(
                onBytesWritten: { delta in
                    await session.sendWindowUpdate(handle: streamHandle, creditDelta: delta)
                },
                onWriteFinished: { [weak self] in
                    let retiredHandle: StreamHandle? = await MainActor.run {
                        guard let self,
                              self.currentRelaySession?.token == sessionToken,
                              var stream = self.activeStreams[streamId],
                              stream.dialId == dialId
                        else {
                            return nil
                        }
                        stream.remoteWriteEOF = true
                        let shouldRetireNow = stream.localReadEOF
                        if shouldRetireNow {
                            stream.drainTask?.cancel()
                            self.activeStreams.removeValue(forKey: streamId)
                            self.activeTaps.removeValue(forKey: streamId)
                            stream.connection.close()
                            return streamHandle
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
                    await self?.closeManagedStream(
                        streamId: streamId,
                        resetErrorCode: 502,
                        explicitSession: session,
                        expectedDialId: dialId
                    )
                }
            )
            let openTask = Task<Void, Never> { [weak self] in
                guard let self else {
                    await writer.cancel()
                    return
                }
                do {
                    let (grant, conn) = try await MacLoopbackDialer.authorizeAndDial(
                        grantId: open.grantId,
                        peerId: peer.ed25519PublicKey,
                        port: open.targetPort.rawValue,
                        grantStore: self.grantStore
                    )
                    guard !Task.isCancelled,
                          self.currentRelaySession?.token == sessionToken,
                          self.pendingStreamOpens[streamId]?.dialId == dialId,
                          self.pendingHandoffs.entry(for: grant.requestId) != nil,
                          let ownedPending = self.pendingStreamOpens.removeValue(forKey: streamId)
                    else {
                        if self.pendingStreamOpens[streamId]?.dialId == dialId {
                            self.pendingStreamOpens.removeValue(forKey: streamId)
                            await session.abortStream(handle: streamHandle, errorCode: 499)
                        }
                        await writer.cancel()
                        conn.close()
                        return
                    }

                    self.activeStreams[streamId] = ManagedStream(
                        sessionToken: sessionToken,
                        dialId: dialId,
                        handle: streamHandle,
                        requestId: grant.requestId,
                        connection: conn,
                        writer: writer
                    )
                    if let expectedPath = grant.expectedCallbackPaths[open.targetPort.rawValue] {
                        var tap = ActiveTapState(
                            requestId: grant.requestId,
                            port: open.targetPort.rawValue,
                            tap: NonMutatingHttpTap(expectedPath: expectedPath)
                        )
                        tap.clientPrefix = ownedPending.clientPrefix
                        self.activeTaps[streamId] = tap
                    }

                    await writer.attachConnection(conn)

                    Task { [weak self] in
                        for await chunk in conn.startReading() {
                            guard let self else { break }
                            guard !Task.isCancelled,
                                  self.currentRelaySession?.token == sessionToken,
                                  self.activeStreams[streamId]?.dialId == dialId
                            else {
                                break
                            }

                            if var tapState = self.activeTaps[streamId], !tapState.emitted {
                                if tapState.serverPrefix.count < 8192 {
                                    tapState.serverPrefix.append(chunk.prefix(8192 - tapState.serverPrefix.count))
                                }
                                if let obs = tapState.tap.inspectExchange(
                                    clientToServer: tapState.clientPrefix,
                                    serverToClient: tapState.serverPrefix
                                ) {
                                    tapState.emitted = true
                                    self.activeTaps[streamId] = tapState
                                    if obs.isPositiveCallback || obs.hasOAuthError {
                                        let outcome = HandoffOutcome.callbackObserved(
                                            port: tapState.port,
                                            matchedPath: obs.matchedPath,
                                            hasOAuthError: obs.hasOAuthError
                                        )
                                        let res = await self.stateMachine.tryComplete(
                                            requestId: tapState.requestId,
                                            outcome: outcome
                                        )
                                        let decision = CallbackDecision.resolve(
                                            transition: res,
                                            observation: obs,
                                            requestId: tapState.requestId,
                                            port: tapState.port
                                        )
                                        switch decision {
                                        case let .emitCallbackAndTerminate(msg, finalStatus):
                                            self.recordTerminalReceipt(
                                                requestId: tapState.requestId,
                                                peerId: peer.ed25519PublicKey,
                                                finalStatus: finalStatus
                                            )
                                            try? await session.sendControl(msg)
                                            await self.terminateRequest(
                                                tapState.requestId,
                                                markCancelled: false,
                                                drainingCallbackStreamId: streamId
                                            )
                                        case let .emitAlreadyTerminatedAck(msg, finalStatus):
                                            self.recordTerminalReceipt(
                                                requestId: tapState.requestId,
                                                peerId: peer.ed25519PublicKey,
                                                finalStatus: finalStatus
                                            )
                                            try? await session.sendControl(msg)
                                        case .ignore:
                                            break
                                        }
                                    } else if case .pending = await self.stateMachine.currentState(for: tapState.requestId) {
                                        try? await session.sendControl(
                                            .callbackObserved(
                                                requestId: tapState.requestId,
                                                port: tapState.port,
                                                matchedPath: obs.matchedPath,
                                                hasOAuthError: obs.hasOAuthError,
                                                statusCode: obs.statusCode,
                                                outcome: .httpError
                                            )
                                        )
                                    }
                                } else {
                                    self.activeTaps[streamId] = tapState
                                }
                            }

                            do {
                                try await session.sendStreamData(handle: streamHandle, data: chunk)
                            } catch {
                                await self.closeManagedStream(
                                    streamId: streamId,
                                    resetErrorCode: 500,
                                    explicitSession: session,
                                    expectedDialId: dialId
                                )
                                return
                            }
                        }

                        guard let self,
                              self.currentRelaySession?.token == sessionToken,
                              var stream = self.activeStreams[streamId],
                              stream.dialId == dialId
                        else {
                            return
                        }
                        stream.localReadEOF = true
                        let shouldRetireNow = stream.remoteWriteEOF
                        if shouldRetireNow {
                            stream.drainTask?.cancel()
                            self.activeStreams.removeValue(forKey: streamId)
                            self.activeTaps.removeValue(forKey: streamId)
                            stream.connection.close()
                        } else {
                            self.activeStreams[streamId] = stream
                        }
                        await session.sendStreamFin(handle: streamHandle)
                        if shouldRetireNow {
                            await session.retireStreamAfterDrain(streamHandle)
                        }
                    }
                } catch {
                    if self.pendingStreamOpens[streamId]?.dialId == dialId {
                        self.pendingStreamOpens.removeValue(forKey: streamId)
                        if self.currentRelaySession?.token == sessionToken {
                            await session.abortStream(handle: streamHandle, errorCode: 403)
                        } else {
                            await session.closeStream(streamHandle)
                        }
                    }
                    await writer.cancel()
                }
            }
            pendingStreamOpens[streamId] = PendingStreamOpen(
                dialId: dialId,
                sessionToken: sessionToken,
                handle: streamHandle,
                requestId: resolvedRequestId,
                writer: writer,
                task: openTask
            )
        case .streamData:
            let streamId = frame.streamId
            let targetWriter: LoopbackStreamWriter?
            let targetDialId: UUID?
            if let existing = activeStreams[streamId], existing.sessionToken == sessionToken {
                targetWriter = existing.writer
                targetDialId = existing.dialId
                if var tapState = activeTaps[streamId], !tapState.emitted, tapState.clientPrefix.count < 8192 {
                    tapState.clientPrefix.append(frame.payload.prefix(8192 - tapState.clientPrefix.count))
                    activeTaps[streamId] = tapState
                }
            } else if var pending = pendingStreamOpens[streamId], pending.sessionToken == sessionToken {
                targetWriter = pending.writer
                targetDialId = pending.dialId
                if pending.clientPrefix.count < 8192 {
                    pending.clientPrefix.append(frame.payload.prefix(8192 - pending.clientPrefix.count))
                    pendingStreamOpens[streamId] = pending
                }
            } else {
                targetWriter = nil
                targetDialId = nil
            }
            guard let targetWriter, let targetDialId else {
                return
            }
            let enqueued = await targetWriter.enqueueData(frame.payload)
            if !enqueued {
                await closeManagedStream(
                    streamId: streamId,
                    resetErrorCode: 502,
                    explicitSession: session,
                    expectedDialId: targetDialId
                )
            }
        case .streamFin:
            let streamId = frame.streamId
            if let existing = activeStreams[streamId], existing.sessionToken == sessionToken {
                await existing.writer.enqueueFinishWrite()
            } else if let pending = pendingStreamOpens[streamId], pending.sessionToken == sessionToken {
                await pending.writer.enqueueFinishWrite()
            }
        case .streamRst:
            await closeManagedStream(streamId: frame.streamId, resetErrorCode: nil, explicitSession: session)
        default:
            break
        }
    }

    private func pruneExpiredRequests() async {
        for id in pendingHandoffs.expiredRequestIDs() {
            await terminateRequest(id, markCancelled: false, markExpired: true)
        }
    }
}
