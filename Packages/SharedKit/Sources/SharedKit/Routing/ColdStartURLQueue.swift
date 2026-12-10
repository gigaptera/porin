import Foundation
import PorinCrypto

/// Single-consumer FIFO buffer for OS URL handoffs (`NSApplicationDelegate.application(_:open:)`)
/// received before `MacAppState.bootstrap()` finishes loading keys and routing state.
public struct ColdStartURLQueue: Sendable {
    private var isReady = false
    private var pending: [URL] = []

    public init() {}

    public var isReadyForDispatch: Bool {
        isReady
    }

    public var pendingCount: Int {
        pending.count
    }

    /// Buffers incoming URLs in strict FIFO order.
    public mutating func enqueue(_ urls: [URL]) {
        pending.append(contentsOf: urls)
    }

    /// Marks the queue ready for FIFO consumption.
    public mutating func markReady() {
        isReady = true
    }

    /// Pops the next queued URL only when ready; preserves strict FIFO order across calls.
    public mutating func popNext() -> URL? {
        guard isReady, !pending.isEmpty else {
            return nil
        }
        return pending.removeFirst()
    }
}

/// Delivery lifecycle state of a peer-bound queued phone handoff push.
public enum PushDeliveryState: Sendable, Equatable {
    case notRequested
    case queued
    case sentWaitingReceipt(sessionToken: UUID)
    case acknowledged(inboxGeneration: String?)
}

/// Entry tracked by `PendingPushQueue` binding a phone handoff to one specific paired peer,
/// preserving creation FIFO order across delayed handshakes and session replacements.
public struct PendingHandoffEntry<Payload: Sendable>: Sendable {
    public let sequence: UInt64
    public let requestId: String
    public let recipientPeerId: Ed25519PublicKey
    public let expiresAt: Date
    public let payload: Payload
    public var deliveryState: PushDeliveryState

    public init(
        sequence: UInt64,
        requestId: String,
        recipientPeerId: Ed25519PublicKey,
        expiresAt: Date,
        payload: Payload,
        pushToPeer: Bool
    ) {
        self.sequence = sequence
        self.requestId = requestId
        self.recipientPeerId = recipientPeerId
        self.expiresAt = expiresAt
        self.payload = payload
        self.deliveryState = pushToPeer ? .queued : .notRequested
    }
}

/// Peer-bound FIFO push scheduler ensuring:
/// - Requests never push to a different paired peer
/// - Pushes remain pending across disconnects/replacements until phone `.openUrlAck` receipt
/// - Failed sends or dropped sessions requeue without losing creation FIFO order
/// - Revocation / completion removes the entry permanently
public struct PendingPushQueue<Payload: Sendable>: Sendable {
    public let maxCapacity: Int
    private var nextSequence: UInt64 = 1
    private var entries: [String: PendingHandoffEntry<Payload>] = [:]
    private var reservedRequestIDs: Set<String> = []

    public init(maxCapacity: Int = 32) {
        self.maxCapacity = max(1, maxCapacity)
    }

    public var activeCount: Int {
        entries.count
    }

    public var totalOccupancy: Int {
        entries.count + reservedRequestIDs.count
    }

    /// Synchronously reserves a slot before any `await` so concurrent admission cannot bypass `maxCapacity`.
    @discardableResult
    public mutating func reserveSlot(requestId: String) -> Bool {
        guard entries[requestId] == nil,
              !reservedRequestIDs.contains(requestId),
              entries.count + reservedRequestIDs.count < maxCapacity
        else {
            return false
        }
        reservedRequestIDs.insert(requestId)
        return true
    }

    public mutating func releaseReservation(requestId: String) {
        reservedRequestIDs.remove(requestId)
    }

    public mutating func register(
        requestId: String,
        recipientPeerId: Ed25519PublicKey,
        expiresAt: Date,
        payload: Payload,
        pushToPeer: Bool
    ) -> PendingHandoffEntry<Payload> {
        reservedRequestIDs.remove(requestId)
        let seq = nextSequence
        nextSequence &+= 1
        let entry = PendingHandoffEntry(
            sequence: seq,
            requestId: requestId,
            recipientPeerId: recipientPeerId,
            expiresAt: expiresAt,
            payload: payload,
            pushToPeer: pushToPeer
        )
        entries[requestId] = entry
        return entry
    }

    public func entry(for requestId: String) -> PendingHandoffEntry<Payload>? {
        entries[requestId]
    }

    /// Verifies fetch/completion authority against the bound recipient peer.
    public func entry(for requestId: String, recipientPeer: Ed25519PublicKey) -> PendingHandoffEntry<Payload>? {
        guard let existing = entries[requestId], existing.recipientPeerId == recipientPeer else {
            return nil
        }
        return existing
    }

    /// Atomically claims a single deliverable request for `sessionPeer` and binds it to
    /// `sessionToken` (`sentWaitingReceipt`) until the phone acknowledges receipt.
    public mutating func claimForPush(
        requestId: String,
        sessionPeer: Ed25519PublicKey,
        sessionToken: UUID,
        now: Date = Date()
    ) -> PendingHandoffEntry<Payload>? {
        guard var entry = entries[requestId],
              entry.deliveryState == .queued,
              entry.recipientPeerId == sessionPeer,
              entry.expiresAt > now
        else {
            return nil
        }
        entry.deliveryState = .sentWaitingReceipt(sessionToken: sessionToken)
        entries[requestId] = entry
        return entry
    }

    /// Returns queued request IDs eligible for `sessionPeer` in strict creation FIFO order.
    public func deliverableRequestIDs(for sessionPeer: Ed25519PublicKey, now: Date = Date()) -> [String] {
        entries.values
            .filter { $0.deliveryState == .queued && $0.recipientPeerId == sessionPeer && $0.expiresAt > now }
            .sorted { $0.sequence < $1.sequence }
            .map(\.requestId)
    }

    /// Restores a single push to `.queued` immediately if enqueue/write fails synchronously on `sessionToken`.
    public mutating func restoreQueuedIfMatching(requestId: String, sessionToken: UUID) {
        guard var entry = entries[requestId],
              entry.deliveryState == .sentWaitingReceipt(sessionToken: sessionToken)
        else {
            return
        }
        entry.deliveryState = .queued
        entries[requestId] = entry
    }

    /// Requeues all unacknowledged pushes sent over a session that dropped or was replaced.
    public mutating func requeueUnacknowledged(sessionToken: UUID) {
        for (id, var entry) in entries {
            if entry.deliveryState == .sentWaitingReceipt(sessionToken: sessionToken) {
                entry.deliveryState = .queued
                entries[id] = entry
            }
        }
    }

    /// Marks an entry acknowledged once the intended peer confirms receipt via `.openUrlAck`,
    /// binding receipt durability to the peer's current in-memory inbox generation.
    @discardableResult
    public mutating func acknowledgeReceipt(
        requestId: String,
        fromPeer peer: Ed25519PublicKey,
        inboxGeneration: String? = nil
    ) -> Bool {
        guard var entry = entries[requestId],
              entry.recipientPeerId == peer
        else {
            return false
        }
        switch entry.deliveryState {
        case .sentWaitingReceipt, .queued:
            entry.deliveryState = .acknowledged(inboxGeneration: inboxGeneration)
            entries[requestId] = entry
            return true
        case let .acknowledged(existingGeneration):
            if existingGeneration == nil, let inboxGeneration {
                entry.deliveryState = .acknowledged(inboxGeneration: inboxGeneration)
                entries[requestId] = entry
            }
            return true
        case .notRequested:
            return false
        }
    }

    /// Requeues unanswered entries for `peerId` that were acknowledged under a different (or missing)
    /// phone inbox generation (e.g. iOS process terminated/relaunched before user action), preserving FIFO order.
    @discardableResult
    public mutating func reconcilePeerInboxGeneration(
        peerId: Ed25519PublicKey,
        inboxGeneration: String?
    ) -> Int {
        var requeuedCount = 0
        let normalizedIncoming = (inboxGeneration?.isEmpty == false) ? inboxGeneration : nil
        for (id, var entry) in entries where entry.recipientPeerId == peerId {
            if case let .acknowledged(ackedGeneration) = entry.deliveryState {
                let normalizedAcked = (ackedGeneration?.isEmpty == false) ? ackedGeneration : nil
                if let incoming = normalizedIncoming, let acked = normalizedAcked, incoming == acked {
                    continue
                }
                entry.deliveryState = .queued
                entries[id] = entry
                requeuedCount += 1
            }
        }
        return requeuedCount
    }

    @discardableResult
    public mutating func remove(requestId: String) -> PendingHandoffEntry<Payload>? {
        entries.removeValue(forKey: requestId)
    }

    /// Removes and returns ONLY entries bound to `peerId`, preserving other paired peers' handoffs.
    @discardableResult
    public mutating func removeAll(forPeerId peerId: Ed25519PublicKey) -> [PendingHandoffEntry<Payload>] {
        let matchingIDs = entries.values
            .filter { $0.recipientPeerId == peerId }
            .sorted { $0.sequence < $1.sequence }
            .map(\.requestId)
        var removed: [PendingHandoffEntry<Payload>] = []
        removed.reserveCapacity(matchingIDs.count)
        for id in matchingIDs {
            if let entry = entries.removeValue(forKey: id) {
                removed.append(entry)
            }
        }
        return removed
    }

    public mutating func pruneExpired(now: Date = Date()) -> [String] {
        let expired = expiredRequestIDs(now: now)
        for id in expired {
            entries.removeValue(forKey: id)
        }
        return expired
    }

    public func expiredRequestIDs(now: Date = Date()) -> [String] {
        entries.compactMap { (id, item) in
            item.expiresAt <= now ? id : nil
        }
    }

    public mutating func removeAllRequestIDs() -> [String] {
        let ids = Array(entries.keys)
        entries.removeAll()
        reservedRequestIDs.removeAll()
        return ids
    }
}

/// Target parsed from an incoming Universal Link or Custom Scheme handoff URL on iOS.
public struct PendingHandoffTarget: Sendable, Equatable, Hashable {
    public let macShortId: String
    public let requestId: String

    public init(macShortId: String, requestId: String) {
        self.macShortId = macShortId
        self.requestId = requestId
    }
}

/// Bounded FIFO queue retaining incoming handoff fetch targets across cold starts and reconnects
/// until `.requestDetails` resolves, avoiding single-slot overwrites.
public struct PendingFetchQueue: Sendable {
    private enum FetchState: Sendable, Equatable {
        case queued
        case inFlight(sessionToken: UUID)
    }

    private struct Entry: Sendable {
        let sequence: UInt64
        let target: PendingHandoffTarget
        var state: FetchState
    }

    public let maxCapacity: Int
    private var nextSequence: UInt64 = 1
    private var entries: [String: Entry] = [:]

    public init(maxCapacity: Int = 32) {
        self.maxCapacity = max(1, maxCapacity)
    }

    public var count: Int {
        entries.count
    }

    public var isEmpty: Bool {
        entries.isEmpty
    }

    public var firstTarget: PendingHandoffTarget? {
        entries.values.min(by: { $0.sequence < $1.sequence })?.target
    }

    private static func entryKey(macShortId: String, requestId: String) -> String {
        "\(macShortId.lowercased())|\(requestId)"
    }

    @discardableResult
    public mutating func enqueue(_ target: PendingHandoffTarget) -> Bool {
        let key = Self.entryKey(macShortId: target.macShortId, requestId: target.requestId)
        if entries[key] != nil {
            return true
        }
        guard entries.count < maxCapacity else {
            return false
        }
        let seq = nextSequence
        nextSequence &+= 1
        entries[key] = Entry(sequence: seq, target: target, state: .queued)
        return true
    }

    @discardableResult
    public mutating func removeMismatchedTargets(forPrimaryMacShortId shortId: String) -> [PendingHandoffTarget] {
        let expected = shortId.lowercased()
        let mismatched = entries
            .filter { $0.value.target.macShortId.lowercased() != expected }
            .sorted { $0.value.sequence < $1.value.sequence }
        var removed: [PendingHandoffTarget] = []
        removed.reserveCapacity(mismatched.count)
        for (key, entry) in mismatched {
            entries.removeValue(forKey: key)
            removed.append(entry.target)
        }
        return removed
    }

    public func nextQueuedTargets(forMacShortId shortId: String) -> [PendingHandoffTarget] {
        let expected = shortId.lowercased()
        return entries.values
            .filter { $0.state == .queued && $0.target.macShortId.lowercased() == expected }
            .sorted { $0.sequence < $1.sequence }
            .map(\.target)
    }

    @discardableResult
    public mutating func markInFlight(_ target: PendingHandoffTarget, sessionToken: UUID) -> Bool {
        let key = Self.entryKey(macShortId: target.macShortId, requestId: target.requestId)
        guard var entry = entries[key], entry.state == .queued else {
            return false
        }
        entry.state = .inFlight(sessionToken: sessionToken)
        entries[key] = entry
        return true
    }

    public mutating func restoreQueuedIfMatching(_ target: PendingHandoffTarget, sessionToken: UUID) {
        let key = Self.entryKey(macShortId: target.macShortId, requestId: target.requestId)
        guard var entry = entries[key], entry.state == .inFlight(sessionToken: sessionToken) else {
            return
        }
        entry.state = .queued
        entries[key] = entry
    }

    public mutating func requeueInFlight(sessionToken: UUID) {
        for (key, var entry) in entries where entry.state == .inFlight(sessionToken: sessionToken) {
            entry.state = .queued
            entries[key] = entry
        }
    }

    @discardableResult
    public mutating func resolve(requestId: String, macShortId: String? = nil) -> PendingHandoffTarget? {
        if let macShortId {
            let key = Self.entryKey(macShortId: macShortId, requestId: requestId)
            return entries.removeValue(forKey: key)?.target
        }
        guard let matched = entries
            .filter({ $0.value.target.requestId == requestId })
            .min(by: { $0.value.sequence < $1.value.sequence })
        else {
            return nil
        }
        return entries.removeValue(forKey: matched.key)?.target
    }

    public mutating func removeAll() {
        entries.removeAll()
    }
}

/// Bounded per-session FIFO retry queue for control replies (e.g. `.requestDetails`) that hit
/// transient send-queue pressure (`MuxFrameError.sendQueueLimitExceeded`) on a healthy session.
public struct PendingControlReplyQueue: Sendable {
    public struct Entry: Sendable, Equatable {
        public let requestId: String
        public let sessionToken: UUID
        public let peerId: Ed25519PublicKey

        public init(requestId: String, sessionToken: UUID, peerId: Ed25519PublicKey) {
            self.requestId = requestId
            self.sessionToken = sessionToken
            self.peerId = peerId
        }
    }

    public let maxCapacity: Int
    private var entries: [Entry] = []

    public init(maxCapacity: Int = 64) {
        self.maxCapacity = max(1, maxCapacity)
    }

    public var count: Int {
        entries.count
    }

    public var isEmpty: Bool {
        entries.isEmpty
    }

    @discardableResult
    public mutating func enqueue(
        requestId: String,
        sessionToken: UUID,
        peerId: Ed25519PublicKey
    ) -> Bool {
        let candidate = Entry(requestId: requestId, sessionToken: sessionToken, peerId: peerId)
        if entries.contains(candidate) {
            return true
        }
        guard entries.count < maxCapacity else {
            return false
        }
        entries.append(candidate)
        return true
    }

    public mutating func popNext(forSession sessionToken: UUID) -> Entry? {
        guard let idx = entries.firstIndex(where: { $0.sessionToken == sessionToken }) else {
            return nil
        }
        return entries.remove(at: idx)
    }

    public mutating func requeueFront(_ entry: Entry) {
        guard !entries.contains(entry) else { return }
        if entries.count >= maxCapacity {
            entries.removeLast()
        }
        entries.insert(entry, at: 0)
    }

    public mutating func removeAll(forSession sessionToken: UUID) {
        entries.removeAll { $0.sessionToken == sessionToken }
    }

    public mutating func removeAll(forPeerId peerId: Ed25519PublicKey) {
        entries.removeAll { $0.peerId == peerId }
    }
}

/// Lost-wakeup-proof state machine for asynchronous send pumps driven by transport queue-space callbacks.
public struct BackpressurePumpState: Sendable, Equatable {
    public private(set) var activeSessionToken: UUID?
    public private(set) var isRunning = false
    public private(set) var hasPendingWork = false
    public private(set) var spaceAvailableGeneration: UInt64 = 0

    public init() {}

    @discardableResult
    public mutating func scheduleRun() -> Bool {
        hasPendingWork = true
        guard !isRunning else { return false }
        isRunning = true
        return true
    }

    @discardableResult
    public mutating func notifyQueueSpaceAvailable(forSession sessionToken: UUID? = nil) -> Bool {
        if let sessionToken, activeSessionToken != sessionToken {
            return false
        }
        spaceAvailableGeneration &+= 1
        hasPendingWork = true
        guard !isRunning else { return false }
        isRunning = true
        return true
    }

    public mutating func beginIterationIfPending() -> Bool {
        guard hasPendingWork else {
            isRunning = false
            return false
        }
        hasPendingWork = false
        return true
    }

    public mutating func markMoreWorkAvailable() {
        hasPendingWork = true
    }

    public mutating func recordBackpressure(attemptGeneration: UInt64) {
        if spaceAvailableGeneration != attemptGeneration {
            hasPendingWork = true
        }
    }

    public mutating func activateSession(_ sessionToken: UUID) {
        activeSessionToken = sessionToken
        spaceAvailableGeneration &+= 1
        hasPendingWork = false
    }

    /// Resets session-scoped pump flags ONLY if `sessionToken` owns the active pump state.
    @discardableResult
    public mutating func resetSession(matching sessionToken: UUID) -> Bool {
        guard activeSessionToken == sessionToken else {
            return false
        }
        activeSessionToken = nil
        spaceAvailableGeneration &+= 1
        hasPendingWork = false
        return true
    }
}

/// MainActor serialized send-pump driver that never loses a queue-space notification even if the
/// transport fires `onControlQueueSpaceAvailable` while a send attempt is mid-suspension.
@MainActor
public final class BackpressurePumpDriver {
    public enum StepOutcome: Sendable, Equatable {
        case sent
        case backpressure
        case drained
    }

    private var state = BackpressurePumpState()
    private let step: @MainActor () async -> StepOutcome

    public var activeSessionToken: UUID? {
        state.activeSessionToken
    }

    public var hasPendingWork: Bool {
        state.hasPendingWork
    }

    public init(step: @escaping @MainActor () async -> StepOutcome) {
        self.step = step
    }

    public func schedule() {
        guard state.scheduleRun() else { return }
        launchLoop()
    }

    public func notifyQueueSpaceAvailable(forSession sessionToken: UUID? = nil) {
        guard state.notifyQueueSpaceAvailable(forSession: sessionToken) else { return }
        launchLoop()
    }

    public func activateSession(_ sessionToken: UUID) {
        state.activateSession(sessionToken)
    }

    @discardableResult
    public func resetSession(matching sessionToken: UUID) -> Bool {
        state.resetSession(matching: sessionToken)
    }

    private func launchLoop() {
        Task { @MainActor [weak self] in
            guard let self else { return }
            while self.state.beginIterationIfPending() {
                let attemptGeneration = self.state.spaceAvailableGeneration
                let outcome = await self.step()
                switch outcome {
                case .sent:
                    self.state.markMoreWorkAvailable()
                case .drained:
                    break
                case .backpressure:
                    self.state.recordBackpressure(attemptGeneration: attemptGeneration)
                }
            }
        }
    }
}

/// Handoff payload bound to the specific originating Mac identity and display name captured at receipt.
public struct PeerBoundHandoff: Sendable, Equatable, Identifiable {
    public let peerId: Ed25519PublicKey
    public let peerName: String
    public let payload: OpenUrlPayload

    public var id: String { payload.requestId }
    public var requestId: String { payload.requestId }

    public init(peerId: Ed25519PublicKey, peerName: String, payload: OpenUrlPayload) {
        self.peerId = peerId
        self.peerName = peerName
        self.payload = payload
    }
}

public enum PresentedCallbackAction: Sendable, Equatable {
    case ignore
    case showHttpError(PeerBoundHandoff)
    case cancelInFlightLaunch(LaunchToken, PeerBoundHandoff, isError: Bool)
    case completeActiveSafari(PresentedSafariHandoff, isError: Bool)
    case completePostDismiss(PeerBoundHandoff, isError: Bool)
    case completePreLaunch(PeerBoundHandoff, isError: Bool)
}

/// Token scoping an asynchronous Safari/proxy launch to a single attempt, epoch, and Mac peer.
public struct LaunchToken: Sendable, Equatable {
    public let ownerToken: UUID
    public let epoch: UInt64
    public let peerId: Ed25519PublicKey
    public let requestId: String

    public init(ownerToken: UUID = UUID(), epoch: UInt64, peerId: Ed25519PublicKey, requestId: String) {
        self.ownerToken = ownerToken
        self.epoch = epoch
        self.peerId = peerId
        self.requestId = requestId
    }
}

/// Safari presentation paired with its exact `LaunchToken` and validated destination so UI dismissal
/// callbacks only tear down their own launch and Safari opens the verified destination URL.
public struct PresentedSafariHandoff: Sendable, Equatable, Identifiable {
    public let handoff: PeerBoundHandoff
    public let validatedDestination: ValidatedLaunchDestination

    public var launchToken: LaunchToken { validatedDestination.launchToken }
    public var id: UUID { launchToken.ownerToken }
    public var requestId: String { handoff.requestId }
    public var peerId: Ed25519PublicKey { handoff.peerId }
    public var peerName: String { handoff.peerName }
    public var payload: OpenUrlPayload { handoff.payload }

    public init(handoff: PeerBoundHandoff, validatedDestination: ValidatedLaunchDestination) {
        self.handoff = handoff
        self.validatedDestination = validatedDestination
    }
}

public enum LaunchForwardingAuthorityError: Error, Equatable, Sendable {
    case missingGrant
    case unexpectedGrantWithoutPorts
    case loopbackUrlRequiresLocalhostPreviewPlan
    case externalUrlRequiresExternalAuthPlan
    case previewPrimaryPortMismatch(urlPort: UInt16?, planPrimary: UInt16)
    case requestIdMismatch
    case recipientPeerMismatch
    case grantExpired
    case portNotAuthorized(UInt16)
    case portPolicyViolation(UInt16)
}

/// Validated, non-optional forwarding capability binding an active `LaunchToken` to a verified
/// `ForwardGrant`, recipient identity, expiry, and loopback-safe `ProxyBindPlan`.
public struct LaunchForwardingAuthority: Sendable, Equatable {
    public let launchToken: LaunchToken
    public let grantId: UUID
    public let validatedBindPlan: ProxyBindPlan
    public let authorizedPorts: Set<UnprivilegedPort>
    public let expiresAt: Date

    public var ownerToken: UUID { launchToken.ownerToken }
    public var ownerEpoch: UInt64 { launchToken.epoch }
    public var peerId: Ed25519PublicKey { launchToken.peerId }
    public var requestId: String { launchToken.requestId }

    public init(
        launchToken: LaunchToken,
        payload: OpenUrlPayload,
        localRecipientIdentity: Ed25519PublicKey,
        now: Date = Date()
    ) throws {
        guard let grant = payload.grant else {
            throw LaunchForwardingAuthorityError.missingGrant
        }
        guard grant.requestId == payload.requestId,
              launchToken.requestId == payload.requestId
        else {
            throw LaunchForwardingAuthorityError.requestIdMismatch
        }
        guard grant.peerId == localRecipientIdentity else {
            throw LaunchForwardingAuthorityError.recipientPeerMismatch
        }
        let effectiveExpiry = min(grant.expiresAt, payload.expiresAt)
        guard effectiveExpiry > now else {
            throw LaunchForwardingAuthorityError.grantExpired
        }

        var validatedPorts = Set<UnprivilegedPort>()
        switch payload.bindPlan {
        case let .externalAuth(callbackPorts):
            guard !payload.url.isLoopback else {
                throw LaunchForwardingAuthorityError.loopbackUrlRequiresLocalhostPreviewPlan
            }
            for p in callbackPorts {
                let checked: UnprivilegedPort
                do {
                    checked = try PortPolicy.validateLoopbackPort(p.rawValue, isCompanion: true)
                } catch {
                    throw LaunchForwardingAuthorityError.portPolicyViolation(p.rawValue)
                }
                guard grant.allowedPorts.contains(checked) else {
                    throw LaunchForwardingAuthorityError.portNotAuthorized(checked.rawValue)
                }
                validatedPorts.insert(checked)
            }
        case let .localhostPreview(primary, explicitCompanions):
            guard payload.url.isLoopback else {
                throw LaunchForwardingAuthorityError.externalUrlRequiresExternalAuthPlan
            }
            guard payload.url.loopbackPort == primary else {
                throw LaunchForwardingAuthorityError.previewPrimaryPortMismatch(
                    urlPort: payload.url.loopbackPort?.rawValue,
                    planPrimary: primary.rawValue
                )
            }
            let checkedPrimary: UnprivilegedPort
            do {
                checkedPrimary = try PortPolicy.validateLoopbackPort(primary.rawValue, isCompanion: false)
            } catch {
                throw LaunchForwardingAuthorityError.portPolicyViolation(primary.rawValue)
            }
            guard grant.allowedPorts.contains(checkedPrimary) else {
                throw LaunchForwardingAuthorityError.portNotAuthorized(checkedPrimary.rawValue)
            }
            validatedPorts.insert(checkedPrimary)

            for c in explicitCompanions where c != primary {
                let checkedCompanion: UnprivilegedPort
                do {
                    checkedCompanion = try PortPolicy.validateLoopbackPort(c.rawValue, isCompanion: true)
                } catch {
                    throw LaunchForwardingAuthorityError.portPolicyViolation(c.rawValue)
                }
                guard grant.allowedPorts.contains(checkedCompanion) else {
                    throw LaunchForwardingAuthorityError.portNotAuthorized(checkedCompanion.rawValue)
                }
                validatedPorts.insert(checkedCompanion)
            }
        }

        self.launchToken = launchToken
        self.grantId = grant.grantId
        self.validatedBindPlan = payload.bindPlan
        self.authorizedPorts = validatedPorts
        self.expiresAt = effectiveExpiry
    }

    public func allowsForwarding(port: UnprivilegedPort, now: Date = Date()) -> Bool {
        authorizedPorts.contains(port) && expiresAt > now
    }
}

/// Complete, jointly validated Safari destination + listener plan + optional forwarding authority
/// binding the URL shown to the user to the exact bind plan and grant.
public struct ValidatedLaunchDestination: Sendable, Equatable {
    public let launchToken: LaunchToken
    public let destinationURL: ValidatedHandoffURL
    public let bindPlan: ProxyBindPlan
    public let forwardingAuthority: LaunchForwardingAuthority?
    public let effectiveExpiresAt: Date

    public init(
        launchToken: LaunchToken,
        payload: OpenUrlPayload,
        localRecipientIdentity: Ed25519PublicKey,
        now: Date = Date()
    ) throws {
        guard payload.expiresAt > now else {
            throw LaunchForwardingAuthorityError.grantExpired
        }
        if payload.url.isLoopback {
            guard case let .localhostPreview(primary, _) = payload.bindPlan else {
                throw LaunchForwardingAuthorityError.loopbackUrlRequiresLocalhostPreviewPlan
            }
            guard payload.url.loopbackPort == primary else {
                throw LaunchForwardingAuthorityError.previewPrimaryPortMismatch(
                    urlPort: payload.url.loopbackPort?.rawValue,
                    planPrimary: primary.rawValue
                )
            }
            let auth = try LaunchForwardingAuthority(
                launchToken: launchToken,
                payload: payload,
                localRecipientIdentity: localRecipientIdentity,
                now: now
            )
            self.launchToken = launchToken
            self.destinationURL = payload.url
            self.bindPlan = auth.validatedBindPlan
            self.forwardingAuthority = auth
            self.effectiveExpiresAt = auth.expiresAt
        } else {
            guard case let .externalAuth(callbackPorts) = payload.bindPlan else {
                throw LaunchForwardingAuthorityError.externalUrlRequiresExternalAuthPlan
            }
            if callbackPorts.isEmpty {
                guard payload.grant == nil else {
                    throw LaunchForwardingAuthorityError.unexpectedGrantWithoutPorts
                }
                self.launchToken = launchToken
                self.destinationURL = payload.url
                self.bindPlan = payload.bindPlan
                self.forwardingAuthority = nil
                self.effectiveExpiresAt = payload.expiresAt
            } else {
                let auth = try LaunchForwardingAuthority(
                    launchToken: launchToken,
                    payload: payload,
                    localRecipientIdentity: localRecipientIdentity,
                    now: now
                )
                self.launchToken = launchToken
                self.destinationURL = payload.url
                self.bindPlan = auth.validatedBindPlan
                self.forwardingAuthority = auth
                self.effectiveExpiresAt = auth.expiresAt
            }
        }
    }
}

/// Single-use confirmation capability minted for a presented pre-launch prompt.
public struct PreLaunchConfirmation: Sendable, Equatable, Identifiable {
    public let confirmationToken: UUID
    public let handoff: PeerBoundHandoff

    public var id: UUID { confirmationToken }
    public var requestId: String { handoff.requestId }
    public var peerId: Ed25519PublicKey { handoff.peerId }
    public var peerName: String { handoff.peerName }
    public var payload: OpenUrlPayload { handoff.payload }

    public init(confirmationToken: UUID = UUID(), handoff: PeerBoundHandoff) {
        self.confirmationToken = confirmationToken
        self.handoff = handoff
    }
}

public struct PendingActionSubmission: Sendable, Equatable {
    public let submissionId: UUID
    public let sessionToken: UUID
    public let requestId: String
    public let status: CompletionStatus

    public init(
        submissionId: UUID = UUID(),
        sessionToken: UUID,
        requestId: String,
        status: CompletionStatus
    ) {
        self.submissionId = submissionId
        self.sessionToken = sessionToken
        self.requestId = requestId
        self.status = status
    }
}

/// Scopes post-dismiss completion submissions by `(submissionId, sessionToken, requestId)` so
/// teardown or send failures from retired sessions cannot reset a newer active submission.
public struct PostDismissSubmissionState: Sendable, Equatable {
    public private(set) var activeSubmission: PendingActionSubmission?

    public init() {}

    public var isSubmitting: Bool {
        activeSubmission != nil
    }

    public mutating func beginSubmission(
        sessionToken: UUID,
        requestId: String,
        status: CompletionStatus
    ) -> PendingActionSubmission? {
        guard activeSubmission == nil else { return nil }
        let sub = PendingActionSubmission(
            sessionToken: sessionToken,
            requestId: requestId,
            status: status
        )
        activeSubmission = sub
        return sub
    }

    @discardableResult
    public mutating func clearIfMatching(submissionId: UUID) -> PendingActionSubmission? {
        guard let current = activeSubmission, current.submissionId == submissionId else {
            return nil
        }
        activeSubmission = nil
        return current
    }

    @discardableResult
    public mutating func clearIfMatching(sessionToken: UUID) -> PendingActionSubmission? {
        guard let current = activeSubmission, current.sessionToken == sessionToken else {
            return nil
        }
        activeSubmission = nil
        return current
    }

    @discardableResult
    public mutating func clearIfMatching(requestId: String) -> PendingActionSubmission? {
        guard let current = activeSubmission, current.requestId == requestId else {
            return nil
        }
        activeSubmission = nil
        return current
    }

    @discardableResult
    public mutating func clearAll() -> PendingActionSubmission? {
        let prev = activeSubmission
        activeSubmission = nil
        return prev
    }
}

/// Policy capability proving a loopback handoff satisfies idle direct-launch requirements
/// (no `copyCode` or `requiresAck`, `.localhostPreview` matching URL port, optional expected port, and non-nil grant).
public struct DirectLoopbackLaunchAuthorization: Sendable, Equatable {
    public let handoff: PeerBoundHandoff
    public let primaryPort: UnprivilegedPort

    public init?(handoff: PeerBoundHandoff, expectedPort: UnprivilegedPort? = nil) {
        guard handoff.payload.url.isLoopback,
              handoff.payload.copyCode == nil,
              !handoff.payload.requiresAck,
              case let .localhostPreview(primary, _) = handoff.payload.bindPlan,
              handoff.payload.url.loopbackPort == primary,
              expectedPort == nil || primary == expectedPort,
              handoff.payload.grant != nil
        else {
            return nil
        }
        self.handoff = handoff
        self.primaryPort = primary
    }
}

/// Manages active phone presentation slots with strict primary-peer binding, monotonic launch epoch
/// fencing, single-use confirmation tokens, validated destinations, and cross-phase callback resolution.
public struct HandoffPresentationState: Sendable, Equatable {
    public private(set) var preLaunchConfirmation: PreLaunchConfirmation?
    public var preLaunchRequest: PeerBoundHandoff? { preLaunchConfirmation?.handoff }
    public private(set) var activeSafariPresentation: PresentedSafariHandoff?
    public var activeSafariRequest: PeerBoundHandoff? { activeSafariPresentation?.handoff }
    public var postDismissRequest: PeerBoundHandoff?
    public private(set) var launchEpoch: UInt64 = 0
    public private(set) var inFlightLaunchToken: LaunchToken?
    public private(set) var inFlightHandoff: PeerBoundHandoff?
    public private(set) var inFlightDestination: ValidatedLaunchDestination?
    public private(set) var activeProxyOwnerToken: UUID?
    public private(set) var activeProxyOwnerEpoch: UInt64 = 0
    public private(set) var activeForwardingAuthority: LaunchForwardingAuthority?

    public init() {}

    public var isIdle: Bool {
        preLaunchConfirmation == nil
            && activeSafariPresentation == nil
            && postDismissRequest == nil
            && inFlightLaunchToken == nil
    }

    @discardableResult
    public mutating func selectForPreLaunch(_ bound: PeerBoundHandoff) -> PreLaunchConfirmation {
        let confirmation = PreLaunchConfirmation(handoff: bound)
        preLaunchConfirmation = confirmation
        return confirmation
    }

    @discardableResult
    public mutating func cancelPreLaunch(matching confirmationToken: UUID) -> PeerBoundHandoff? {
        guard let current = preLaunchConfirmation, current.confirmationToken == confirmationToken else {
            return nil
        }
        preLaunchConfirmation = nil
        return current.handoff
    }

    @discardableResult
    public mutating func rebindPrimaryPeer(
        from oldPeerId: Ed25519PublicKey?,
        to newPeerId: Ed25519PublicKey?
    ) -> Bool {
        rebindPrimaryPeerReturningStaleProxyOwner(from: oldPeerId, to: newPeerId).changed
    }

    @discardableResult
    public mutating func rebindPrimaryPeerReturningStaleProxyOwner(
        from oldPeerId: Ed25519PublicKey?,
        to newPeerId: Ed25519PublicKey?
    ) -> (changed: Bool, staleProxyOwnerToken: UUID?, newLaunchEpoch: UInt64) {
        guard oldPeerId != newPeerId else { return (false, nil, launchEpoch) }
        let staleOwner = activeProxyOwnerToken ?? inFlightLaunchToken?.ownerToken
        preLaunchConfirmation = nil
        activeSafariPresentation = nil
        postDismissRequest = nil
        inFlightLaunchToken = nil
        inFlightHandoff = nil
        inFlightDestination = nil
        activeProxyOwnerToken = nil
        activeProxyOwnerEpoch = 0
        activeForwardingAuthority = nil
        launchEpoch &+= 1
        return (true, staleOwner, launchEpoch)
    }

    public mutating func bumpLaunchEpoch() -> UInt64 {
        launchEpoch &+= 1
        inFlightLaunchToken = nil
        inFlightHandoff = nil
        inFlightDestination = nil
        activeForwardingAuthority = nil
        return launchEpoch
    }

    /// Consumes `confirmation` once and validates the full URL/plan/grant launch destination.
    public mutating func beginLaunch(
        confirming confirmation: PreLaunchConfirmation,
        activePrimaryPeerId: Ed25519PublicKey?,
        localRecipientIdentity: Ed25519PublicKey,
        now: Date = Date()
    ) throws -> ValidatedLaunchDestination? {
        guard activeSafariPresentation == nil,
              postDismissRequest == nil,
              inFlightLaunchToken == nil,
              let current = preLaunchConfirmation,
              current == confirmation
        else {
            return nil
        }
        preLaunchConfirmation = nil
        return try startValidatedLaunch(
            for: confirmation.handoff,
            activePrimaryPeerId: activePrimaryPeerId,
            localRecipientIdentity: localRecipientIdentity,
            now: now
        )
    }

    /// Launches a pre-authorized direct loopback handoff ONLY when completely idle, without altering any confirmation.
    public mutating func beginDirectLaunch(
        authorizing authorization: DirectLoopbackLaunchAuthorization,
        activePrimaryPeerId: Ed25519PublicKey?,
        localRecipientIdentity: Ed25519PublicKey,
        now: Date = Date()
    ) throws -> ValidatedLaunchDestination? {
        guard isIdle else {
            return nil
        }
        return try startValidatedLaunch(
            for: authorization.handoff,
            activePrimaryPeerId: activePrimaryPeerId,
            localRecipientIdentity: localRecipientIdentity,
            now: now
        )
    }

    private mutating func startValidatedLaunch(
        for bound: PeerBoundHandoff,
        activePrimaryPeerId: Ed25519PublicKey?,
        localRecipientIdentity: Ed25519PublicKey,
        now: Date
    ) throws -> ValidatedLaunchDestination? {
        guard activePrimaryPeerId == bound.peerId else {
            return nil
        }
        let nextEpoch = launchEpoch &+ 1
        let candidateToken = LaunchToken(
            ownerToken: UUID(),
            epoch: nextEpoch,
            peerId: bound.peerId,
            requestId: bound.requestId
        )
        let validatedDestination = try ValidatedLaunchDestination(
            launchToken: candidateToken,
            payload: bound.payload,
            localRecipientIdentity: localRecipientIdentity,
            now: now
        )

        launchEpoch = nextEpoch
        inFlightLaunchToken = candidateToken
        inFlightHandoff = bound
        inFlightDestination = validatedDestination
        activeProxyOwnerToken = candidateToken.ownerToken
        activeProxyOwnerEpoch = candidateToken.epoch
        activeForwardingAuthority = validatedDestination.forwardingAuthority
        return validatedDestination
    }

    public func isLaunchTokenCurrent(
        _ token: LaunchToken,
        activePrimaryPeerId: Ed25519PublicKey?
    ) -> Bool {
        inFlightLaunchToken == token && launchEpoch == token.epoch && activePrimaryPeerId == token.peerId
    }

    /// Commits `activeSafariPresentation` synchronously from `inFlightHandoff` after async bind,
    /// re-checking deadline and token currency.
    @discardableResult
    public mutating func commitSafariLaunch(
        _ destination: ValidatedLaunchDestination,
        activePrimaryPeerId: Ed25519PublicKey?,
        now: Date = Date()
    ) -> Bool {
        let token = destination.launchToken
        guard isLaunchTokenCurrent(token, activePrimaryPeerId: activePrimaryPeerId),
              let handoff = inFlightHandoff,
              inFlightDestination == destination,
              token.peerId == handoff.peerId,
              token.requestId == handoff.requestId
        else {
            return false
        }
        guard destination.effectiveExpiresAt > now else {
            _ = failSafariLaunch(token: token, activePrimaryPeerId: activePrimaryPeerId)
            return false
        }
        inFlightLaunchToken = nil
        inFlightHandoff = nil
        inFlightDestination = nil
        activeSafariPresentation = PresentedSafariHandoff(handoff: handoff, validatedDestination: destination)
        activeProxyOwnerToken = token.ownerToken
        activeProxyOwnerEpoch = token.epoch
        return true
    }

    /// Releases in-flight launch state on bind failure or expiration only if `token` is still current.
    @discardableResult
    public mutating func failSafariLaunch(
        token: LaunchToken,
        activePrimaryPeerId: Ed25519PublicKey?
    ) -> Bool {
        guard isLaunchTokenCurrent(token, activePrimaryPeerId: activePrimaryPeerId) else {
            return false
        }
        inFlightLaunchToken = nil
        inFlightHandoff = nil
        inFlightDestination = nil
        if activeForwardingAuthority?.launchToken == token {
            activeForwardingAuthority = nil
        }
        if activeProxyOwnerToken == token.ownerToken {
            activeProxyOwnerToken = nil
            activeProxyOwnerEpoch = 0
        }
        return true
    }

    /// Cancels and consumes an in-flight launch matching `(requestId, peerId)` when a terminal event
    /// arrives during async listener setup, returning the cancelled `LaunchToken` for proxy teardown.
    public mutating func consumeInFlightLaunch(
        matchingRequestId requestId: String,
        peerId: Ed25519PublicKey
    ) -> (token: LaunchToken, handoff: PeerBoundHandoff)? {
        if preLaunchConfirmation?.requestId == requestId && preLaunchConfirmation?.peerId == peerId {
            preLaunchConfirmation = nil
        }
        guard let token = inFlightLaunchToken,
              let handoff = inFlightHandoff,
              token.requestId == requestId,
              token.peerId == peerId
        else {
            return nil
        }
        inFlightLaunchToken = nil
        inFlightHandoff = nil
        inFlightDestination = nil
        launchEpoch &+= 1
        if activeForwardingAuthority?.launchToken == token {
            activeForwardingAuthority = nil
        }
        if activeProxyOwnerToken == token.ownerToken {
            activeProxyOwnerToken = nil
            activeProxyOwnerEpoch = 0
        }
        return (token, handoff)
    }

    /// Clears a matching pre-launch confirmation on terminal events (`.actionAck`) even when no launch was active.
    @discardableResult
    public mutating func clearPreLaunchIfMatching(
        requestId: String,
        peerId: Ed25519PublicKey
    ) -> PeerBoundHandoff? {
        guard let current = preLaunchConfirmation,
              current.requestId == requestId,
              current.peerId == peerId
        else {
            return nil
        }
        preLaunchConfirmation = nil
        return current.handoff
    }

    /// Dismisses Safari ONLY when the currently presented handoff matches `token`.
    public mutating func clearActiveSafariForDismiss(
        matching token: LaunchToken
    ) -> PresentedSafariHandoff? {
        guard let current = activeSafariPresentation, current.launchToken == token else {
            return nil
        }
        activeSafariPresentation = nil
        if activeForwardingAuthority?.launchToken == token {
            activeForwardingAuthority = nil
        }
        if activeProxyOwnerToken == token.ownerToken && inFlightLaunchToken == nil {
            activeProxyOwnerToken = nil
            activeProxyOwnerEpoch = 0
        }
        return current
    }

    /// Claims a stream slot ONLY while `authority` owns the committed Safari presentation for `activePrimaryPeerId`.
    public func canClaimForwardingStream(
        authority: LaunchForwardingAuthority,
        activePrimaryPeerId: Ed25519PublicKey?,
        now: Date = Date()
    ) -> Bool {
        guard activePrimaryPeerId == authority.peerId,
              activeForwardingAuthority == authority,
              activeProxyOwnerToken == authority.ownerToken,
              activeProxyOwnerEpoch == authority.ownerEpoch,
              authority.expiresAt > now,
              let active = activeSafariPresentation,
              active.launchToken == authority.launchToken
        else {
            return false
        }
        return true
    }

    public func canCompleteLaunch(
        expectedEpoch: UInt64,
        bound: PeerBoundHandoff,
        activePrimaryPeerId: Ed25519PublicKey?
    ) -> Bool {
        launchEpoch == expectedEpoch && activePrimaryPeerId == bound.peerId
    }

    public func canSubmitAction(
        for bound: PeerBoundHandoff,
        activeSessionPeerId: Ed25519PublicKey?,
        activePrimaryPeerId: Ed25519PublicKey?
    ) -> Bool {
        activeSessionPeerId == bound.peerId && activePrimaryPeerId == bound.peerId
    }

    public mutating func resolveCallbackObserved(
        requestId: String,
        fromPeer peerId: Ed25519PublicKey,
        outcome: CallbackOutcomeKind
    ) -> PresentedCallbackAction {
        if let active = activeSafariPresentation, active.requestId == requestId, active.peerId == peerId {
            if outcome == .httpError {
                return .showHttpError(active.handoff)
            }
            return .completeActiveSafari(active, isError: outcome == .oauthDenied)
        } else if let token = inFlightLaunchToken,
                  let handoff = inFlightHandoff,
                  token.requestId == requestId,
                  token.peerId == peerId
        {
            if outcome == .httpError {
                return .showHttpError(handoff)
            }
            if let consumed = consumeInFlightLaunch(matchingRequestId: requestId, peerId: peerId) {
                return .cancelInFlightLaunch(consumed.token, consumed.handoff, isError: outcome == .oauthDenied)
            }
        } else if let postDismiss = postDismissRequest, postDismiss.requestId == requestId, postDismiss.peerId == peerId {
            if outcome == .httpError {
                return .showHttpError(postDismiss)
            }
            postDismissRequest = nil
            return .completePostDismiss(postDismiss, isError: outcome == .oauthDenied)
        } else if let confirmation = preLaunchConfirmation, confirmation.requestId == requestId, confirmation.peerId == peerId {
            if outcome == .httpError {
                return .showHttpError(confirmation.handoff)
            }
            preLaunchConfirmation = nil
            return .completePreLaunch(confirmation.handoff, isError: outcome == .oauthDenied)
        }
        return .ignore
    }
}

public enum InboxAcceptResult: Sendable, Equatable {
    case accepted
    case duplicate
    case peerMismatch
    case capacityExceeded
}

/// Peer-bound FIFO phone inbox ensuring:
/// - Incoming `.openUrl` pushes are accepted ONLY for the active paired peer within capacity
/// - Active unanswered requests are never overwritten or evicted by a burst or history limit
/// - Presentation claims one item at a time in FIFO order
/// - Only terminal items enter and get bounded inside `terminalHistory`
public struct PhoneHandoffInbox<Payload: Sendable>: Sendable {
    private struct ActiveItem {
        let requestId: String
        let expiresAt: Date
        let payload: Payload
    }

    public let maxActiveCapacity: Int
    public let maxTerminalHistoryCount: Int
    public let maxSeenIDs: Int

    public private(set) var activePeerId: Ed25519PublicKey?
    /// Ephemeral generation token owned by this inbox instance; rotates whenever the inbox discards state.
    public private(set) var inboxGeneration: String = UUID().uuidString
    private var activeOrder: [String] = []
    private var activeEntries: [String: ActiveItem] = [:]
    public private(set) var currentlyPresentedRequestId: String?
    private var terminalHistory: [(requestId: String, payload: Payload)] = []
    private var seenRequestIDs: Set<String> = []
    private var seenOrder: [String] = []

    public init(
        maxActiveCapacity: Int = 64,
        maxTerminalHistoryCount: Int = 20,
        maxSeenIDs: Int = 256
    ) {
        self.maxActiveCapacity = max(1, maxActiveCapacity)
        self.maxTerminalHistoryCount = max(1, maxTerminalHistoryCount)
        self.maxSeenIDs = max(maxActiveCapacity, maxSeenIDs)
    }

    public var activeCount: Int {
        activeEntries.count
    }

    public var terminalHistoryCount: Int {
        terminalHistory.count
    }

    public func containsActive(_ requestId: String) -> Bool {
        activeEntries[requestId] != nil
    }

    public func activePayload(for requestId: String) -> Payload? {
        activeEntries[requestId]?.payload
    }

    /// Rebinds the inbox to `peerId`; if the paired Mac changed, isolates prior peer state and rotates generation.
    public mutating func bindPeer(_ peerId: Ed25519PublicKey?) {
        guard activePeerId != peerId else { return }
        activePeerId = peerId
        inboxGeneration = UUID().uuidString
        activeOrder.removeAll()
        activeEntries.removeAll()
        currentlyPresentedRequestId = nil
        terminalHistory.removeAll()
        seenRequestIDs.removeAll()
        seenOrder.removeAll()
    }

    @discardableResult
    public mutating func acceptPush(
        requestId: String,
        peerId: Ed25519PublicKey,
        expiresAt: Date,
        payload: Payload,
        now: Date = Date()
    ) -> InboxAcceptResult {
        pruneExpiredActive(now: now)
        if activePeerId == nil {
            activePeerId = peerId
        }
        guard activePeerId == peerId else {
            return .peerMismatch
        }
        if seenRequestIDs.contains(requestId) {
            return .duplicate
        }
        guard activeEntries.count < maxActiveCapacity else {
            return .capacityExceeded
        }

        activeEntries[requestId] = ActiveItem(requestId: requestId, expiresAt: expiresAt, payload: payload)
        activeOrder.append(requestId)
        recordSeenID(requestId)
        return .accepted
    }

    /// Ensures a manually fetched or row-tapped item is tracked as active and presented if idle.
    public mutating func acceptAndSelectIfIdle(
        requestId: String,
        peerId: Ed25519PublicKey,
        expiresAt: Date,
        payload: Payload,
        now: Date = Date()
    ) -> Bool {
        pruneExpiredActive(now: now)
        if activePeerId == nil {
            activePeerId = peerId
        }
        guard activePeerId == peerId else {
            return false
        }
        if activeEntries[requestId] == nil {
            guard activeEntries.count < maxActiveCapacity else {
                return false
            }
            activeEntries[requestId] = ActiveItem(requestId: requestId, expiresAt: expiresAt, payload: payload)
            activeOrder.append(requestId)
            recordSeenID(requestId)
        }
        return selectForPresentation(requestId: requestId)
    }

    public mutating func claimNextToPresent(now: Date = Date()) -> Payload? {
        guard currentlyPresentedRequestId == nil else {
            return nil
        }
        pruneExpiredActive(now: now)
        while !activeOrder.isEmpty {
            let nextId = activeOrder[0]
            if let entry = activeEntries[nextId] {
                if entry.expiresAt <= now {
                    activeOrder.removeFirst()
                    activeEntries.removeValue(forKey: nextId)
                    appendTerminalHistory(requestId: nextId, payload: entry.payload)
                    continue
                }
                currentlyPresentedRequestId = nextId
                return entry.payload
            } else {
                activeOrder.removeFirst()
            }
        }
        return nil
    }

    @discardableResult
    public mutating func selectForPresentation(requestId: String) -> Bool {
        guard currentlyPresentedRequestId == nil, activeEntries[requestId] != nil else {
            return false
        }
        currentlyPresentedRequestId = requestId
        return true
    }

    public mutating func clearPresentationIfMatching(_ requestId: String) {
        if currentlyPresentedRequestId == requestId {
            currentlyPresentedRequestId = nil
        }
    }

    public mutating func markTerminal(requestId: String, fallbackPayload: Payload? = nil) {
        let removed = activeEntries.removeValue(forKey: requestId)
        activeOrder.removeAll { $0 == requestId }
        if currentlyPresentedRequestId == requestId {
            currentlyPresentedRequestId = nil
        }
        if let payload = removed?.payload ?? fallbackPayload {
            appendTerminalHistory(requestId: requestId, payload: payload)
        }
    }

    public func displayPayloads(now: Date = Date()) -> [Payload] {
        var result: [Payload] = []
        var included = Set<String>()
        for id in activeOrder {
            if let item = activeEntries[id], item.expiresAt > now, included.insert(id).inserted {
                result.append(item.payload)
            }
        }
        for item in terminalHistory where included.insert(item.requestId).inserted {
            result.append(item.payload)
        }
        return result
    }

    private mutating func pruneExpiredActive(now: Date) {
        var expiredIDs: [String] = []
        for id in activeOrder {
            guard id != currentlyPresentedRequestId,
                  let item = activeEntries[id],
                  item.expiresAt <= now
            else {
                continue
            }
            expiredIDs.append(id)
        }
        for id in expiredIDs {
            if let removed = activeEntries.removeValue(forKey: id) {
                appendTerminalHistory(requestId: id, payload: removed.payload)
            }
            activeOrder.removeAll { $0 == id }
        }
    }

    private mutating func appendTerminalHistory(requestId: String, payload: Payload) {
        terminalHistory.removeAll { $0.requestId == requestId }
        terminalHistory.insert((requestId: requestId, payload: payload), at: 0)
        if terminalHistory.count > maxTerminalHistoryCount {
            terminalHistory.removeLast(terminalHistory.count - maxTerminalHistoryCount)
        }
    }

    private mutating func recordSeenID(_ requestId: String) {
        guard seenRequestIDs.insert(requestId).inserted else { return }
        seenOrder.append(requestId)
        while seenOrder.count > maxSeenIDs {
            let evicted = seenOrder.removeFirst()
            seenRequestIDs.remove(evicted)
        }
    }
}
