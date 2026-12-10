import Foundation
import PorinCrypto

public enum RoutingMode: String, Sendable, Codable, Equatable {
    case auto
    case phone
    case mac
}

public enum PortObservationScope: String, Sendable, Codable, Equatable {
    case currentUserPartial
    case full
}

public struct DiscoveredPort: Sendable, Codable, Equatable {
    public let port: UInt16
    public let processName: String
    public let kind: String

    public init(port: UInt16, processName: String, kind: String) {
        self.port = port
        self.processName = processName
        self.kind = kind
    }
}

public enum CompletionStatus: String, Sendable, Codable, Equatable {
    case completed
    case cancelled
}

/// Typed evidence separating HTTP redirect observation from user confirmation and CLI process exit.
public enum HandoffOutcome: Sendable, Codable, Equatable {
    case callbackObserved(port: UInt16, matchedPath: String, hasOAuthError: Bool)
    case userConfirmed(status: CompletionStatus)
    case cliExited(exitCode: Int32)

    /// Only CLI exit code 0 (or explicit user confirmation for non-OAuth workflows) represents completion.
    public var provesOAuthSuccess: Bool {
        if case let .cliExited(code) = self {
            return code == 0
        }
        return false
    }
}

public enum RequestDetailsStatus: String, Sendable, Codable, Equatable {
    case ok
    case expired
    case unknown
}

public struct OpenUrlPayload: Sendable, Codable, Equatable {
    public let requestId: String
    public let url: ValidatedHandoffURL
    public let bindPlan: ProxyBindPlan
    public let grant: ForwardGrant?
    public let sourceApp: String?
    public let title: String?
    public let note: String?
    public let copyCode: String?
    public let requiresAck: Bool
    public let secretPrompt: String?
    public let expiresAt: Date

    public init(
        requestId: String,
        url: ValidatedHandoffURL,
        bindPlan: ProxyBindPlan,
        grant: ForwardGrant? = nil,
        sourceApp: String? = nil,
        title: String? = nil,
        note: String? = nil,
        copyCode: String? = nil,
        requiresAck: Bool = false,
        secretPrompt: String? = nil,
        expiresAt: Date
    ) {
        self.requestId = requestId
        self.url = url
        self.bindPlan = bindPlan
        self.grant = grant
        self.sourceApp = sourceApp
        self.title = title
        self.note = note
        self.copyCode = copyCode
        self.requiresAck = requiresAck
        self.secretPrompt = secretPrompt
        self.expiresAt = expiresAt
    }
}

public enum CallbackOutcomeKind: String, Sendable, Codable, Equatable {
    case succeeded
    case oauthDenied
    case httpError
}

public enum AuthoritativeRequestStatus: String, Sendable, Codable, Equatable {
    case completed
    case cancelled
    case expired
}

public enum RequestWaitResult: Sendable, Equatable {
    case completed(HandoffOutcome)
    case cancelled
    case expired
    case timedOut
    case unknownRequest
}

/// Application-level control messages transported over `MuxFrameType.control` (`streamId = 0`).
public enum ControlMessage: Sendable, Codable, Equatable {
    case pairRequest(
        pairingSecret: String,
        deviceName: String,
        pushPubKeyX25519: Data?,
        apnsToken: String?
    )
    case pairAck(accepted: Bool, macName: String?, reason: String?)
    case hello(protocolVersion: Int, deviceName: String, capabilities: [String], inboxGeneration: String? = nil)
    case setRoutingMode(mode: RoutingMode)
    case openUrl(OpenUrlPayload)
    case openUrlAck(requestId: String)
    case getRequest(requestId: String)
    case requestDetails(requestId: String, status: RequestDetailsStatus, openUrl: OpenUrlPayload?)
    case requestLocalhostPreview(port: UInt16)
    case portList(ports: [DiscoveredPort], observationScope: PortObservationScope, skippedCount: Int)
    case callbackObserved(
        requestId: String,
        port: UInt16,
        matchedPath: String,
        hasOAuthError: Bool,
        statusCode: Int? = nil,
        outcome: CallbackOutcomeKind? = nil
    )
    case actionCompleted(requestId: String, status: CompletionStatus, secretPayload: String?)
    case actionAck(requestId: String, finalStatus: AuthoritativeRequestStatus)
    case ping(sentAtMs: UInt64)
    case pong(sentAtMs: UInt64)

    /// Validates both `.openUrl` and `.requestDetails` envelopes against the control frame byte limit
    /// so any admitted handoff can also be fetched later via Universal/Custom Link (`getRequest`).
    public static func validateOpenUrlEnvelopeSizes(_ payload: OpenUrlPayload) throws {
        let encoder = JSONEncoder()
        let pushEncoded = try encoder.encode(ControlMessage.openUrl(payload))
        try PriorityRoundRobinScheduler.validateControlPayloadSize(pushEncoded)
        let detailsEncoded = try encoder.encode(
            ControlMessage.requestDetails(requestId: payload.requestId, status: .ok, openUrl: payload)
        )
        try PriorityRoundRobinScheduler.validateControlPayloadSize(detailsEncoded)
    }
}

public enum RequestLifecycleState: Sendable, Equatable {
    case pending(expiresAt: Date)
    case completed(HandoffOutcome)
    case cancelled
    case expired
}

public enum StateTransitionResult: Sendable, Equatable {
    case transitioned(RequestLifecycleState)
    case alreadyTerminated(existing: RequestLifecycleState)
    case unknownRequest
}

/// Single-terminal request state machine ensuring cancelled or expired requests never resurrect,
/// secret delivery happens at most once, waiters register atomically inside the actor with typed
/// terminal/timeout outcomes, and bounded terminal outcomes remain queryable for `porin wait`.
public actor RequestStateMachine {
    public static let maxRetainedTerminalEntries = 256

    private var states: [String: RequestLifecycleState] = [:]
    private var terminalOrder: [String] = []
    private var secretDeliveredIds: Set<String> = []
    private var waiters: [String: [(id: UUID, cont: CheckedContinuation<RequestWaitResult, Never>)]] = [:]

    public init() {}

    public func register(requestId: String, expiresAt: Date) {
        guard states[requestId] == nil else { return }
        states[requestId] = .pending(expiresAt: expiresAt)
    }

    public func currentState(for requestId: String, now: Date = Date()) -> RequestLifecycleState? {
        guard let state = states[requestId] else { return nil }
        if case let .pending(expiresAt) = state, now >= expiresAt {
            states[requestId] = .expired
            recordTerminalEntry(requestId)
            resolveAllWaiters(requestId: requestId, result: .expired)
            return .expired
        }
        return state
    }

    public func tryComplete(
        requestId: String,
        outcome: HandoffOutcome,
        now: Date = Date()
    ) -> StateTransitionResult {
        guard let state = currentState(for: requestId, now: now) else {
            return .unknownRequest
        }
        guard case .pending = state else {
            return .alreadyTerminated(existing: state)
        }
        let next: RequestLifecycleState = .completed(outcome)
        states[requestId] = next
        recordTerminalEntry(requestId)
        resolveAllWaiters(requestId: requestId, result: .completed(outcome))
        return .transitioned(next)
    }

    public func tryCancel(requestId: String, now: Date = Date()) -> StateTransitionResult {
        guard let state = currentState(for: requestId, now: now) else {
            return .unknownRequest
        }
        guard case .pending = state else {
            return .alreadyTerminated(existing: state)
        }
        states[requestId] = .cancelled
        recordTerminalEntry(requestId)
        resolveAllWaiters(requestId: requestId, result: .cancelled)
        return .transitioned(.cancelled)
    }

    public func tryExpire(requestId: String) -> StateTransitionResult {
        guard let state = states[requestId] else {
            return .unknownRequest
        }
        guard case .pending = state else {
            return .alreadyTerminated(existing: state)
        }
        states[requestId] = .expired
        recordTerminalEntry(requestId)
        resolveAllWaiters(requestId: requestId, result: .expired)
        return .transitioned(.expired)
    }

    /// Atomically returns a terminal state if already finished, or suspends the caller
    /// until terminal transition or deadline without cross-actor races or timeout conflation.
    public func waitForTerminal(
        requestId: String,
        timeoutSeconds: Int,
        now: Date = Date()
    ) async -> RequestWaitResult {
        guard let initial = currentState(for: requestId, now: now) else {
            return .unknownRequest
        }
        if let immediate = Self.waitResult(for: initial) {
            return immediate
        }

        let waiterId = UUID()
        let clamped = min(
            IPCBounds.maxTimeoutSeconds,
            max(IPCBounds.minTimeoutSeconds, timeoutSeconds)
        )
        let timeoutNs = UInt64(clamped) * 1_000_000_000
        let timeoutTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: timeoutNs)
            guard !Task.isCancelled else { return }
            await self?.resolveSingleWaiter(requestId: requestId, waiterId: waiterId, result: .timedOut)
        }
        defer { timeoutTask.cancel() }

        return await withCheckedContinuation { (cont: CheckedContinuation<RequestWaitResult, Never>) in
            guard let latest = currentState(for: requestId) else {
                cont.resume(returning: .unknownRequest)
                return
            }
            if let immediate = Self.waitResult(for: latest) {
                cont.resume(returning: immediate)
                return
            }
            waiters[requestId, default: []].append((id: waiterId, cont: cont))
        }
    }

    private static func waitResult(for state: RequestLifecycleState) -> RequestWaitResult? {
        switch state {
        case .pending:
            return nil
        case let .completed(outcome):
            return .completed(outcome)
        case .cancelled:
            return .cancelled
        case .expired:
            return .expired
        }
    }

    private func resolveSingleWaiter(requestId: String, waiterId: UUID, result: RequestWaitResult) {
        guard var list = waiters[requestId] else { return }
        if let idx = list.firstIndex(where: { $0.id == waiterId }) {
            let entry = list.remove(at: idx)
            if list.isEmpty {
                waiters.removeValue(forKey: requestId)
            } else {
                waiters[requestId] = list
            }
            entry.cont.resume(returning: result)
        }
    }

    private func resolveAllWaiters(requestId: String, result: RequestWaitResult) {
        let list = waiters.removeValue(forKey: requestId) ?? []
        for entry in list {
            entry.cont.resume(returning: result)
        }
    }

    private func recordTerminalEntry(_ requestId: String) {
        if !terminalOrder.contains(requestId) {
            terminalOrder.append(requestId)
        }
        while terminalOrder.count > Self.maxRetainedTerminalEntries {
            let evicted = terminalOrder.removeFirst()
            if let existing = states[evicted], case .pending = existing {
                continue
            }
            states.removeValue(forKey: evicted)
            secretDeliveredIds.remove(evicted)
        }
    }

    /// Marks secret delivery atomically so a secret can be written to disk at most once per request.
    public func claimSecretDeliveryOnce(requestId: String) -> Bool {
        if secretDeliveredIds.contains(requestId) {
            return false
        }
        secretDeliveredIds.insert(requestId)
        return true
    }
}

/// Authoritative notification decision derived strictly AFTER committing `RequestStateMachine.tryComplete`.
public enum CallbackDecision: Sendable, Equatable {
    case emitCallbackAndTerminate(ControlMessage, AuthoritativeRequestStatus)
    case emitAlreadyTerminatedAck(ControlMessage, AuthoritativeRequestStatus)
    case ignore

    public static func outcomeStatusIsSuccess(_ outcome: HandoffOutcome) -> Bool {
        switch outcome {
        case let .callbackObserved(_, _, hasOAuthError):
            return !hasOAuthError
        case let .userConfirmed(status):
            return status == .completed
        case let .cliExited(exitCode):
            return exitCode == 0
        }
    }

    public static func authoritativeStatus(for outcome: HandoffOutcome) -> AuthoritativeRequestStatus {
        outcomeStatusIsSuccess(outcome) ? .completed : .cancelled
    }

    public static func authoritativeStatus(for state: RequestLifecycleState) -> AuthoritativeRequestStatus {
        switch state {
        case let .completed(outcome):
            return authoritativeStatus(for: outcome)
        case .cancelled:
            return .cancelled
        case .pending, .expired:
            return .expired
        }
    }

    public static func resolve(
        transition: StateTransitionResult,
        observation: HttpTapObservation,
        requestId: String,
        port: UInt16
    ) -> CallbackDecision {
        let kind: CallbackOutcomeKind = observation.hasOAuthError
            ? .oauthDenied
            : (observation.isPositiveCallback ? .succeeded : .httpError)
        switch transition {
        case let .transitioned(newState):
            let finalStatus = authoritativeStatus(for: newState)
            let msg = ControlMessage.callbackObserved(
                requestId: requestId,
                port: port,
                matchedPath: observation.matchedPath,
                hasOAuthError: observation.hasOAuthError,
                statusCode: observation.statusCode,
                outcome: kind
            )
            return .emitCallbackAndTerminate(msg, finalStatus)
        case let .alreadyTerminated(existing):
            let finalStatus = authoritativeStatus(for: existing)
            let msg = ControlMessage.actionAck(requestId: requestId, finalStatus: finalStatus)
            return .emitAlreadyTerminatedAck(msg, finalStatus)
        case .unknownRequest:
            return .ignore
        }
    }
}
