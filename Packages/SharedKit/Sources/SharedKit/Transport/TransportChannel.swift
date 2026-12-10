import Foundation
import PorinCrypto

/// Lifecycle state of the end-to-end encrypted relay tunnel.
public enum TunnelConnectionState: Sendable, Equatable {
    case disconnected
    case connecting
    case handshaking
    case ready
    case suspended
    case reconnecting
    case restartRequired(reason: String)
}

public enum TransportError: Error, Equatable, Sendable {
    case invalidRelayHost
    case notConnected
    case invalidHandshakeFrame
    case handshakeTimeout
    case invalidControlJSON
    case pairingRejected(String)
}

/// Abstract bidirectional binary frame transport (Cloudflare DO WSS by default, Bonjour extensible).
public protocol TransportChannel: Sendable {
    var incomingFrames: AsyncStream<Data> { get }
    func sendBinary(_ data: Data) async throws
    func close() async
}

public enum RelayConnectionMode: String, Sendable, Codable {
    case session
    case pair
}

/// Builds Ed25519-signed WebSocket connection URLs verified at the Cloudflare Worker edge
/// BEFORE any Durable Object is invoked.
public enum RelayAuthToken {
    public static func canonicalMessage(
        role: PeerRole,
        macPublicKey: Ed25519PublicKey,
        clientPublicKey: Ed25519PublicKey,
        mode: RelayConnectionMode = .session,
        peerPublicKey: Ed25519PublicKey? = nil,
        pairAttemptId: String? = nil,
        nonce: String,
        timestampSeconds: Int64
    ) -> Data {
        let peerValue = peerPublicKey?.base64URL ?? ""
        var text = "porin-ws-v1\n\(role.rawValue)\n\(macPublicKey.base64URL)\n\(clientPublicKey.base64URL)\n\(mode.rawValue)\n\(peerValue)\n\(nonce)\n\(timestampSeconds)"
        if let pairAttemptId, !pairAttemptId.isEmpty {
            text += "\n\(pairAttemptId)"
        }
        return Data(text.utf8)
    }

    public static func generateNonce() throws -> String {
        var bytes = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            throw TransportError.invalidHandshakeFrame
        }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    public static func signedWebSocketURL(
        relayHost: String,
        role: PeerRole,
        macPublicKey: Ed25519PublicKey,
        clientIdentity: Ed25519IdentityKeyPair,
        mode: RelayConnectionMode = .session,
        peerPublicKey: Ed25519PublicKey? = nil,
        pairAttemptId: String? = nil,
        nonce: String? = nil,
        timestampSeconds: Int64 = Int64(Date().timeIntervalSince1970)
    ) throws -> URL {
        let cleanHost = relayHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !cleanHost.isEmpty, !cleanHost.contains("/"), !cleanHost.contains(" ") else {
            throw TransportError.invalidRelayHost
        }

        let cleanAttempt = pairAttemptId?.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedAttempt = (cleanAttempt?.isEmpty == false) ? cleanAttempt : nil
        let resolvedNonce = try nonce ?? generateNonce()
        let message = canonicalMessage(
            role: role,
            macPublicKey: macPublicKey,
            clientPublicKey: clientIdentity.publicKey,
            mode: mode,
            peerPublicKey: peerPublicKey,
            pairAttemptId: resolvedAttempt,
            nonce: resolvedNonce,
            timestampSeconds: timestampSeconds
        )
        let signature = try clientIdentity.sign(message)

        var components = URLComponents()
        components.scheme = "wss"
        components.host = cleanHost
        components.path = "/v1/ws"
        var queryItems = [
            URLQueryItem(name: "role", value: role.rawValue),
            URLQueryItem(name: "macPub", value: macPublicKey.base64URL),
            URLQueryItem(name: "clientPub", value: clientIdentity.publicKey.base64URL),
            URLQueryItem(name: "mode", value: mode.rawValue),
            URLQueryItem(name: "peerPub", value: peerPublicKey?.base64URL ?? ""),
            URLQueryItem(name: "nonce", value: resolvedNonce),
            URLQueryItem(name: "ts", value: String(timestampSeconds)),
            URLQueryItem(name: "sig", value: signature.base64URLEncodedString()),
        ]
        if let resolvedAttempt {
            queryItems.append(URLQueryItem(name: "pairAttempt", value: resolvedAttempt))
        }
        components.queryItems = queryItems
        guard let url = components.url else {
            throw TransportError.invalidRelayHost
        }
        return url
    }
}

/// Bounded producer/consumer byte-frame queue preventing unbounded WebSocket receive buffering
/// and enforcing a hard per-message byte cap at ingress.
public actor BoundedFrameChannel {
    private let maxFrames: Int
    private let maxBytes: Int
    private let maxSingleFrameBytes: Int
    private var buffer: [Data] = []
    private var bufferedBytes = 0
    private var isClosed = false
    private var consumerWaiter: CheckedContinuation<Data?, Never>?
    private var producerWaiters: [CheckedContinuation<Bool, Never>] = []

    public init(
        maxFrames: Int = MuxConstants.maxReceiveBufferedFrames,
        maxBytes: Int = MuxConstants.maxReceiveBufferedBytes,
        maxSingleFrameBytes: Int = MuxConstants.maxIncomingWireFrameBytes
    ) {
        self.maxFrames = maxFrames
        self.maxBytes = maxBytes
        self.maxSingleFrameBytes = maxSingleFrameBytes
    }

    private func canPushImmediately(_ data: Data) -> Bool {
        buffer.count < maxFrames && bufferedBytes + data.count <= maxBytes
    }

    public func push(_ data: Data) async -> Bool {
        guard data.count <= maxSingleFrameBytes else {
            finish()
            return false
        }
        while true {
            if isClosed { return false }
            if let waiter = consumerWaiter {
                consumerWaiter = nil
                waiter.resume(returning: data)
                return true
            }
            if canPushImmediately(data) {
                buffer.append(data)
                bufferedBytes += data.count
                return true
            }
            let accepted = await withCheckedContinuation { (cont: CheckedContinuation<Bool, Never>) in
                if isClosed {
                    cont.resume(returning: false)
                } else if canPushImmediately(data) || consumerWaiter != nil {
                    cont.resume(returning: true)
                } else {
                    producerWaiters.append(cont)
                }
            }
            if !accepted { return false }
        }
    }

    public func next() async -> Data? {
        if !buffer.isEmpty {
            let first = buffer.removeFirst()
            bufferedBytes = max(0, bufferedBytes - first.count)
            resumeProducersIfRoom()
            return first
        }
        if isClosed { return nil }
        return await withCheckedContinuation { (cont: CheckedContinuation<Data?, Never>) in
            if !buffer.isEmpty {
                let first = buffer.removeFirst()
                bufferedBytes = max(0, bufferedBytes - first.count)
                resumeProducersIfRoom()
                cont.resume(returning: first)
            } else if isClosed {
                cont.resume(returning: nil)
            } else {
                consumerWaiter = cont
            }
        }
    }

    public func finish() {
        guard !isClosed else { return }
        isClosed = true
        if let c = consumerWaiter {
            consumerWaiter = nil
            c.resume(returning: nil)
        }
        let producers = producerWaiters
        producerWaiters.removeAll()
        for p in producers {
            p.resume(returning: false)
        }
    }

    private func resumeProducersIfRoom() {
        while !producerWaiters.isEmpty && buffer.count < maxFrames && bufferedBytes < maxBytes {
            let p = producerWaiters.removeFirst()
            p.resume(returning: true)
        }
    }
}

/// `URLSessionWebSocketTask` implementation of `TransportChannel`.
public actor WebSocketTransportChannel: TransportChannel {
    private let task: URLSessionWebSocketTask
    private let frameChannel: BoundedFrameChannel
    public nonisolated let incomingFrames: AsyncStream<Data>
    private var receiveLoopTask: Task<Void, Never>?

    public init(url: URL, session: URLSession = .shared) {
        let wsTask = session.webSocketTask(with: url)
        wsTask.maximumMessageSize = MuxConstants.maxIncomingWireFrameBytes
        self.task = wsTask
        let channel = BoundedFrameChannel()
        self.frameChannel = channel
        self.incomingFrames = AsyncStream<Data>(
            unfolding: { await channel.next() },
            onCancel: { Task { await channel.finish() } }
        )
    }

    public func start() {
        task.resume()
        receiveLoopTask = Task { [weak self] in
            await self?.runReceiveLoop()
        }
    }

    public func sendBinary(_ data: Data) async throws {
        try await task.send(.data(data))
    }

    public func close() async {
        receiveLoopTask?.cancel()
        task.cancel(with: .normalClosure, reason: nil)
        await frameChannel.finish()
    }

    private func runReceiveLoop() async {
        while !Task.isCancelled {
            do {
                let message = try await task.receive()
                switch message {
                case let .data(data):
                    guard await frameChannel.push(data) else { return }
                case let .string(text):
                    if let data = text.data(using: .utf8) {
                        guard await frameChannel.push(data) else { return }
                    }
                @unknown default:
                    break
                }
            } catch {
                await frameChannel.finish()
                return
            }
        }
        await frameChannel.finish()
    }
}

/// Wire envelope exchanged in cleartext ONLY during the initial SIGMA handshake.
public enum HandshakeWireEnvelope: Sendable, Codable, Equatable {
    public static let maxEncodedBytes = 4096

    case offer(HandshakeOffer)
    case auth(HandshakeAuth)

    public static func decode(_ raw: Data, decoder: JSONDecoder = JSONDecoder()) throws -> HandshakeWireEnvelope {
        guard raw.count <= maxEncodedBytes else {
            throw TransportError.invalidHandshakeFrame
        }
        return try decoder.decode(HandshakeWireEnvelope.self, from: raw)
    }
}

private actor DeadlineGuard {
    private var triggered = false

    var hasExpired: Bool {
        triggered
    }

    func markExpired() {
        triggered = true
    }
}

/// Complete E2E encrypted session client wrapping `SessionHandshake`, `EncryptedRecordSession`,
/// and `PriorityRoundRobinScheduler` over any `TransportChannel`.
public actor E2EMultiplexedSession {
    public typealias FrameHandler = @Sendable (MuxFrame) async -> Void

    private let channel: any TransportChannel
    private let role: PeerRole
    private let localIdentity: Ed25519IdentityKeyPair
    private let pinnedPeerIdentity: Ed25519PublicKey
    private let defaultStreamDrainTimeoutNanoseconds: UInt64

    private var recordSession: EncryptedRecordSession?
    private var scheduler = PriorityRoundRobinScheduler()
    private var incomingLoopTask: Task<Void, Never>?
    private var flushLoopTask: Task<Void, Never>?
    private var schedulerWakeSignal: AsyncStream<Void>.Continuation?
    private var isClosed = false
    private var fatalWriteError: Error?
    private var queueSpaceWaiters: [CheckedContinuation<Void, Error>] = []
    private var drainDeadlines: [StreamHandle: (deadlineNs: UInt64, task: Task<Void, Never>)] = [:]
    private var notifyControlSpaceAvailable = false
    private var onControlSpaceAvailable: (@Sendable () async -> Void)?

    public init(
        channel: any TransportChannel,
        role: PeerRole,
        localIdentity: Ed25519IdentityKeyPair,
        pinnedPeerIdentity: Ed25519PublicKey,
        defaultStreamDrainTimeoutNanoseconds: UInt64 = MuxConstants.defaultStreamDrainTimeoutNanoseconds
    ) {
        self.channel = channel
        self.role = role
        self.localIdentity = localIdentity
        self.pinnedPeerIdentity = pinnedPeerIdentity
        self.defaultStreamDrainTimeoutNanoseconds = max(1, defaultStreamDrainTimeoutNanoseconds)
    }

    /// Runs the mutual SIGMA handshake, then starts encrypted multiplexed send/receive loops.
    public func establishAndRun(
        onEstablished: (@Sendable (E2EMultiplexedSession) async -> Void)? = nil,
        onControlQueueSpaceAvailable: (@Sendable () async -> Void)? = nil,
        onFrame: @escaping FrameHandler
    ) async throws {
        return try await withTaskCancellationHandler {
            try await runSessionLifecycle(
                onEstablished: onEstablished,
                onControlQueueSpaceAvailable: onControlQueueSpaceAvailable,
                onFrame: onFrame
            )
        } onCancel: {
            Task { await self.close() }
        }
    }

    private func runSessionLifecycle(
        onEstablished: (@Sendable (E2EMultiplexedSession) async -> Void)?,
        onControlQueueSpaceAvailable: (@Sendable () async -> Void)?,
        onFrame: @escaping FrameHandler
    ) async throws {
        guard !isClosed else {
            throw TransportError.notConnected
        }
        self.onControlSpaceAvailable = onControlQueueSpaceAvailable

        let handshake = try SessionHandshake(
            role: role,
            localIdentity: localIdentity,
            pinnedPeerIdentity: pinnedPeerIdentity
        )

        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        let offerBytes = try encoder.encode(HandshakeWireEnvelope.offer(handshake.localOffer))
        try await channel.sendBinary(offerBytes)

        var iterator = channel.incomingFrames.makeAsyncIterator()
        var peerOffer: HandshakeOffer?
        var peerAuth: HandshakeAuth?
        var sentAuth = false

        while peerOffer == nil || peerAuth == nil {
            guard !isClosed, let raw = await iterator.next() else {
                throw TransportError.notConnected
            }
            let envelope = try HandshakeWireEnvelope.decode(raw, decoder: decoder)
            switch envelope {
            case let .offer(offer):
                if let existing = peerOffer {
                    guard existing == offer else {
                        throw PorinCryptoError.transcriptMismatch
                    }
                    continue
                }
                let ourAuth = try handshake.receivePeerOfferAndSign(offer)
                peerOffer = offer
                // Re-send our offer so a peer that connected after our initial offer still completes SIGMA.
                try await channel.sendBinary(offerBytes)
                if !sentAuth {
                    let authBytes = try encoder.encode(HandshakeWireEnvelope.auth(ourAuth))
                    try await channel.sendBinary(authBytes)
                    sentAuth = true
                }
            case let .auth(auth):
                peerAuth = auth
            }
        }

        guard peerOffer != nil, let finalAuth = peerAuth else {
            throw TransportError.invalidHandshakeFrame
        }
        self.recordSession = try handshake.finalize(peerAuth: finalAuth)

        var wakeStreamContinuation: AsyncStream<Void>.Continuation!
        let wakeStream = AsyncStream<Void>(bufferingPolicy: .bufferingNewest(1)) { cont in
            wakeStreamContinuation = cont
        }
        self.schedulerWakeSignal = wakeStreamContinuation

        flushLoopTask = Task { [weak self] in
            for await _ in wakeStream {
                await self?.drainScheduler()
            }
        }

        if let onEstablished {
            await onEstablished(self)
        }

        do {
            while !Task.isCancelled, !isClosed, let encryptedFrame = await iterator.next() {
                guard let session = self.recordSession else { break }
                let plaintext = try session.open(encryptedFrame)
                let muxFrame = try MuxFrame.decode(plaintext)
                if muxFrame.frameType == .windowUpdate {
                    let delta = try muxFrame.decodeWindowDelta()
                    try scheduler.applyWindowUpdate(streamId: muxFrame.streamId, creditDelta: delta)
                    schedulerWakeSignal?.yield(())
                } else {
                    if muxFrame.frameType == .streamRst,
                       let retiringHandle = scheduler.retiringHandle(forStreamId: muxFrame.streamId)
                    {
                        drainDeadlines.removeValue(forKey: retiringHandle)?.task.cancel()
                        scheduler.removeStream(retiringHandle)
                        resumeQueueSpaceWaiters()
                    }
                    await onFrame(muxFrame)
                }
            }
        } catch {
            await close()
            throw error
        }

        let capturedWriteError = fatalWriteError
        await close()
        if let capturedWriteError {
            throw capturedWriteError
        }
    }

    public func sendControl(_ message: ControlMessage) throws {
        guard !isClosed else {
            throw TransportError.notConnected
        }
        let jsonData = try JSONEncoder().encode(message)
        do {
            try scheduler.enqueueControl(jsonData)
        } catch let error as MuxFrameError {
            if case .sendQueueLimitExceeded = error {
                notifyControlSpaceAvailable = true
            }
            throw error
        }
        schedulerWakeSignal?.yield(())
    }

    public func reserveStreamSlot(_ streamId: UInt32) throws -> StreamHandle {
        guard !isClosed else {
            throw fatalWriteError ?? TransportError.notConnected
        }
        return try scheduler.reserveNewStream(streamId)
    }

    public func sendStreamOpen(handle: StreamHandle, payload: Data) throws {
        guard !isClosed else {
            throw fatalWriteError ?? TransportError.notConnected
        }
        try scheduler.enqueueStreamOpen(handle: handle, payload: payload)
        schedulerWakeSignal?.yield(())
    }

    public func sendStreamData(handle: StreamHandle, data: Data) async throws {
        guard !isClosed, scheduler.isHandleActive(handle) else {
            throw fatalWriteError ?? TransportError.notConnected
        }
        if data.isEmpty { return }
        var offset = data.startIndex
        while offset < data.endIndex {
            let remaining = data.distance(from: offset, to: data.endIndex)
            let chunkLen = min(remaining, MuxConstants.maxDataChunkBytes)
            let end = data.index(offset, offsetBy: chunkLen)
            let chunk = data.subdata(in: offset..<end)
            while !scheduler.canEnqueueStreamData(byteCount: chunk.count) {
                guard !isClosed, scheduler.isHandleActive(handle) else {
                    throw fatalWriteError ?? TransportError.notConnected
                }
                try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                    if isClosed || !scheduler.isHandleActive(handle) {
                        cont.resume(throwing: fatalWriteError ?? TransportError.notConnected)
                    } else if scheduler.canEnqueueStreamData(byteCount: chunk.count) {
                        cont.resume(returning: ())
                    } else {
                        queueSpaceWaiters.append(cont)
                    }
                }
            }
            guard !isClosed, scheduler.isHandleActive(handle) else {
                throw fatalWriteError ?? TransportError.notConnected
            }
            try scheduler.enqueueStreamData(handle: handle, data: chunk)
            schedulerWakeSignal?.yield(())
            offset = end
        }
    }

    public func sendWindowUpdate(handle: StreamHandle, creditDelta: UInt32) {
        guard !isClosed else { return }
        try? scheduler.enqueueWindowUpdate(handle: handle, creditDelta: creditDelta)
        schedulerWakeSignal?.yield(())
    }

    public func sendStreamFin(handle: StreamHandle) {
        guard !isClosed else { return }
        try? scheduler.enqueueStreamFin(handle: handle)
        schedulerWakeSignal?.yield(())
    }

    /// Sets a writer-owned drain deadline on an active or retiring stream; if the stream
    /// has not finished transmitting and retired by `timeoutNanoseconds`, the writer aborts it.
    public func setStreamDrainDeadline(handle: StreamHandle, timeoutNanoseconds: UInt64) {
        guard !isClosed, scheduler.containsHandle(handle) else { return }
        let clampedNs = max(1, timeoutNanoseconds)
        let newDeadlineNs = DispatchTime.now().uptimeNanoseconds &+ clampedNs
        if let existing = drainDeadlines[handle], existing.deadlineNs <= newDeadlineNs {
            return
        }
        drainDeadlines.removeValue(forKey: handle)?.task.cancel()
        let task = Task { [weak self] in
            try? await Task.sleep(nanoseconds: clampedNs)
            guard !Task.isCancelled else { return }
            await self?.enforceDrainDeadline(handle: handle)
        }
        drainDeadlines[handle] = (deadlineNs: newDeadlineNs, task: task)
    }

    private func enforceDrainDeadline(handle: StreamHandle) async {
        drainDeadlines.removeValue(forKey: handle)
        guard !isClosed, scheduler.containsHandle(handle) else { return }
        await abortStream(handle: handle, errorCode: 200)
    }

    /// Instructs the writer to retire and release the stream slot once queued data and `FIN` drain,
    /// always protected by a bounded writer deadline (defaults to `defaultStreamDrainTimeoutNanoseconds`).
    public func retireStreamAfterDrain(_ handle: StreamHandle, drainTimeoutNanoseconds: UInt64? = nil) {
        guard !isClosed, scheduler.containsHandle(handle) else { return }
        let effectiveTimeout = max(1, drainTimeoutNanoseconds ?? defaultStreamDrainTimeoutNanoseconds)
        setStreamDrainDeadline(handle: handle, timeoutNanoseconds: effectiveTimeout)
        if scheduler.retireStreamAfterDrain(handle) {
            drainDeadlines.removeValue(forKey: handle)?.task.cancel()
        }
        schedulerWakeSignal?.yield(())
        resumeQueueSpaceWaiters()
    }

    /// Aborts the stream immediately, discarding unsent data while preserving `STREAM_RST` for transmission.
    /// Escalates reset-queue cap overflow to fatal session teardown rather than silently dropping `RST`.
    public func abortStream(handle: StreamHandle, errorCode: UInt16) async {
        drainDeadlines.removeValue(forKey: handle)?.task.cancel()
        guard !isClosed else { return }
        do {
            try scheduler.abortStream(handle, errorCode: errorCode)
            schedulerWakeSignal?.yield(())
            resumeQueueSpaceWaiters()
        } catch {
            if fatalWriteError == nil {
                fatalWriteError = error
            }
            await close()
        }
    }

    /// Sends `STREAM_RST` for a rejected unregistered `streamId` without affecting any registered stream.
    public func rejectUnregisteredStream(_ streamId: UInt32, errorCode: UInt16) async {
        guard !isClosed else { return }
        do {
            try scheduler.enqueueRejectionReset(streamId: streamId, errorCode: errorCode)
            schedulerWakeSignal?.yield(())
        } catch {
            if fatalWriteError == nil {
                fatalWriteError = error
            }
            await close()
        }
    }

    public func closeStream(_ handle: StreamHandle) {
        drainDeadlines.removeValue(forKey: handle)?.task.cancel()
        scheduler.removeStream(handle)
        resumeQueueSpaceWaiters()
    }

    public func close() async {
        guard !isClosed else { return }
        isClosed = true
        onControlSpaceAvailable = nil
        notifyControlSpaceAvailable = false
        for (_, entry) in drainDeadlines {
            entry.task.cancel()
        }
        drainDeadlines.removeAll()
        let err = fatalWriteError ?? TransportError.notConnected
        let waiters = queueSpaceWaiters
        queueSpaceWaiters.removeAll()
        for waiter in waiters {
            waiter.resume(throwing: err)
        }
        schedulerWakeSignal?.finish()
        schedulerWakeSignal = nil
        flushLoopTask?.cancel()
        flushLoopTask = nil
        incomingLoopTask?.cancel()
        incomingLoopTask = nil
        await channel.close()
    }

    private func drainScheduler() async {
        while !Task.isCancelled && !isClosed {
            do {
                guard let entry = try scheduler.popNextWritableEntry() else { return }
                if entry.frame.frameType == .streamData {
                    resumeQueueSpaceWaiters()
                } else if entry.frame.frameType == .control,
                          notifyControlSpaceAvailable,
                          let callback = onControlSpaceAvailable
                {
                    notifyControlSpaceAvailable = false
                    Task {
                        await callback()
                    }
                }
                guard let session = recordSession else { return }
                let encrypted = try session.seal(entry.frame.encode())
                try await channel.sendBinary(encrypted)
                if let retired = entry.retiredHandle {
                    drainDeadlines.removeValue(forKey: retired)?.task.cancel()
                }
            } catch {
                if fatalWriteError == nil {
                    fatalWriteError = error
                }
                await close()
                return
            }
        }
    }

    private func resumeQueueSpaceWaiters() {
        guard !queueSpaceWaiters.isEmpty else { return }
        let waiters = queueSpaceWaiters
        queueSpaceWaiters.removeAll()
        for waiter in waiters {
            waiter.resume(returning: ())
        }
    }
}

/// Strictly isolated two-stage pairing wire session (`DESIGN.md` §5-1).
/// Rejects any non-control frame (`STREAM_OPEN`, `GetRequest`, etc.) before `AuthorizedSession` exists.
public enum PairingWireSession {
    public static func performClientPairing(
        channel: any TransportChannel,
        localIdentity: Ed25519IdentityKeyPair,
        ticket: PairingTicket,
        deviceName: String,
        timeoutSeconds: TimeInterval = 30.0
    ) async throws -> String {
        let deadline = DeadlineGuard()
        let boundedTimeout = max(0.05, timeoutSeconds)
        let watchdog = Task {
            try? await Task.sleep(nanoseconds: UInt64(boundedTimeout * 1_000_000_000))
            guard !Task.isCancelled else { return }
            await deadline.markExpired()
            await channel.close()
        }
        defer { watchdog.cancel() }

        return try await withTaskCancellationHandler {
            let handshake = try SessionHandshake(
                role: .ios,
                localIdentity: localIdentity,
                pinnedPeerIdentity: ticket.macPublicKey
            )

            let encoder = JSONEncoder()
            let decoder = JSONDecoder()
            let offerBytes = try encoder.encode(HandshakeWireEnvelope.offer(handshake.localOffer))
            try await channel.sendBinary(offerBytes)

            let resendTask = Task {
                while !Task.isCancelled {
                    try await Task.sleep(nanoseconds: 400_000_000)
                    try await channel.sendBinary(offerBytes)
                }
            }
            defer { resendTask.cancel() }

            var iterator = channel.incomingFrames.makeAsyncIterator()
            var peerOffer: HandshakeOffer?
            var peerAuth: HandshakeAuth?
            var sentAuth = false

            while peerOffer == nil || peerAuth == nil {
                guard let raw = await iterator.next() else {
                    if await deadline.hasExpired {
                        throw TransportError.handshakeTimeout
                    }
                    throw TransportError.notConnected
                }
                let envelope = try HandshakeWireEnvelope.decode(raw, decoder: decoder)
                switch envelope {
                case let .offer(offer):
                    if let existing = peerOffer {
                        guard existing == offer else {
                            throw PorinCryptoError.transcriptMismatch
                        }
                        continue
                    }
                    let ourAuth = try handshake.receivePeerOfferAndSign(offer)
                    peerOffer = offer
                    resendTask.cancel()
                    try await channel.sendBinary(offerBytes)
                    if !sentAuth {
                        let authBytes = try encoder.encode(HandshakeWireEnvelope.auth(ourAuth))
                        try await channel.sendBinary(authBytes)
                        sentAuth = true
                    }
                case let .auth(auth):
                    peerAuth = auth
                }
            }

            guard let finalAuth = peerAuth else {
                throw TransportError.invalidHandshakeFrame
            }
            let recordSession = try handshake.finalize(peerAuth: finalAuth)

            let reqBytes = try encoder.encode(
                ControlMessage.pairRequest(
                    pairingSecret: ticket.pairingSecret,
                    deviceName: deviceName,
                    pushPubKeyX25519: nil,
                    apnsToken: nil
                )
            )
            let reqFrame = try MuxFrame(frameType: .control, streamId: 0, payload: reqBytes)
            try await channel.sendBinary(try recordSession.seal(reqFrame.encode()))

            guard let encryptedAck = await iterator.next() else {
                if await deadline.hasExpired {
                    throw TransportError.handshakeTimeout
                }
                throw TransportError.notConnected
            }
            let ackPlain = try recordSession.open(encryptedAck)
            let ackFrame = try MuxFrame.decode(ackPlain)
            guard ackFrame.frameType == .control, ackFrame.streamId == 0 else {
                throw TransportError.invalidHandshakeFrame
            }
            let ackMsg = try decoder.decode(ControlMessage.self, from: ackFrame.payload)
            guard case let .pairAck(accepted, macName, reason) = ackMsg else {
                throw TransportError.invalidControlJSON
            }
            guard accepted else {
                throw TransportError.pairingRejected(reason ?? "Pairing rejected")
            }
            return macName ?? ticket.macName ?? "Mac (\(ticket.macPublicKey.shortID))"
        } onCancel: {
            watchdog.cancel()
            Task { await channel.close() }
        }
    }

    public static func acceptSinglePairing(
        channel: any TransportChannel,
        localIdentity: Ed25519IdentityKeyPair,
        expectedSecret: String,
        macName: String,
        expiresAt: Date,
        onVerifyAndCommit: @escaping @Sendable (_ peerPublicKey: Ed25519PublicKey, _ deviceName: String) async -> Result<Void, Error>
    ) async throws -> (peerPublicKey: Ed25519PublicKey, deviceName: String)? {
        let initialRemaining = expiresAt.timeIntervalSinceNow
        guard initialRemaining > 0 else {
            throw TransportError.pairingRejected("Pairing ticket expired")
        }

        let deadline = DeadlineGuard()
        let watchdog = Task {
            let sleepSec = max(0.01, expiresAt.timeIntervalSinceNow)
            try? await Task.sleep(nanoseconds: UInt64(sleepSec * 1_000_000_000))
            guard !Task.isCancelled else { return }
            await deadline.markExpired()
            await channel.close()
        }
        defer { watchdog.cancel() }

        return try await withTaskCancellationHandler {
            let encoder = JSONEncoder()
            let decoder = JSONDecoder()
            var iterator = channel.incomingFrames.makeAsyncIterator()

            var handshake: SessionHandshake?
            var peerOffer: HandshakeOffer?
            var peerAuth: HandshakeAuth?

            while peerOffer == nil || peerAuth == nil {
                guard Date() < expiresAt else {
                    throw TransportError.pairingRejected("Pairing ticket expired")
                }
                guard let raw = await iterator.next() else {
                    if await deadline.hasExpired || Date() >= expiresAt {
                        throw TransportError.pairingRejected("Pairing ticket expired")
                    }
                    throw TransportError.notConnected
                }
                let envelope = try HandshakeWireEnvelope.decode(raw, decoder: decoder)
                switch envelope {
                case let .offer(offer):
                    if let existing = peerOffer {
                        guard existing == offer else {
                            throw PorinCryptoError.transcriptMismatch
                        }
                        continue
                    }
                    guard offer.role == .ios else {
                        throw PorinCryptoError.transcriptMismatch
                    }
                    let hs = try SessionHandshake(
                        role: .mac,
                        localIdentity: localIdentity,
                        pinnedPeerIdentity: offer.identityPublicKey
                    )
                    let ourAuth = try hs.receivePeerOfferAndSign(offer)
                    handshake = hs
                    peerOffer = offer
                    try await channel.sendBinary(try encoder.encode(HandshakeWireEnvelope.offer(hs.localOffer)))
                    try await channel.sendBinary(try encoder.encode(HandshakeWireEnvelope.auth(ourAuth)))
                case let .auth(auth):
                    peerAuth = auth
                }
            }

            guard let finalOffer = peerOffer, let finalAuth = peerAuth, let hs = handshake else {
                throw TransportError.invalidHandshakeFrame
            }
            let recordSession = try hs.finalize(peerAuth: finalAuth)

            guard let encryptedReq = await iterator.next() else {
                if await deadline.hasExpired || Date() >= expiresAt {
                    throw TransportError.pairingRejected("Pairing ticket expired")
                }
                throw TransportError.notConnected
            }
            let reqPlain = try recordSession.open(encryptedReq)
            let reqFrame = try MuxFrame.decode(reqPlain)
            guard reqFrame.frameType == .control, reqFrame.streamId == 0 else {
                throw TransportError.invalidHandshakeFrame
            }
            let reqMsg = try decoder.decode(ControlMessage.self, from: reqFrame.payload)
            guard case let .pairRequest(secret, deviceName, _, _) = reqMsg else {
                throw TransportError.invalidHandshakeFrame
            }

            var valid = constantTimeEquals(secret, expectedSecret) && Date() < expiresAt
            var failureReason: String? = valid ? nil : "Invalid or expired pairing secret"

            if valid {
                let commitResult = await onVerifyAndCommit(finalOffer.identityPublicKey, deviceName)
                if case let .failure(err) = commitResult {
                    valid = false
                    failureReason = err.localizedDescription
                }
            }

            let ackMsg = ControlMessage.pairAck(
                accepted: valid,
                macName: macName,
                reason: failureReason
            )
            let ackFrame = try MuxFrame(frameType: .control, streamId: 0, payload: try encoder.encode(ackMsg))
            try await channel.sendBinary(try recordSession.seal(ackFrame.encode()))

            guard valid else {
                return nil
            }
            return (finalOffer.identityPublicKey, deviceName)
        } onCancel: {
            watchdog.cancel()
            Task { await channel.close() }
        }
    }

    private static func constantTimeEquals(_ a: String, _ b: String) -> Bool {
        let lhs = Array(a.utf8)
        let rhs = Array(b.utf8)
        guard lhs.count == rhs.count else {
            return false
        }
        var diff: UInt8 = 0
        for (x, y) in zip(lhs, rhs) {
            diff |= (x ^ y)
        }
        return diff == 0
    }
}
