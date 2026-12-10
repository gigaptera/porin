import Darwin
import Dispatch
import Foundation
import PorinCrypto

public enum LoopbackProxyError: Error, Equatable, Sendable {
    case socketCreateFailed(errno: Int32)
    case socketBindFailed(port: UInt16, isIPv6: Bool, errno: Int32)
    case socketListenFailed(port: UInt16, errno: Int32)
    case socketNameFailed(errno: Int32)
    case privilegedEphemeralPortAssigned
    case dialFailed(port: UInt16, errno: Int32)
    case writeTimedOut
    case staleOwnerEpoch(requested: UInt64, current: UInt64)
}

/// Single serialized owner for a POSIX socket file descriptor.
/// Guarantees `Darwin.close(fd)` is called at most once, strictly AFTER all active
/// syscalls and associated `DispatchSource` cancellations have completed.
private final class SerializedFDOwner: @unchecked Sendable {
    private let fd: Int32
    private let lock = NSLock()
    private var isClosing = false
    private var fdClosed = false
    private var activeOps = 0
    private var activeDispatchSources = 0

    init(fd: Int32) {
        self.fd = fd
    }

    deinit {
        requestClose()
    }

    var isClosingOrClosed: Bool {
        lock.lock()
        defer { lock.unlock() }
        return isClosing || fdClosed
    }

    func markDispatchSourceActive() {
        lock.lock()
        activeDispatchSources += 1
        lock.unlock()
    }

    func markDispatchSourceCancelled() {
        lock.lock()
        if activeDispatchSources > 0 {
            activeDispatchSources -= 1
        }
        closeIfReadyLocked()
        lock.unlock()
    }

    func withFD<T>(_ body: (Int32) throws -> T) rethrows -> T? {
        lock.lock()
        guard !isClosing, !fdClosed else {
            lock.unlock()
            return nil
        }
        activeOps += 1
        lock.unlock()

        defer {
            lock.lock()
            activeOps -= 1
            closeIfReadyLocked()
            lock.unlock()
        }

        return try body(fd)
    }

    func requestClose() {
        lock.lock()
        if !isClosing {
            isClosing = true
        }
        closeIfReadyLocked()
        lock.unlock()
    }

    private func closeIfReadyLocked() {
        guard isClosing, !fdClosed, activeOps == 0, activeDispatchSources == 0 else {
            return
        }
        fdClosed = true
        _ = Darwin.close(fd)
    }
}

/// Demand-driven async stream yielding chunks only as the downstream session consumes them.
public struct LoopbackReadStream: AsyncSequence, Sendable {
    public typealias Element = Data

    private let connection: LoopbackTCPConnection

    fileprivate init(connection: LoopbackTCPConnection) {
        self.connection = connection
    }

    public func makeAsyncIterator() -> AsyncIterator {
        AsyncIterator(connection: connection)
    }

    public struct AsyncIterator: AsyncIteratorProtocol {
        private let connection: LoopbackTCPConnection

        fileprivate init(connection: LoopbackTCPConnection) {
            self.connection = connection
        }

        public mutating func next() async -> Data? {
            await connection.readNextChunk()
        }
    }
}

/// Exactly-once owner for byte-budget reservations attached to buffered socket data.
private final class OnceReservationRelease: @unchecked Sendable {
    private let lock = NSLock()
    private var action: (@Sendable () -> Void)?

    init(_ action: @escaping @Sendable () -> Void) {
        self.action = action
    }

    func release() {
        let taken: (@Sendable () -> Void)? = lock.withLock {
            let current = action
            action = nil
            return current
        }
        taken?()
    }

    deinit {
        release()
    }
}

/// Non-blocking wrapper over an accepted or dialed POSIX loopback TCP socket.
public final class LoopbackTCPConnection: @unchecked Sendable {
    private struct ReservedPreBuffer {
        private(set) var data = Data()
        private(set) var isClosed = false
        private var releaseReservation: OnceReservationRelease?

        var count: Int { data.count }
        var isEmpty: Bool { data.isEmpty }

        init(data: Data = Data()) {
            self.data = data
        }

        mutating func appendIfOpen(_ chunk: Data) -> Bool {
            guard !isClosed else { return false }
            data.append(chunk)
            return true
        }

        mutating func attachReservationIfOpen(_ release: OnceReservationRelease) -> [OnceReservationRelease] {
            if isClosed || data.isEmpty {
                data = Data()
                let previous = releaseReservation
                releaseReservation = nil
                return [previous, release].compactMap { $0 }
            }
            let previous = releaseReservation
            releaseReservation = release
            return previous.map { [$0] } ?? []
        }

        mutating func takeUpToIfOpen(_ maxBytes: Int) -> (data: Data, release: OnceReservationRelease?) {
            if isClosed {
                return (Data(), closeAndDiscard())
            }
            let limit = max(1, maxBytes)
            if data.count <= limit {
                let chunk = data
                data = Data()
                let release = releaseReservation
                releaseReservation = nil
                return (chunk, release)
            }
            let chunk = Data(data.prefix(limit))
            data.removeFirst(limit)
            return (chunk, nil)
        }

        mutating func takeIfOpen() -> (data: Data, release: OnceReservationRelease?) {
            if isClosed {
                return (Data(), closeAndDiscard())
            }
            let chunk = data
            data = Data()
            let release = releaseReservation
            releaseReservation = nil
            return (chunk, release)
        }

        mutating func closeAndDiscard() -> OnceReservationRelease? {
            isClosed = true
            data = Data()
            let release = releaseReservation
            releaseReservation = nil
            return release
        }
    }

    private struct WaitingRead {
        let continuation: CheckedContinuation<Data?, Never>
        let maxBytes: Int
    }

    private let fdOwner: SerializedFDOwner
    private let queue: DispatchQueue
    private let stateLock = NSLock()
    private var readSource: DispatchSourceRead?
    private var isSourceSuspended = false
    private var isReadEOFOrClosed = false
    private var hasActiveReader = false
    private var waitingRead: WaitingRead?
    private var preBuffer: ReservedPreBuffer

    internal var hasWaitingReaderForTesting: Bool {
        stateLock.withLock { waitingRead != nil }
    }

    public init(fd: Int32, preBufferedData: Data = Data()) {
        self.fdOwner = SerializedFDOwner(fd: fd)
        self.queue = DispatchQueue(label: "com.gigaptera.porin.tcp.\(fd)")
        self.preBuffer = ReservedPreBuffer(data: preBufferedData)

        _ = fdOwner.withFD { rawFD in
            var one: Int32 = 1
            _ = Darwin.setsockopt(rawFD, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            let flags = Darwin.fcntl(rawFD, F_GETFL, 0)
            if flags >= 0 {
                _ = Darwin.fcntl(rawFD, F_SETFL, flags | O_NONBLOCK)
            }
        }
    }

    deinit {
        close()
    }

    internal func attachPreBufferReservationRelease(_ release: @escaping @Sendable () -> Void) {
        let owner = OnceReservationRelease(release)
        let immediateReleases: [OnceReservationRelease] = stateLock.withLock {
            if isReadEOFOrClosed || fdOwner.isClosingOrClosed {
                var list: [OnceReservationRelease] = []
                if let discardRelease = preBuffer.closeAndDiscard() {
                    list.append(discardRelease)
                }
                list.append(owner)
                return list
            }
            return preBuffer.attachReservationIfOpen(owner)
        }
        for item in immediateReleases {
            item.release()
        }
    }

    public func takePreBufferedData() -> Data {
        let (out, release) = stateLock.withLock { () -> (Data, OnceReservationRelease?) in
            if isReadEOFOrClosed || fdOwner.isClosingOrClosed || preBuffer.isClosed {
                return (Data(), preBuffer.closeAndDiscard())
            }
            return preBuffer.takeIfOpen()
        }
        release?.release()
        return out
    }

    /// Reads up to `maxBytes` immediately available without blocking, returning `(ok, bufferedBytes)`.
    public func bufferAvailableForHoldWithByteCount(maxTotalBytes: Int = 65_536) -> (ok: Bool, bufferedBytes: Int) {
        let clampedLimit = max(0, maxTotalBytes)
        var temp = [UInt8](repeating: 0, count: 4096)
        while true {
            let (currentLen, ended, endedRelease) = stateLock.withLock { () -> (Int, Bool, OnceReservationRelease?) in
                if isReadEOFOrClosed || preBuffer.isClosed || fdOwner.isClosingOrClosed {
                    return (0, true, preBuffer.closeAndDiscard())
                }
                return (preBuffer.count, false, nil)
            }
            endedRelease?.release()
            if ended { return (false, 0) }
            if currentLen >= clampedLimit { return (true, currentLen) }

            enum Step {
                case data(Data)
                case eof
                case wouldBlock
                case error
            }
            let remaining = clampedLimit - currentLen
            let step: Step = fdOwner.withFD { rawFD in
                let toRead = min(temp.count, remaining)
                let n = Darwin.read(rawFD, &temp, toRead)
                if n > 0 {
                    return .data(Data(temp[0..<n]))
                } else if n == 0 {
                    return .eof
                } else if errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR {
                    return .wouldBlock
                } else {
                    return .error
                }
            } ?? .error

            switch step {
            case let .data(chunk):
                let (appended, release) = stateLock.withLock { () -> (Bool, OnceReservationRelease?) in
                    guard !isReadEOFOrClosed, !fdOwner.isClosingOrClosed else {
                        return (false, preBuffer.closeAndDiscard())
                    }
                    guard preBuffer.appendIfOpen(chunk) else {
                        return (false, preBuffer.closeAndDiscard())
                    }
                    return (true, nil)
                }
                release?.release()
                if !appended {
                    return (false, 0)
                }
            case .eof:
                let (ok, count, release) = stateLock.withLock { () -> (Bool, Int, OnceReservationRelease?) in
                    if isReadEOFOrClosed || preBuffer.isClosed || fdOwner.isClosingOrClosed {
                        return (false, 0, preBuffer.closeAndDiscard())
                    }
                    return (!preBuffer.isEmpty, preBuffer.count, nil)
                }
                release?.release()
                return (ok, count)
            case .wouldBlock:
                let (ok, count, release) = stateLock.withLock { () -> (Bool, Int, OnceReservationRelease?) in
                    if isReadEOFOrClosed || preBuffer.isClosed || fdOwner.isClosingOrClosed {
                        return (false, 0, preBuffer.closeAndDiscard())
                    }
                    return (true, preBuffer.count, nil)
                }
                release?.release()
                return (ok, count)
            case .error:
                let (ok, count, release) = stateLock.withLock { () -> (Bool, Int, OnceReservationRelease?) in
                    if isReadEOFOrClosed || preBuffer.isClosed || fdOwner.isClosingOrClosed {
                        return (false, 0, preBuffer.closeAndDiscard())
                    }
                    return (false, preBuffer.count, nil)
                }
                release?.release()
                return (ok, count)
            }
        }
    }

    /// Reads up to `maxBytes` immediately available without blocking, appending to internal buffer.
    public func bufferAvailableForHold(maxTotalBytes: Int = 65_536) -> Bool {
        bufferAvailableForHoldWithByteCount(maxTotalBytes: maxTotalBytes).ok
    }

    /// Returns a backpressure-aware stream of incoming TCP bytes until EOF/close.
    public func startReading() -> LoopbackReadStream {
        LoopbackReadStream(connection: self)
    }

    private enum PreReadCheck {
        case buffered(Data)
        case closed
        case busy
        case readyToRead
    }

    private func preReadCheckSync(maxBytes: Int) -> PreReadCheck {
        let (result, release) = stateLock.withLock { () -> (PreReadCheck, OnceReservationRelease?) in
            if isReadEOFOrClosed || fdOwner.isClosingOrClosed || preBuffer.isClosed {
                return (.closed, preBuffer.closeAndDiscard())
            }
            if hasActiveReader || waitingRead != nil {
                return (.busy, nil)
            }
            if !preBuffer.isEmpty {
                let taken = preBuffer.takeUpToIfOpen(maxBytes)
                return (.buffered(taken.data), taken.release)
            }
            hasActiveReader = true
            return (.readyToRead, nil)
        }
        release?.release()
        return result
    }

    private func registerWaitingContinuationSync(
        _ continuation: CheckedContinuation<Data?, Never>,
        maxBytes: Int
    ) {
        enum ImmediateAction {
            case resumeData(Data, OnceReservationRelease?)
            case resumeNil(OnceReservationRelease?)
            case parked
        }
        let requestedLimit = max(1, maxBytes)
        let action: ImmediateAction = stateLock.withLock {
            if isReadEOFOrClosed || fdOwner.isClosingOrClosed || preBuffer.isClosed {
                hasActiveReader = false
                return .resumeNil(preBuffer.closeAndDiscard())
            }
            if waitingRead != nil {
                return .resumeNil(nil)
            }
            if !preBuffer.isEmpty {
                hasActiveReader = false
                let taken = preBuffer.takeUpToIfOpen(requestedLimit)
                return .resumeData(taken.data, taken.release)
            }
            waitingRead = WaitingRead(continuation: continuation, maxBytes: requestedLimit)
            guard ensureAndResumeReadSourceLocked() else {
                waitingRead = nil
                hasActiveReader = false
                return .resumeNil(preBuffer.closeAndDiscard())
            }
            return .parked
        }
        switch action {
        case let .resumeData(chunk, release):
            release?.release()
            continuation.resume(returning: chunk)
        case let .resumeNil(release):
            release?.release()
            continuation.resume(returning: nil)
        case .parked:
            break
        }
    }

    /// Reads at most one caller-bounded chunk on demand, resuming `DispatchSourceRead` only while waiting.
    public func readNextChunk(maxBytes: Int = 16_384) async -> Data? {
        let requestedLimit = max(1, maxBytes)
        switch preReadCheckSync(maxBytes: requestedLimit) {
        case let .buffered(chunk):
            return chunk
        case .closed, .busy:
            return nil
        case .readyToRead:
            break
        }

        switch tryNonBlockingReadLockedFD(maxBytes: requestedLimit) {
        case let .data(chunk):
            stateLock.withLock {
                hasActiveReader = false
            }
            return chunk
        case .eofOrClosed:
            closeReadPath()
            return nil
        case .wouldBlock:
            break
        }

        return await withCheckedContinuation { (continuation: CheckedContinuation<Data?, Never>) in
            registerWaitingContinuationSync(continuation, maxBytes: requestedLimit)
        }
    }

    private enum NonBlockingReadResult {
        case data(Data)
        case wouldBlock
        case eofOrClosed
    }

    private func tryNonBlockingReadLockedFD(maxBytes: Int) -> NonBlockingReadResult {
        let count = max(1, maxBytes)
        return fdOwner.withFD { rawFD in
            var buf = [UInt8](repeating: 0, count: count)
            while true {
                let n = Darwin.read(rawFD, &buf, buf.count)
                if n > 0 {
                    return .data(Data(buf[0..<n]))
                } else if n == 0 {
                    return .eofOrClosed
                } else if errno == EINTR {
                    continue
                } else if errno == EAGAIN || errno == EWOULDBLOCK {
                    return .wouldBlock
                } else {
                    return .eofOrClosed
                }
            }
        } ?? .eofOrClosed
    }

    private func ensureAndResumeReadSourceLocked() -> Bool {
        if readSource == nil {
            fdOwner.markDispatchSourceActive()
            guard let source = fdOwner.withFD({ rawFD -> DispatchSourceRead in
                DispatchSource.makeReadSource(fileDescriptor: rawFD, queue: queue)
            }) else {
                fdOwner.markDispatchSourceCancelled()
                isReadEOFOrClosed = true
                return false
            }

            let owner = fdOwner
            source.setEventHandler { [weak self] in
                guard let self else {
                    source.cancel()
                    return
                }
                self.handleReadableEvent(source: source)
            }
            source.setCancelHandler { [weak self, owner] in
                owner.markDispatchSourceCancelled()
                self?.finishWaitingContinuationOnCancel()
            }
            readSource = source
            isSourceSuspended = true
        }

        if isSourceSuspended, let src = readSource {
            isSourceSuspended = false
            src.resume()
        }
        return true
    }

    private func handleReadableEvent(source: DispatchSourceRead) {
        stateLock.lock()
        guard let pending = waitingRead, !isReadEOFOrClosed, !fdOwner.isClosingOrClosed else {
            let shouldCancel = isReadEOFOrClosed || fdOwner.isClosingOrClosed
            if !shouldCancel, !isSourceSuspended, readSource === source {
                isSourceSuspended = true
                source.suspend()
            }
            let waiting = waitingRead
            waitingRead = nil
            var discardRelease: OnceReservationRelease?
            if waiting != nil || shouldCancel {
                hasActiveReader = false
            }
            if shouldCancel {
                discardRelease = preBuffer.closeAndDiscard()
            }
            stateLock.unlock()
            discardRelease?.release()
            waiting?.continuation.resume(returning: nil)
            if shouldCancel {
                source.cancel()
            }
            return
        }
        let readLimit = pending.maxBytes
        stateLock.unlock()

        switch tryNonBlockingReadLockedFD(maxBytes: readLimit) {
        case let .data(chunk):
            stateLock.lock()
            let waiting = waitingRead
            waitingRead = nil
            if waiting != nil {
                hasActiveReader = false
            }
            if !isSourceSuspended, readSource === source {
                isSourceSuspended = true
                source.suspend()
            }
            stateLock.unlock()
            waiting?.continuation.resume(returning: chunk)
        case .wouldBlock:
            break
        case .eofOrClosed:
            stateLock.lock()
            isReadEOFOrClosed = true
            let waiting = waitingRead
            waitingRead = nil
            hasActiveReader = false
            let src = (readSource === source) ? readSource : source
            if readSource === source {
                readSource = nil
            }
            let wasSuspended = isSourceSuspended
            isSourceSuspended = false
            let discardRelease = preBuffer.closeAndDiscard()
            stateLock.unlock()

            discardRelease?.release()
            if wasSuspended {
                src?.resume()
            }
            src?.cancel()
            waiting?.continuation.resume(returning: nil)
        }
    }

    private func finishWaitingContinuationOnCancel() {
        let (waiting, release) = stateLock.withLock { () -> (WaitingRead?, OnceReservationRelease?) in
            isReadEOFOrClosed = true
            let pending = waitingRead
            waitingRead = nil
            hasActiveReader = false
            return (pending, preBuffer.closeAndDiscard())
        }
        release?.release()
        waiting?.continuation.resume(returning: nil)
    }

    private func closeReadPath() {
        stateLock.lock()
        isReadEOFOrClosed = true
        let waiting = waitingRead
        waitingRead = nil
        hasActiveReader = false
        let src = readSource
        readSource = nil
        let wasSuspended = isSourceSuspended
        isSourceSuspended = false
        let release = preBuffer.closeAndDiscard()
        stateLock.unlock()

        release?.release()
        if let src {
            if wasSuspended {
                src.resume()
            }
            src.cancel()
        }
        waiting?.continuation.resume(returning: nil)
    }

    /// Writes `data` completely to the loopback TCP socket using cooperative sleeps with a hard timeout.
    public func writeAll(
        _ data: Data,
        timeoutSeconds: TimeInterval = 15.0,
        onBlocked: (@Sendable () -> Void)? = nil
    ) async throws {
        if data.isEmpty { return }
        let total = data.count
        var offset = 0
        let timeoutNs = UInt64(max(0.05, timeoutSeconds) * 1_000_000_000)
        let startNs = DispatchTime.now().uptimeNanoseconds
        var notifiedBlocked = false

        while offset < total {
            try Task.checkCancellation()
            enum WriteStep {
                case wrote(Int)
                case retry(sleepNeeded: Bool)
                case error(Int32)
            }
            let step: WriteStep = data.withUnsafeBytes { rawBuffer -> WriteStep in
                guard let base = rawBuffer.baseAddress else { return .wrote(total - offset) }
                return fdOwner.withFD { rawFD -> WriteStep in
                    let n = Darwin.write(rawFD, base.advanced(by: offset), total - offset)
                    if n > 0 {
                        return .wrote(n)
                    }
                    let err = errno
                    if err == EINTR {
                        return .retry(sleepNeeded: false)
                    } else if err == EAGAIN || err == EWOULDBLOCK {
                        return .retry(sleepNeeded: true)
                    } else {
                        return .error(err)
                    }
                } ?? .error(EBADF)
            }

            switch step {
            case let .wrote(n):
                offset += n
            case let .retry(sleepNeeded):
                if sleepNeeded {
                    if !notifiedBlocked {
                        notifiedBlocked = true
                        onBlocked?()
                    }
                    let elapsed = DispatchTime.now().uptimeNanoseconds - startNs
                    if elapsed >= timeoutNs {
                        throw LoopbackProxyError.writeTimedOut
                    }
                    try await Task.sleep(nanoseconds: 5_000_000)
                }
            case let .error(code):
                throw LoopbackProxyError.dialFailed(port: 0, errno: code)
            }
        }
    }

    public func shutdownWrite() {
        _ = fdOwner.withFD { rawFD in
            _ = Darwin.shutdown(rawFD, SHUT_WR)
        }
    }

    public func close() {
        fdOwner.requestClose()
        closeReadPath()
    }
}

/// Bounded per-stream FIFO socket writer decoupling local TCP backpressure from
/// `E2EMultiplexedSession`'s single frame-receive loop.
public actor LoopbackStreamWriter {
    private enum PendingWrite {
        case data(Data)
        case finishWrite
    }

    private var connection: LoopbackTCPConnection?
    private let maxBufferedBytes: Int
    private let writeTimeoutSeconds: TimeInterval
    private let onBytesWritten: @Sendable (UInt32) async -> Void
    private let onWriteFinished: @Sendable () async -> Void
    private let onWriteFailed: @Sendable (Error) async -> Void
    private let onWriteBlocked: (@Sendable () async -> Void)?

    private var queue: [PendingWrite] = []
    private var queuedBytes: Int = 0
    private var isClosed = false
    private var finishQueued = false
    private var isDraining = false
    private var drainTask: Task<Void, Never>?

    public init(
        connection: LoopbackTCPConnection? = nil,
        maxBufferedBytes: Int = Int(MuxConstants.initialStreamWindowBytes) * 2,
        writeTimeoutSeconds: TimeInterval = 15.0,
        onBytesWritten: @escaping @Sendable (UInt32) async -> Void,
        onWriteFinished: @escaping @Sendable () async -> Void,
        onWriteFailed: @escaping @Sendable (Error) async -> Void,
        onWriteBlocked: (@Sendable () async -> Void)? = nil
    ) {
        self.connection = connection
        self.maxBufferedBytes = max(1024, maxBufferedBytes)
        self.writeTimeoutSeconds = max(0.05, writeTimeoutSeconds)
        self.onBytesWritten = onBytesWritten
        self.onWriteFinished = onWriteFinished
        self.onWriteFailed = onWriteFailed
        self.onWriteBlocked = onWriteBlocked
    }

    public func attachConnection(_ conn: LoopbackTCPConnection) {
        if isClosed {
            conn.close()
            return
        }
        self.connection = conn
        startDrainIfNeeded()
    }

    public func enqueueData(_ data: Data) -> Bool {
        guard !isClosed, !finishQueued else {
            return false
        }
        if data.isEmpty {
            return true
        }
        guard data.count <= maxBufferedBytes, queuedBytes + data.count <= maxBufferedBytes else {
            return false
        }
        queue.append(.data(data))
        queuedBytes += data.count
        startDrainIfNeeded()
        return true
    }

    public func enqueueFinishWrite() {
        guard !isClosed, !finishQueued else {
            return
        }
        finishQueued = true
        queue.append(.finishWrite)
        startDrainIfNeeded()
    }

    public func cancel() {
        isClosed = true
        finishQueued = true
        queue.removeAll()
        queuedBytes = 0
        drainTask?.cancel()
        drainTask = nil
        connection?.close()
        connection = nil
    }

    private func startDrainIfNeeded() {
        guard !isClosed, !isDraining, connection != nil, !queue.isEmpty else {
            return
        }
        isDraining = true
        drainTask = Task {
            await self.drainLoop()
        }
    }

    private func drainLoop() async {
        defer {
            isDraining = false
            drainTask = nil
        }
        while !Task.isCancelled && !isClosed && !queue.isEmpty {
            guard let conn = self.connection else {
                return
            }
            let nextItem = queue.removeFirst()
            switch nextItem {
            case let .data(chunk):
                do {
                    let blockedHook = self.onWriteBlocked
                    try await conn.writeAll(chunk, timeoutSeconds: writeTimeoutSeconds) {
                        if let blockedHook {
                            Task { await blockedHook() }
                        }
                    }
                    guard !Task.isCancelled, !isClosed else {
                        return
                    }
                    queuedBytes = max(0, queuedBytes - chunk.count)
                    await onBytesWritten(UInt32(chunk.count))
                } catch {
                    let suppressed = isClosed || Task.isCancelled
                    isClosed = true
                    queue.removeAll()
                    queuedBytes = 0
                    conn.close()
                    if !suppressed {
                        await onWriteFailed(error)
                    }
                    return
                }
            case .finishWrite:
                conn.shutdownWrite()
                isClosed = true
                queue.removeAll()
                queuedBytes = 0
                await onWriteFinished()
                return
            }
        }
    }
}

/// Atomically binds BOTH `127.0.0.1:<port>` (`AF_INET`) and `[::1]:<port>` (`AF_INET6` `IPV6_V6ONLY=1`).
/// If either side fails, rolls back immediately before presenting `SFSafariViewController`.
public final class BoundOrigin: @unchecked Sendable {
    public let port: UnprivilegedPort
    private let v4Owner: SerializedFDOwner
    private let v6Owner: SerializedFDOwner
    private var v4Source: DispatchSourceRead?
    private var v6Source: DispatchSourceRead?
    private let acceptQueue: DispatchQueue
    private let lock = NSLock()
    private var isStopped = false

    private init(port: UnprivilegedPort, v4FD: Int32, v6FD: Int32) {
        self.port = port
        self.v4Owner = SerializedFDOwner(fd: v4FD)
        self.v6Owner = SerializedFDOwner(fd: v6FD)
        self.acceptQueue = DispatchQueue(label: "com.gigaptera.porin.accept.\(port.rawValue)")
    }

    deinit {
        stop()
    }

    public static func bind(port: UnprivilegedPort) throws -> BoundOrigin {
        let v4FD = try makeDualStackListenerV4(port: port.rawValue)
        do {
            let v6FD = try makeDualStackListenerV6(port: port.rawValue)
            return BoundOrigin(port: port, v4FD: v4FD, v6FD: v6FD)
        } catch {
            Darwin.close(v4FD)
            throw error
        }
    }

    /// Binds an available unprivileged port `>= 1024` atomically across both `127.0.0.1` and `[::1]`.
    internal static func bindLoopbackEphemeralForTesting() throws -> BoundOrigin {
        for _ in 0..<16 {
            let v4FD = try makeDualStackListenerV4(port: 0)
            var sin = sockaddr_in()
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            let ok = withUnsafeMutablePointer(to: &sin) { ptr -> Int32 in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.getsockname(v4FD, sa, &len)
                }
            }
            guard ok == 0 else {
                let err = errno
                Darwin.close(v4FD)
                throw LoopbackProxyError.socketNameFailed(errno: err)
            }
            let assigned = UInt16(bigEndian: sin.sin_port)
            guard assigned >= 1024, let unpriv = try? UnprivilegedPort(assigned) else {
                Darwin.close(v4FD)
                continue
            }
            do {
                let v6FD = try makeDualStackListenerV6(port: unpriv.rawValue)
                return BoundOrigin(port: unpriv, v4FD: v4FD, v6FD: v6FD)
            } catch {
                Darwin.close(v4FD)
                continue
            }
        }
        throw LoopbackProxyError.privilegedEphemeralPortAssigned
    }

    public func startAccepting(onAccept: @escaping @Sendable (LoopbackTCPConnection) -> Void) {
        lock.lock()
        defer { lock.unlock() }
        guard !isStopped, v4Source == nil, v6Source == nil else { return }

        v4Source = makeAcceptSource(owner: v4Owner, onAccept: onAccept)
        v6Source = makeAcceptSource(owner: v6Owner, onAccept: onAccept)
        v4Source?.resume()
        v6Source?.resume()
    }

    public func stop() {
        lock.lock()
        if isStopped {
            lock.unlock()
            return
        }
        isStopped = true
        let s4 = v4Source
        let s6 = v6Source
        v4Source = nil
        v6Source = nil
        lock.unlock()

        v4Owner.requestClose()
        v6Owner.requestClose()
        s4?.cancel()
        s6?.cancel()
    }

    private func makeAcceptSource(
        owner: SerializedFDOwner,
        onAccept: @escaping @Sendable (LoopbackTCPConnection) -> Void
    ) -> DispatchSourceRead? {
        owner.markDispatchSourceActive()
        guard let source = owner.withFD({ listenFD -> DispatchSourceRead in
            DispatchSource.makeReadSource(fileDescriptor: listenFD, queue: acceptQueue)
        }) else {
            owner.markDispatchSourceCancelled()
            return nil
        }

        source.setEventHandler {
            while true {
                let acceptedFD: Int32? = owner.withFD { listenFD -> Int32 in
                    var storage = sockaddr_storage()
                    var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
                    return withUnsafeMutablePointer(to: &storage) { ptr -> Int32 in
                        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                            Darwin.accept(listenFD, sa, &len)
                        }
                    }
                }
                guard let clientFD = acceptedFD else { break }
                if clientFD >= 0 {
                    onAccept(LoopbackTCPConnection(fd: clientFD))
                } else {
                    if errno == EINTR { continue }
                    break
                }
            }
        }
        source.setCancelHandler { [owner] in
            owner.markDispatchSourceCancelled()
        }
        return source
    }

    private static func makeDualStackListenerV4(port: UInt16) throws -> Int32 {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw LoopbackProxyError.socketCreateFailed(errno: errno)
        }
        configureListenerSocketOptions(fd: fd)

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: UInt32(INADDR_LOOPBACK).bigEndian)

        let bindRes = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0 else {
            let err = errno
            Darwin.close(fd)
            throw LoopbackProxyError.socketBindFailed(port: port, isIPv6: false, errno: err)
        }
        guard Darwin.listen(fd, 64) == 0 else {
            let err = errno
            Darwin.close(fd)
            throw LoopbackProxyError.socketListenFailed(port: port, errno: err)
        }
        return fd
    }

    private static func makeDualStackListenerV6(port: UInt16) throws -> Int32 {
        let fd = Darwin.socket(AF_INET6, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw LoopbackProxyError.socketCreateFailed(errno: errno)
        }
        configureListenerSocketOptions(fd: fd)

        var v6Only: Int32 = 1
        _ = Darwin.setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6Only, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in6()
        addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        addr.sin6_family = sa_family_t(AF_INET6)
        addr.sin6_port = port.bigEndian
        addr.sin6_addr = in6addr_loopback

        let bindRes = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        guard bindRes == 0 else {
            let err = errno
            Darwin.close(fd)
            throw LoopbackProxyError.socketBindFailed(port: port, isIPv6: true, errno: err)
        }
        guard Darwin.listen(fd, 64) == 0 else {
            let err = errno
            Darwin.close(fd)
            throw LoopbackProxyError.socketListenFailed(port: port, errno: err)
        }
        return fd
    }

    private static func configureListenerSocketOptions(fd: Int32) {
        var one: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        let flags = Darwin.fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }
    }
}

/// Indivisible ownership identity for proxy binding and readiness checks:
/// a positive epoch is unrepresentable without its owner token.
public enum ProxyOwnership: Sendable, Equatable {
    case unowned
    case owned(token: UUID, epoch: UInt64)

    public var ownerToken: UUID? {
        switch self {
        case .unowned: return nil
        case let .owned(token, _): return token
        }
    }

    public var epoch: UInt64 {
        switch self {
        case .unowned: return 0
        case let .owned(_, epoch): return epoch
        }
    }
}

/// Synchronous NSLock-guarded admission budget enforcing connection permits and aggregate
/// pre-buffer byte limits BEFORE accept tasks spawn and across handoff to active streams.
private final class AcceptHoldBudget: @unchecked Sendable {
    private let lock = NSLock()
    let maxConnections: Int
    let maxTotalBytes: Int
    private var connectionSlots: Int = 0
    private var reservedBytes: Int = 0

    init(maxConnections: Int, maxTotalBytes: Int) {
        self.maxConnections = max(1, maxConnections)
        self.maxTotalBytes = max(1, maxTotalBytes)
    }

    var currentConnectionSlots: Int {
        lock.lock()
        defer { lock.unlock() }
        return connectionSlots
    }

    var currentReservedBytes: Int {
        lock.lock()
        defer { lock.unlock() }
        return reservedBytes
    }

    func tryAcquireConnectionSlot() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard connectionSlots < maxConnections else {
            return false
        }
        connectionSlots += 1
        return true
    }

    func releaseConnectionSlot() {
        lock.lock()
        defer { lock.unlock() }
        connectionSlots = max(0, connectionSlots - 1)
    }

    func remainingByteBudget() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return max(0, maxTotalBytes - reservedBytes)
    }

    func tryReservePreBufferBytes(_ bytes: Int) -> Bool {
        guard bytes >= 0 else { return false }
        lock.lock()
        defer { lock.unlock() }
        guard reservedBytes + bytes <= maxTotalBytes else {
            return false
        }
        reservedBytes += bytes
        return true
    }

    func releasePreBufferBytes(_ bytes: Int) {
        guard bytes > 0 else { return }
        lock.lock()
        defer { lock.unlock() }
        reservedBytes = max(0, reservedBytes - bytes)
    }
}

/// Manages dual-stack loopback listeners on iOS with Accept & Hold resilience across 2FA app switches.
public actor DualStackLoopbackProxy {
    public typealias UpstreamDialHandler = @Sendable (_ port: UnprivilegedPort, _ connection: LoopbackTCPConnection) async -> Void

    public static let defaultMaxHeldConnections = 32
    public static let defaultMaxTotalHeldBytes = 1 * 1024 * 1024
    public static let defaultMaxPerConnectionHoldBytes = 65_536

    private struct HeldConnection {
        let port: UnprivilegedPort
        let connection: LoopbackTCPConnection
        let ownership: ProxyOwnership
        let timeoutTask: Task<Void, Never>
    }

    private struct ActiveUpstreamHandler {
        let ownership: ProxyOwnership
        let handler: UpstreamDialHandler
    }

    private var origins: [UnprivilegedPort: BoundOrigin] = [:]
    private var upstreamHandler: ActiveUpstreamHandler?
    private var isReconnecting = false
    private var heldConnections: [UUID: HeldConnection] = [:]
    private let holdBudget: AcceptHoldBudget
    private let holdTimeoutSeconds: TimeInterval
    private let maxPerConnectionHoldBytes: Int
    private var activeOwnership: ProxyOwnership = .unowned
    private var highestAcceptedEpoch: UInt64 = 0

    public init(
        holdTimeoutSeconds: TimeInterval = 8.0,
        maxHeldConnections: Int = DualStackLoopbackProxy.defaultMaxHeldConnections,
        maxTotalHeldBytes: Int = DualStackLoopbackProxy.defaultMaxTotalHeldBytes,
        maxPerConnectionHoldBytes: Int = DualStackLoopbackProxy.defaultMaxPerConnectionHoldBytes
    ) {
        self.holdTimeoutSeconds = holdTimeoutSeconds
        let totalCap = max(1, maxTotalHeldBytes)
        self.holdBudget = AcceptHoldBudget(maxConnections: maxHeldConnections, maxTotalBytes: totalCap)
        self.maxPerConnectionHoldBytes = max(1, min(maxPerConnectionHoldBytes, totalCap))
    }

    public var heldConnectionCountForTesting: Int {
        heldConnections.count
    }

    public var totalHeldBytesForTesting: Int {
        holdBudget.currentReservedBytes
    }

    public var activeAcceptPermitsForTesting: Int {
        holdBudget.currentConnectionSlots
    }

    public func bind(
        plan: ProxyBindPlan,
        ownership: ProxyOwnership = .unowned
    ) throws -> [BoundOrigin] {
        switch ownership {
        case .unowned:
            if highestAcceptedEpoch > 0 {
                throw LoopbackProxyError.staleOwnerEpoch(requested: 0, current: highestAcceptedEpoch)
            }
            if case .owned = activeOwnership {
                stopAll(ifOwnerMatches: nil)
            }
        case let .owned(_, epoch):
            guard epoch > 0 else {
                throw LoopbackProxyError.staleOwnerEpoch(requested: 0, current: highestAcceptedEpoch)
            }
            if epoch < highestAcceptedEpoch
                || (epoch == highestAcceptedEpoch && activeOwnership != ownership)
            {
                throw LoopbackProxyError.staleOwnerEpoch(requested: epoch, current: highestAcceptedEpoch)
            }
            if epoch > highestAcceptedEpoch || activeOwnership != ownership {
                stopAll(ifOwnerMatches: nil)
                highestAcceptedEpoch = epoch
                activeOwnership = ownership
            }
        }

        let acceptingOwnership = activeOwnership
        var bound: [BoundOrigin] = []
        do {
            for port in plan.allowedPorts.sorted() {
                if origins[port] == nil {
                    let origin = try BoundOrigin.bind(port: port)
                    origins[port] = origin
                    bound.append(origin)
                }
            }
            let budget = self.holdBudget
            for origin in bound {
                let port = origin.port
                origin.startAccepting { [weak self] conn in
                    guard let self, budget.tryAcquireConnectionSlot() else {
                        conn.close()
                        return
                    }
                    Task {
                        await self.handleAccepted(
                            port: port,
                            connection: conn,
                            acceptingOwnership: acceptingOwnership
                        )
                    }
                }
            }
            return Array(origins.values)
        } catch {
            for origin in bound {
                origin.stop()
                origins.removeValue(forKey: origin.port)
            }
            if origins.isEmpty {
                activeOwnership = .unowned
            }
            throw error
        }
    }

    /// Advances the monotonic proxy epoch fence and closes active listeners belonging to older epochs.
    public func invalidateThroughEpoch(_ epoch: UInt64) {
        highestAcceptedEpoch = max(highestAcceptedEpoch, epoch)
        if activeOwnership.epoch < epoch {
            stopAll(ifOwnerMatches: nil)
        }
    }

    /// Registers an existing `BoundOrigin` (used in tests for ephemeral port discovery).
    internal func registerBoundOriginForTesting(_ origin: BoundOrigin) {
        let port = origin.port
        origins[port] = origin
        let acceptingOwnership = activeOwnership
        let budget = self.holdBudget
        origin.startAccepting { [weak self] conn in
            guard let self, budget.tryAcquireConnectionSlot() else {
                conn.close()
                return
            }
            Task {
                await self.handleAccepted(
                    port: port,
                    connection: conn,
                    acceptingOwnership: acceptingOwnership
                )
            }
        }
    }

    public func markTunnelReconnecting() {
        isReconnecting = true
        upstreamHandler = nil
    }

    public func markTunnelReady(
        for ownership: ProxyOwnership = .unowned,
        handler: @escaping UpstreamDialHandler
    ) {
        guard activeOwnership == ownership else {
            return
        }
        let boundOwnership = activeOwnership
        isReconnecting = false
        upstreamHandler = ActiveUpstreamHandler(
            ownership: boundOwnership,
            handler: handler
        )

        let pending = heldConnections
        heldConnections.removeAll()
        for (_, item) in pending {
            item.timeoutTask.cancel()
            holdBudget.releaseConnectionSlot()
            guard item.ownership == boundOwnership else {
                item.connection.close()
                continue
            }
            // Demand-driven handoff: do NOT read extra bytes here; preserve exact reserved
            // prebuffer bytes until the established stream consumes them via startReading().
            Task {
                await handler(item.port, item.connection)
            }
        }
    }

    /// Clears all buffered connections cleanly when authentication must be restarted.
    public func markRestartRequired() {
        isReconnecting = false
        upstreamHandler = nil
        cancelHeldConnections()
    }

    public func stopAll(ifOwnerMatches ownerToken: UUID? = nil) {
        if let ownerToken, activeOwnership.ownerToken != ownerToken {
            return
        }
        activeOwnership = .unowned
        upstreamHandler = nil
        isReconnecting = false
        cancelHeldConnections()
        for origin in origins.values {
            origin.stop()
        }
        origins.removeAll()
    }

    private func handleAccepted(
        port: UnprivilegedPort,
        connection: LoopbackTCPConnection,
        acceptingOwnership: ProxyOwnership
    ) {
        guard acceptingOwnership == activeOwnership else {
            holdBudget.releaseConnectionSlot()
            connection.close()
            return
        }

        if let upstream = upstreamHandler,
           !isReconnecting,
           upstream.ownership == acceptingOwnership
        {
            let dispatchHandler = upstream.handler
            holdBudget.releaseConnectionSlot()
            Task {
                await dispatchHandler(port, connection)
            }
            return
        }

        let remainingBudget = holdBudget.remainingByteBudget()
        guard isReconnecting, remainingBudget > 0 else {
            holdBudget.releaseConnectionSlot()
            connection.close()
            return
        }

        let holdLimit = min(maxPerConnectionHoldBytes, remainingBudget)
        // Accept & Hold: eagerly buffer within remaining global budget and attach byte reservation
        // to `connection` so it stays accounted until consumed or closed.
        let buffered = connection.bufferAvailableForHoldWithByteCount(maxTotalBytes: holdLimit)
        guard buffered.ok, holdBudget.tryReservePreBufferBytes(buffered.bufferedBytes) else {
            holdBudget.releaseConnectionSlot()
            connection.close()
            return
        }
        let budget = self.holdBudget
        let reservedCount = buffered.bufferedBytes
        if reservedCount > 0 {
            connection.attachPreBufferReservationRelease {
                budget.releasePreBufferBytes(reservedCount)
            }
        }
        let id = UUID()
        let timeoutNs = UInt64(max(0.1, holdTimeoutSeconds) * 1_000_000_000)
        let timeoutTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: timeoutNs)
            await self?.expireHeldConnection(id: id)
        }
        heldConnections[id] = HeldConnection(
            port: port,
            connection: connection,
            ownership: acceptingOwnership,
            timeoutTask: timeoutTask
        )
    }

    private func expireHeldConnection(id: UUID) {
        guard let item = heldConnections.removeValue(forKey: id) else { return }
        holdBudget.releaseConnectionSlot()
        item.connection.close()
    }

    private func cancelHeldConnections() {
        for (_, item) in heldConnections {
            item.timeoutTask.cancel()
            holdBudget.releaseConnectionSlot()
            item.connection.close()
        }
        heldConnections.removeAll()
    }
}

/// Production loopback-to-mux stream claiming coordinator enforcing pre- and post-reservation
/// ownership, grant scope, and immediate slot release if dismissed during reservation suspension.
public enum LoopbackStreamBridge {
    public struct ClaimedStream: Sendable, Equatable {
        public let streamId: UInt32
        public let handle: StreamHandle
        public let openPayload: Data
    }

    @MainActor
    public static func reserveAndClaimStream(
        localConnection: LoopbackTCPConnection,
        port: UnprivilegedPort,
        authority: LaunchForwardingAuthority,
        session: E2EMultiplexedSession,
        allocateStreamId: () -> UInt32,
        canClaim: () -> Bool,
        registerClaimed: (UInt32, StreamHandle) -> Void,
        afterReserveForTesting: (() async -> Void)? = nil
    ) async -> ClaimedStream? {
        guard authority.allowsForwarding(port: port), canClaim() else {
            localConnection.close()
            return nil
        }

        let streamId = allocateStreamId()
        let handle: StreamHandle
        do {
            handle = try await session.reserveStreamSlot(streamId)
        } catch {
            localConnection.close()
            return nil
        }

        if let afterReserveForTesting {
            await afterReserveForTesting()
        }

        guard authority.allowsForwarding(port: port), canClaim() else {
            localConnection.close()
            await session.closeStream(handle)
            return nil
        }

        registerClaimed(streamId, handle)
        let payload = StreamOpenPayload(grantId: authority.grantId, targetPort: port).encode()
        return ClaimedStream(streamId: streamId, handle: handle, openPayload: payload)
    }
}

/// Mac-side loopback dialer enforcing `ForwardGrantStore` authorization on every stream.
/// Strictly connects ONLY to `127.0.0.1` or `[::1]` and attaches an optional read-only `NonMutatingHttpTap`.
public enum MacLoopbackDialer {
    public static func authorizeAndDial(
        grantId: UUID,
        peerId: Ed25519PublicKey,
        port rawPort: UInt16,
        grantStore: ForwardGrantStore
    ) async throws -> (grant: ForwardGrant, connection: LoopbackTCPConnection) {
        let grant = try await grantStore.authorize(grantId: grantId, peerId: peerId, port: rawPort)
        let conn = try dialLoopbackOnly(port: rawPort)
        return (grant, conn)
    }

    public static func dialLoopbackOnly(port: UInt16) throws -> LoopbackTCPConnection {
        do {
            return try connectV4Loopback(port: port)
        } catch {
            return try connectV6Loopback(port: port)
        }
    }

    private static func connectV4Loopback(port: UInt16) throws -> LoopbackTCPConnection {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw LoopbackProxyError.socketCreateFailed(errno: errno)
        }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: UInt32(INADDR_LOOPBACK).bigEndian)

        let res = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard res == 0 else {
            let err = errno
            Darwin.close(fd)
            throw LoopbackProxyError.dialFailed(port: port, errno: err)
        }
        return LoopbackTCPConnection(fd: fd)
    }

    private static func connectV6Loopback(port: UInt16) throws -> LoopbackTCPConnection {
        let fd = Darwin.socket(AF_INET6, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw LoopbackProxyError.socketCreateFailed(errno: errno)
        }
        var addr = sockaddr_in6()
        addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        addr.sin6_family = sa_family_t(AF_INET6)
        addr.sin6_port = port.bigEndian
        addr.sin6_addr = in6addr_loopback

        let res = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        guard res == 0 else {
            let err = errno
            Darwin.close(fd)
            throw LoopbackProxyError.dialFailed(port: port, errno: err)
        }
        return LoopbackTCPConnection(fd: fd)
    }
}
