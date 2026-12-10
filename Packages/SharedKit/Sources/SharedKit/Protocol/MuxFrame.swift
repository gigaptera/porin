import Foundation

/// Constants governing multiplexed binary frames inside each encrypted record.
public enum MuxConstants {
    public static let headerByteCount = 7
    public static let maxDataChunkBytes = 32_768          // 32 KiB (avoids HoL & DO 32MiB issues)
    public static let maxControlPayloadBytes = 65_535     // u16 max (Control <= 64 KiB)
    public static let initialStreamWindowBytes: UInt32 = 262_144 // 256 KiB per-stream credit
    public static let maxConcurrentStreams = 64
    public static let maxTotalSendQueueBytes = 8 * 1024 * 1024
    public static let maxControlQueueBytes = 1 * 1024 * 1024
    public static let maxUrgentStreamControlFrames = 1024
    public static let maxReceiveBufferedFrames = 128
    public static let maxReceiveBufferedBytes = 4 * 1024 * 1024
    public static let maxIncomingWireFrameBytes = 131_072
    public static let defaultStreamDrainTimeoutNanoseconds: UInt64 = 5_000_000_000
}

/// Generation-bound handle preventing late or torn-down stream operations from touching
/// a newly allocated stream that reuses the same numeric `streamId`.
public struct StreamHandle: Sendable, Hashable {
    public let streamId: UInt32
    public let generation: UInt64

    public init(streamId: UInt32, generation: UInt64) {
        self.streamId = streamId
        self.generation = generation
    }
}

public enum MuxFrameError: Error, Equatable, Sendable {
    case truncatedHeader
    case unknownFrameType(UInt8)
    case payloadLengthMismatch(expected: Int, actual: Int)
    case invalidStreamId(MuxFrameType, UInt32)
    case payloadTooLarge(MuxFrameType, Int)
    case invalidPayloadSize(MuxFrameType, Int)
    case invalidPort(PortPolicyError)
    case insufficientCredit(requested: Int, available: UInt32)
    case windowOverflow
    case streamLimitExceeded(maxStreams: Int)
    case streamAlreadyExists(UInt32)
    case staleStreamHandle(StreamHandle)
    case sendQueueLimitExceeded(queuedBytes: Int, maxBytes: Int)
}

public enum MuxFrameType: UInt8, Sendable {
    case control = 0x01
    case streamOpen = 0x02
    case streamData = 0x03
    case windowUpdate = 0x04
    case streamFin = 0x05
    case streamRst = 0x06
}

/// Payload for `0x02 STREAM_OPEN`: `[16B UUID grantId][2B targetPort u16 BE]`.
public struct StreamOpenPayload: Sendable, Equatable {
    public let grantId: UUID
    public let targetPort: UnprivilegedPort

    public init(grantId: UUID, targetPort: UnprivilegedPort) {
        self.grantId = grantId
        self.targetPort = targetPort
    }

    public func encode() -> Data {
        var data = Data(capacity: 18)
        withUnsafeBytes(of: grantId.uuid) { data.append(contentsOf: $0) }
        var portBE = targetPort.rawValue.bigEndian
        withUnsafeBytes(of: &portBE) { data.append(contentsOf: $0) }
        return data
    }

    public static func decode(_ data: Data) throws -> StreamOpenPayload {
        guard data.count == 18 else {
            throw MuxFrameError.invalidPayloadSize(.streamOpen, data.count)
        }
        let uuidTuple: uuid_t = (
            data[data.startIndex], data[data.startIndex + 1],
            data[data.startIndex + 2], data[data.startIndex + 3],
            data[data.startIndex + 4], data[data.startIndex + 5],
            data[data.startIndex + 6], data[data.startIndex + 7],
            data[data.startIndex + 8], data[data.startIndex + 9],
            data[data.startIndex + 10], data[data.startIndex + 11],
            data[data.startIndex + 12], data[data.startIndex + 13],
            data[data.startIndex + 14], data[data.startIndex + 15]
        )
        let grantId = UUID(uuid: uuidTuple)
        let portRaw = (UInt16(data[data.startIndex + 16]) << 8) | UInt16(data[data.startIndex + 17])
        let port: UnprivilegedPort
        do {
            port = try PortPolicy.validateLoopbackPort(portRaw)
        } catch let portErr as PortPolicyError {
            throw MuxFrameError.invalidPort(portErr)
        }
        return StreamOpenPayload(grantId: grantId, targetPort: port)
    }
}

/// Unified 7-byte header multiplexed binary frame:
/// `[1B frameType][4B streamId u32 BE][2B payloadLen u16 BE][payload]`.
public struct MuxFrame: Sendable, Equatable {
    public let frameType: MuxFrameType
    public let streamId: UInt32
    public let payload: Data

    public init(frameType: MuxFrameType, streamId: UInt32, payload: Data) throws {
        try Self.validate(frameType: frameType, streamId: streamId, payload: payload)
        self.frameType = frameType
        self.streamId = streamId
        self.payload = payload
    }

    public func encode() -> Data {
        var out = Data(capacity: MuxConstants.headerByteCount + payload.count)
        out.append(frameType.rawValue)
        var sidBE = streamId.bigEndian
        withUnsafeBytes(of: &sidBE) { out.append(contentsOf: $0) }
        var lenBE = UInt16(payload.count).bigEndian
        withUnsafeBytes(of: &lenBE) { out.append(contentsOf: $0) }
        out.append(payload)
        return out
    }

    public static func decode(_ data: Data) throws -> MuxFrame {
        guard data.count >= MuxConstants.headerByteCount else {
            throw MuxFrameError.truncatedHeader
        }
        let s = data.startIndex
        let rawType = data[s]
        guard let frameType = MuxFrameType(rawValue: rawType) else {
            throw MuxFrameError.unknownFrameType(rawType)
        }
        let streamId = (UInt32(data[s + 1]) << 24)
            | (UInt32(data[s + 2]) << 16)
            | (UInt32(data[s + 3]) << 8)
            | UInt32(data[s + 4])
        let declaredLen = Int((UInt16(data[s + 5]) << 8) | UInt16(data[s + 6]))
        let actualLen = data.count - MuxConstants.headerByteCount
        guard declaredLen == actualLen else {
            throw MuxFrameError.payloadLengthMismatch(expected: declaredLen, actual: actualLen)
        }
        let payload = data.subdata(in: (s + MuxConstants.headerByteCount)..<data.endIndex)
        return try MuxFrame(frameType: frameType, streamId: streamId, payload: payload)
    }

    public static func windowUpdate(streamId: UInt32, creditDelta: UInt32) throws -> MuxFrame {
        var deltaBE = creditDelta.bigEndian
        let payload = withUnsafeBytes(of: &deltaBE) { Data($0) }
        return try MuxFrame(frameType: .windowUpdate, streamId: streamId, payload: payload)
    }

    public static func streamReset(streamId: UInt32, errorCode: UInt16) throws -> MuxFrame {
        var codeBE = errorCode.bigEndian
        let payload = withUnsafeBytes(of: &codeBE) { Data($0) }
        return try MuxFrame(frameType: .streamRst, streamId: streamId, payload: payload)
    }

    public func decodeWindowDelta() throws -> UInt32 {
        guard frameType == .windowUpdate, payload.count == 4 else {
            throw MuxFrameError.invalidPayloadSize(frameType, payload.count)
        }
        let s = payload.startIndex
        return (UInt32(payload[s]) << 24)
            | (UInt32(payload[s + 1]) << 16)
            | (UInt32(payload[s + 2]) << 8)
            | UInt32(payload[s + 3])
    }

    private static func validate(frameType: MuxFrameType, streamId: UInt32, payload: Data) throws {
        switch frameType {
        case .control:
            guard streamId == 0 else {
                throw MuxFrameError.invalidStreamId(frameType, streamId)
            }
            guard payload.count <= MuxConstants.maxControlPayloadBytes else {
                throw MuxFrameError.payloadTooLarge(frameType, payload.count)
            }
        case .streamOpen:
            guard streamId >= 1 else {
                throw MuxFrameError.invalidStreamId(frameType, streamId)
            }
            guard payload.count == 18 else {
                throw MuxFrameError.invalidPayloadSize(frameType, payload.count)
            }
        case .streamData:
            guard streamId >= 1 else {
                throw MuxFrameError.invalidStreamId(frameType, streamId)
            }
            guard payload.count <= MuxConstants.maxDataChunkBytes else {
                throw MuxFrameError.payloadTooLarge(frameType, payload.count)
            }
        case .windowUpdate:
            guard streamId >= 1 else {
                throw MuxFrameError.invalidStreamId(frameType, streamId)
            }
            guard payload.count == 4 else {
                throw MuxFrameError.invalidPayloadSize(frameType, payload.count)
            }
        case .streamFin:
            guard streamId >= 1 else {
                throw MuxFrameError.invalidStreamId(frameType, streamId)
            }
            guard payload.isEmpty else {
                throw MuxFrameError.invalidPayloadSize(frameType, payload.count)
            }
        case .streamRst:
            guard streamId >= 1 else {
                throw MuxFrameError.invalidStreamId(frameType, streamId)
            }
            guard payload.count == 2 else {
                throw MuxFrameError.invalidPayloadSize(frameType, payload.count)
            }
        }
    }
}

/// Tracks per-stream send credits (`256 KiB` default) to enforce end-to-end backpressure.
public struct StreamCreditTracker: Sendable {
    public private(set) var sendCredit: UInt32

    public init(initialCredit: UInt32 = MuxConstants.initialStreamWindowBytes) {
        self.sendCredit = initialCredit
    }

    public mutating func consume(_ bytes: Int) throws {
        guard bytes >= 0, UInt32(bytes) <= sendCredit else {
            throw MuxFrameError.insufficientCredit(requested: bytes, available: sendCredit)
        }
        sendCredit -= UInt32(bytes)
    }

    public mutating func applyWindowUpdate(_ delta: UInt32) throws {
        let (next, overflow) = sendCredit.addingReportingOverflow(delta)
        guard !overflow else {
            throw MuxFrameError.windowOverflow
        }
        sendCredit = next
    }
}

/// Control-priority round-robin scheduler splitting data into `<= 32 KiB` chunks,
/// enforcing `maxConcurrentStreams` (64), `maxTotalSendQueueBytes` (8 MiB), `maxControlQueueBytes` (1 MiB),
/// independent scheduling for `WINDOW_UPDATE`/`STREAM_RST`, and writer-owned stream retirement.
public struct PriorityRoundRobinScheduler: Sendable {
    private var controlQueue: [MuxFrame] = []
    private var urgentResetOrder: [UInt32] = []
    private var urgentResets: [UInt32: UInt16] = [:]
    private var windowUpdateOrder: [UInt32] = []
    private var pendingWindowUpdates: [UInt32: UInt32] = [:]
    private var streamOrder: [UInt32] = []
    private var streamQueues: [UInt32: [MuxFrame]] = [:]
    private var credits: [UInt32: StreamCreditTracker] = [:]
    private var streamGenerations: [UInt32: UInt64] = [:]
    private var nextGeneration: UInt64 = 1
    private var retiringStreams: Set<UInt32> = []
    private var roundRobinCursor: Int = 0
    public private(set) var queuedBytes: Int = 0
    public private(set) var queuedControlBytes: Int = 0

    public var activeStreamCount: Int {
        credits.count
    }

    public func isStreamRegistered(_ streamId: UInt32) -> Bool {
        credits[streamId] != nil && !retiringStreams.contains(streamId)
    }

    public func isHandleActive(_ handle: StreamHandle) -> Bool {
        streamGenerations[handle.streamId] == handle.generation
            && credits[handle.streamId] != nil
            && !retiringStreams.contains(handle.streamId)
    }

    public func containsHandle(_ handle: StreamHandle) -> Bool {
        streamGenerations[handle.streamId] == handle.generation && credits[handle.streamId] != nil
    }

    /// Returns the active generation handle iff `streamId` is registered and currently retiring.
    public func retiringHandle(forStreamId streamId: UInt32) -> StreamHandle? {
        guard retiringStreams.contains(streamId),
              credits[streamId] != nil,
              let gen = streamGenerations[streamId]
        else {
            return nil
        }
        return StreamHandle(streamId: streamId, generation: gen)
    }

    public init() {}

    /// Validates intrinsic control-frame size limits before request admission or queueing.
    public static func validateControlPayloadSize(_ jsonData: Data) throws {
        guard jsonData.count <= MuxConstants.maxControlPayloadBytes else {
            throw MuxFrameError.payloadTooLarge(.control, jsonData.count)
        }
        guard jsonData.count <= MuxConstants.maxControlQueueBytes else {
            throw MuxFrameError.sendQueueLimitExceeded(
                queuedBytes: jsonData.count,
                maxBytes: MuxConstants.maxControlQueueBytes
            )
        }
    }

    public mutating func enqueueControl(_ jsonData: Data) throws {
        try Self.validateControlPayloadSize(jsonData)
        let nextControlBytes = queuedControlBytes + jsonData.count
        guard nextControlBytes <= MuxConstants.maxControlQueueBytes else {
            throw MuxFrameError.sendQueueLimitExceeded(
                queuedBytes: nextControlBytes,
                maxBytes: MuxConstants.maxControlQueueBytes
            )
        }
        let frame = try MuxFrame(frameType: .control, streamId: 0, payload: jsonData)
        controlQueue.append(frame)
        queuedControlBytes = nextControlBytes
    }

    public mutating func reserveNewStream(
        _ streamId: UInt32,
        initialCredit: UInt32 = MuxConstants.initialStreamWindowBytes
    ) throws -> StreamHandle {
        guard streamId >= 1 else {
            throw MuxFrameError.invalidStreamId(.streamOpen, streamId)
        }
        guard credits[streamId] == nil else {
            throw MuxFrameError.streamAlreadyExists(streamId)
        }
        guard credits.count < MuxConstants.maxConcurrentStreams else {
            throw MuxFrameError.streamLimitExceeded(maxStreams: MuxConstants.maxConcurrentStreams)
        }
        let gen = nextGeneration
        nextGeneration &+= 1
        if nextGeneration == 0 { nextGeneration = 1 }
        streamGenerations[streamId] = gen
        credits[streamId] = StreamCreditTracker(initialCredit: initialCredit)
        streamOrder.append(streamId)
        streamQueues[streamId] = []
        return StreamHandle(streamId: streamId, generation: gen)
    }

    @discardableResult
    public mutating func registerStream(
        _ streamId: UInt32,
        initialCredit: UInt32 = MuxConstants.initialStreamWindowBytes
    ) throws -> StreamHandle {
        guard streamId >= 1 else {
            throw MuxFrameError.invalidStreamId(.streamOpen, streamId)
        }
        if let existingGen = streamGenerations[streamId], credits[streamId] != nil {
            return StreamHandle(streamId: streamId, generation: existingGen)
        }
        return try reserveNewStream(streamId, initialCredit: initialCredit)
    }

    public func canEnqueueStreamData(byteCount: Int) -> Bool {
        byteCount >= 0 && queuedBytes + byteCount <= MuxConstants.maxTotalSendQueueBytes
    }

    public mutating func enqueueStreamData(handle: StreamHandle, data: Data) throws {
        guard isHandleActive(handle) else {
            throw MuxFrameError.staleStreamHandle(handle)
        }
        try enqueueStreamData(streamId: handle.streamId, data: data)
    }

    /// Enqueues raw TCP payload bytes, automatically slicing into `<= 32 KiB` frames.
    public mutating func enqueueStreamData(streamId: UInt32, data: Data) throws {
        guard streamId >= 1 else {
            throw MuxFrameError.invalidStreamId(.streamData, streamId)
        }
        guard !retiringStreams.contains(streamId) else {
            throw MuxFrameError.invalidStreamId(.streamData, streamId)
        }
        guard canEnqueueStreamData(byteCount: data.count) else {
            throw MuxFrameError.sendQueueLimitExceeded(
                queuedBytes: queuedBytes + data.count,
                maxBytes: MuxConstants.maxTotalSendQueueBytes
            )
        }
        try registerStream(streamId)
        if data.isEmpty { return }
        var offset = data.startIndex
        while offset < data.endIndex {
            let remaining = data.distance(from: offset, to: data.endIndex)
            let chunkLen = min(remaining, MuxConstants.maxDataChunkBytes)
            let end = data.index(offset, offsetBy: chunkLen)
            let chunk = data.subdata(in: offset..<end)
            let frame = try MuxFrame(frameType: .streamData, streamId: streamId, payload: chunk)
            streamQueues[streamId, default: []].append(frame)
            offset = end
        }
        queuedBytes += data.count
    }

    public mutating func enqueueStreamOpen(handle: StreamHandle, payload: Data) throws {
        guard isHandleActive(handle) else {
            throw MuxFrameError.staleStreamHandle(handle)
        }
        let frame = try MuxFrame(frameType: .streamOpen, streamId: handle.streamId, payload: payload)
        streamQueues[handle.streamId, default: []].append(frame)
    }

    public mutating func enqueueWindowUpdate(handle: StreamHandle, creditDelta: UInt32) throws {
        guard containsHandle(handle) else { return }
        try enqueueWindowUpdate(streamId: handle.streamId, creditDelta: creditDelta)
    }

    public mutating func enqueueWindowUpdate(streamId: UInt32, creditDelta: UInt32) throws {
        guard streamId >= 1 else {
            throw MuxFrameError.invalidStreamId(.windowUpdate, streamId)
        }
        if let existing = pendingWindowUpdates[streamId] {
            let merged = UInt64(existing) + UInt64(creditDelta)
            pendingWindowUpdates[streamId] = UInt32(min(UInt64(UInt32.max), merged))
            return
        }
        guard windowUpdateOrder.count < MuxConstants.maxUrgentStreamControlFrames else {
            throw MuxFrameError.sendQueueLimitExceeded(
                queuedBytes: windowUpdateOrder.count + 1,
                maxBytes: MuxConstants.maxUrgentStreamControlFrames
            )
        }
        windowUpdateOrder.append(streamId)
        pendingWindowUpdates[streamId] = creditDelta
    }

    public mutating func enqueueStreamFin(handle: StreamHandle) throws {
        guard isHandleActive(handle) else { return }
        try enqueueStreamFin(streamId: handle.streamId)
    }

    public mutating func enqueueStreamFin(streamId: UInt32) throws {
        guard credits[streamId] != nil, !retiringStreams.contains(streamId) else { return }
        let frame = try MuxFrame(frameType: .streamFin, streamId: streamId, payload: Data())
        streamQueues[streamId, default: []].append(frame)
    }

    @discardableResult
    public mutating func retireStreamAfterDrain(_ handle: StreamHandle) -> Bool {
        guard containsHandle(handle) else { return false }
        if (streamQueues[handle.streamId] ?? []).isEmpty {
            removeStream(handle.streamId)
            return true
        }
        retiringStreams.insert(handle.streamId)
        return false
    }

    public mutating func retireStreamAfterDrain(_ streamId: UInt32) {
        if (streamQueues[streamId] ?? []).isEmpty {
            removeStream(streamId)
        } else {
            retiringStreams.insert(streamId)
        }
    }

    public mutating func abortStream(_ handle: StreamHandle, errorCode: UInt16) throws {
        guard containsHandle(handle) else { return }
        try abortStream(handle.streamId, errorCode: errorCode)
    }

    public mutating func abortStream(_ streamId: UInt32, errorCode: UInt16) throws {
        guard streamId >= 1 else {
            throw MuxFrameError.invalidStreamId(.streamRst, streamId)
        }
        if urgentResets[streamId] == nil && urgentResetOrder.count >= MuxConstants.maxUrgentStreamControlFrames {
            throw MuxFrameError.sendQueueLimitExceeded(
                queuedBytes: urgentResetOrder.count + 1,
                maxBytes: MuxConstants.maxUrgentStreamControlFrames
            )
        }
        removeStream(streamId)
        if urgentResets[streamId] != nil {
            urgentResets[streamId] = errorCode
            return
        }
        urgentResetOrder.append(streamId)
        urgentResets[streamId] = errorCode
    }

    /// Queues a `STREAM_RST` rejection ONLY when `streamId` is not currently registered or retiring.
    public mutating func enqueueRejectionReset(streamId: UInt32, errorCode: UInt16) throws {
        guard streamId >= 1 else {
            throw MuxFrameError.invalidStreamId(.streamRst, streamId)
        }
        guard credits[streamId] == nil else {
            return
        }
        if urgentResets[streamId] != nil {
            urgentResets[streamId] = errorCode
            return
        }
        guard urgentResetOrder.count < MuxConstants.maxUrgentStreamControlFrames else {
            throw MuxFrameError.sendQueueLimitExceeded(
                queuedBytes: urgentResetOrder.count + 1,
                maxBytes: MuxConstants.maxUrgentStreamControlFrames
            )
        }
        urgentResetOrder.append(streamId)
        urgentResets[streamId] = errorCode
    }

    public mutating func enqueueStreamControlFrame(_ frame: MuxFrame) throws {
        guard frame.streamId >= 1 else { return }
        switch frame.frameType {
        case .windowUpdate:
            let delta = try frame.decodeWindowDelta()
            try enqueueWindowUpdate(streamId: frame.streamId, creditDelta: delta)
        case .streamRst:
            guard frame.payload.count == 2 else {
                throw MuxFrameError.invalidPayloadSize(.streamRst, frame.payload.count)
            }
            let s = frame.payload.startIndex
            let errorCode = (UInt16(frame.payload[s]) << 8) | UInt16(frame.payload[s + 1])
            try abortStream(frame.streamId, errorCode: errorCode)
        case .streamFin:
            try enqueueStreamFin(streamId: frame.streamId)
        case .streamOpen:
            try registerStream(frame.streamId)
            streamQueues[frame.streamId, default: []].append(frame)
        case .control, .streamData:
            break
        }
    }

    public mutating func removeStream(_ handle: StreamHandle) {
        guard containsHandle(handle) else { return }
        removeStream(handle.streamId)
    }

    public mutating func removeStream(_ streamId: UInt32) {
        if let frames = streamQueues.removeValue(forKey: streamId) {
            for frame in frames where frame.frameType == .streamData {
                queuedBytes = max(0, queuedBytes - frame.payload.count)
            }
        }
        retiringStreams.remove(streamId)
        pendingWindowUpdates.removeValue(forKey: streamId)
        windowUpdateOrder.removeAll { $0 == streamId }
        streamGenerations.removeValue(forKey: streamId)
        credits.removeValue(forKey: streamId)
        streamOrder.removeAll { $0 == streamId }
        roundRobinCursor = streamOrder.isEmpty ? 0 : (roundRobinCursor % streamOrder.count)
    }

    public mutating func applyWindowUpdate(streamId: UInt32, creditDelta: UInt32) throws {
        guard credits[streamId] != nil else { return }
        try credits[streamId]?.applyWindowUpdate(creditDelta)
    }

    public func remainingCredit(for streamId: UInt32) -> UInt32 {
        credits[streamId]?.sendCredit ?? 0
    }

    public mutating func popNextWritableFrame() throws -> MuxFrame? {
        try popNextWritableEntry()?.frame
    }

    /// Pops the next frame to transmit along with the `StreamHandle` if the pop completed
    /// writer-owned retirement of that stream: Control, urgent `STREAM_RST`, and coalesced
    /// `WINDOW_UPDATE` strictly preempt stream data and never block behind zero credit.
    public mutating func popNextWritableEntry() throws -> (frame: MuxFrame, retiredHandle: StreamHandle?)? {
        if !controlQueue.isEmpty {
            let frame = controlQueue.removeFirst()
            queuedControlBytes = max(0, queuedControlBytes - frame.payload.count)
            return (frame, nil)
        }
        if !urgentResetOrder.isEmpty {
            let sid = urgentResetOrder.removeFirst()
            let code = urgentResets.removeValue(forKey: sid) ?? 0
            return (try MuxFrame.streamReset(streamId: sid, errorCode: code), nil)
        }
        if !windowUpdateOrder.isEmpty {
            let sid = windowUpdateOrder.removeFirst()
            let delta = pendingWindowUpdates.removeValue(forKey: sid) ?? 0
            return (try MuxFrame.windowUpdate(streamId: sid, creditDelta: delta), nil)
        }
        guard !streamOrder.isEmpty else { return nil }

        for step in 0..<streamOrder.count {
            let idx = (roundRobinCursor + step) % streamOrder.count
            let sid = streamOrder[idx]
            guard let queue = streamQueues[sid], let head = queue.first else {
                continue
            }

            if head.frameType == .streamData {
                let needed = head.payload.count
                guard let tracker = credits[sid], UInt32(needed) <= tracker.sendCredit else {
                    continue
                }
                try credits[sid]?.consume(needed)
                queuedBytes = max(0, queuedBytes - needed)
            }

            streamQueues[sid]?.removeFirst()
            roundRobinCursor = (idx + 1) % streamOrder.count
            var retired: StreamHandle? = nil
            if retiringStreams.contains(sid), (streamQueues[sid] ?? []).isEmpty {
                if let gen = streamGenerations[sid] {
                    retired = StreamHandle(streamId: sid, generation: gen)
                }
                removeStream(sid)
            }
            return (head, retired)
        }
        return nil
    }
}
