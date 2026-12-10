import Foundation
import XCTest
@testable import PorinCrypto
@testable import SharedKit

final class ProtocolAndMuxTests: XCTestCase {
    func testMuxFrameRoundtripAndChunkSizeLimit() throws {
        let port = try UnprivilegedPort(5173)
        let openPayload = StreamOpenPayload(grantId: UUID(), targetPort: port)
        let openFrame = try MuxFrame(frameType: .streamOpen, streamId: 1, payload: openPayload.encode())
        let decoded = try MuxFrame.decode(openFrame.encode())
        XCTAssertEqual(decoded, openFrame)
        XCTAssertEqual(try StreamOpenPayload.decode(decoded.payload), openPayload)

        let oversizedData = Data(repeating: 0x41, count: MuxConstants.maxDataChunkBytes + 1)
        XCTAssertThrowsError(try MuxFrame(frameType: .streamData, streamId: 1, payload: oversizedData)) { error in
            guard case .payloadTooLarge(.streamData, _) = error as? MuxFrameError else {
                return XCTFail("Expected payloadTooLarge, got \(error)")
            }
        }
    }

    func testPriorityRoundRobinAnd256KiBCreditBackpressure() throws {
        var scheduler = PriorityRoundRobinScheduler()
        // Enqueue 300 KiB (> 256 KiB credit window) on stream 1
        let bulk = Data(repeating: 0x5A, count: 300 * 1024)
        try scheduler.enqueueStreamData(streamId: 1, data: bulk)

        // Control frame enqueued AFTER bulk data must still pop FIRST
        let ctrlPayload = Data(#"{"type":"ping"}"#.utf8)
        try scheduler.enqueueControl(ctrlPayload)

        let first = try scheduler.popNextWritableFrame()
        XCTAssertEqual(first?.frameType, .control)
        XCTAssertEqual(first?.streamId, 0)
        XCTAssertEqual(first?.payload, ctrlPayload)

        // Drain exactly 256 KiB (8 * 32 KiB frames)
        var sentBytes = 0
        while let frame = try scheduler.popNextWritableFrame() {
            XCTAssertEqual(frame.frameType, .streamData)
            XCTAssertLessThanOrEqual(frame.payload.count, MuxConstants.maxDataChunkBytes)
            sentBytes += frame.payload.count
        }
        XCTAssertEqual(sentBytes, Int(MuxConstants.initialStreamWindowBytes))
        XCTAssertEqual(scheduler.remainingCredit(for: 1), 0)

        // Remaining 44 KiB MUST be stalled until WINDOW_UPDATE arrives
        try scheduler.applyWindowUpdate(streamId: 1, creditDelta: 65_536)
        while let frame = try scheduler.popNextWritableFrame() {
            sentBytes += frame.payload.count
        }
        XCTAssertEqual(sentBytes, 300 * 1024)
    }

    func testForwardGrantValidationAndRevocation() async throws {
        let iosKey = Ed25519IdentityKeyPair().publicKey
        let otherKey = Ed25519IdentityKeyPair().publicKey
        let store = ForwardGrantStore()

        let port3000 = try UnprivilegedPort(3000)
        let port8080 = try UnprivilegedPort(8080)
        let now = Date()

        let grant = try ForwardGrant(
            peerId: iosKey,
            requestId: "req_1",
            bindPlan: .localhostPreview(primary: port3000, explicitCompanions: [port8080]),
            expiresAt: now.addingTimeInterval(60)
        )
        await store.register(grant)

        _ = try await store.authorize(grantId: grant.grantId, peerId: iosKey, port: 3000, now: now)
        _ = try await store.authorize(grantId: grant.grantId, peerId: iosKey, port: 8080, now: now)

        // Unlisted port rejected
        do {
            _ = try await store.authorize(grantId: grant.grantId, peerId: iosKey, port: 5432, now: now)
            XCTFail("Expected portNotGranted")
        } catch let err as ForwardGrantError {
            XCTAssertEqual(err, .portNotGranted(5432))
        }

        // Wrong peer rejected
        do {
            _ = try await store.authorize(grantId: grant.grantId, peerId: otherKey, port: 3000, now: now)
            XCTFail("Expected peerMismatch")
        } catch let err as ForwardGrantError {
            XCTAssertEqual(err, .peerMismatch)
        }

        // Expired grant rejected
        do {
            _ = try await store.authorize(
                grantId: grant.grantId,
                peerId: iosKey,
                port: 3000,
                now: now.addingTimeInterval(120)
            )
            XCTFail("Expected grantExpired")
        } catch let err as ForwardGrantError {
            XCTAssertEqual(err, .grantExpired)
        }

        // Revoked grant rejected
        await store.revokeAll(forRequestId: "req_1")
        do {
            _ = try await store.authorize(grantId: grant.grantId, peerId: iosKey, port: 3000, now: now)
            XCTFail("Expected grantRevoked")
        } catch let err as ForwardGrantError {
            XCTAssertEqual(err, .grantRevoked)
        }

        // revokeAll() revokes every remaining grant atomically
        let externalGrant = try ForwardGrant(
            peerId: iosKey,
            requestId: "req_ext",
            bindPlan: .externalAuth(callbackPorts: [try SafeCallbackPort(8085)]),
            expiresAt: now.addingTimeInterval(60)
        )
        await store.register(externalGrant)
        await store.revokeAll()
        do {
            _ = try await store.authorize(grantId: externalGrant.grantId, peerId: iosKey, port: 8085, now: now)
            XCTFail("Expected grantRevoked after revokeAll()")
        } catch let err as ForwardGrantError {
            XCTAssertEqual(err, .grantRevoked)
        }
    }

    func testSchedulerEnforces64StreamCapAnd8MiBQueueCap() throws {
        var scheduler = PriorityRoundRobinScheduler()
        for sid in UInt32(1)...UInt32(MuxConstants.maxConcurrentStreams) {
            try scheduler.registerStream(sid)
        }
        XCTAssertEqual(scheduler.activeStreamCount, MuxConstants.maxConcurrentStreams)

        // 65th stream MUST be rejected
        XCTAssertThrowsError(try scheduler.registerStream(65)) { error in
            XCTAssertEqual(error as? MuxFrameError, .streamLimitExceeded(maxStreams: MuxConstants.maxConcurrentStreams))
        }

        // Rejecting the 65th stream via STREAM_RST MUST still succeed via urgentStreamControlQueue
        let rst65 = try MuxFrame.streamReset(streamId: 65, errorCode: 429)
        try scheduler.enqueueStreamControlFrame(rst65)
        XCTAssertEqual(try scheduler.popNextWritableFrame(), rst65)

        // Removing one stream frees a slot
        scheduler.removeStream(1)
        try scheduler.registerStream(65)
        XCTAssertEqual(scheduler.activeStreamCount, MuxConstants.maxConcurrentStreams)

        // Control queue enforces maxControlQueueBytes (1 MiB)
        var boundedCtrl = PriorityRoundRobinScheduler()
        let bigCtrl = Data(repeating: 0x42, count: 60_000)
        var hitsControlLimit = false
        for _ in 0..<25 {
            do {
                try boundedCtrl.enqueueControl(bigCtrl)
            } catch let err as MuxFrameError {
                if case .sendQueueLimitExceeded = err {
                    hitsControlLimit = true
                    break
                }
            }
        }
        XCTAssertTrue(hitsControlLimit)

        // Single enqueue exceeding 8 MiB MUST fail before mutating queue state
        let tooLarge = Data(repeating: 0xAA, count: MuxConstants.maxTotalSendQueueBytes + 1)
        XCTAssertThrowsError(try scheduler.enqueueStreamData(streamId: 2, data: tooLarge)) { error in
            guard case .sendQueueLimitExceeded = error as? MuxFrameError else {
                return XCTFail("Expected sendQueueLimitExceeded, got \(error)")
            }
        }
        XCTAssertEqual(scheduler.queuedBytes, 0)
    }

    func testWriterOwnedStreamRetirementUrgentWindowUpdateAndAbortPreservesRst() throws {
        var scheduler = PriorityRoundRobinScheduler()
        // Exhaust stream 1's 256 KiB window, leaving 16 KiB data + FIN queued behind credit 0.
        let overWindow = Data(repeating: 0x33, count: Int(MuxConstants.initialStreamWindowBytes) + 16_384)
        try scheduler.enqueueStreamData(streamId: 1, data: overWindow)
        try scheduler.enqueueStreamFin(streamId: 1)
        scheduler.retireStreamAfterDrain(1)

        var poppedData = 0
        for _ in 0..<8 {
            let f = try scheduler.popNextWritableFrame()
            XCTAssertEqual(f?.frameType, .streamData)
            poppedData += f?.payload.count ?? 0
        }
        XCTAssertEqual(poppedData, Int(MuxConstants.initialStreamWindowBytes))
        XCTAssertEqual(scheduler.remainingCredit(for: 1), 0)
        // Remaining 16 KiB + FIN blocked on credit; stream slot STILL active until drained!
        XCTAssertNil(try scheduler.popNextWritableFrame())
        XCTAssertEqual(scheduler.activeStreamCount, 1)

        // Enqueue WINDOW_UPDATE for stream 1 -> MUST pop IMMEDIATELY ahead of credit-blocked data!
        try scheduler.enqueueWindowUpdate(streamId: 1, creditDelta: 65_536)
        let winFrame = try scheduler.popNextWritableFrame()
        XCTAssertEqual(winFrame?.frameType, .windowUpdate)
        XCTAssertEqual(try winFrame?.decodeWindowDelta(), 65_536)

        // Replenish credit -> remaining 16 KiB DATA + FIN pop cleanly, THEN writer retires stream 1
        try scheduler.applyWindowUpdate(streamId: 1, creditDelta: 65_536)
        let tailData = try scheduler.popNextWritableFrame()
        XCTAssertEqual(tailData?.frameType, .streamData)
        XCTAssertEqual(tailData?.payload.count, 16_384)
        XCTAssertEqual(scheduler.activeStreamCount, 1)

        let finFrame = try scheduler.popNextWritableFrame()
        XCTAssertEqual(finFrame?.frameType, .streamFin)
        XCTAssertEqual(scheduler.activeStreamCount, 0)

        // Abort stream with queued data MUST discard pending data immediately while preserving RST
        try scheduler.enqueueStreamData(streamId: 3, data: Data(repeating: 0x77, count: 65_536))
        XCTAssertEqual(scheduler.queuedBytes, 65_536)
        try scheduler.abortStream(3, errorCode: 200)
        XCTAssertEqual(scheduler.queuedBytes, 0)
        XCTAssertEqual(scheduler.activeStreamCount, 0)
        let rst = try scheduler.popNextWritableFrame()
        XCTAssertEqual(rst, try MuxFrame.streamReset(streamId: 3, errorCode: 200))
    }

    func testControlMessageLocalhostPreviewActionAckAndCallbackOutcomeRoundtrip() throws {
        let preview = ControlMessage.requestLocalhostPreview(port: 5173)
        let previewData = try JSONEncoder().encode(preview)
        XCTAssertEqual(try JSONDecoder().decode(ControlMessage.self, from: previewData), preview)

        let openAck = ControlMessage.openUrlAck(requestId: "req_open_1")
        let openAckData = try JSONEncoder().encode(openAck)
        XCTAssertEqual(try JSONDecoder().decode(ControlMessage.self, from: openAckData), openAck)

        for status in [AuthoritativeRequestStatus.completed, .cancelled, .expired] {
            let ack = ControlMessage.actionAck(requestId: "req_ack_\(status.rawValue)", finalStatus: status)
            let ackData = try JSONEncoder().encode(ack)
            XCTAssertEqual(try JSONDecoder().decode(ControlMessage.self, from: ackData), ack)
        }

        let cbErr = ControlMessage.callbackObserved(
            requestId: "req_1",
            port: 8085,
            matchedPath: "/callback",
            hasOAuthError: false,
            statusCode: 500,
            outcome: .httpError
        )
        let cbData = try JSONEncoder().encode(cbErr)
        XCTAssertEqual(try JSONDecoder().decode(ControlMessage.self, from: cbData), cbErr)
    }

    func testRequestStateMachineRetainsTerminalOutcomeForWaitAndBoundsCapacity() async {
        let machine = RequestStateMachine()
        let now = Date()
        await machine.register(requestId: "req_fast", expiresAt: now.addingTimeInterval(300))
        let res = await machine.tryComplete(requestId: "req_fast", outcome: .userConfirmed(status: .completed), now: now)
        XCTAssertEqual(res, .transitioned(.completed(.userConfirmed(status: .completed))))
        let stateFast = await machine.currentState(for: "req_fast", now: now)
        XCTAssertEqual(stateFast, .completed(.userConfirmed(status: .completed)))

        // Adding > 256 terminal entries evicts oldest terminal entry
        for i in 0..<260 {
            let id = "req_evict_\(i)"
            await machine.register(requestId: id, expiresAt: now.addingTimeInterval(300))
            _ = await machine.tryCancel(requestId: id, now: now)
        }
        let stateEvicted = await machine.currentState(for: "req_fast", now: now)
        let stateLatest = await machine.currentState(for: "req_evict_259", now: now)
        XCTAssertNil(stateEvicted)
        XCTAssertEqual(stateLatest, .cancelled)
    }

    func testRequestStateMachineSingleTerminalTransition() async {
        let machine = RequestStateMachine()
        let now = Date()
        await machine.register(requestId: "req_cancel", expiresAt: now.addingTimeInterval(300))

        let cancelRes = await machine.tryCancel(requestId: "req_cancel", now: now)
        XCTAssertEqual(cancelRes, .transitioned(.cancelled))

        // Late completion after cancellation MUST NOT resurrect request
        let lateRes = await machine.tryComplete(
            requestId: "req_cancel",
            outcome: .cliExited(exitCode: 0),
            now: now
        )
        XCTAssertEqual(lateRes, .alreadyTerminated(existing: .cancelled))

        // Secret delivery claim succeeds exactly once
        let firstClaim = await machine.claimSecretDeliveryOnce(requestId: "req_sec")
        let secondClaim = await machine.claimSecretDeliveryOnce(requestId: "req_sec")
        XCTAssertTrue(firstClaim)
        XCTAssertFalse(secondClaim)
    }

    func testCoalescedWindowUpdatesClearedOnAbortBoundedResetsAndTryExpire() async throws {
        var scheduler = PriorityRoundRobinScheduler()
        try scheduler.registerStream(1)
        try scheduler.enqueueWindowUpdate(streamId: 1, creditDelta: 1024)
        try scheduler.enqueueWindowUpdate(streamId: 1, creditDelta: 2048)

        let coalesced = try scheduler.popNextWritableFrame()
        XCTAssertEqual(coalesced?.frameType, .windowUpdate)
        XCTAssertEqual(try coalesced?.decodeWindowDelta(), 3072)
        XCTAssertNil(try scheduler.popNextWritableFrame())

        // Aborting stream 1 clears pending WINDOW_UPDATE while emitting STREAM_RST
        try scheduler.enqueueWindowUpdate(streamId: 1, creditDelta: 4096)
        try scheduler.abortStream(1, errorCode: 200)
        let rst = try scheduler.popNextWritableFrame()
        XCTAssertEqual(rst, try MuxFrame.streamReset(streamId: 1, errorCode: 200))
        XCTAssertNil(try scheduler.popNextWritableFrame())

        // Urgent reset map deduplicates per streamId and bounds distinct streams to 1024
        var resetBounded = PriorityRoundRobinScheduler()
        for sid in UInt32(1)...UInt32(MuxConstants.maxUrgentStreamControlFrames) {
            try resetBounded.abortStream(sid, errorCode: 500)
        }
        try resetBounded.abortStream(1, errorCode: 503)
        XCTAssertThrowsError(try resetBounded.abortStream(UInt32(MuxConstants.maxUrgentStreamControlFrames + 1), errorCode: 500)) { error in
            XCTAssertEqual(error as? MuxFrameError, .sendQueueLimitExceeded(queuedBytes: MuxConstants.maxUrgentStreamControlFrames + 1, maxBytes: MuxConstants.maxUrgentStreamControlFrames))
        }

        // RequestStateMachine.tryExpire transitions pending immediately and is idempotent on terminal states
        let machine = RequestStateMachine()
        let future = Date().addingTimeInterval(600)
        await machine.register(requestId: "req_exp", expiresAt: future)
        let expiredRes = await machine.tryExpire(requestId: "req_exp")
        XCTAssertEqual(expiredRes, .transitioned(.expired))
        let currentExpired = await machine.currentState(for: "req_exp")
        XCTAssertEqual(currentExpired, .expired)
        let repeatRes = await machine.tryExpire(requestId: "req_exp")
        XCTAssertEqual(repeatRes, .alreadyTerminated(existing: .expired))
        let unknownRes = await machine.tryExpire(requestId: "req_missing")
        XCTAssertEqual(unknownRes, .unknownRequest)
    }

    func testRequestStateMachineWaitForTerminalOutcomesAndDeadlines() async {
        let machine = RequestStateMachine()
        let future = Date().addingTimeInterval(600)

        let unknownWait = await machine.waitForTerminal(requestId: "req_none", timeoutSeconds: 1)
        XCTAssertEqual(unknownWait, .unknownRequest)

        await machine.register(requestId: "req_comp", expiresAt: future)
        let waiterComp = Task {
            await machine.waitForTerminal(requestId: "req_comp", timeoutSeconds: 5)
        }
        try? await Task.sleep(nanoseconds: 30_000_000)
        _ = await machine.tryComplete(requestId: "req_comp", outcome: .cliExited(exitCode: 0))
        let resComp = await waiterComp.value
        XCTAssertEqual(resComp, .completed(.cliExited(exitCode: 0)))

        await machine.register(requestId: "req_canc", expiresAt: future)
        let waiterCanc = Task {
            await machine.waitForTerminal(requestId: "req_canc", timeoutSeconds: 5)
        }
        try? await Task.sleep(nanoseconds: 30_000_000)
        _ = await machine.tryCancel(requestId: "req_canc")
        let resCanc = await waiterCanc.value
        XCTAssertEqual(resCanc, .cancelled)

        await machine.register(requestId: "req_expr", expiresAt: future)
        let waiterExpr = Task {
            await machine.waitForTerminal(requestId: "req_expr", timeoutSeconds: 5)
        }
        try? await Task.sleep(nanoseconds: 30_000_000)
        _ = await machine.tryExpire(requestId: "req_expr")
        let resExpr = await waiterExpr.value
        XCTAssertEqual(resExpr, .expired)

        await machine.register(requestId: "req_tout", expiresAt: future)
        let resTout = await machine.waitForTerminal(requestId: "req_tout", timeoutSeconds: 1)
        XCTAssertEqual(resTout, .timedOut)
    }

    func testStreamHandleGenerationSafetyAndRejectionResetIsolation() throws {
        var scheduler = PriorityRoundRobinScheduler()
        let h1 = try scheduler.reserveNewStream(1)
        XCTAssertTrue(scheduler.isHandleActive(h1))
        XCTAssertTrue(scheduler.retireStreamAfterDrain(h1))
        XCTAssertFalse(scheduler.isHandleActive(h1))

        let h2 = try scheduler.reserveNewStream(1)
        XCTAssertNotEqual(h1, h2)
        XCTAssertTrue(scheduler.isHandleActive(h2))

        // Stale h1 MUST NOT write, retire, or abort h2
        XCTAssertThrowsError(try scheduler.enqueueStreamData(handle: h1, data: Data("bad".utf8))) { err in
            XCTAssertEqual(err as? MuxFrameError, .staleStreamHandle(h1))
        }
        try scheduler.abortStream(h1, errorCode: 500)
        XCTAssertTrue(scheduler.isHandleActive(h2))
        XCTAssertNil(try scheduler.popNextWritableFrame())

        // Rejection reset ignores already-active stream 1
        try scheduler.enqueueRejectionReset(streamId: 1, errorCode: 409)
        XCTAssertNil(try scheduler.popNextWritableFrame())
        XCTAssertTrue(scheduler.isHandleActive(h2))

        // Enqueue FIN on h2, retire after drain, and confirm popNextWritableEntry reports retired h2
        try scheduler.enqueueStreamFin(handle: h2)
        XCTAssertFalse(scheduler.retireStreamAfterDrain(h2))
        let entry = try scheduler.popNextWritableEntry()
        XCTAssertEqual(entry?.frame.frameType, .streamFin)
        XCTAssertEqual(entry?.retiredHandle, h2)
    }

    func testControlPayloadValidationRejectsOversizedBeforeQueueLimit() throws {
        let oversized = Data(repeating: 0x41, count: MuxConstants.maxControlPayloadBytes + 1)
        XCTAssertThrowsError(try PriorityRoundRobinScheduler.validateControlPayloadSize(oversized)) { err in
            XCTAssertEqual(err as? MuxFrameError, .payloadTooLarge(.control, oversized.count))
        }

        // Even when control queue is nearly full, oversized payload MUST report permanent .payloadTooLarge
        var scheduler = PriorityRoundRobinScheduler()
        let chunk = Data(repeating: 0x42, count: 60_000)
        for _ in 0..<16 {
            try scheduler.enqueueControl(chunk)
        }
        XCTAssertThrowsError(try scheduler.enqueueControl(oversized)) { err in
            XCTAssertEqual(err as? MuxFrameError, .payloadTooLarge(.control, oversized.count))
        }
    }
}
