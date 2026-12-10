import CryptoKit
import Darwin
import Foundation
import XCTest
@testable import PorinCrypto
@testable import SharedKit

private actor InMemoryTransportChannel: TransportChannel {
    private let continuation: AsyncStream<Data>.Continuation
    nonisolated let incomingFrames: AsyncStream<Data>
    private weak var peer: InMemoryTransportChannel?
    private let dropWhenDisconnected: Bool

    init(dropWhenDisconnected: Bool = false) {
        self.dropWhenDisconnected = dropWhenDisconnected
        var cont: AsyncStream<Data>.Continuation!
        self.incomingFrames = AsyncStream<Data> { continuation in
            cont = continuation
        }
        self.continuation = cont
    }

    static func makePair() async -> (mac: InMemoryTransportChannel, ios: InMemoryTransportChannel) {
        let a = InMemoryTransportChannel()
        let b = InMemoryTransportChannel()
        await a.setPeer(b)
        await b.setPeer(a)
        return (a, b)
    }

    func setPeer(_ peer: InMemoryTransportChannel) {
        self.peer = peer
    }

    func sendBinary(_ data: Data) async throws {
        guard let peer else {
            if dropWhenDisconnected {
                return
            }
            throw TransportError.notConnected
        }
        await peer.deliver(data)
    }

    private func deliver(_ data: Data) {
        continuation.yield(data)
    }

    func close() async {
        continuation.finish()
    }
}

final class LiveProxyAndBackpressureTests: XCTestCase {
    func testPairingTicketRoundtripAndPinnedKeyValidation() throws {
        let macIdentity = Ed25519IdentityKeyPair()
        let secret = "0123456789abcdef0123456789abcdef"
        let ticket = try PairingTicket(
            macPublicKey: macIdentity.publicKey,
            pairingSecret: secret,
            relayHost: "porin.gigaptera.com",
            macName: "My-Mac-mini"
        )

        let url = ticket.formattedURL()
        let parsed = try PairingTicket(rawString: url.absoluteString)
        XCTAssertEqual(parsed, ticket)
        XCTAssertEqual(parsed.macPublicKey, macIdentity.publicKey)
        XCTAssertEqual(parsed.relayHost, "porin.gigaptera.com")

        // Short secret or invalid public key rejected
        XCTAssertThrowsError(
            try PairingTicket(macPublicKey: macIdentity.publicKey, pairingSecret: "deadbeef", relayHost: "porin.gigaptera.com")
        ) { err in
            XCTAssertEqual(err as? PairingTicketError, .invalidPairingSecret)
        }
        XCTAssertThrowsError(
            try PairingTicket(rawString: "porin://pair?macPub=badkey&secret=\(secret)&relay=porin.gigaptera.com")
        ) { err in
            XCTAssertEqual(err as? PairingTicketError, .invalidMacPublicKey)
        }
        XCTAssertThrowsError(
            try PairingTicket(rawString: "porin://pair?macPub=\(macIdentity.publicKey.base64URL)&secret=\(secret)")
        ) { err in
            XCTAssertEqual(err as? PairingTicketError, .missingRelayHost)
        }
    }

    func testRelayEdgeAuthTokenSignatureFormat() throws {
        let macIdentity = Ed25519IdentityKeyPair()
        let iosIdentity = Ed25519IdentityKeyPair()
        let ts: Int64 = 1_796_880_000
        let fixedNonce = "0123456789abcdef0123456789abcdef"

        let wsURL = try RelayAuthToken.signedWebSocketURL(
            relayHost: "porin.gigaptera.com",
            role: .ios,
            macPublicKey: macIdentity.publicKey,
            clientIdentity: iosIdentity,
            mode: .session,
            peerPublicKey: macIdentity.publicKey,
            nonce: fixedNonce,
            timestampSeconds: ts
        )

        let comps = try XCTUnwrap(URLComponents(url: wsURL, resolvingAgainstBaseURL: false))
        XCTAssertEqual(comps.scheme, "wss")
        XCTAssertEqual(comps.host, "porin.gigaptera.com")
        XCTAssertEqual(comps.path, "/v1/ws")

        let query = Dictionary(
            (comps.queryItems ?? []).compactMap { item in item.value.map { (item.name, $0) } },
            uniquingKeysWith: { first, _ in first }
        )
        XCTAssertEqual(query["role"], "ios")
        XCTAssertEqual(query["macPub"], macIdentity.publicKey.base64URL)
        XCTAssertEqual(query["clientPub"], iosIdentity.publicKey.base64URL)
        XCTAssertEqual(query["mode"], "session")
        XCTAssertEqual(query["peerPub"], macIdentity.publicKey.base64URL)
        XCTAssertEqual(query["nonce"], fixedNonce)
        XCTAssertEqual(query["ts"], String(ts))

        let sigStr = try XCTUnwrap(query["sig"])
        let sig = try XCTUnwrap(Data(base64URLEncoded: sigStr))
        let canonical = RelayAuthToken.canonicalMessage(
            role: .ios,
            macPublicKey: macIdentity.publicKey,
            clientPublicKey: iosIdentity.publicKey,
            mode: .session,
            peerPublicKey: macIdentity.publicKey,
            nonce: fixedNonce,
            timestampSeconds: ts
        )
        try iosIdentity.publicKey.verify(signature: sig, for: canonical)

        // Cross-language deterministic Swift-signed mode=pair fixture (keys & fixture sig shared with Workers/relay/test/relay.test.mjs)
        let fixedMac = try Ed25519IdentityKeyPair(rawPrivateKey: Data(repeating: 0x42, count: 32))
        let fixedIos = try Ed25519IdentityKeyPair(rawPrivateKey: Data(repeating: 0x24, count: 32))
        XCTAssertEqual(fixedMac.publicKey.base64URL, "IVL40Zt5HSRFMkLhXy6rbLfP-ntqXtMAl5YOBpiB2xI")
        XCTAssertEqual(fixedIos.publicKey.base64URL, "WJNmBKvaESvJSTNWnIL40MwN35Kj-DKfL0SPf0hKWUw")
        let pairURL = try RelayAuthToken.signedWebSocketURL(
            relayHost: "porin.gigaptera.com",
            role: .ios,
            macPublicKey: fixedMac.publicKey,
            clientIdentity: fixedIos,
            mode: .pair,
            peerPublicKey: fixedMac.publicKey,
            pairAttemptId: "swift-pair-fixture-1",
            nonce: fixedNonce,
            timestampSeconds: ts
        )
        let pairComps = try XCTUnwrap(URLComponents(url: pairURL, resolvingAgainstBaseURL: false))
        let pairQuery = Dictionary(
            (pairComps.queryItems ?? []).compactMap { item in item.value.map { (item.name, $0) } },
            uniquingKeysWith: { first, _ in first }
        )
        XCTAssertEqual(pairQuery["role"], "ios")
        XCTAssertEqual(pairQuery["macPub"], "IVL40Zt5HSRFMkLhXy6rbLfP-ntqXtMAl5YOBpiB2xI")
        XCTAssertEqual(pairQuery["clientPub"], "WJNmBKvaESvJSTNWnIL40MwN35Kj-DKfL0SPf0hKWUw")
        XCTAssertEqual(pairQuery["mode"], "pair")
        XCTAssertEqual(pairQuery["peerPub"], "IVL40Zt5HSRFMkLhXy6rbLfP-ntqXtMAl5YOBpiB2xI")
        XCTAssertEqual(pairQuery["pairAttempt"], "swift-pair-fixture-1")
        let pairCanonical = RelayAuthToken.canonicalMessage(
            role: .ios,
            macPublicKey: fixedMac.publicKey,
            clientPublicKey: fixedIos.publicKey,
            mode: .pair,
            peerPublicKey: fixedMac.publicKey,
            pairAttemptId: "swift-pair-fixture-1",
            nonce: fixedNonce,
            timestampSeconds: ts
        )
        let pairSigData = try XCTUnwrap(Data(base64URLEncoded: try XCTUnwrap(pairQuery["sig"])))
        try fixedIos.publicKey.verify(signature: pairSigData, for: pairCanonical)
        let relayFixtureSigData = try XCTUnwrap(
            Data(base64URLEncoded: "mEgW_2jN6Hw5Xxi1eDDBUJIHcnIARhyggWqJOWVhcmZEg1tnYwmYJAWc8ivkVDCqWXb53iYBQmjzwo0CjiVQAw")
        )
        try fixedIos.publicKey.verify(signature: relayFixtureSigData, for: pairCanonical)
    }

    func testDualStackAcceptAndHoldSurvivesReconnection() async throws {
        // 1. Start a local mock OAuth callback HTTP server bound on an unprivileged IPv4 port
        let backendListener = try BoundOrigin.bindLoopbackEphemeralForTesting()
        let backendPort = backendListener.port
        backendListener.startAccepting { conn in
            Task {
                for await chunk in conn.startReading() {
                    if String(decoding: chunk, as: UTF8.self).contains("GET /callback?code=ok") {
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
                        try? await conn.writeAll(Data(resp.utf8))
                        conn.close()
                        break
                    }
                }
            }
        }
        defer { backendListener.stop() }

        // 2. Start DualStackLoopbackProxy (IPv4 127.0.0.1 + IPv6 [::1]) in `.reconnecting` state
        let proxyOrigin = try BoundOrigin.bindLoopbackEphemeralForTesting()
        let proxyPort = proxyOrigin.port
        let proxy = DualStackLoopbackProxy(holdTimeoutSeconds: 5.0)
        await proxy.markTunnelReconnecting()
        await proxy.registerBoundOriginForTesting(proxyOrigin)
        defer {
            Task { await proxy.stopAll() }
        }

        // 3. Connect BOTH IPv4 and IPv6 clients concurrently while tunnel is reconnecting!
        let portVal = proxyPort.rawValue
        let v4Task = Task {
            try await LoopbackTestClient.sendHTTPGet(hostIPv6: false, port: portVal, path: "/callback?code=ok")
        }
        let v6Task = Task {
            try await LoopbackTestClient.sendHTTPGet(hostIPv6: true, port: portVal, path: "/callback?code=ok")
        }

        // Simulate 2FA reconnection delay (200ms), then flush held connections to mock server
        try await Task.sleep(nanoseconds: 200_000_000)
        await proxy.markTunnelReady { _, clientConn in
            do {
                let upstream = try MacLoopbackDialer.dialLoopbackOnly(port: backendPort.rawValue)
                let c2s = Task {
                    for await data in clientConn.startReading() {
                        try? await upstream.writeAll(data)
                    }
                    upstream.shutdownWrite()
                }
                let s2c = Task {
                    for await data in upstream.startReading() {
                        try? await clientConn.writeAll(data)
                    }
                    clientConn.shutdownWrite()
                    clientConn.close()
                }
                _ = await (c2s.value, s2c.value)
            } catch {
                clientConn.close()
            }
        }

        let v4Response = try await v4Task.value
        let v6Response = try await v6Task.value
        XCTAssertTrue(v4Response.contains("200 OK"), "IPv4 failed: \(v4Response)")
        XCTAssertTrue(v6Response.contains("200 OK"), "IPv6 failed: \(v6Response)")
    }

    func testLarge32MBTransferBackpressureAndControlPreemption() throws {
        let totalBytes = 32 * 1024 * 1024
        var bulk = Data(count: totalBytes)
        bulk.withUnsafeMutableBytes { buf in
            let bytes = buf.bindMemory(to: UInt8.self)
            for i in 0..<bytes.count {
                bytes[i] = UInt8(truncatingIfNeeded: (i &* 31) ^ 0xA5)
            }
        }
        let expectedHash = SHA256.hash(data: bulk)

        var scheduler = PriorityRoundRobinScheduler()
        // Enqueueing > 8 MiB in one call MUST be rejected up front
        XCTAssertThrowsError(try scheduler.enqueueStreamData(streamId: 1, data: bulk)) { error in
            guard case .sendQueueLimitExceeded = error as? MuxFrameError else {
                return XCTFail("Expected sendQueueLimitExceeded, got \(error)")
            }
        }

        // Stream 32 MiB incrementally respecting BOTH the 8 MiB queue cap and 256 KiB per-stream credit
        var feedOffset = 0
        let feedChunkSize = 512 * 1024
        var reassembled = Data()
        reassembled.reserveCapacity(totalBytes)
        var unackedInFlight: UInt32 = 0
        var pingCount = 0
        var pingPreemptedImmediately = 0
        var framesSinceControl = 0
        var expectedNextPing = false

        while reassembled.count < totalBytes {
            while feedOffset < totalBytes {
                let nextLen = min(feedChunkSize, totalBytes - feedOffset)
                if scheduler.canEnqueueStreamData(byteCount: nextLen) {
                    try scheduler.enqueueStreamData(
                        streamId: 1,
                        data: bulk.subdata(in: feedOffset..<(feedOffset + nextLen))
                    )
                    feedOffset += nextLen
                    XCTAssertLessThanOrEqual(scheduler.queuedBytes, MuxConstants.maxTotalSendQueueBytes)
                } else {
                    break
                }
            }

            if framesSinceControl == 16 {
                let ping = Data(#"{"type":"ping","id":\#(pingCount)}"#.utf8)
                try scheduler.enqueueControl(ping)
                expectedNextPing = true
                framesSinceControl = 0
            }

            guard let frame = try scheduler.popNextWritableFrame() else {
                // Simulate receiver draining 64 KiB and returning WINDOW_UPDATE when credit hits 0
                XCTAssertEqual(scheduler.remainingCredit(for: 1), 0)
                let delta: UInt32 = 65_536
                try scheduler.applyWindowUpdate(streamId: 1, creditDelta: delta)
                unackedInFlight = unackedInFlight >= delta ? (unackedInFlight - delta) : 0
                continue
            }

            if frame.frameType == .control {
                XCTAssertEqual(frame.streamId, 0)
                if expectedNextPing {
                    pingPreemptedImmediately += 1
                    expectedNextPing = false
                }
                pingCount += 1
            } else {
                XCTAssertFalse(expectedNextPing, "Data frame popped ahead of queued control Ping!")
                XCTAssertEqual(frame.frameType, .streamData)
                XCTAssertLessThanOrEqual(frame.payload.count, MuxConstants.maxDataChunkBytes)
                unackedInFlight += UInt32(frame.payload.count)
                XCTAssertLessThanOrEqual(unackedInFlight, MuxConstants.initialStreamWindowBytes)
                reassembled.append(frame.payload)
                framesSinceControl += 1
            }
        }

        XCTAssertGreaterThan(pingCount, 10)
        XCTAssertEqual(pingPreemptedImmediately, pingCount)
        XCTAssertEqual(SHA256.hash(data: reassembled), expectedHash)
    }

    func testE2EMultiplexedSessionHandshakeAndControlRoundtrip() async throws {
        let macId = Ed25519IdentityKeyPair()
        let iosId = Ed25519IdentityKeyPair()
        let (macChannel, iosChannel) = await InMemoryTransportChannel.makePair()

        let macSession = E2EMultiplexedSession(
            channel: macChannel,
            role: .mac,
            localIdentity: macId,
            pinnedPeerIdentity: iosId.publicKey
        )
        let iosSession = E2EMultiplexedSession(
            channel: iosChannel,
            role: .ios,
            localIdentity: iosId,
            pinnedPeerIdentity: macId.publicKey
        )

        let receivedPong = expectation(description: "iOS receives Pong over E2E session")
        let macTask = Task {
            try await macSession.establishAndRun { frame in
                if frame.frameType == .control,
                   let msg = try? JSONDecoder().decode(ControlMessage.self, from: frame.payload),
                   case let .ping(sentAt) = msg
                {
                    try? await macSession.sendControl(.pong(sentAtMs: sentAt))
                }
            }
        }
        let iosTask = Task {
            try await iosSession.establishAndRun { frame in
                if frame.frameType == .control,
                   let msg = try? JSONDecoder().decode(ControlMessage.self, from: frame.payload),
                   case .pong(12345) = msg
                {
                    receivedPong.fulfill()
                }
            }
        }

        // Wait briefly for handshake completion, then send Ping from iOS -> Mac
        try await Task.sleep(nanoseconds: 50_000_000)
        try await iosSession.sendControl(.ping(sentAtMs: 12345))
        await fulfillment(of: [receivedPong], timeout: 2.0)

        await macSession.close()
        await iosSession.close()
        macTask.cancel()
        iosTask.cancel()
    }

    func testStaggeredConnectHandshakeRecoversDroppedInitialOffer() async throws {
        let macId = Ed25519IdentityKeyPair()
        let iosId = Ed25519IdentityKeyPair()
        let macChannel = InMemoryTransportChannel(dropWhenDisconnected: true)
        let iosChannel = InMemoryTransportChannel(dropWhenDisconnected: true)

        let macSession = E2EMultiplexedSession(
            channel: macChannel,
            role: .mac,
            localIdentity: macId,
            pinnedPeerIdentity: iosId.publicKey
        )
        let iosSession = E2EMultiplexedSession(
            channel: iosChannel,
            role: .ios,
            localIdentity: iosId,
            pinnedPeerIdentity: macId.publicKey
        )

        let macReady = expectation(description: "Mac established after staggered connect")
        let iosReady = expectation(description: "iOS established after staggered connect")
        let macReceivedHello = expectation(description: "Mac received iOS hello")

        let macTask = Task {
            try await macSession.establishAndRun(onEstablished: { _ in
                macReady.fulfill()
            }) { frame in
                if frame.frameType == .control,
                   let msg = try? JSONDecoder().decode(ControlMessage.self, from: frame.payload),
                   case .hello = msg
                {
                    macReceivedHello.fulfill()
                }
            }
        }

        // Wait so Mac's initial offer is dropped while iOS is offline, then wire relay peers.
        try await Task.sleep(nanoseconds: 40_000_000)
        await macChannel.setPeer(iosChannel)
        await iosChannel.setPeer(macChannel)

        let iosTask = Task {
            try await iosSession.establishAndRun(onEstablished: { session in
                iosReady.fulfill()
                try? await session.sendControl(.hello(protocolVersion: 1, deviceName: "Test iPhone", capabilities: ["dualstack"]))
            }) { _ in }
        }

        await fulfillment(of: [macReady, iosReady, macReceivedHello], timeout: 2.0)
        await macSession.close()
        await iosSession.close()
        macTask.cancel()
        iosTask.cancel()
    }

    func testPairingWireSessionAcceptsValidSecretAndRejectsWrongSecretOrStreamOpen() async throws {
        let macId = Ed25519IdentityKeyPair()
        let iosId = Ed25519IdentityKeyPair()
        let secret = "0123456789abcdef0123456789abcdef"
        let validTicket = try PairingTicket(
            macPublicKey: macId.publicKey,
            pairingSecret: secret,
            relayHost: "porin.gigaptera.com",
            macName: "Test Mac"
        )

        // 1. Valid secret succeeds and pins peer identity
        let pair1 = await InMemoryTransportChannel.makePair()
        async let macAccept1 = PairingWireSession.acceptSinglePairing(
            channel: pair1.mac,
            localIdentity: macId,
            expectedSecret: secret,
            macName: "Test Mac",
            expiresAt: Date().addingTimeInterval(60),
            onVerifyAndCommit: { _, _ in .success(()) }
        )
        async let iosPair1 = PairingWireSession.performClientPairing(
            channel: pair1.ios,
            localIdentity: iosId,
            ticket: validTicket,
            deviceName: "Test iPhone"
        )
        let (accepted1, confirmedMacName) = try await (macAccept1, iosPair1)
        XCTAssertEqual(accepted1?.peerPublicKey, iosId.publicKey)
        XCTAssertEqual(accepted1?.deviceName, "Test iPhone")
        XCTAssertEqual(confirmedMacName, "Test Mac")
        await pair1.mac.close()
        await pair1.ios.close()

        // 2. Wrong secret fails closed
        let pair2 = await InMemoryTransportChannel.makePair()
        let wrongTicket = try PairingTicket(
            macPublicKey: macId.publicKey,
            pairingSecret: "fedcba9876543210fedcba9876543210",
            relayHost: "porin.gigaptera.com",
            macName: "Test Mac"
        )
        async let macAccept2 = PairingWireSession.acceptSinglePairing(
            channel: pair2.mac,
            localIdentity: macId,
            expectedSecret: secret,
            macName: "Test Mac",
            expiresAt: Date().addingTimeInterval(60),
            onVerifyAndCommit: { _, _ in .success(()) }
        )
        do {
            _ = try await PairingWireSession.performClientPairing(
                channel: pair2.ios,
                localIdentity: iosId,
                ticket: wrongTicket,
                deviceName: "Test iPhone"
            )
            XCTFail("Expected wrong pairing secret to be rejected")
        } catch let err as TransportError {
            guard case .pairingRejected = err else {
                return XCTFail("Unexpected TransportError: \(err)")
            }
        }
        let accepted2 = try await macAccept2
        XCTAssertNil(accepted2)
        await pair2.mac.close()
        await pair2.ios.close()

        // 3. STREAM_OPEN inside PairingWireSession is rejected at the protocol boundary
        let pair3 = await InMemoryTransportChannel.makePair()
        let macTask3 = Task {
            try await PairingWireSession.acceptSinglePairing(
                channel: pair3.mac,
                localIdentity: macId,
                expectedSecret: secret,
                macName: "Test Mac",
                expiresAt: Date().addingTimeInterval(60),
                onVerifyAndCommit: { _, _ in .success(()) }
            )
        }
        let hs = try SessionHandshake(role: .ios, localIdentity: iosId, pinnedPeerIdentity: macId.publicKey)
        let enc = JSONEncoder()
        let dec = JSONDecoder()
        try await pair3.ios.sendBinary(try enc.encode(HandshakeWireEnvelope.offer(hs.localOffer)))
        var it = pair3.ios.incomingFrames.makeAsyncIterator()
        var macOffer: HandshakeOffer?
        var macAuth: HandshakeAuth?
        while macOffer == nil || macAuth == nil {
            guard let raw = await it.next() else { break }
            switch try dec.decode(HandshakeWireEnvelope.self, from: raw) {
            case let .offer(o):
                let auth = try hs.receivePeerOfferAndSign(o)
                macOffer = o
                try await pair3.ios.sendBinary(try enc.encode(HandshakeWireEnvelope.auth(auth)))
            case let .auth(a):
                macAuth = a
            }
        }
        let rec = try hs.finalize(peerAuth: macAuth!)
        let illegalFrame = try MuxFrame(
            frameType: .streamOpen,
            streamId: 1,
            payload: StreamOpenPayload(grantId: UUID(), targetPort: try UnprivilegedPort(8080)).encode()
        )
        try await pair3.ios.sendBinary(try rec.seal(illegalFrame.encode()))
        do {
            _ = try await macTask3.value
            XCTFail("Expected STREAM_OPEN inside pairing session to fail")
        } catch let err as TransportError {
            XCTAssertEqual(err, .invalidHandshakeFrame)
        }
        await pair3.mac.close()
        await pair3.ios.close()
    }

    func testSessionCloseRejectsSendsWriterFailureTearsDownAndOversizedHandshakeRejected() async throws {
        let macId = Ed25519IdentityKeyPair()
        let iosId = Ed25519IdentityKeyPair()

        // 1. Oversized (> 4096 B) handshake frame rejected before JSON decode
        let ch = InMemoryTransportChannel(dropWhenDisconnected: true)
        let session = E2EMultiplexedSession(
            channel: ch,
            role: .mac,
            localIdentity: macId,
            pinnedPeerIdentity: iosId.publicKey
        )
        let runTask = Task {
            try await session.establishAndRun { _ in }
        }
        await ch.deliverRawForTesting(Data(repeating: 0x41, count: HandshakeWireEnvelope.maxEncodedBytes + 1))
        do {
            try await runTask.value
            XCTFail("Expected oversized handshake frame to be rejected")
        } catch let err as TransportError {
            XCTAssertEqual(err, .invalidHandshakeFrame)
        }

        // 2. Closed session immediately rejects subsequent control & stream writes
        await session.close()
        do {
            try await session.sendControl(.ping(sentAtMs: 1))
            XCTFail("Expected closed session sendControl to fail")
        } catch let err as TransportError {
            XCTAssertEqual(err, .notConnected)
        }

        // 3. Failing sendBinary inside drainScheduler propagates out of establishAndRun
        let (macCh, iosCh) = await InMemoryTransportChannel.makePair()
        let failingChannel = FailingSendTransportChannel(backing: macCh, failAfterHandshake: true)
        let failingMac = E2EMultiplexedSession(
            channel: failingChannel,
            role: .mac,
            localIdentity: macId,
            pinnedPeerIdentity: iosId.publicKey
        )
        let goodIos = E2EMultiplexedSession(
            channel: iosCh,
            role: .ios,
            localIdentity: iosId,
            pinnedPeerIdentity: macId.publicKey
        )
        let macRun = Task {
            try await failingMac.establishAndRun(onEstablished: { sess in
                try? await sess.sendControl(.ping(sentAtMs: 99))
            }) { _ in }
        }
        let iosRun = Task {
            try? await goodIos.establishAndRun { _ in }
        }
        do {
            try await macRun.value
            XCTFail("Expected writer failure to propagate out of establishAndRun")
        } catch {
            // Expected TransportError.notConnected from writer failure
        }
        await goodIos.close()
        iosRun.cancel()
    }

    func testPairingDeadlinesExpireActivelyWithIdlePeer() async throws {
        let macId = Ed25519IdentityKeyPair()
        let iosId = Ed25519IdentityKeyPair()
        let secret = "0123456789abcdef0123456789abcdef"
        let ticket = try PairingTicket(
            macPublicKey: macId.publicKey,
            pairingSecret: secret,
            relayHost: "porin.gigaptera.com",
            macName: "Test Mac"
        )

        let idleMacChannel = InMemoryTransportChannel(dropWhenDisconnected: true)
        do {
            _ = try await PairingWireSession.acceptSinglePairing(
                channel: idleMacChannel,
                localIdentity: macId,
                expectedSecret: secret,
                macName: "Test Mac",
                expiresAt: Date().addingTimeInterval(0.15),
                onVerifyAndCommit: { _, _ in .success(()) }
            )
            XCTFail("Expected active expiry on idle Mac pairing")
        } catch let err as TransportError {
            XCTAssertEqual(err, .pairingRejected("Pairing ticket expired"))
        }

        let idleIosChannel = InMemoryTransportChannel(dropWhenDisconnected: true)
        do {
            _ = try await PairingWireSession.performClientPairing(
                channel: idleIosChannel,
                localIdentity: iosId,
                ticket: ticket,
                deviceName: "Test iPhone",
                timeoutSeconds: 0.15
            )
            XCTFail("Expected active handshakeTimeout on idle iOS pairing")
        } catch let err as TransportError {
            XCTAssertEqual(err, .handshakeTimeout)
        }
    }

    func testBoundOriginAndConnectionRapidCloseStressAndHalfClose() async throws {
        // Half-close: client sends request and shuts down write half BEFORE reading server response
        let origin = try BoundOrigin.bindLoopbackEphemeralForTesting()
        origin.startAccepting { serverConn in
            Task {
                for await chunk in serverConn.startReading() {
                    if !chunk.isEmpty {
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nPONG"
                        try? await serverConn.writeAll(Data(resp.utf8))
                        serverConn.shutdownWrite()
                    }
                }
                serverConn.close()
            }
        }
        let halfCloseResp = try await LoopbackTestClient.sendHTTPGet(hostIPv6: false, port: origin.port.rawValue, path: "/hc")
        XCTAssertTrue(halfCloseResp.contains("PONG"))
        origin.stop()

        // Rapid accept + close stress (30 iterations) must not race or crash on FD reuse
        for _ in 0..<30 {
            let stressOrigin = try BoundOrigin.bindLoopbackEphemeralForTesting()
            stressOrigin.startAccepting { conn in
                _ = conn.startReading()
                conn.close()
            }
            stressOrigin.stop()
        }
    }

    func testSendStreamDataFailsAfterAbortWithoutResurrectingStream() async throws {
        let macId = Ed25519IdentityKeyPair()
        let iosId = Ed25519IdentityKeyPair()
        let (macChannel, iosChannel) = await InMemoryTransportChannel.makePair()

        let macSession = E2EMultiplexedSession(
            channel: macChannel,
            role: .mac,
            localIdentity: macId,
            pinnedPeerIdentity: iosId.publicKey
        )
        let iosSession = E2EMultiplexedSession(
            channel: iosChannel,
            role: .ios,
            localIdentity: iosId,
            pinnedPeerIdentity: macId.publicKey
        )

        let ready = expectation(description: "Session ready")
        let gotInitialData = expectation(description: "iOS got initial stream data")
        let gotGen2Data = expectation(description: "iOS got generation-2 stream data")
        let gotRst = expectation(description: "iOS got STREAM_RST")

        let macTask = Task {
            try await macSession.establishAndRun(onEstablished: { _ in
                ready.fulfill()
            }) { _ in }
        }
        let iosTask = Task {
            try await iosSession.establishAndRun { frame in
                if frame.frameType == .streamData && frame.streamId == 1 {
                    let text = String(decoding: frame.payload, as: UTF8.self)
                    if text == "hello" {
                        gotInitialData.fulfill()
                    } else if text == "gen2" {
                        gotGen2Data.fulfill()
                    } else {
                        XCTFail("Unexpected stale streamData: \(text)")
                    }
                } else if frame.frameType == .streamRst && frame.streamId == 1 {
                    gotRst.fulfill()
                }
            }
        }

        await fulfillment(of: [ready], timeout: 2.0)
        let h1 = try await macSession.reserveStreamSlot(1)
        try await macSession.sendStreamData(handle: h1, data: Data("hello".utf8))
        await fulfillment(of: [gotInitialData], timeout: 2.0)

        await macSession.abortStream(handle: h1, errorCode: 500)
        await fulfillment(of: [gotRst], timeout: 2.0)

        do {
            try await macSession.sendStreamData(handle: h1, data: Data("resurrect".utf8))
            XCTFail("Expected sendStreamData after abortStream to throw")
        } catch let err as TransportError {
            XCTAssertEqual(err, .notConnected)
        }

        // Reuse numeric streamId 1 -> stale h1 MUST NOT abort or write to generation 2 h2
        let h2 = try await macSession.reserveStreamSlot(1)
        await macSession.abortStream(handle: h1, errorCode: 999)
        do {
            try await macSession.sendStreamData(handle: h1, data: Data("stale_gen1".utf8))
            XCTFail("Expected stale h1 write to fail without touching h2")
        } catch let err as TransportError {
            XCTAssertEqual(err, .notConnected)
        }
        try await macSession.sendStreamData(handle: h2, data: Data("gen2".utf8))
        await fulfillment(of: [gotGen2Data], timeout: 2.0)

        await macSession.close()
        await iosSession.close()
        macTask.cancel()
        iosTask.cancel()
    }

    func testWriterDrainDeadlineAbortsCreditStalledStreamAndIngressCapsOversizedFrameAndFailedPairingCommit() async throws {
        // 1. Default bounded writer drain deadline fires even when calling 1-argument retireStreamAfterDrain(_:)
        let macId = Ed25519IdentityKeyPair()
        let iosId = Ed25519IdentityKeyPair()
        let (macChannel, iosChannel) = await InMemoryTransportChannel.makePair()
        let macSession = E2EMultiplexedSession(
            channel: macChannel,
            role: .mac,
            localIdentity: macId,
            pinnedPeerIdentity: iosId.publicKey,
            defaultStreamDrainTimeoutNanoseconds: 150_000_000
        )
        let iosSession = E2EMultiplexedSession(
            channel: iosChannel,
            role: .ios,
            localIdentity: iosId,
            pinnedPeerIdentity: macId.publicKey
        )

        let ready = expectation(description: "Session ready for drain deadline test")
        let gotDeadlineRst = expectation(description: "iOS receives STREAM_RST from mandatory writer deadline")
        let macTask = Task {
            try await macSession.establishAndRun(onEstablished: { _ in
                ready.fulfill()
            }) { _ in }
        }
        let iosTask = Task {
            try await iosSession.establishAndRun { frame in
                if frame.frameType == .streamRst && frame.streamId == 1 {
                    gotDeadlineRst.fulfill()
                }
            }
        }
        await fulfillment(of: [ready], timeout: 2.0)

        let handle = try await macSession.reserveStreamSlot(1)
        let stalledPayload = Data(repeating: 0x55, count: Int(MuxConstants.initialStreamWindowBytes) + 4096)
        try await macSession.sendStreamData(handle: handle, data: stalledPayload)
        await macSession.sendStreamFin(handle: handle)
        await macSession.retireStreamAfterDrain(handle)

        await fulfillment(of: [gotDeadlineRst], timeout: 2.0)
        // Re-reserving stream 1 confirms writer released the slot
        let reusedAfterDeadline = try await macSession.reserveStreamSlot(1)
        XCTAssertNotEqual(reusedAfterDeadline, handle)
        await macSession.close()
        await iosSession.close()
        macTask.cancel()
        iosTask.cancel()

        // 1b. Inbound STREAM_RST releases a credit-stalled retiring slot at session layer even with empty app onFrame
        let (macChRst, iosChRst) = await InMemoryTransportChannel.makePair()
        let macSessRst = E2EMultiplexedSession(
            channel: macChRst,
            role: .mac,
            localIdentity: macId,
            pinnedPeerIdentity: iosId.publicKey,
            defaultStreamDrainTimeoutNanoseconds: 10_000_000_000
        )
        let iosSessRst = E2EMultiplexedSession(
            channel: iosChRst,
            role: .ios,
            localIdentity: iosId,
            pinnedPeerIdentity: macId.publicKey
        )
        let rstReady = expectation(description: "Ready for retiring STREAM_RST release test")
        let macTaskRst = Task {
            try await macSessRst.establishAndRun(onEstablished: { _ in rstReady.fulfill() }) { _ in }
        }
        let iosTaskRst = Task {
            try await iosSessRst.establishAndRun { _ in }
        }
        await fulfillment(of: [rstReady], timeout: 2.0)

        let macH1 = try await macSessRst.reserveStreamSlot(1)
        try await macSessRst.sendStreamData(handle: macH1, data: stalledPayload)
        await macSessRst.sendStreamFin(handle: macH1)
        await macSessRst.retireStreamAfterDrain(macH1)
        // Confirm stream 1 is still occupied behind credit stall before remote RST arrives
        do {
            _ = try await macSessRst.reserveStreamSlot(1)
            XCTFail("Expected stream 1 to stay occupied while credit-stalled")
        } catch let err as MuxFrameError {
            XCTAssertEqual(err, .streamAlreadyExists(1))
        }

        let iosRemoteH1 = try await iosSessRst.reserveStreamSlot(1)
        await iosSessRst.abortStream(handle: iosRemoteH1, errorCode: 200)
        // Poll briefly for Mac session receive loop to apply session-level retiring reset cleanup
        var released = false
        for _ in 0..<20 {
            if let _ = try? await macSessRst.reserveStreamSlot(1) {
                released = true
                break
            }
            try? await Task.sleep(nanoseconds: 25_000_000)
        }
        XCTAssertTrue(released, "Expected session-level STREAM_RST to release retiring slot well before 10s deadline")
        await macSessRst.close()
        await iosSessRst.close()
        macTaskRst.cancel()
        iosTaskRst.cancel()

        // 2. BoundedFrameChannel enforces maxSingleFrameBytes strictly at ingress (no empty-buffer bypass)
        let bounded = BoundedFrameChannel(maxFrames: 4, maxBytes: 100, maxSingleFrameBytes: 64)
        let acceptedOk = await bounded.push(Data(repeating: 0x01, count: 64))
        XCTAssertTrue(acceptedOk)
        let rejectedOversized = await bounded.push(Data(repeating: 0x02, count: 65))
        XCTAssertFalse(rejectedOversized)
        let firstPopped = await bounded.next()
        XCTAssertEqual(firstPopped?.count, 64)
        let eofPopped = await bounded.next()
        XCTAssertNil(eofPopped)

        // 3. PairingWireSession rejects client when durable commit callback returns failure
        let pairChannels = await InMemoryTransportChannel.makePair()
        let secret = "0123456789abcdef0123456789abcdef"
        let ticket = try PairingTicket(
            macPublicKey: macId.publicKey,
            pairingSecret: secret,
            relayHost: "porin.gigaptera.com",
            macName: "Test Mac"
        )
        async let macAccept: (peerPublicKey: Ed25519PublicKey, deviceName: String)? = PairingWireSession.acceptSinglePairing(
            channel: pairChannels.mac,
            localIdentity: macId,
            expectedSecret: secret,
            macName: "Test Mac",
            expiresAt: Date().addingTimeInterval(60),
            onVerifyAndCommit: { _, _ in .failure(TransportError.pairingRejected("Save failed")) }
        )
        do {
            _ = try await PairingWireSession.performClientPairing(
                channel: pairChannels.ios,
                localIdentity: iosId,
                ticket: ticket,
                deviceName: "Test iPhone"
            )
            XCTFail("Expected failed durable commit to reject client pairing")
        } catch let err as TransportError {
            guard case .pairingRejected = err else {
                return XCTFail("Expected pairingRejected, got \(err)")
            }
        }
        let acceptedResult = try await macAccept
        XCTAssertNil(acceptedResult)
        await pairChannels.mac.close()
        await pairChannels.ios.close()
    }

    func testControlQueueSpaceAvailableWakeupAndStalledLocalSocketDoesNotBlockControl() async throws {
        let macId = Ed25519IdentityKeyPair()
        let iosId = Ed25519IdentityKeyPair()

        // 1. Control queue capacity overflow triggers onControlQueueSpaceAvailable wakeup after drain
        let (rawMacCh, rawIosCh) = await InMemoryTransportChannel.makePair()
        let pausedMacCh = PausableSendTransportChannel(backing: rawMacCh)
        let macSession = E2EMultiplexedSession(
            channel: pausedMacCh,
            role: .mac,
            localIdentity: macId,
            pinnedPeerIdentity: iosId.publicKey
        )
        let iosSession = E2EMultiplexedSession(
            channel: rawIosCh,
            role: .ios,
            localIdentity: iosId,
            pinnedPeerIdentity: macId.publicKey
        )

        let ready = expectation(description: "Control wakeup session ready")
        let wakeupFired = expectation(description: "onControlQueueSpaceAvailable fired")
        let gotPingAfterPause = expectation(description: "Queued pong/ping delivered despite writer stall test")
        let gotRecoveredDetails = expectation(description: "Recovered .requestDetails after queue space available on SAME session")
        let gotRaceRecoveredDetails = expectation(description: "Recovered .requestDetails via mid-await space notification without extra wakeup")
        let sessionToken = UUID()
        let replyPump = await MainActor.run {
            ProductionReplyPumpHarness(session: macSession, sessionToken: sessionToken, peerKey: iosId.publicKey)
        }
        let macTask = Task {
            try await macSession.establishAndRun(
                onEstablished: { _ in ready.fulfill() },
                onControlQueueSpaceAvailable: {
                    wakeupFired.fulfill()
                    await MainActor.run {
                        replyPump.driver.notifyQueueSpaceAvailable()
                    }
                }
            ) { _ in }
        }
        let iosTask = Task {
            try await iosSession.establishAndRun { frame in
                if frame.frameType == .control,
                   let msg = try? JSONDecoder().decode(ControlMessage.self, from: frame.payload)
                {
                    switch msg {
                    case .ping(999):
                        gotPingAfterPause.fulfill()
                    case let .requestDetails(requestId, status, _):
                        if requestId == "req_recover_on_queue_space" && status == .ok {
                            gotRecoveredDetails.fulfill()
                        } else if requestId == "req_race_wakeup" && status == .ok {
                            gotRaceRecoveredDetails.fulfill()
                        }
                    default:
                        break
                    }
                }
            }
        }
        await fulfillment(of: [ready], timeout: 2.0)

        // Pause binary sends AFTER handshake completes so control queue fills and overflows once
        await pausedMacCh.setPaused(true)
        let largeNote = String(repeating: "x", count: 55_000)
        var hitLimit = false
        for i in 0..<25 {
            do {
                let url = try ValidatedHandoffURL("https://example.com/\(i)")
                let payload = OpenUrlPayload(
                    requestId: "req_\(i)",
                    url: url,
                    bindPlan: .externalAuth(callbackPorts: []),
                    note: largeNote,
                    expiresAt: Date().addingTimeInterval(60)
                )
                try await macSession.sendControl(.openUrl(payload))
            } catch let err as MuxFrameError {
                if case .sendQueueLimitExceeded = err {
                    hitLimit = true
                    break
                }
            }
        }
        XCTAssertTrue(hitLimit)

        // Schedule real BackpressurePumpDriver while queue is full -> parks cleanly until unpause wakeup
        let recoveryPayload = OpenUrlPayload(
            requestId: "req_recover_on_queue_space",
            url: try ValidatedHandoffURL("https://example.com/recover"),
            bindPlan: .externalAuth(callbackPorts: []),
            expiresAt: Date().addingTimeInterval(60)
        )
        await MainActor.run {
            replyPump.enqueue(payload: recoveryPayload)
        }
        try await Task.sleep(nanoseconds: 50_000_000)

        await pausedMacCh.setPaused(false)
        await fulfillment(of: [wakeupFired, gotRecoveredDetails], timeout: 2.0)

        // Exact Audit #7 lost-wakeup race: notifyQueueSpaceAvailable() fires DURING an overflowing send attempt;
        // BackpressurePumpDriver MUST retry immediately without losing the single notification.
        let racePayload = OpenUrlPayload(
            requestId: "req_race_wakeup",
            url: try ValidatedHandoffURL("https://example.com/race"),
            bindPlan: .externalAuth(callbackPorts: []),
            expiresAt: Date().addingTimeInterval(60)
        )
        await MainActor.run {
            replyPump.armSingleSimulatedBackpressureWithMidFlightSpaceNotification()
            replyPump.enqueue(payload: racePayload)
        }
        await fulfillment(of: [gotRaceRecoveredDetails], timeout: 2.0)

        try await macSession.sendControl(.ping(sentAtMs: 999))
        await fulfillment(of: [gotPingAfterPause], timeout: 2.0)
        await macSession.close()
        await iosSession.close()
        macTask.cancel()
        iosTask.cancel()

        // 2. Stalled loopback socket writer + flow-control backpressure on the SAME session must NOT block control traffic:
        //    enforce strict ordering: writer enters EAGAIN blocked -> pong arrives BEFORE writer times out -> writer times out
        let heldSockets = HeldSocketConnections()
        let stalledOrigin = try BoundOrigin.bindLoopbackEphemeralForTesting()
        stalledOrigin.startAccepting { serverConn in
            Task { await heldSockets.hold(serverConn) }
        }
        defer { stalledOrigin.stop() }

        let (sameMacCh, sameIosCh) = await InMemoryTransportChannel.makePair()
        let sameMac = E2EMultiplexedSession(channel: sameMacCh, role: .mac, localIdentity: macId, pinnedPeerIdentity: iosId.publicKey)
        let sameIos = E2EMultiplexedSession(channel: sameIosCh, role: .ios, localIdentity: iosId, pinnedPeerIdentity: macId.publicKey)

        let clientConn = try MacLoopbackDialer.dialLoopbackOnly(port: stalledOrigin.port.rawValue)
        let writerBlocked = expectation(description: "LoopbackStreamWriter entered kernel EAGAIN blocked state")
        let writeFailedExpectation = expectation(description: "LoopbackStreamWriter timed out on EAGAIN")
        let eventTracker = StallOrderingTracker()
        let creditsReturned = CreditCounter()
        let iosStreamSlot = StreamHandleActor()
        let stalledWriter = LoopbackStreamWriter(
            connection: clientConn,
            maxBufferedBytes: 8 * 1024 * 1024,
            writeTimeoutSeconds: 1.5,
            onBytesWritten: { delta in
                await creditsReturned.add(delta)
                if let handle = await iosStreamSlot.get() {
                    await sameIos.sendWindowUpdate(handle: handle, creditDelta: delta)
                }
            },
            onWriteFinished: {},
            onWriteFailed: { err in
                if let lpErr = err as? LoopbackProxyError, lpErr == .writeTimedOut {
                    await eventTracker.record(.timedOut)
                    writeFailedExpectation.fulfill()
                }
            },
            onWriteBlocked: {
                if await eventTracker.recordBlockedOnce() {
                    writerBlocked.fulfill()
                }
            }
        )

        let sameReady = expectation(description: "Single session ready during socket stall")
        let pongReceived = expectation(description: "Pong received BEFORE writer timeout on the SAME stalled session")
        let sameMacTask = Task {
            try await sameMac.establishAndRun(onEstablished: { _ in sameReady.fulfill() }) { frame in
                if frame.frameType == .control,
                   let msg = try? JSONDecoder().decode(ControlMessage.self, from: frame.payload),
                   case .pong(42) = msg
                {
                    await eventTracker.record(.pongReceived)
                    pongReceived.fulfill()
                }
            }
        }
        let sameIosTask = Task {
            try await sameIos.establishAndRun { frame in
                switch frame.frameType {
                case .streamData where frame.streamId == 1:
                    _ = await stalledWriter.enqueueData(frame.payload)
                case .control:
                    if let msg = try? JSONDecoder().decode(ControlMessage.self, from: frame.payload),
                       case .ping(42) = msg
                    {
                        try? await sameIos.sendControl(.pong(sentAtMs: 42))
                    }
                default:
                    break
                }
            }
        }
        await fulfillment(of: [sameReady], timeout: 2.0)

        let macH1 = try await sameMac.reserveStreamSlot(1)
        let iosH1 = try await sameIos.reserveStreamSlot(1)
        await iosStreamSlot.set(iosH1)

        let dummyGrant = try ForwardGrant(
            peerId: iosId.publicKey,
            requestId: "req_same_session_stall",
            bindPlan: .externalAuth(callbackPorts: [try SafeCallbackPort(8085)]),
            expiresAt: Date().addingTimeInterval(60)
        )
        let streamOpenPayload = StreamOpenPayload(
            grantId: dummyGrant.grantId,
            targetPort: try UnprivilegedPort(8085)
        ).encode()
        try await sameMac.sendStreamOpen(handle: macH1, payload: streamOpenPayload)

        let totalAttemptedBytes = 4 * 1024 * 1024
        let payload4MiB = Data(repeating: 0x5A, count: totalAttemptedBytes)
        let streamFloodTask = Task {
            try? await sameMac.sendStreamData(handle: macH1, data: payload4MiB)
        }

        await fulfillment(of: [writerBlocked], timeout: 2.0)
        let timedOutBeforePing = await eventTracker.didTimeOut
        XCTAssertFalse(timedOutBeforePing, "Writer must still be actively stalled when ping is sent")

        try await sameMac.sendControl(.ping(sentAtMs: 42))
        await fulfillment(of: [pongReceived], timeout: 1.0)
        let timedOutAtPong = await eventTracker.didTimeOut
        XCTAssertFalse(timedOutAtPong, "Pong MUST complete before stalled writer times out")
        let preTimeoutEvents = await eventTracker.events
        XCTAssertEqual(preTimeoutEvents, [.blocked, .pongReceived])

        await fulfillment(of: [writeFailedExpectation], timeout: 3.0)
        let finalEvents = await eventTracker.events
        XCTAssertEqual(finalEvents, [.blocked, .pongReceived, .timedOut])
        let credited = await creditsReturned.total
        XCTAssertLessThan(credited, UInt64(totalAttemptedBytes))

        streamFloodTask.cancel()
        await stalledWriter.cancel()
        await heldSockets.closeAll()
        await sameMac.close()
        await sameIos.close()
        sameMacTask.cancel()
        sameIosTask.cancel()
    }

    func testAudit8PostReservationDismissClaimAndSessionScopedPumpReset() async throws {
        // Audit #8 Critical #2: Dismissing Safari while reserveStreamSlot suspends rejects post-reservation claim
        // and releases the reserved slot cleanly without ever sending STREAM_OPEN.
        let macId = Ed25519IdentityKeyPair()
        let iosId = Ed25519IdentityKeyPair()
        let (macCh, iosCh) = await InMemoryTransportChannel.makePair()
        let macSession = E2EMultiplexedSession(channel: macCh, role: .mac, localIdentity: macId, pinnedPeerIdentity: iosId.publicKey)
        let iosSession = E2EMultiplexedSession(channel: iosCh, role: .ios, localIdentity: iosId, pinnedPeerIdentity: macId.publicKey)

        let established = expectation(description: "Session pair ready for claim test")
        let pongSentinel = expectation(description: "Pong sentinel received with zero STREAM_OPEN frames")
        let streamOpenCount = CreditCounter()

        let macTask = Task {
            try await macSession.establishAndRun(onEstablished: { _ in established.fulfill() }) { frame in
                switch frame.frameType {
                case .streamOpen:
                    await streamOpenCount.add(1)
                case .control:
                    if let msg = try? JSONDecoder().decode(ControlMessage.self, from: frame.payload),
                       case .ping(777) = msg
                    {
                        try? await macSession.sendControl(.pong(sentAtMs: 777))
                    }
                default:
                    break
                }
            }
        }
        let iosTask = Task {
            try await iosSession.establishAndRun { frame in
                if frame.frameType == .control,
                   let msg = try? JSONDecoder().decode(ControlMessage.self, from: frame.payload),
                   case .pong(777) = msg
                {
                    pongSentinel.fulfill()
                }
            }
        }
        await fulfillment(of: [established], timeout: 2.0)

        let cbPort = try SafeCallbackPort(8092)
        let plan = ProxyBindPlan.externalAuth(callbackPorts: [cbPort])
        let future = Date().addingTimeInterval(600)
        let grant = try ForwardGrant(peerId: iosId.publicKey, requestId: "req_claim_dismiss", bindPlan: plan, expiresAt: future)
        let payload = OpenUrlPayload(
            requestId: "req_claim_dismiss",
            url: try ValidatedHandoffURL("https://example.com/claim"),
            bindPlan: plan,
            grant: grant,
            expiresAt: future
        )
        let bound = PeerBoundHandoff(peerId: macId.publicKey, peerName: "Mac", payload: payload)
        var presentation = HandoffPresentationState()
        let confirmation = presentation.selectForPreLaunch(bound)
        let destination = try XCTUnwrap(
            try presentation.beginLaunch(
                confirming: confirmation,
                activePrimaryPeerId: macId.publicKey,
                localRecipientIdentity: iosId.publicKey
            )
        )
        let launchToken = destination.launchToken
        XCTAssertTrue(presentation.commitSafariLaunch(destination, activePrimaryPeerId: macId.publicKey))
        let authority = try XCTUnwrap(presentation.activeForwardingAuthority)
        XCTAssertTrue(presentation.canClaimForwardingStream(authority: authority, activePrimaryPeerId: macId.publicKey))

        // Production LoopbackStreamBridge contract test (Warning #9):
        // Dismiss Safari while reserveStreamSlot is suspended -> bridge itself MUST close socket,
        // release slot cleanly, return nil, and emit 0 STREAM_OPEN frames.
        let sinkOrigin = try BoundOrigin.bindLoopbackEphemeralForTesting()
        let acceptedAtSink = HeldSocketConnections()
        sinkOrigin.startAccepting { serverConn in
            Task { await acceptedAtSink.hold(serverConn) }
        }
        defer { sinkOrigin.stop() }
        let localConn = try MacLoopbackDialer.dialLoopbackOnly(port: sinkOrigin.port.rawValue)
        var registeredCount = 0
        let claimed = await LoopbackStreamBridge.reserveAndClaimStream(
            localConnection: localConn,
            port: cbPort.port,
            authority: authority,
            session: iosSession,
            allocateStreamId: { 1 },
            canClaim: {
                presentation.canClaimForwardingStream(authority: authority, activePrimaryPeerId: macId.publicKey)
            },
            registerClaimed: { _, _ in
                registeredCount += 1
            },
            afterReserveForTesting: {
                _ = presentation.clearActiveSafariForDismiss(matching: launchToken)
            }
        )
        XCTAssertNil(claimed)
        XCTAssertEqual(registeredCount, 0)
        // Verify localConn was closed by production bridge (EOF immediately observable on sink peer)
        var observedEOF = false
        for await _ in localConn.startReading() {
            XCTFail("Closed local connection must not yield unread bytes")
        }
        observedEOF = true
        XCTAssertTrue(observedEOF)
        await acceptedAtSink.closeAll()

        // Slot 1 was cleanly released by the bridge without emitting STREAM_OPEN, so streamId 1 can be reused cleanly
        let reusedHandle = try await iosSession.reserveStreamSlot(1)
        await iosSession.closeStream(reusedHandle)

        try await iosSession.sendControl(.ping(sentAtMs: 777))
        await fulfillment(of: [pongSentinel], timeout: 2.0)
        let openedStreams = await streamOpenCount.total
        XCTAssertEqual(openedStreams, 0)

        await macSession.close()
        await iosSession.close()
        macTask.cancel()
        iosTask.cancel()

        // Audit #8 Warning #2: Old-session resetSession and stale wakeup cannot discard newer session's pending pump work
        let session1 = UUID()
        let session2 = UUID()
        let runExpectation = expectation(description: "Newer session pump still executes after stale session reset")
        let stepCounter = CreditCounter()

        let driver = await MainActor.run {
            let d = BackpressurePumpDriver {
                let count = await stepCounter.total
                if count == 0 {
                    await stepCounter.add(1)
                    runExpectation.fulfill()
                }
                return .drained
            }
            d.activateSession(session1)
            d.activateSession(session2)
            d.schedule()

            // Retired session1 cleanup arrives BEFORE session2's Task starts iterating: MUST be ignored
            XCTAssertFalse(d.resetSession(matching: session1))
            XCTAssertEqual(d.activeSessionToken, session2)
            XCTAssertTrue(d.hasPendingWork)

            // Late queue-space wakeup from session1 must also be ignored
            d.notifyQueueSpaceAvailable(forSession: session1)
            return d
        }
        await fulfillment(of: [runExpectation], timeout: 2.0)
        withExtendedLifetime(driver) {}
        let executedSteps = await stepCounter.total
        XCTAssertEqual(executedSteps, 1)
    }
}

@MainActor
private final class ProductionReplyPumpHarness {
    private let session: E2EMultiplexedSession
    private let sessionToken: UUID
    private let peerKey: Ed25519PublicKey
    private var replyQueue = PendingControlReplyQueue(maxCapacity: 8)
    private var payloads: [String: OpenUrlPayload] = [:]
    private var simulateMidFlightWakeupOnNextSend = false
    private(set) lazy var driver: BackpressurePumpDriver = BackpressurePumpDriver { [weak self] in
        await self?.step() ?? .drained
    }

    init(session: E2EMultiplexedSession, sessionToken: UUID, peerKey: Ed25519PublicKey) {
        self.session = session
        self.sessionToken = sessionToken
        self.peerKey = peerKey
    }

    func enqueue(payload: OpenUrlPayload) {
        payloads[payload.requestId] = payload
        _ = replyQueue.enqueue(requestId: payload.requestId, sessionToken: sessionToken, peerId: peerKey)
        driver.schedule()
    }

    func armSingleSimulatedBackpressureWithMidFlightSpaceNotification() {
        simulateMidFlightWakeupOnNextSend = true
    }

    private func step() async -> BackpressurePumpDriver.StepOutcome {
        guard let next = replyQueue.popNext(forSession: sessionToken),
              let payload = payloads[next.requestId]
        else {
            return .drained
        }
        if simulateMidFlightWakeupOnNextSend {
            simulateMidFlightWakeupOnNextSend = false
            await Task.yield()
            driver.notifyQueueSpaceAvailable()
            replyQueue.requeueFront(next)
            return .backpressure
        }
        do {
            try await session.sendControl(.requestDetails(requestId: next.requestId, status: .ok, openUrl: payload))
            return .sent
        } catch {
            replyQueue.requeueFront(next)
            return .backpressure
        }
    }
}

private actor StallOrderingTracker {
    enum Event: Equatable {
        case blocked
        case pongReceived
        case timedOut
    }

    private(set) var events: [Event] = []
    private(set) var didTimeOut = false
    private var recordedBlocked = false

    func recordBlockedOnce() -> Bool {
        guard !recordedBlocked else { return false }
        recordedBlocked = true
        events.append(.blocked)
        return true
    }

    func record(_ event: Event) {
        if event == .timedOut {
            didTimeOut = true
        }
        events.append(event)
    }
}

private actor StreamHandleActor {
    private var handle: StreamHandle?
    func set(_ h: StreamHandle) { handle = h }
    func get() -> StreamHandle? { handle }
}

private actor CreditCounter {
    private(set) var total: UInt64 = 0
    func add(_ delta: UInt32) { total += UInt64(delta) }
}

private actor HeldSocketConnections {
    private var conns: [LoopbackTCPConnection] = []
    func hold(_ conn: LoopbackTCPConnection) { conns.append(conn) }
    func closeAll() {
        for c in conns { c.close() }
        conns.removeAll()
    }
}

private actor PausableSendTransportChannel: TransportChannel {
    private let backing: InMemoryTransportChannel
    private var paused = false
    private var queuedPausedFrames: [Data] = []

    nonisolated var incomingFrames: AsyncStream<Data> { backing.incomingFrames }

    init(backing: InMemoryTransportChannel) {
        self.backing = backing
    }

    func setPaused(_ paused: Bool) async {
        self.paused = paused
        if !paused {
            let pending = queuedPausedFrames
            queuedPausedFrames.removeAll()
            for item in pending {
                try? await backing.sendBinary(item)
            }
        }
    }

    func sendBinary(_ data: Data) async throws {
        if paused {
            queuedPausedFrames.append(data)
            while paused {
                try await Task.sleep(nanoseconds: 10_000_000)
            }
            let pending = queuedPausedFrames
            queuedPausedFrames.removeAll()
            for item in pending {
                try await backing.sendBinary(item)
            }
            return
        }
        try await backing.sendBinary(data)
    }

    func close() async {
        paused = false
        await backing.close()
    }
}

private extension InMemoryTransportChannel {
    func deliverRawForTesting(_ data: Data) {
        continuation.yield(data)
    }
}

private actor FailingSendTransportChannel: TransportChannel {
    private let backing: InMemoryTransportChannel
    private var handshakeMessagesSent = 0
    private let failAfterHandshake: Bool

    nonisolated var incomingFrames: AsyncStream<Data> { backing.incomingFrames }

    init(backing: InMemoryTransportChannel, failAfterHandshake: Bool) {
        self.backing = backing
        self.failAfterHandshake = failAfterHandshake
    }

    func sendBinary(_ data: Data) async throws {
        handshakeMessagesSent += 1
        // Allow initial offer, re-offer, and auth frames during SIGMA; fail first encrypted mux frame.
        if failAfterHandshake && handshakeMessagesSent >= 4 {
            throw TransportError.notConnected
        }
        try await backing.sendBinary(data)
    }

    func close() async {
        await backing.close()
    }
}

private enum LoopbackTestClient {
    static func sendHTTPGet(hostIPv6: Bool, port: UInt16, path: String) async throws -> String {
        try await Task.detached {
            let fd = Darwin.socket(hostIPv6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else {
                throw LoopbackProxyError.socketCreateFailed(errno: errno)
            }
            defer { Darwin.close(fd) }

            let connectResult: Int32
            if hostIPv6 {
                var addr = sockaddr_in6()
                addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
                addr.sin6_family = sa_family_t(AF_INET6)
                addr.sin6_port = port.bigEndian
                addr.sin6_addr = in6addr_loopback
                connectResult = withUnsafePointer(to: &addr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in6>.size))
                    }
                }
            } else {
                var addr = sockaddr_in()
                addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                addr.sin_family = sa_family_t(AF_INET)
                addr.sin_port = port.bigEndian
                addr.sin_addr = in_addr(s_addr: UInt32(INADDR_LOOPBACK).bigEndian)
                connectResult = withUnsafePointer(to: &addr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
            }
            guard connectResult == 0 else {
                throw LoopbackProxyError.dialFailed(port: port, errno: errno)
            }

            let req = Data("GET \(path) HTTP/1.1\r\nHost: localhost:\(port)\r\nConnection: close\r\n\r\n".utf8)
            _ = req.withUnsafeBytes { ptr in
                Darwin.write(fd, ptr.baseAddress!, ptr.count)
            }

            var out = Data()
            var buf = [UInt8](repeating: 0, count: 4096)
            while true {
                let n = Darwin.read(fd, &buf, buf.count)
                if n > 0 {
                    out.append(contentsOf: buf[0..<n])
                } else {
                    break
                }
            }
            return String(decoding: out, as: UTF8.self)
        }.value
    }
}
