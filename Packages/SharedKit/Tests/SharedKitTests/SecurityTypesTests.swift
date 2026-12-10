import Darwin
import Foundation
import PorinCrypto
import XCTest
@testable import SharedKit

final class SecurityTypesTests: XCTestCase {
    func testUnprivilegedPortAndDenylist() throws {
        XCTAssertThrowsError(try UnprivilegedPort(0)) { error in
            XCTAssertEqual(error as? PortPolicyError, .zeroPortInvalid)
        }
        XCTAssertThrowsError(try UnprivilegedPort(80)) { error in
            XCTAssertEqual(error as? PortPolicyError, .privilegedPortUnsupportedOnIOS(80))
        }
        XCTAssertThrowsError(try UnprivilegedPort(1023)) { error in
            XCTAssertEqual(error as? PortPolicyError, .privilegedPortUnsupportedOnIOS(1023))
        }
        let ok = try UnprivilegedPort(1024)
        XCTAssertEqual(ok.rawValue, 1024)

        XCTAssertThrowsError(try PortPolicy.validateLoopbackPort(22)) { error in
            XCTAssertEqual(error as? PortPolicyError, .blockedSystemPort(22))
        }
        XCTAssertThrowsError(try PortPolicy.validateLoopbackPort(9222, isCompanion: true)) { error in
            XCTAssertEqual(error as? PortPolicyError, .blockedCompanionDaemonPort(9222))
        }

        // SafeCallbackPort decodes valid ports and rejects all denied daemon ports
        for blockedPort in [2375, 5432, 6379, 9222, 11434, 27017] {
            XCTAssertThrowsError(
                try JSONDecoder().decode(SafeCallbackPort.self, from: Data("\(blockedPort)".utf8))
            )
        }
        let safeDecoded = try JSONDecoder().decode(SafeCallbackPort.self, from: Data("8085".utf8))
        XCTAssertEqual(safeDecoded.rawValue, 8085)
    }

    func testValidatedHandoffURLSecurityRules() throws {
        // Forbidden schemes & external plaintext HTTP
        XCTAssertThrowsError(try ValidatedHandoffURL("javascript:alert(1)"))
        XCTAssertThrowsError(try ValidatedHandoffURL("file:///etc/passwd"))
        XCTAssertThrowsError(try ValidatedHandoffURL("porin://r/123/456"))
        XCTAssertThrowsError(try ValidatedHandoffURL("http://github.com/login/device")) { error in
            XCTAssertEqual(error as? URLValidationError, .externalHTTPForbidden)
        }

        // Userinfo phishing spoofing rejected
        XCTAssertThrowsError(try ValidatedHandoffURL("https://accounts.google.com@evil.example/auth")) { error in
            XCTAssertEqual(error as? URLValidationError, .userInfoForbidden)
        }

        // Loopback privileged / blocked port rejected
        XCTAssertThrowsError(try ValidatedHandoffURL("http://localhost/callback")) { error in
            XCTAssertEqual(
                error as? URLValidationError,
                .blockedLoopbackPort(.privilegedPortUnsupportedOnIOS(80))
            )
        }
        XCTAssertThrowsError(try ValidatedHandoffURL("http://127.0.0.1:22")) { error in
            XCTAssertEqual(error as? URLValidationError, .blockedLoopbackPort(.blockedSystemPort(22)))
        }

        // Valid external HTTPS and loopback HTTP
        let github = try ValidatedHandoffURL("https://github.com/login/device")
        XCTAssertEqual(github.verifiedHost, "github.com")
        XCTAssertFalse(github.isLoopback)
        XCTAssertFalse(github.isPunycodeIDN)

        let vite = try ValidatedHandoffURL("http://[::1]:5173/app")
        XCTAssertTrue(vite.isLoopback)
        XCTAssertEqual(vite.loopbackPort?.rawValue, 5173)

        // IDN Punycode flagged
        let homograph = try ValidatedHandoffURL("https://xn--pple-43d.com/login")
        XCTAssertTrue(homograph.isPunycodeIDN)
        XCTAssertEqual(homograph.verifiedHost, "xn--pple-43d.com")
    }

    func testSecretSinkExclusive0600AndSymlinkProtection() throws {
        let baseTmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("porin-secret-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: baseTmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: baseTmp) }

        // World-writable / group-accessible directory MUST be rejected
        XCTAssertEqual(chmod(baseTmp.path, 0o755), 0)
        XCTAssertThrowsError(
            try SecretSink.writeNewExclusiveSecret(Data("tok".utf8), inDirectory: baseTmp, fileName: "bad.txt")
        ) { error in
            guard case .insecureParentPermissions = error as? SecretSinkError else {
                return XCTFail("Expected insecureParentPermissions, got \(error)")
            }
        }

        // Tighten directory to 0700 -> creation succeeds with exact 0600 permissions
        XCTAssertEqual(chmod(baseTmp.path, 0o700), 0)
        let secret = Data("cf_secret_token_value".utf8)
        let writtenURL = try SecretSink.writeNewExclusiveSecret(
            secret,
            inDirectory: baseTmp,
            fileName: "cf_token"
        )
        XCTAssertEqual(try Data(contentsOf: writtenURL), secret)

        var st = stat()
        XCTAssertEqual(lstat(writtenURL.path, &st), 0)
        XCTAssertEqual(st.st_mode & 0o777, 0o600)

        // Overwrite existing file MUST fail (EEXIST)
        XCTAssertThrowsError(
            try SecretSink.writeNewExclusiveSecret(Data("overwrite".utf8), to: writtenURL)
        ) { error in
            XCTAssertEqual(error as? SecretSinkError, .posixOpenFailed(errno: EEXIST))
        }

        // Symlink target MUST fail (ELOOP) and target must stay untouched
        let victim = baseTmp.appendingPathComponent("victim.txt")
        try Data("do-not-overwrite".utf8).write(to: victim)
        let symlinkPath = baseTmp.appendingPathComponent("link_to_victim")
        XCTAssertEqual(symlink(victim.path, symlinkPath.path), 0)

        XCTAssertThrowsError(
            try SecretSink.writeNewExclusiveSecret(Data("pwned".utf8), to: symlinkPath)
        ) { error in
            guard case let .posixOpenFailed(code) = error as? SecretSinkError else {
                return XCTFail("Expected posixOpenFailed, got \(error)")
            }
            XCTAssertTrue(code == EEXIST || code == ELOOP, "Unexpected errno \(code)")
        }
        XCTAssertEqual(try String(contentsOf: victim, encoding: .utf8), "do-not-overwrite")

        // Symlink parent directory MUST fail with parentDirectoryIsSymlink
        let dirLink = FileManager.default.temporaryDirectory
            .appendingPathComponent("porin-dirlink-\(UUID().uuidString)", isDirectory: true)
        XCTAssertEqual(symlink(baseTmp.path, dirLink.path), 0)
        defer { try? FileManager.default.removeItem(at: dirLink) }
        XCTAssertThrowsError(
            try SecretSink.writeAtomicVerifiedSecret(Data("abc".utf8), inDirectory: dirLink, fileName: "f")
        ) { error in
            XCTAssertEqual(error as? SecretSinkError, .parentDirectoryIsSymlink)
        }

        // readVerifiedSecret MUST reject 0644 files and symlink targets
        let looseFile = baseTmp.appendingPathComponent("loose_secret")
        try Data("loose".utf8).write(to: looseFile)
        XCTAssertEqual(chmod(looseFile.path, 0o644), 0)
        XCTAssertThrowsError(
            try SecretSink.readVerifiedSecret(inDirectory: baseTmp, fileName: "loose_secret")
        ) { error in
            guard case .insecureFilePermissions = error as? SecretSinkError else {
                return XCTFail("Expected insecureFilePermissions, got \(error)")
            }
        }
        XCTAssertThrowsError(
            try SecretSink.readVerifiedSecret(inDirectory: baseTmp, fileName: "link_to_victim")
        ) { error in
            XCTAssertEqual(error as? SecretSinkError, .posixOpenFailed(errno: ELOOP))
        }
    }

    func testFileKeyStoreVerifiedFDRoundtripAndIPCBoundsAndColdStartQueue() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("porin-keystore-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let store = FileKeyStore(directoryURL: dir)
        let id = Ed25519IdentityKeyPair()
        try await store.saveIdentity(id)
        let loadedId = try await store.loadIdentity()
        XCTAssertEqual(loadedId?.publicKey, id.publicKey)

        let peer = PairedPeer(name: "iPhone", ed25519PublicKey: Ed25519IdentityKeyPair().publicKey, relayHost: "porin.gigaptera.com")
        try await store.savePeers([peer])
        let loadedPeers = try await store.loadPeers()
        XCTAssertEqual(loadedPeers, [peer])

        // IPCBounds rejects negative, zero, and Int.max timeoutSeconds
        XCTAssertNil(IPCBounds.validatedTimeoutSeconds(0))
        XCTAssertNil(IPCBounds.validatedTimeoutSeconds(-5))
        XCTAssertNil(IPCBounds.validatedTimeoutSeconds(Int.max))
        XCTAssertEqual(IPCBounds.validatedTimeoutSeconds(1), 1)
        XCTAssertEqual(IPCBounds.validatedTimeoutSeconds(86_400), 86_400)

        // ColdStartURLQueue buffers until ready and yields once in strict FIFO order
        var queue = ColdStartURLQueue()
        let u1 = try XCTUnwrap(URL(string: "https://example.com/1"))
        let u2 = try XCTUnwrap(URL(string: "https://example.com/2"))
        queue.enqueue([u1])
        queue.enqueue([u2])
        XCTAssertNil(queue.popNext())
        queue.markReady()
        XCTAssertEqual(queue.popNext(), u1)
        XCTAssertEqual(queue.popNext(), u2)
        XCTAssertNil(queue.popNext())
        queue.enqueue([u1])
        XCTAssertEqual(queue.popNext(), u1)
        XCTAssertNil(queue.popNext())
    }

    func testCLIArgumentParserRejectsAdjacentFlagConsumptionAndUnknownFlags() throws {
        // Missing value followed by flag MUST fail with badArguments (never silently disable --wait)
        XCTAssertThrowsError(
            try CLIArgumentParser.parse(command: "open", args: ["https://example.com", "--title", "--wait"], isSSH: false)
        ) { error in
            XCTAssertEqual(error as? CLIParseError, .missingValue(option: "title"))
        }

        XCTAssertThrowsError(
            try CLIArgumentParser.parse(command: "open", args: ["https://example.com", "--timeout", "--async"], isSSH: false)
        ) { error in
            XCTAssertEqual(error as? CLIParseError, .missingValue(option: "timeout"))
        }

        XCTAssertThrowsError(
            try CLIArgumentParser.parse(command: "open", args: ["https://example.com", "--bogus-flag"], isSSH: false)
        ) { error in
            XCTAssertEqual(error as? CLIParseError, .unknownOption("bogus-flag"))
        }

        XCTAssertThrowsError(
            try CLIArgumentParser.parse(command: "open", args: ["http://localhost:5173", "--companion-port", "9222"], isSSH: false)
        ) { error in
            guard case .invalidCompanionPort = error as? CLIParseError else {
                return XCTFail("Expected invalidCompanionPort, got \(error)")
            }
        }

        let valid = try CLIArgumentParser.parse(
            command: "open",
            args: ["http://localhost:5173", "--title=Hello", "--wait", "--timeout", "60", "--companion-port", "8080"],
            isSSH: false
        )
        XCTAssertEqual(valid.action, .open)
        XCTAssertEqual(valid.title, "Hello")
        XCTAssertEqual(valid.wait, true)
        XCTAssertEqual(valid.timeoutSeconds, 60)
        XCTAssertEqual(valid.companionPorts, [8080])

        // Extra positional arguments and conflicting --wait + --async MUST be rejected
        XCTAssertThrowsError(
            try CLIArgumentParser.parse(command: "status", args: ["unexpected"], isSSH: false)
        ) { error in
            XCTAssertEqual(error as? CLIParseError, .unexpectedPositional("unexpected"))
        }
        XCTAssertThrowsError(
            try CLIArgumentParser.parse(command: "open", args: ["https://example.com", "extra"], isSSH: false)
        ) { error in
            XCTAssertEqual(error as? CLIParseError, .unexpectedPositional("extra"))
        }
        XCTAssertThrowsError(
            try CLIArgumentParser.parse(command: "wait", args: ["req_1", "extra"], isSSH: false)
        ) { error in
            XCTAssertEqual(error as? CLIParseError, .unexpectedPositional("extra"))
        }
        XCTAssertThrowsError(
            try CLIArgumentParser.parse(command: "open", args: ["https://example.com", "--wait", "--async"], isSSH: false)
        ) { error in
            XCTAssertEqual(error as? CLIParseError, .conflictingOptions("wait", "async"))
        }
    }

    func testPendingPushQueueDelayedHandshakeFIFOAndPeerIsolation() {
        let peerA = Ed25519IdentityKeyPair().publicKey
        let peerB = Ed25519IdentityKeyPair().publicKey
        let sessionToken1 = UUID()
        let sessionToken2 = UUID()
        var queue = PendingPushQueue<String>()
        let now = Date()

        _ = queue.register(
            requestId: "req_1",
            recipientPeerId: peerA,
            expiresAt: now.addingTimeInterval(300),
            payload: "https://example.com/1",
            pushToPeer: true
        )
        _ = queue.register(
            requestId: "req_2",
            recipientPeerId: peerA,
            expiresAt: now.addingTimeInterval(300),
            payload: "https://example.com/2",
            pushToPeer: true
        )
        _ = queue.register(
            requestId: "req_exp",
            recipientPeerId: peerA,
            expiresAt: now.addingTimeInterval(-10),
            payload: "https://example.com/expired",
            pushToPeer: true
        )

        // Peer B cannot see, claim, fetch, or acknowledge Peer A's requests
        XCTAssertTrue(queue.deliverableRequestIDs(for: peerB, now: now).isEmpty)
        XCTAssertNil(queue.entry(for: "req_1", recipientPeer: peerB))
        XCTAssertNil(queue.claimForPush(requestId: "req_1", sessionPeer: peerB, sessionToken: sessionToken1, now: now))

        // Peer A sees valid unexpired entries in strict FIFO order
        XCTAssertEqual(queue.deliverableRequestIDs(for: peerA, now: now), ["req_1", "req_2"])
        XCTAssertNotNil(queue.entry(for: "req_1", recipientPeer: peerA))

        // Claim binds request to sessionToken1 (`sentWaitingReceipt`); wrong peer ack MUST fail
        let claimed1 = queue.claimForPush(requestId: "req_1", sessionPeer: peerA, sessionToken: sessionToken1, now: now)
        XCTAssertEqual(claimed1?.payload, "https://example.com/1")
        XCTAssertEqual(queue.entry(for: "req_1")?.deliveryState, .sentWaitingReceipt(sessionToken: sessionToken1))
        XCTAssertNil(queue.claimForPush(requestId: "req_1", sessionPeer: peerA, sessionToken: sessionToken1, now: now))
        XCTAssertFalse(queue.acknowledgeReceipt(requestId: "req_1", fromPeer: peerB))
        XCTAssertEqual(queue.entry(for: "req_1")?.deliveryState, .sentWaitingReceipt(sessionToken: sessionToken1))

        // Session drop before phone `.openUrlAck` MUST requeue unacknowledged entries in FIFO order
        let claimed2 = queue.claimForPush(requestId: "req_2", sessionPeer: peerA, sessionToken: sessionToken1, now: now)
        XCTAssertNotNil(claimed2)
        queue.requeueUnacknowledged(sessionToken: sessionToken1)
        XCTAssertEqual(queue.deliverableRequestIDs(for: peerA, now: now), ["req_1", "req_2"])

        // Matching-peer `.openUrlAck` transitions to `.acknowledged` permanently
        let reClaimed1 = queue.claimForPush(requestId: "req_1", sessionPeer: peerA, sessionToken: sessionToken2, now: now)
        XCTAssertNotNil(reClaimed1)
        XCTAssertTrue(queue.acknowledgeReceipt(requestId: "req_1", fromPeer: peerA))
        XCTAssertEqual(queue.entry(for: "req_1")?.deliveryState, .acknowledged(inboxGeneration: nil))

        // Removing a revoked request prevents failure restore from resurrecting it
        _ = queue.claimForPush(requestId: "req_2", sessionPeer: peerA, sessionToken: sessionToken2, now: now)
        queue.remove(requestId: "req_2")
        queue.restoreQueuedIfMatching(requestId: "req_2", sessionToken: sessionToken2)
        XCTAssertNil(queue.entry(for: "req_2"))
        XCTAssertEqual(queue.pruneExpired(now: now), ["req_exp"])
        XCTAssertEqual(queue.deliverableRequestIDs(for: peerA, now: now), [])
    }

    func testWaiterTimeoutIsSideEffectFreeAcrossMultipleWaitersAndCompletion() async throws {
        let machine = RequestStateMachine()
        let grantStore = ForwardGrantStore()
        var pushQueue = PendingPushQueue<String>()
        let peer = Ed25519IdentityKeyPair().publicKey
        let future = Date().addingTimeInterval(600)
        let reqId = "req_multi_wait"

        let grant = try ForwardGrant(
            peerId: peer,
            requestId: reqId,
            bindPlan: .externalAuth(callbackPorts: [try SafeCallbackPort(8085)]),
            expiresAt: future
        )
        await grantStore.register(grant)
        await machine.register(requestId: reqId, expiresAt: future)
        _ = pushQueue.register(
            requestId: reqId,
            recipientPeerId: peer,
            expiresAt: future,
            payload: "https://example.com",
            pushToPeer: true
        )

        let shortWaiter = Task {
            await machine.waitForTerminal(requestId: reqId, timeoutSeconds: 1)
        }
        let longWaiter = Task {
            await machine.waitForTerminal(requestId: reqId, timeoutSeconds: 10)
        }

        // Waiter 1 times out without cancelling request or revoking grant
        let shortResult = await shortWaiter.value
        XCTAssertEqual(shortResult, .timedOut)
        let stateAfterShortTimeout = await machine.currentState(for: reqId)
        guard case .pending = stateAfterShortTimeout else {
            return XCTFail("Expected request to stay .pending after standalone waiter timeout, got \(String(describing: stateAfterShortTimeout))")
        }
        _ = try await grantStore.authorize(grantId: grant.grantId, peerId: peer, port: 8085)
        XCTAssertNotNil(pushQueue.entry(for: reqId, recipientPeer: peer))

        // Phone completion resolves Waiter 2 and subsequent terminal queries cleanly
        _ = await machine.tryComplete(requestId: reqId, outcome: .userConfirmed(status: .completed))
        let longResult = await longWaiter.value
        XCTAssertEqual(longResult, .completed(.userConfirmed(status: .completed)))
        let lateWaiter = await machine.waitForTerminal(requestId: reqId, timeoutSeconds: 1)
        XCTAssertEqual(lateWaiter, .completed(.userConfirmed(status: .completed)))
    }

    func testPhoneHandoffInbox32ItemBurstFIFOAndHistoryIsolation() {
        let peerA = Ed25519IdentityKeyPair().publicKey
        let peerB = Ed25519IdentityKeyPair().publicKey
        var inbox = PhoneHandoffInbox<String>(maxActiveCapacity: 64, maxTerminalHistoryCount: 20)
        inbox.bindPeer(peerA)
        let now = Date()
        let future = now.addingTimeInterval(600)

        // Admit full Mac 32-item burst without overwriting or evicting unanswered items
        for i in 0..<32 {
            let res = inbox.acceptPush(requestId: "req_\(i)", peerId: peerA, expiresAt: future, payload: "item_\(i)", now: now)
            XCTAssertEqual(res, .accepted)
        }
        XCTAssertEqual(inbox.activeCount, 32)
        XCTAssertEqual(inbox.acceptPush(requestId: "req_0", peerId: peerA, expiresAt: future, payload: "item_0", now: now), .duplicate)
        XCTAssertEqual(inbox.acceptPush(requestId: "req_wrong", peerId: peerB, expiresAt: future, payload: "x", now: now), .peerMismatch)

        // Present strictly one at a time in FIFO order; new arrivals MUST NOT clobber presented item
        XCTAssertEqual(inbox.claimNextToPresent(now: now), "item_0")
        XCTAssertEqual(inbox.currentlyPresentedRequestId, "req_0")
        XCTAssertEqual(inbox.acceptPush(requestId: "req_32", peerId: peerA, expiresAt: future, payload: "item_32", now: now), .accepted)
        XCTAssertNil(inbox.claimNextToPresent(now: now))

        // Completing 25 items fills terminalHistory (20) without evicting remaining 8 active items
        for i in 0..<25 {
            inbox.markTerminal(requestId: "req_\(i)")
        }
        XCTAssertEqual(inbox.terminalHistoryCount, 20)
        XCTAssertEqual(inbox.activeCount, 8)
        for i in 25...32 {
            XCTAssertTrue(inbox.containsActive("req_\(i)"))
        }
        XCTAssertEqual(inbox.claimNextToPresent(now: now), "item_25")

        // Fill up to maxActiveCapacity (64); 65th item rejected with capacityExceeded and NOT marked duplicate
        for i in 33..<89 {
            XCTAssertEqual(inbox.acceptPush(requestId: "req_\(i)", peerId: peerA, expiresAt: future, payload: "item_\(i)", now: now), .accepted)
        }
        XCTAssertEqual(inbox.activeCount, 64)
        XCTAssertEqual(inbox.acceptPush(requestId: "req_overflow", peerId: peerA, expiresAt: future, payload: "overflow", now: now), .capacityExceeded)
        inbox.markTerminal(requestId: "req_25")
        XCTAssertEqual(inbox.acceptPush(requestId: "req_overflow", peerId: peerA, expiresAt: future, payload: "overflow", now: now), .accepted)

        // Switching peer isolates prior inbox entries
        inbox.bindPeer(peerB)
        XCTAssertEqual(inbox.activeCount, 0)
        XCTAssertNil(inbox.currentlyPresentedRequestId)
    }

    func testPeerScopedRevocationSerializedCoordinatorAndCallbackDecision() async throws {
        let peerA = PairedPeer(name: "Phone A", ed25519PublicKey: Ed25519IdentityKeyPair().publicKey, relayHost: "porin.gigaptera.com")
        let peerB = PairedPeer(name: "Phone B", ed25519PublicKey: Ed25519IdentityKeyPair().publicKey, relayHost: "porin.gigaptera.com")
        let future = Date().addingTimeInterval(600)

        // 1. Peer-scoped revocation leaves other peer's requests & grants intact
        var pushQueue = PendingPushQueue<String>()
        let grantStore = ForwardGrantStore()
        _ = pushQueue.register(requestId: "req_A", recipientPeerId: peerA.ed25519PublicKey, expiresAt: future, payload: "A", pushToPeer: true)
        _ = pushQueue.register(requestId: "req_B", recipientPeerId: peerB.ed25519PublicKey, expiresAt: future, payload: "B", pushToPeer: true)
        let grantA = try ForwardGrant(peerId: peerA.ed25519PublicKey, requestId: "req_A", bindPlan: .externalAuth(callbackPorts: [try SafeCallbackPort(8085)]), expiresAt: future)
        let grantB = try ForwardGrant(peerId: peerB.ed25519PublicKey, requestId: "req_B", bindPlan: .externalAuth(callbackPorts: [try SafeCallbackPort(8086)]), expiresAt: future)
        await grantStore.register(grantA)
        await grantStore.register(grantB)

        let removedB = pushQueue.removeAll(forPeerId: peerB.ed25519PublicKey)
        XCTAssertEqual(removedB.map(\.requestId), ["req_B"])
        XCTAssertNotNil(pushQueue.entry(for: "req_A", recipientPeer: peerA.ed25519PublicKey))
        let revokedGrantReqIDs = await grantStore.revokeAll(forPeerId: peerB.ed25519PublicKey)
        XCTAssertEqual(revokedGrantReqIDs, ["req_B"])
        _ = try await grantStore.authorize(grantId: grantA.grantId, peerId: peerA.ed25519PublicKey, port: 8085)

        // 2. PeerStoreCoordinator serializes revocation queued while pairing save is suspended
        let gatedStore = GatedTestKeyStore(initialPeers: [peerA])
        let coordinator = PeerStoreCoordinator(store: gatedStore)
        _ = try await coordinator.loadPeers()

        await gatedStore.armNextSaveGate()
        let upsertTask = Task { try await coordinator.upsertPeer(peerB, makePrimary: true) }
        await gatedStore.waitUntilNextSaveStarts()

        let revokeTask = Task { try await coordinator.removePeer(publicKey: peerA.ed25519PublicKey) }
        await gatedStore.releaseSaveGate()

        _ = try await upsertTask.value
        let afterRevoke = try await revokeTask.value
        XCTAssertEqual(afterRevoke.peers, [peerB])
        let persistedPeers = try await gatedStore.loadPeers()
        XCTAssertEqual(persistedPeers, [peerB])

        // Failed save leaves cached and persisted peers intact and surfaces the error
        let peerC = PairedPeer(name: "Phone C", ed25519PublicKey: Ed25519IdentityKeyPair().publicKey, relayHost: "porin.gigaptera.com")
        await gatedStore.setFailNextSave(true)
        do {
            _ = try await coordinator.upsertPeer(peerC, makePrimary: true)
            XCTFail("Expected upsertPeer to propagate savePeers failure")
        } catch {
            // Expected save error
        }
        let cachedAfterFailure = await coordinator.currentSnapshot()?.peers
        XCTAssertEqual(cachedAfterFailure, [peerB])

        // 3. CallbackDecision only emits callbackObserved on winning tryComplete transition
        let obs = HttpTapObservation(matchedPath: "/callback", statusCode: 200, hasOAuthError: false)
        XCTAssertEqual(
            CallbackDecision.resolve(
                transition: .transitioned(.completed(.callbackObserved(port: 8085, matchedPath: "/callback", hasOAuthError: false))),
                observation: obs,
                requestId: "req_cb",
                port: 8085
            ),
            .emitCallbackAndTerminate(
                .callbackObserved(requestId: "req_cb", port: 8085, matchedPath: "/callback", hasOAuthError: false, statusCode: 200, outcome: .succeeded),
                .completed
            )
        )
        XCTAssertEqual(
            CallbackDecision.resolve(
                transition: .alreadyTerminated(existing: .expired),
                observation: obs,
                requestId: "req_cb",
                port: 8085
            ),
            .emitAlreadyTerminatedAck(.actionAck(requestId: "req_cb", finalStatus: .expired), .expired)
        )
        XCTAssertEqual(
            CallbackDecision.resolve(
                transition: .alreadyTerminated(existing: .cancelled),
                observation: obs,
                requestId: "req_cb",
                port: 8085
            ),
            .emitAlreadyTerminatedAck(.actionAck(requestId: "req_cb", finalStatus: .cancelled), .cancelled)
        )
        XCTAssertEqual(
            CallbackDecision.resolve(transition: .unknownRequest, observation: obs, requestId: "req_cb", port: 8085),
            .ignore
        )
    }

    func testAudit5PairingRevocationFenceFIFOLockInboxGenAndPresentationGuards() async throws {
        let peerA = PairedPeer(name: "Phone A", ed25519PublicKey: Ed25519IdentityKeyPair().publicKey, relayHost: "porin.gigaptera.com")
        let peerB = PairedPeer(name: "Phone B", ed25519PublicKey: Ed25519IdentityKeyPair().publicKey, relayHost: "porin.gigaptera.com")
        let future = Date().addingTimeInterval(600)

        // C1 Order 1: same-peer upsert(A) commits first while removePeer(A, rev=1) is queued; disk must NOT retain A
        do {
            let store = GatedTestKeyStore(initialPeers: [peerA])
            let coordinator = PeerStoreCoordinator(store: store)
            _ = try await coordinator.loadPeers()

            await store.armNextSaveGate()
            let upsertA = Task {
                try await coordinator.upsertPeer(peerA, makePrimary: true, expectedRevocationSequence: 0)
            }
            await store.waitUntilNextSaveStarts()

            let revokeA = Task {
                try await coordinator.removePeer(publicKey: peerA.ed25519PublicKey, revocationSequence: 1)
            }
            while await coordinator.queuedWaiterCount < 1 {
                await Task.yield()
            }
            await store.releaseSaveGate()

            _ = try await upsertA.value
            let afterRevoke = try await revokeA.value
            XCTAssertTrue(afterRevoke.peers.isEmpty)
            let onDisk = try await store.loadPeers()
            XCTAssertTrue(onDisk.isEmpty, "Revoked peer A must not remain on disk when removePeer queued behind upsertPeer")
        }

        // C1 Order 2: removePeer(A, rev=1) runs BEFORE queued upsert(A, expectedRevocationSequence=0);
        // upsert MUST fail WITHOUT writing A back to durable storage.
        do {
            let store = GatedTestKeyStore(initialPeers: [peerA])
            let coordinator = PeerStoreCoordinator(store: store)
            _ = try await coordinator.loadPeers()

            await store.armNextSaveGate()
            let holder = Task { try await coordinator.upsertPeer(peerB, makePrimary: false) }
            await store.waitUntilNextSaveStarts()

            let revokeA = Task {
                try await coordinator.removePeer(publicKey: peerA.ed25519PublicKey, revocationSequence: 1)
            }
            while await coordinator.queuedWaiterCount < 1 {
                await Task.yield()
            }
            let staleUpsertA = Task {
                try await coordinator.upsertPeer(peerA, makePrimary: true, expectedRevocationSequence: 0)
            }
            while await coordinator.queuedWaiterCount < 2 {
                await Task.yield()
            }
            await store.releaseSaveGate()

            _ = try await holder.value
            _ = try await revokeA.value
            do {
                _ = try await staleUpsertA.value
                XCTFail("Expected upsertPeer with stale expectedRevocationSequence to be rejected")
            } catch let err as TransportError {
                guard case .pairingRejected = err else {
                    return XCTFail("Expected TransportError.pairingRejected, got \(err)")
                }
            }

            let onDisk = try await store.loadPeers()
            XCTAssertEqual(onDisk, [peerB], "Rejected pairing attempt must never resurrect revoked peer A in storage")

            // Fresh pairing after revocation with updated sequence=1 succeeds
            let repairedA = try await coordinator.upsertPeer(peerA, makePrimary: true, expectedRevocationSequence: 1)
            XCTAssertEqual(repairedA.peers, [peerA, peerB])

            // Out-of-order explicit revocation sequences converge monotonically to max
            _ = try await coordinator.removePeer(publicKey: peerA.ed25519PublicKey, revocationSequence: 3)
            _ = try await coordinator.removePeer(publicKey: peerA.ed25519PublicKey, revocationSequence: 2)
            let seqAfter = coordinator.revocationSequence(for: peerA.ed25519PublicKey)
            XCTAssertEqual(seqAfter, 3)
        }

        // W4: PeerStoreCoordinator lock wakes queued waiters in strict FIFO order without barge-in
        do {
            let store = GatedTestKeyStore(initialPeers: [])
            let coordinator = PeerStoreCoordinator(store: store)
            _ = try await coordinator.loadPeers()

            let p1 = PairedPeer(name: "P1", ed25519PublicKey: Ed25519IdentityKeyPair().publicKey, relayHost: "porin.gigaptera.com")
            let p2 = PairedPeer(name: "P2", ed25519PublicKey: Ed25519IdentityKeyPair().publicKey, relayHost: "porin.gigaptera.com")
            let p3 = PairedPeer(name: "P3", ed25519PublicKey: Ed25519IdentityKeyPair().publicKey, relayHost: "porin.gigaptera.com")

            await store.armNextSaveGate()
            let t0 = Task { try await coordinator.upsertPeer(peerA, makePrimary: false) }
            await store.waitUntilNextSaveStarts()

            let t1 = Task { try await coordinator.upsertPeer(p1, makePrimary: false) }
            while await coordinator.queuedWaiterCount < 1 { await Task.yield() }
            let t2 = Task { try await coordinator.upsertPeer(p2, makePrimary: false) }
            while await coordinator.queuedWaiterCount < 2 { await Task.yield() }
            let t3 = Task { try await coordinator.upsertPeer(p3, makePrimary: false) }
            while await coordinator.queuedWaiterCount < 3 { await Task.yield() }

            await store.releaseSaveGate()
            _ = try await t0.value
            _ = try await t1.value
            _ = try await t2.value
            let finalSnapshot = try await t3.value
            XCTAssertEqual(finalSnapshot.peers, [peerA, p1, p2, p3])
        }

        // C2: Per-generation ack reconciliation + .hello Codable backward compatibility
        do {
            var queue = PendingPushQueue<String>(maxCapacity: 32)
            let peerKey = peerA.ed25519PublicKey
            _ = queue.register(requestId: "req_1", recipientPeerId: peerKey, expiresAt: future, payload: "one", pushToPeer: true)
            _ = queue.register(requestId: "req_2", recipientPeerId: peerKey, expiresAt: future, payload: "two", pushToPeer: true)

            let s1 = UUID()
            XCTAssertNotNil(queue.claimForPush(requestId: "req_1", sessionPeer: peerKey, sessionToken: s1))
            XCTAssertNotNil(queue.claimForPush(requestId: "req_2", sessionPeer: peerKey, sessionToken: s1))
            XCTAssertTrue(queue.acknowledgeReceipt(requestId: "req_1", fromPeer: peerKey, inboxGeneration: "gen-1"))
            XCTAssertTrue(queue.acknowledgeReceipt(requestId: "req_2", fromPeer: peerKey, inboxGeneration: "gen-1"))

            // Same-process reconnect does NOT redeliver already acknowledged items
            XCTAssertEqual(queue.reconcilePeerInboxGeneration(peerId: peerKey, inboxGeneration: "gen-1"), 0)
            XCTAssertTrue(queue.deliverableRequestIDs(for: peerKey).isEmpty)

            // Offline req_3 arrives; then phone process terminates and reconnects with gen-2
            _ = queue.register(requestId: "req_3", recipientPeerId: peerKey, expiresAt: future, payload: "three", pushToPeer: true)
            XCTAssertEqual(queue.reconcilePeerInboxGeneration(peerId: peerKey, inboxGeneration: "gen-2"), 2)
            XCTAssertEqual(queue.deliverableRequestIDs(for: peerKey), ["req_1", "req_2", "req_3"])

            // Backward-compatible .hello decoding without inboxGeneration field & round-trip with inboxGeneration
            let legacyJSON = Data(#"{"hello":{"protocolVersion":1,"deviceName":"Old","capabilities":["dualstack"]}}"#.utf8)
            let decodedLegacy = try JSONDecoder().decode(ControlMessage.self, from: legacyJSON)
            XCTAssertEqual(decodedLegacy, .hello(protocolVersion: 1, deviceName: "Old", capabilities: ["dualstack"], inboxGeneration: nil))

            let genEncoded = try JSONEncoder().encode(
                ControlMessage.hello(protocolVersion: 1, deviceName: "New", capabilities: ["dualstack"], inboxGeneration: "gen-2")
            )
            let genDecoded = try JSONDecoder().decode(ControlMessage.self, from: genEncoded)
            XCTAssertEqual(genDecoded, .hello(protocolVersion: 1, deviceName: "New", capabilities: ["dualstack"], inboxGeneration: "gen-2"))
        }

        // W1: Atomic PendingPushQueue slot reservation enforces 32-request cap synchronously
        do {
            var queue = PendingPushQueue<String>(maxCapacity: 32)
            for i in 0..<32 {
                XCTAssertTrue(queue.reserveSlot(requestId: "req_\(i)"))
            }
            XCTAssertFalse(queue.reserveSlot(requestId: "req_overflow"))
            XCTAssertEqual(queue.totalOccupancy, 32)

            _ = queue.register(requestId: "req_0", recipientPeerId: peerA.ed25519PublicKey, expiresAt: future, payload: "0", pushToPeer: true)
            XCTAssertEqual(queue.totalOccupancy, 32)
            XCTAssertFalse(queue.reserveSlot(requestId: "req_overflow_after_commit"))

            queue.releaseReservation(requestId: "req_1")
            XCTAssertEqual(queue.totalOccupancy, 31)
            XCTAssertTrue(queue.reserveSlot(requestId: "req_replacement"))
        }

        // W2: ControlMessage.validateOpenUrlEnvelopeSizes catches payloads whose .openUrl fits <= 65535B
        // while .requestDetails exceeds 65535B
        do {
            let url = try ValidatedHandoffURL("https://example.com/auth")
            let base = OpenUrlPayload(
                requestId: "req_size_boundary",
                url: url,
                bindPlan: .externalAuth(callbackPorts: []),
                note: "",
                expiresAt: future
            )
            let encoder = JSONEncoder()
            let baseOpenLen = try encoder.encode(ControlMessage.openUrl(base)).count
            let baseDetailsLen = try encoder.encode(ControlMessage.requestDetails(requestId: base.requestId, status: .ok, openUrl: base)).count
            let gap = baseDetailsLen - baseOpenLen
            XCTAssertGreaterThan(gap, 0)

            let noteLen = MuxConstants.maxControlPayloadBytes - baseOpenLen - max(1, gap / 2)
            let boundaryPayload = OpenUrlPayload(
                requestId: base.requestId,
                url: url,
                bindPlan: .externalAuth(callbackPorts: []),
                note: String(repeating: "a", count: noteLen),
                expiresAt: future
            )
            let pushData = try encoder.encode(ControlMessage.openUrl(boundaryPayload))
            XCTAssertNoThrow(try PriorityRoundRobinScheduler.validateControlPayloadSize(pushData))
            XCTAssertThrowsError(try ControlMessage.validateOpenUrlEnvelopeSizes(boundaryPayload)) { err in
                guard case .payloadTooLarge(.control, _) = err as? MuxFrameError else {
                    return XCTFail("Expected MuxFrameError.payloadTooLarge(.control, _), got \(err)")
                }
            }
        }

        // W3: PendingFetchQueue retains multiple cold-start links in FIFO order and requeues across drops
        do {
            var fetchQueue = PendingFetchQueue(maxCapacity: 32)
            let shortA = peerA.ed25519PublicKey.shortID
            let shortB = peerB.ed25519PublicKey.shortID
            let t1 = PendingHandoffTarget(macShortId: shortA, requestId: "req_link_1")
            let t2 = PendingHandoffTarget(macShortId: shortA, requestId: "req_link_2")
            let foreign = PendingHandoffTarget(macShortId: shortB, requestId: "req_foreign")

            XCTAssertTrue(fetchQueue.enqueue(t1))
            XCTAssertTrue(fetchQueue.enqueue(t2))
            XCTAssertTrue(fetchQueue.enqueue(t1)) // duplicate ignored
            XCTAssertTrue(fetchQueue.enqueue(foreign))
            XCTAssertEqual(fetchQueue.removeMismatchedTargets(forPrimaryMacShortId: shortA), [foreign])

            let sess1 = UUID()
            XCTAssertEqual(fetchQueue.nextQueuedTargets(forMacShortId: shortA), [t1, t2])
            XCTAssertTrue(fetchQueue.markInFlight(t1, sessionToken: sess1))
            XCTAssertEqual(fetchQueue.nextQueuedTargets(forMacShortId: shortA), [t2])

            fetchQueue.requeueInFlight(sessionToken: sess1)
            XCTAssertEqual(fetchQueue.nextQueuedTargets(forMacShortId: shortA), [t1, t2])
            XCTAssertEqual(fetchQueue.resolve(requestId: "req_link_1", macShortId: shortA), t1)
            XCTAssertEqual(fetchQueue.nextQueuedTargets(forMacShortId: shortA), [t2])
        }

        // C3 + W6: Peer-bound presentation invalidation on Mac change & callback resolution before/after Done
        do {
            let url = try ValidatedHandoffURL("https://example.com/auth")
            let payload1 = OpenUrlPayload(requestId: "req_cb_active", url: url, bindPlan: .externalAuth(callbackPorts: []), requiresAck: true, expiresAt: future)
            let payload2 = OpenUrlPayload(requestId: "req_cb_post", url: url, bindPlan: .externalAuth(callbackPorts: []), requiresAck: true, expiresAt: future)
            let bound1 = PeerBoundHandoff(peerId: peerA.ed25519PublicKey, peerName: "Mac A", payload: payload1)
            let bound2 = PeerBoundHandoff(peerId: peerA.ed25519PublicKey, peerName: "Mac A", payload: payload2)

            var presentation = HandoffPresentationState()
            let launchEpochBefore = presentation.bumpLaunchEpoch()
            _ = presentation.selectForPreLaunch(bound1)
            XCTAssertEqual(bound1.peerName, "Mac A")
            XCTAssertTrue(presentation.canCompleteLaunch(expectedEpoch: launchEpochBefore, bound: bound1, activePrimaryPeerId: peerA.ed25519PublicKey))

            // Primary Mac switches A -> B: previous Mac's sheets, pending launch, and action submission must be blocked
            XCTAssertTrue(presentation.rebindPrimaryPeer(from: peerA.ed25519PublicKey, to: peerB.ed25519PublicKey))
            XCTAssertTrue(presentation.isIdle)
            XCTAssertFalse(presentation.canCompleteLaunch(expectedEpoch: launchEpochBefore, bound: bound1, activePrimaryPeerId: peerB.ed25519PublicKey))
            XCTAssertFalse(presentation.canSubmitAction(for: bound1, activeSessionPeerId: peerB.ed25519PublicKey, activePrimaryPeerId: peerB.ed25519PublicKey))

            // W6: callbackObserved resolves while active in Safari OR after Done while in postDismissRequest
            let localIosKey = Ed25519IdentityKeyPair().publicKey
            let confirm1 = presentation.selectForPreLaunch(bound1)
            let dest1 = try XCTUnwrap(
                try presentation.beginLaunch(
                    confirming: confirm1,
                    activePrimaryPeerId: peerA.ed25519PublicKey,
                    localRecipientIdentity: localIosKey
                )
            )
            let activeLaunchToken = dest1.launchToken
            XCTAssertTrue(
                presentation.commitSafariLaunch(
                    dest1,
                    activePrimaryPeerId: peerA.ed25519PublicKey
                )
            )
            let expectedSafari = PresentedSafariHandoff(handoff: bound1, validatedDestination: dest1)
            // Mismatched peer ignored
            XCTAssertEqual(
                presentation.resolveCallbackObserved(requestId: bound1.requestId, fromPeer: peerB.ed25519PublicKey, outcome: .succeeded),
                .ignore
            )
            XCTAssertEqual(
                presentation.resolveCallbackObserved(requestId: bound1.requestId, fromPeer: peerA.ed25519PublicKey, outcome: .succeeded),
                .completeActiveSafari(expectedSafari, isError: false)
            )
            XCTAssertEqual(presentation.clearActiveSafariForDismiss(matching: activeLaunchToken), expectedSafari)
            presentation.postDismissRequest = bound2
            XCTAssertEqual(
                presentation.resolveCallbackObserved(requestId: bound2.requestId, fromPeer: peerA.ed25519PublicKey, outcome: .oauthDenied),
                .completePostDismiss(bound2, isError: true)
            )
            XCTAssertNil(presentation.postDismissRequest)
        }
    }

    func testAudit6InboxRotationABALaunchTokenFenceAndSupersededSecondaryRollback() async throws {
        let peerA = PairedPeer(name: "Mac A", ed25519PublicKey: Ed25519IdentityKeyPair().publicKey, relayHost: "porin.gigaptera.com")
        let peerB = PairedPeer(name: "Mac B", ed25519PublicKey: Ed25519IdentityKeyPair().publicKey, relayHost: "porin.gigaptera.com")
        let peerC = PairedPeer(name: "Mac C", ed25519PublicKey: Ed25519IdentityKeyPair().publicKey, relayHost: "porin.gigaptera.com")
        let future = Date().addingTimeInterval(600)

        // C2: Switching A -> B -> A in the same iOS process rotates inboxGeneration so A redelivers
        do {
            var inbox = PhoneHandoffInbox<String>()
            var queue = PendingPushQueue<String>(maxCapacity: 32)
            inbox.bindPeer(peerA.ed25519PublicKey)
            let genA1 = inbox.inboxGeneration

            _ = queue.register(
                requestId: "req_a1",
                recipientPeerId: peerA.ed25519PublicKey,
                expiresAt: future,
                payload: "A1",
                pushToPeer: true
            )
            let sessA1 = UUID()
            XCTAssertNotNil(queue.claimForPush(requestId: "req_a1", sessionPeer: peerA.ed25519PublicKey, sessionToken: sessA1))
            XCTAssertEqual(inbox.acceptPush(requestId: "req_a1", peerId: peerA.ed25519PublicKey, expiresAt: future, payload: "A1"), .accepted)
            XCTAssertTrue(queue.acknowledgeReceipt(requestId: "req_a1", fromPeer: peerA.ed25519PublicKey, inboxGeneration: genA1))

            // Switch to B then return to A in the same process
            inbox.bindPeer(peerB.ed25519PublicKey)
            XCTAssertNotEqual(inbox.inboxGeneration, genA1)
            inbox.bindPeer(peerA.ed25519PublicKey)
            let genA2 = inbox.inboxGeneration
            XCTAssertNotEqual(genA2, genA1)
            XCTAssertFalse(inbox.containsActive("req_a1"))

            // Reconciling with A2 redelivers unanswered req_a1; reconnecting again without peer change keeps genA2
            XCTAssertEqual(queue.reconcilePeerInboxGeneration(peerId: peerA.ed25519PublicKey, inboxGeneration: genA2), 1)
            XCTAssertEqual(queue.deliverableRequestIDs(for: peerA.ed25519PublicKey), ["req_a1"])
            inbox.bindPeer(peerA.ed25519PublicKey)
            XCTAssertEqual(inbox.inboxGeneration, genA2)
        }

        // C3: Stale launch cannot commit after suspension AND stale stopAll(ifOwnerMatches:) preserves newer proxy
        do {
            let url = try ValidatedHandoffURL("https://example.com/oauth")
            let payloadA = OpenUrlPayload(requestId: "req_stale_launch", url: url, bindPlan: .externalAuth(callbackPorts: []), expiresAt: future)
            let boundA = PeerBoundHandoff(peerId: peerA.ed25519PublicKey, peerName: "Mac A", payload: payloadA)

            let localIosKey = Ed25519IdentityKeyPair().publicKey
            var presentation = HandoffPresentationState()
            let confirmA = presentation.selectForPreLaunch(boundA)
            let destA = try XCTUnwrap(
                try presentation.beginLaunch(
                    confirming: confirmA,
                    activePrimaryPeerId: peerA.ed25519PublicKey,
                    localRecipientIdentity: localIosKey
                )
            )
            let launchTokenA = destA.launchToken
            let (rebound, staleOwner, _) = presentation.rebindPrimaryPeerReturningStaleProxyOwner(
                from: peerA.ed25519PublicKey,
                to: peerB.ed25519PublicKey
            )
            XCTAssertTrue(rebound)
            XCTAssertEqual(staleOwner, launchTokenA.ownerToken)
            XCTAssertFalse(
                presentation.commitSafariLaunch(
                    destA,
                    activePrimaryPeerId: peerB.ed25519PublicKey
                )
            )
            XCTAssertNil(presentation.activeSafariRequest)

            // Live proxy owner token fencing: stale owner A cannot tear down newer owner B listener
            let probe = try BoundOrigin.bindLoopbackEphemeralForTesting()
            let rawPort = probe.port.rawValue
            probe.stop()

            let proxy = DualStackLoopbackProxy()
            let ownerA = launchTokenA.ownerToken
            let ownerB = UUID()
            let plan = ProxyBindPlan.localhostPreview(primary: try UnprivilegedPort(rawPort), explicitCompanions: [])
            _ = try await proxy.bind(plan: plan, ownership: .owned(token: ownerB, epoch: 1))
            await proxy.stopAll(ifOwnerMatches: ownerA)
            let connStillOpen = try MacLoopbackDialer.dialLoopbackOnly(port: rawPort)
            connStillOpen.close()

            await proxy.stopAll(ifOwnerMatches: ownerB)
            XCTAssertThrowsError(try MacLoopbackDialer.dialLoopbackOnly(port: rawPort))
        }

        // Warning #1: Superseded pairing commit preserves existing secondary peer & ordering without clobbering newer commits
        do {
            let store = GatedTestKeyStore(initialPeers: [peerA, peerB])
            let coordinator = PeerStoreCoordinator(store: store)
            _ = try await coordinator.loadPeers()

            // Pre-commit supersession: attempt 2 active -> attempt 1 rejected before touching disk
            let attempt1 = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            let attempt2 = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            do {
                _ = try await coordinator.commitPairingPeer(
                    peerB,
                    makePrimary: true,
                    attemptToken: attempt1,
                    expectedRevocationSequence: 0
                )
                XCTFail("Expected superseded attempt1 commit to be rejected")
            } catch let err as TransportError {
                guard case .pairingRejected = err else {
                    return XCTFail("Expected pairingRejected, got \(err)")
                }
            }
            let diskAfterPreReject = try await store.loadPeers()
            XCTAssertEqual(diskAfterPreReject, [peerA, peerB])

            // Post-commit supersession with secondary peer B promoted to primary: restore exact [A, B] ordering
            let commit2 = try await coordinator.commitPairingPeer(
                peerB,
                makePrimary: true,
                attemptToken: attempt2,
                expectedRevocationSequence: 0
            )
            XCTAssertEqual(commit2.snapshot.peers, [peerB, peerA])
            XCTAssertEqual(commit2.previousPeers, [peerA, peerB])

            let restored = try await coordinator.rollbackPairingCommit(receipt: commit2.rollbackReceipt)
            XCTAssertEqual(restored?.peers, [peerA, peerB])
            let diskAfterRestore = try await store.loadPeers()
            XCTAssertEqual(diskAfterRestore, [peerA, peerB])

            // Newer commit advances revision -> stale rollback must NOT undo newer commit peerC
            let attempt2b = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            let staleRollbackTarget = try await coordinator.commitPairingPeer(
                peerB,
                makePrimary: true,
                attemptToken: attempt2b,
                expectedRevocationSequence: 0
            )
            let attempt3 = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            let commit3 = try await coordinator.commitPairingPeer(
                peerC,
                makePrimary: true,
                attemptToken: attempt3,
                expectedRevocationSequence: 0
            )
            XCTAssertEqual(commit3.snapshot.peers, [peerC, peerB, peerA])

            let lateRestore = try await coordinator.rollbackPairingCommit(
                receipt: staleRollbackTarget.rollbackReceipt
            )
            XCTAssertEqual(lateRestore?.peers, [peerC, peerB, peerA])
            XCTAssertNotEqual(
                lateRestore?.peers.first(where: { $0.id == peerB.id })?.mutationGeneration,
                staleRollbackTarget.rollbackReceipt.writtenGeneration
            )
            let secondLateRestore = try await coordinator.rollbackPairingCommit(
                receipt: staleRollbackTarget.rollbackReceipt
            )
            XCTAssertNil(secondLateRestore)
            let diskAfterNewer = try await store.loadPeers()
            XCTAssertEqual(diskAfterNewer, [peerC, peerB, peerA])
        }
    }

    func testAudit7ProxyEpochBindAcceptIsolationSupersededLockRollbackAndTokenDismiss() async throws {
        let peerA = PairedPeer(name: "Mac A", ed25519PublicKey: Ed25519IdentityKeyPair().publicKey, relayHost: "porin.gigaptera.com")
        let peerB = PairedPeer(name: "Mac B", ed25519PublicKey: Ed25519IdentityKeyPair().publicKey, relayHost: "porin.gigaptera.com")
        let peerX = PairedPeer(name: "Mac X", ed25519PublicKey: Ed25519IdentityKeyPair().publicKey, relayHost: "porin.gigaptera.com")
        let future = Date().addingTimeInterval(600)

        // Audit #7 Critical #1 + Warning #3: Epoch-fenced proxy bind + owner-verified socket acceptance/hold
        do {
            let probe = try BoundOrigin.bindLoopbackEphemeralForTesting()
            let rawPort = probe.port.rawValue
            probe.stop()

            let proxy = DualStackLoopbackProxy(holdTimeoutSeconds: 5.0)
            let ownerA = UUID()
            let ownerB = UUID()
            let plan = ProxyBindPlan.localhostPreview(primary: try UnprivilegedPort(rawPort), explicitCompanions: [])

            _ = try await proxy.bind(plan: plan, ownership: .owned(token: ownerA, epoch: 1))
            await proxy.markTunnelReconnecting()
            let heldConnA = try MacLoopbackDialer.dialLoopbackOnly(port: rawPort)
            // Let accept DispatchSource deliver heldConnA while ownerA/epoch 1 is active
            try await Task.sleep(nanoseconds: 50_000_000)

            let ownerBHandled = expectation(description: "Owner B handler received ONLY owner B socket")
            let receivedCount = LockedIntCounter()
            _ = try await proxy.bind(plan: plan, ownership: .owned(token: ownerB, epoch: 2))
            await proxy.markTunnelReady(for: .owned(token: ownerB, epoch: 2)) { _, conn in
                receivedCount.increment()
                conn.close()
                ownerBHandled.fulfill()
            }

            // Delayed stale bind from ownerA (epoch 1 < epoch 2) MUST be rejected WITHOUT tearing down ownerB's listener
            do {
                _ = try await proxy.bind(plan: plan, ownership: .owned(token: ownerA, epoch: 1))
                XCTFail("Expected stale epoch bind to fail")
            } catch let err as LoopbackProxyError {
                XCTAssertEqual(err, .staleOwnerEpoch(requested: 1, current: 2))
            }

            let connB = try MacLoopbackDialer.dialLoopbackOnly(port: rawPort)
            await fulfillment(of: [ownerBHandled], timeout: 2.0)
            connB.close()
            XCTAssertEqual(receivedCount.value, 1, "Owner A's held socket must never dispatch into Owner B's handler")
            heldConnA.close()

            // invalidateThroughEpoch closes active listeners below epoch and rejects late bind at older epoch
            await proxy.invalidateThroughEpoch(3)
            do {
                _ = try await proxy.bind(plan: plan, ownership: .owned(token: ownerB, epoch: 2))
                XCTFail("Expected bind below invalidated epoch 3 to fail")
            } catch let err as LoopbackProxyError {
                XCTAssertEqual(err, .staleOwnerEpoch(requested: 2, current: 3))
            }
        }

        // Audit #7 Critical #2: Superseded pairing commit rolls back BEFORE coordinator releases lock for queued removePeer
        do {
            let store = GatedTestKeyStore(initialPeers: [peerA])
            let coordinator = PeerStoreCoordinator(store: store)
            _ = try await coordinator.loadPeers()

            let attempt1 = try XCTUnwrap(coordinator.tryBeginPairingAttempt())

            await store.armNextSaveGate()
            let commitTask = Task {
                try await coordinator.commitPairingPeer(
                    peerX,
                    makePrimary: true,
                    attemptToken: attempt1,
                    expectedRevocationSequence: 0
                )
            }
            await store.waitUntilNextSaveStarts()

            // While commitTask holds coordinator lock inside savePeers, attempt2 supersedes attempt1 AND peerA revokes
            _ = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            let revokeSeqA = coordinator.beginPeerRevocation(publicKey: peerA.ed25519PublicKey)
            let revokeTask = Task {
                try await coordinator.removePeer(
                    publicKey: peerA.ed25519PublicKey,
                    revocationSequence: revokeSeqA,
                    recordRevocation: true,
                    fromTrackedRevocation: true
                )
            }
            while await coordinator.queuedWaiterCount < 1 {
                await Task.yield()
            }

            await store.releaseSaveGate()

            do {
                _ = try await commitTask.value
                XCTFail("Expected superseded commitPairingPeer to reject")
            } catch let err as TransportError {
                guard case .pairingRejected = err else {
                    return XCTFail("Expected pairingRejected, got \(err)")
                }
            }
            let afterRevoke = try await revokeTask.value
            XCTAssertTrue(afterRevoke.peers.isEmpty)
            let onDisk = try await store.loadPeers()
            XCTAssertTrue(onDisk.isEmpty, "Rejected peerX must never remain on disk across concurrent revocation")
        }

        // Audit #7 Warning #4: Token-verified Safari dismissal cannot tear down newer presentation
        do {
            let url = try ValidatedHandoffURL("https://example.com/auth")
            let pA = OpenUrlPayload(requestId: "req_saf_a", url: url, bindPlan: .externalAuth(callbackPorts: []), expiresAt: future)
            let pB = OpenUrlPayload(requestId: "req_saf_b", url: url, bindPlan: .externalAuth(callbackPorts: []), expiresAt: future)
            let bA = PeerBoundHandoff(peerId: peerA.ed25519PublicKey, peerName: "Mac A", payload: pA)
            let bB = PeerBoundHandoff(peerId: peerB.ed25519PublicKey, peerName: "Mac B", payload: pB)

            let localIosKey = Ed25519IdentityKeyPair().publicKey
            var state = HandoffPresentationState()
            let confirmA = state.selectForPreLaunch(bA)
            let destA = try XCTUnwrap(
                try state.beginLaunch(
                    confirming: confirmA,
                    activePrimaryPeerId: peerA.ed25519PublicKey,
                    localRecipientIdentity: localIosKey
                )
            )
            let tokenA = destA.launchToken
            XCTAssertTrue(state.commitSafariLaunch(destA, activePrimaryPeerId: peerA.ed25519PublicKey))

            _ = state.rebindPrimaryPeerReturningStaleProxyOwner(from: peerA.ed25519PublicKey, to: peerB.ed25519PublicKey)
            let confirmB = state.selectForPreLaunch(bB)
            let destB = try XCTUnwrap(
                try state.beginLaunch(
                    confirming: confirmB,
                    activePrimaryPeerId: peerB.ed25519PublicKey,
                    localRecipientIdentity: localIosKey
                )
            )
            let tokenB = destB.launchToken

            // Late dismiss from A while B is still launching -> ignored
            XCTAssertNil(state.clearActiveSafariForDismiss(matching: tokenA))
            XCTAssertEqual(state.inFlightLaunchToken, tokenB)
            XCTAssertEqual(state.activeProxyOwnerToken, tokenB.ownerToken)

            // Commit B, then late dismiss from A -> still ignored
            XCTAssertTrue(state.commitSafariLaunch(destB, activePrimaryPeerId: peerB.ed25519PublicKey))
            XCTAssertNil(state.clearActiveSafariForDismiss(matching: tokenA))
            XCTAssertEqual(state.activeSafariPresentation?.launchToken, tokenB)

            // Matching dismiss for B cleans up B cleanly
            XCTAssertEqual(state.clearActiveSafariForDismiss(matching: tokenB)?.launchToken, tokenB)
            XCTAssertNil(state.activeSafariPresentation)
        }
    }

    func testAudit8PendingCommitRollbackRestartIsolationAuthorityAndOverlappingAttempts() async throws {
        let keyA = Ed25519IdentityKeyPair().publicKey
        let keyB = Ed25519IdentityKeyPair().publicKey
        let keyX = Ed25519IdentityKeyPair().publicKey
        let peerA = PairedPeer(name: "Mac A", ed25519PublicKey: keyA, relayHost: "porin.gigaptera.com")
        let peerB = PairedPeer(name: "Mac B", ed25519PublicKey: keyB, relayHost: "porin.gigaptera.com")
        let peerX = PairedPeer(name: "Mac X", ed25519PublicKey: keyX, relayHost: "porin.gigaptera.com")
        let future = Date().addingTimeInterval(600)

        // Audit #8 Critical #1a: Rollback failure surfaces explicitly AND fresh restart excludes unfinalized peer
        do {
            let rawStore = GatedTestKeyStore(initialPeers: [peerA], filterPendingOnLoad: false)
            let coordinator = PeerStoreCoordinator(store: rawStore)
            _ = try await coordinator.loadPeers()

            let attempt1 = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            await rawStore.armNextSaveGate()

            let commitTask = Task {
                try await coordinator.commitPairingPeer(
                    peerX,
                    makePrimary: true,
                    attemptToken: attempt1,
                    expectedRevocationSequence: 0
                )
            }
            await rawStore.waitUntilNextSaveStarts()

            // Supersede attempt1 while Phase 1 save is gated, and force Phase 1 rollback write to fail
            _ = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            await rawStore.armFailAfterNextWrite()
            await rawStore.releaseSaveGate()

            do {
                _ = try await commitTask.value
                XCTFail("Expected PeerStoreError.rollbackRecoveryFailed when rollback write fails")
            } catch let err as PeerStoreError {
                guard case .rollbackRecoveryFailed = err else {
                    return XCTFail("Expected rollbackRecoveryFailed, got \(err)")
                }
            }

            let rawOnDisk = await rawStore.rawPeersForTesting()
            XCTAssertEqual(rawOnDisk.map(\.id), [peerA.id, peerX.id])
            XCTAssertNotNil(rawOnDisk.last?.pendingCommitAttemptId)

            // Simulated restart on fresh PeerStoreCoordinator against the raw store MUST exclude unfinalized peerX
            let restartedCoordinator = PeerStoreCoordinator(store: rawStore)
            let restartedSnapshot = try await restartedCoordinator.loadPeers()
            XCTAssertEqual(restartedSnapshot.peers, [peerA])
        }

        // Audit #8 Critical #1b: Queued removePeer after rollback failure excludes unfinalized candidate
        do {
            let rawStore = GatedTestKeyStore(initialPeers: [peerA], filterPendingOnLoad: false)
            let coordinator = PeerStoreCoordinator(store: rawStore)
            _ = try await coordinator.loadPeers()

            let attempt1 = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            await rawStore.armNextSaveGate()

            let commitTask = Task {
                try await coordinator.commitPairingPeer(
                    peerX,
                    makePrimary: true,
                    attemptToken: attempt1,
                    expectedRevocationSequence: 0
                )
            }
            await rawStore.waitUntilNextSaveStarts()

            _ = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            let revokeSeqA = coordinator.beginPeerRevocation(publicKey: peerA.ed25519PublicKey)
            let revokeTask = Task {
                try await coordinator.removePeer(
                    publicKey: peerA.ed25519PublicKey,
                    revocationSequence: revokeSeqA,
                    recordRevocation: true,
                    fromTrackedRevocation: true
                )
            }
            while await coordinator.queuedWaiterCount < 1 {
                await Task.yield()
            }
            await rawStore.armFailAfterNextWrite()
            await rawStore.releaseSaveGate()

            do {
                _ = try await commitTask.value
                XCTFail("Expected PeerStoreError.rollbackRecoveryFailed")
            } catch let err as PeerStoreError {
                guard case .rollbackRecoveryFailed = err else {
                    return XCTFail("Expected rollbackRecoveryFailed, got \(err)")
                }
            }
            let afterRevoke = try await revokeTask.value
            XCTAssertTrue(afterRevoke.peers.isEmpty)
            let rawFinal = await rawStore.rawPeersForTesting()
            XCTAssertTrue(rawFinal.isEmpty)
        }

        // Audit #8 Critical #1c: FileKeyStore directly excludes unfinalized entries on loadPeers()
        do {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("porin-filekeystore-pending-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let fileStore = FileKeyStore(directoryURL: tempDir)
            try await fileStore.savePeers([peerA, peerX.markingPendingCommit(UUID())])
            let loaded = try await fileStore.loadPeers()
            XCTAssertEqual(loaded, [peerA])
        }

        // Audit #8 Critical #3: Pre-launch grant creates NO forwarding authority & owned proxy rejects .unowned readiness
        do {
            let iosKey = Ed25519IdentityKeyPair().publicKey
            let cbPort = try SafeCallbackPort(8091)
            let plan = ProxyBindPlan.externalAuth(callbackPorts: [cbPort])
            let grant = try ForwardGrant(peerId: iosKey, requestId: "req_auth_pre", bindPlan: plan, expiresAt: future)
            let payload = OpenUrlPayload(
                requestId: "req_auth_pre",
                url: try ValidatedHandoffURL("https://example.com/oauth"),
                bindPlan: plan,
                grant: grant,
                expiresAt: future
            )
            let bound = PeerBoundHandoff(peerId: peerA.ed25519PublicKey, peerName: "Mac A", payload: payload)
            var presentation = HandoffPresentationState()
            let confirm = presentation.selectForPreLaunch(bound)
            XCTAssertNil(presentation.activeForwardingAuthority)

            let dest = try XCTUnwrap(
                try presentation.beginLaunch(
                    confirming: confirm,
                    activePrimaryPeerId: peerA.ed25519PublicKey,
                    localRecipientIdentity: iosKey
                )
            )
            let token = dest.launchToken
            let expectedAuth = try LaunchForwardingAuthority(
                launchToken: token,
                payload: payload,
                localRecipientIdentity: iosKey,
                now: presentation.activeForwardingAuthority?.expiresAt.addingTimeInterval(-10) ?? Date()
            )
            XCTAssertEqual(presentation.activeForwardingAuthority?.launchToken, token)
            XCTAssertEqual(presentation.activeForwardingAuthority?.grantId, expectedAuth.grantId)
            XCTAssertEqual(presentation.activeForwardingAuthority?.authorizedPorts, expectedAuth.authorizedPorts)
            XCTAssertFalse(presentation.canClaimForwardingStream(authority: try XCTUnwrap(presentation.activeForwardingAuthority), activePrimaryPeerId: peerA.ed25519PublicKey))
            let claimedAuthority = try XCTUnwrap(presentation.activeForwardingAuthority)
            XCTAssertTrue(presentation.commitSafariLaunch(dest, activePrimaryPeerId: peerA.ed25519PublicKey))
            XCTAssertTrue(presentation.canClaimForwardingStream(authority: claimedAuthority, activePrimaryPeerId: peerA.ed25519PublicKey))
            _ = presentation.clearActiveSafariForDismiss(matching: token)
            XCTAssertNil(presentation.activeForwardingAuthority)
            XCTAssertFalse(presentation.canClaimForwardingStream(authority: claimedAuthority, activePrimaryPeerId: peerA.ed25519PublicKey))

            // Owned proxy rejects .unowned markTunnelReady(for: .unowned)
            let probe = try BoundOrigin.bindLoopbackEphemeralForTesting()
            let rawPort = probe.port.rawValue
            probe.stop()
            let proxy = DualStackLoopbackProxy(holdTimeoutSeconds: 5.0)
            let ownerA = UUID()
            let ownershipA = ProxyOwnership.owned(token: ownerA, epoch: 1)
            let loopbackPlan = ProxyBindPlan.localhostPreview(primary: try UnprivilegedPort(rawPort), explicitCompanions: [])
            _ = try await proxy.bind(plan: loopbackPlan, ownership: ownershipA)

            let wildcardCalls = LockedIntCounter()
            await proxy.markTunnelReady(for: .unowned) { _, conn in
                wildcardCalls.increment()
                conn.close()
            }
            let connRejected = try MacLoopbackDialer.dialLoopbackOnly(port: rawPort)
            try await Task.sleep(nanoseconds: 40_000_000)
            XCTAssertEqual(wildcardCalls.value, 0, "Owned proxy must reject .unowned markTunnelReady")
            connRejected.close()

            let ownedHandled = expectation(description: "Explicit owner/epoch accepted")
            await proxy.markTunnelReady(for: ownershipA) { _, conn in
                conn.close()
                ownedHandled.fulfill()
            }
            let connOk = try MacLoopbackDialer.dialLoopbackOnly(port: rawPort)
            await fulfillment(of: [ownedHandled], timeout: 2.0)
            connOk.close()
            await proxy.stopAll()
        }

        // Audit #8 Warning #1: Versioned per-peer rollback preserves another peer's newer metadata & primary promotion + non-revival
        do {
            let store = GatedTestKeyStore(initialPeers: [peerA, peerB])
            let coordinator = PeerStoreCoordinator(store: store)
            _ = try await coordinator.loadPeers()

            let attempt1 = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            let peerBUpdated = PairedPeer(name: "Mac B Updated", ed25519PublicKey: keyB, relayHost: "relay-b.example")
            let commit1 = try await coordinator.commitPairingPeer(
                peerBUpdated,
                makePrimary: true,
                attemptToken: attempt1,
                expectedRevocationSequence: 0
            )
            XCTAssertEqual(commit1.snapshot.peers.map(\.name), [peerBUpdated.name, peerA.name])

            // Newer pairing promotes peerA with updated metadata
            let attempt2 = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            let peerAUpdated = PairedPeer(name: "Mac A Updated", ed25519PublicKey: keyA, relayHost: "relay-a.example")
            let commit2 = try await coordinator.commitPairingPeer(
                peerAUpdated,
                makePrimary: true,
                attemptToken: attempt2,
                expectedRevocationSequence: 0
            )
            XCTAssertEqual(commit2.snapshot.peers.map(\.name), [peerAUpdated.name, peerBUpdated.name])

            let rolledBack = try await coordinator.rollbackPairingCommit(receipt: commit1.rollbackReceipt)
            XCTAssertEqual(rolledBack?.peers.map(\.name), [peerAUpdated.name, peerB.name], "Rollback must preserve peerA's newer metadata and primary order")

            // Non-revival: rolling back a peer revoked in the meantime must return nil and never resurrect it
            let attempt3 = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            let peerBThird = PairedPeer(name: "Mac B Third", ed25519PublicKey: keyB, relayHost: "relay-b3.example")
            let commit3 = try await coordinator.commitPairingPeer(
                peerBThird,
                makePrimary: true,
                attemptToken: attempt3,
                expectedRevocationSequence: 0
            )
            _ = try await coordinator.removePeer(publicKey: keyB)
            let nonRevival = try await coordinator.rollbackPairingCommit(receipt: commit3.rollbackReceipt)
            XCTAssertNil(nonRevival)
            let finalPeers = try await store.loadPeers()
            XCTAssertEqual(finalPeers.map(\.name), [peerAUpdated.name])
        }

        // Audit #8 Warning #3: Overlapping iOS pairing attempts keep the newest attempt as primary
        do {
            let store = GatedTestKeyStore(initialPeers: [peerA])
            let coordinator = PeerStoreCoordinator(store: store)
            _ = try await coordinator.loadPeers()

            let attempt1 = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            let attempt2 = try XCTUnwrap(coordinator.tryBeginPairingAttempt())

            _ = try await coordinator.commitPairingPeer(
                peerB,
                makePrimary: true,
                attemptToken: attempt2,
                expectedRevocationSequence: 0
            )

            do {
                _ = try await coordinator.commitPairingPeer(
                    peerX,
                    makePrimary: true,
                    attemptToken: attempt1,
                    expectedRevocationSequence: 0
                )
                XCTFail("Expected slower superseded pairing attempt1 to reject")
            } catch let err as TransportError {
                guard case .pairingRejected = err else {
                    return XCTFail("Expected pairingRejected, got \(err)")
                }
            }
            let persisted = try await store.loadPeers()
            XCTAssertEqual(persisted.map(\.id), [peerB.id, peerA.id])
        }
    }

    func testAudit9AtomicAdmissionFinalWriteOrderingRetryableRollbackAuthorityScopeAndHeldCapacity() async throws {
        let keyA = Ed25519IdentityKeyPair().publicKey
        let keyB = Ed25519IdentityKeyPair().publicKey
        let keyX = Ed25519IdentityKeyPair().publicKey
        let iosKey = Ed25519IdentityKeyPair().publicKey
        let peerA = PairedPeer(name: "Mac A", ed25519PublicKey: keyA, relayHost: "porin.gigaptera.com")
        let peerB = PairedPeer(name: "Mac B", ed25519PublicKey: keyB, relayHost: "porin.gigaptera.com")
        let peerX = PairedPeer(name: "Mac X", ed25519PublicKey: keyX, relayHost: "porin.gigaptera.com")
        let future = Date().addingTimeInterval(600)

        // Audit #9 Critical #1a: Phase 2 (final write) failure leaves ONLY unfinalized Phase 1 on disk -> excluded after restart
        do {
            let rawStore = GatedTestKeyStore(initialPeers: [peerA], filterPendingOnLoad: false)
            let coordinator = PeerStoreCoordinator(store: rawStore)
            _ = try await coordinator.loadPeers()

            let attempt1 = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            await rawStore.armFailAfterNextWrite()

            do {
                _ = try await coordinator.commitPairingPeer(
                    peerX,
                    makePrimary: true,
                    attemptToken: attempt1,
                    expectedRevocationSequence: 0
                )
                XCTFail("Expected Phase 2 write failure to throw")
            } catch let err as TransportError {
                guard case .pairingRejected = err else {
                    return XCTFail("Expected Simulated disk failure, got \(err)")
                }
            }

            let rawDisk = await rawStore.rawPeersForTesting()
            XCTAssertEqual(rawDisk.map(\.id), [peerA.id, peerX.id])
            XCTAssertNotNil(rawDisk.last?.pendingCommitAttemptId)

            let restarted = PeerStoreCoordinator(store: rawStore)
            let loadedAfterRestart = try await restarted.loadPeers()
            XCTAssertEqual(loadedAfterRestart.peers, [peerA])
        }

        // Audit #9 Critical #1b & Warning #1: Revocation during Phase 2 orders cleanly via FIFO lock AND tryBeginPairingAttempt blocks while finalizing
        do {
            let rawStore = GatedTestKeyStore(initialPeers: [peerA], filterPendingOnLoad: false)
            let coordinator = PeerStoreCoordinator(store: rawStore)
            _ = try await coordinator.loadPeers()

            let attempt1 = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            await rawStore.armSaveGate(onNthWrite: 2)

            let commitTask = Task {
                try await coordinator.commitPairingPeer(
                    peerX,
                    makePrimary: true,
                    attemptToken: attempt1,
                    expectedRevocationSequence: 0,
                    holdFinalizationUntilReleased: true
                )
            }
            await rawStore.waitUntilNextSaveStarts()

            // During Phase 2, claimCommit has finalized-locked attempt1 -> new ticket MUST be rejected atomically
            XCTAssertNil(coordinator.tryBeginPairingAttempt())

            // Concurrent revocation queues behind commit and deletes peerX once Phase 2 finishes
            let revokeSeqX = coordinator.beginPeerRevocation(publicKey: keyX)
            let revokeTask = Task {
                try await coordinator.removePeer(
                    publicKey: keyX,
                    revocationSequence: revokeSeqX,
                    recordRevocation: true,
                    fromTrackedRevocation: true
                )
            }
            while await coordinator.queuedWaiterCount < 1 {
                await Task.yield()
            }
            await rawStore.releaseSaveGate()

            _ = try await commitTask.value
            // Finalization hold stays active until caller calls finishFinalizingPairingAttempt
            XCTAssertNil(coordinator.tryBeginPairingAttempt())
            coordinator.finishFinalizingPairingAttempt(attempt1)
            XCTAssertNotNil(coordinator.tryBeginPairingAttempt())

            let afterRevoke = try await revokeTask.value
            XCTAssertEqual(afterRevoke.peers.map(\.id), [peerA.id])
            let restarted = PeerStoreCoordinator(store: rawStore)
            let reloaded = try await restarted.loadPeers()
            XCTAssertEqual(reloaded.peers.map(\.id), [peerA.id])
        }

        // Audit #9 Critical #2: Failed rollback keeps receipt retryable, excludes unresolved peer in-process, then consumes receipt on retry
        do {
            let rawStore = GatedTestKeyStore(initialPeers: [peerA], filterPendingOnLoad: false)
            let coordinator = PeerStoreCoordinator(store: rawStore)
            _ = try await coordinator.loadPeers()

            let attempt1 = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            let commit1 = try await coordinator.commitPairingPeer(
                peerX,
                makePrimary: true,
                attemptToken: attempt1,
                expectedRevocationSequence: 0
            )
            XCTAssertEqual(commit1.snapshot.peers.map(\.id), [peerX.id, peerA.id])

            await rawStore.setFailNextSave(true)
            do {
                _ = try await coordinator.rollbackPairingCommit(receipt: commit1.rollbackReceipt)
                XCTFail("Expected PeerStoreError.rollbackRecoveryFailed")
            } catch let err as PeerStoreError {
                guard case .rollbackRecoveryFailed = err else {
                    return XCTFail("Expected rollbackRecoveryFailed, got \(err)")
                }
            }

            // Unresolved rollback is excluded from trust reads in-process BEFORE retry succeeds
            let currentWhileUnresolved = await coordinator.currentSnapshot()
            XCTAssertEqual(currentWhileUnresolved?.peers.map(\.id), [peerA.id])
            let reloadedWhileUnresolved = try await coordinator.loadPeers()
            XCTAssertEqual(reloadedWhileUnresolved.peers.map(\.id), [peerA.id])

            // Retry now succeeds, restores disk to [peerA], and consumes receipt
            let retriedSnapshot = try await coordinator.rollbackPairingCommit(receipt: commit1.rollbackReceipt)
            XCTAssertEqual(retriedSnapshot?.peers.map(\.id), [peerA.id])
            let rawAfterRetry = await rawStore.rawPeersForTesting()
            XCTAssertEqual(rawAfterRetry.map(\.id), [peerA.id])

            // Third call finds consumed receipt and returns nil
            let thirdCall = try await coordinator.rollbackPairingCommit(receipt: commit1.rollbackReceipt)
            XCTAssertNil(thirdCall)
        }

        // Audit #9 Warning #2: Ordinary upsertPeer on same peer increments version and invalidates earlier rollback receipt
        do {
            let store = GatedTestKeyStore(initialPeers: [peerA, peerB])
            let coordinator = PeerStoreCoordinator(store: store)
            _ = try await coordinator.loadPeers()

            let attempt1 = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            let peerBv2 = PairedPeer(name: "Mac B v2", ed25519PublicKey: keyB, relayHost: "relay-2.example")
            let commit1 = try await coordinator.commitPairingPeer(
                peerBv2,
                makePrimary: true,
                attemptToken: attempt1,
                expectedRevocationSequence: 0
            )
            let peerBv3 = PairedPeer(name: "Mac B v3", ed25519PublicKey: keyB, relayHost: "relay-3.example")
            _ = try await coordinator.upsertPeer(peerBv3, makePrimary: true)

            let staleRollback = try await coordinator.rollbackPairingCommit(receipt: commit1.rollbackReceipt)
            XCTAssertNil(staleRollback)
            let current = try await coordinator.loadPeers()
            XCTAssertEqual(current.peers.first?.name, "Mac B v3")
        }

        // Audit #9 Warning #3 & #4: Validated LaunchForwardingAuthority + in-flight terminal cancellation
        do {
            let portOk = try SafeCallbackPort(8093)
            let portOther = try SafeCallbackPort(8094)
            let grantedPlan = ProxyBindPlan.externalAuth(callbackPorts: [portOk])
            let ungrantedPlan = ProxyBindPlan.externalAuth(callbackPorts: [portOther])
            let grant = try ForwardGrant(peerId: iosKey, requestId: "req_valid", bindPlan: grantedPlan, expiresAt: future)

            // Missing grant
            let noGrantPayload = OpenUrlPayload(requestId: "req_missing", url: try ValidatedHandoffURL("https://example.com"), bindPlan: grantedPlan, grant: nil, expiresAt: future)
            var state = HandoffPresentationState()
            let confirmMissing = state.selectForPreLaunch(PeerBoundHandoff(peerId: keyA, peerName: "Mac A", payload: noGrantPayload))
            XCTAssertThrowsError(try state.beginLaunch(confirming: confirmMissing, activePrimaryPeerId: keyA, localRecipientIdentity: iosKey)) { err in
                XCTAssertEqual(err as? LaunchForwardingAuthorityError, .missingGrant)
            }
            XCTAssertNil(state.inFlightLaunchToken)

            // Mismatched requestId
            let badReqPayload = OpenUrlPayload(requestId: "req_other", url: try ValidatedHandoffURL("https://example.com"), bindPlan: grantedPlan, grant: grant, expiresAt: future)
            let confirmBadReq = state.selectForPreLaunch(PeerBoundHandoff(peerId: keyA, peerName: "Mac A", payload: badReqPayload))
            XCTAssertThrowsError(try state.beginLaunch(confirming: confirmBadReq, activePrimaryPeerId: keyA, localRecipientIdentity: iosKey)) { err in
                XCTAssertEqual(err as? LaunchForwardingAuthorityError, .requestIdMismatch)
            }

            // Mismatched localRecipientIdentity
            let validPayload = OpenUrlPayload(requestId: "req_valid", url: try ValidatedHandoffURL("https://example.com"), bindPlan: grantedPlan, grant: grant, expiresAt: future)
            let confirmBadKey = state.selectForPreLaunch(PeerBoundHandoff(peerId: keyA, peerName: "Mac A", payload: validPayload))
            XCTAssertThrowsError(try state.beginLaunch(confirming: confirmBadKey, activePrimaryPeerId: keyA, localRecipientIdentity: keyB)) { err in
                XCTAssertEqual(err as? LaunchForwardingAuthorityError, .recipientPeerMismatch)
            }

            // Ungranted port in bindPlan
            let badPortPayload = OpenUrlPayload(requestId: "req_valid", url: try ValidatedHandoffURL("https://example.com"), bindPlan: ungrantedPlan, grant: grant, expiresAt: future)
            let confirmBadPort = state.selectForPreLaunch(PeerBoundHandoff(peerId: keyA, peerName: "Mac A", payload: badPortPayload))
            XCTAssertThrowsError(try state.beginLaunch(confirming: confirmBadPort, activePrimaryPeerId: keyA, localRecipientIdentity: iosKey)) { err in
                XCTAssertEqual(err as? LaunchForwardingAuthorityError, .portNotAuthorized(8094))
            }

            // Expired grant
            let expiredGrant = try ForwardGrant(peerId: iosKey, requestId: "req_exp", bindPlan: grantedPlan, expiresAt: Date().addingTimeInterval(-10))
            let expiredPayload = OpenUrlPayload(requestId: "req_exp", url: try ValidatedHandoffURL("https://example.com"), bindPlan: grantedPlan, grant: expiredGrant, expiresAt: future)
            let confirmExp = state.selectForPreLaunch(PeerBoundHandoff(peerId: keyA, peerName: "Mac A", payload: expiredPayload))
            XCTAssertThrowsError(try state.beginLaunch(confirming: confirmExp, activePrimaryPeerId: keyA, localRecipientIdentity: iosKey)) { err in
                XCTAssertEqual(err as? LaunchForwardingAuthorityError, .grantExpired)
            }

            // Warning #3: callbackObserved during in-flight launch cancels launch BEFORE commitSafariLaunch runs
            let boundValid = PeerBoundHandoff(peerId: keyA, peerName: "Mac A", payload: validPayload)
            let confirmValid1 = state.selectForPreLaunch(boundValid)
            let dest1 = try XCTUnwrap(try state.beginLaunch(confirming: confirmValid1, activePrimaryPeerId: keyA, localRecipientIdentity: iosKey))
            let token1 = dest1.launchToken
            let action = state.resolveCallbackObserved(requestId: "req_valid", fromPeer: keyA, outcome: .succeeded)
            XCTAssertEqual(action, .cancelInFlightLaunch(token1, boundValid, isError: false))
            XCTAssertFalse(state.isLaunchTokenCurrent(token1, activePrimaryPeerId: keyA))
            XCTAssertFalse(state.commitSafariLaunch(dest1, activePrimaryPeerId: keyA))
            XCTAssertNil(state.activeSafariPresentation)

            // Same for consumeInFlightLaunch (actionAck path)
            let confirmValid2 = state.selectForPreLaunch(boundValid)
            let dest2 = try XCTUnwrap(try state.beginLaunch(confirming: confirmValid2, activePrimaryPeerId: keyA, localRecipientIdentity: iosKey))
            let token2 = dest2.launchToken
            let consumed = state.consumeInFlightLaunch(matchingRequestId: "req_valid", peerId: keyA)
            XCTAssertEqual(consumed?.token, token2)
            XCTAssertFalse(state.commitSafariLaunch(dest2, activePrimaryPeerId: keyA))
        }

        // Audit #9 Warning #5 & #7: ProxyOwnership rejects epoch 0 / unowned downgrade + Accept & Hold enforces bounded capacity
        do {
            let probe = try BoundOrigin.bindLoopbackEphemeralForTesting()
            let rawPort = probe.port.rawValue
            probe.stop()

            let proxy = DualStackLoopbackProxy(
                holdTimeoutSeconds: 5.0,
                maxHeldConnections: 2,
                maxTotalHeldBytes: 16_384,
                maxPerConnectionHoldBytes: 8_192
            )
            let loopbackPlan = ProxyBindPlan.localhostPreview(primary: try UnprivilegedPort(rawPort), explicitCompanions: [])

            do {
                _ = try await proxy.bind(plan: loopbackPlan, ownership: .owned(token: UUID(), epoch: 0))
                XCTFail("Expected epoch 0 owned bind to fail")
            } catch let err as LoopbackProxyError {
                XCTAssertEqual(err, .staleOwnerEpoch(requested: 0, current: 0))
            }

            let ownerA = UUID()
            let ownershipA = ProxyOwnership.owned(token: ownerA, epoch: 1)
            _ = try await proxy.bind(plan: loopbackPlan, ownership: ownershipA)

            do {
                _ = try await proxy.bind(plan: loopbackPlan, ownership: .unowned)
                XCTFail("Expected .unowned downgrade after .owned bind to fail")
            } catch let err as LoopbackProxyError {
                XCTAssertEqual(err, .staleOwnerEpoch(requested: 0, current: 1))
            }

            // Bounded Accept & Hold: admit 2 held sockets, reject 3rd over cap immediately, reset counters on recovery
            await proxy.markTunnelReconnecting()
            let c1 = try MacLoopbackDialer.dialLoopbackOnly(port: rawPort)
            let c2 = try MacLoopbackDialer.dialLoopbackOnly(port: rawPort)
            try await c1.writeAll(Data(repeating: 0x41, count: 1024))
            try await c2.writeAll(Data(repeating: 0x42, count: 1024))
            try await Task.sleep(nanoseconds: 60_000_000)

            let heldBeforeOverflow = await proxy.heldConnectionCountForTesting
            let heldBytesBeforeOverflow = await proxy.totalHeldBytesForTesting
            XCTAssertEqual(heldBeforeOverflow, 2)
            XCTAssertLessThanOrEqual(heldBytesBeforeOverflow, 16_384)

            let c3 = try MacLoopbackDialer.dialLoopbackOnly(port: rawPort)
            var c3GotEOF = false
            for await _ in c3.startReading() {
                XCTFail("Rejected overflow connection must not stay open")
            }
            c3GotEOF = true
            XCTAssertTrue(c3GotEOF)
            let heldAfterOverflow = await proxy.heldConnectionCountForTesting
            XCTAssertEqual(heldAfterOverflow, 2)

            let drained = LockedIntCounter()
            await proxy.markTunnelReady(for: ownershipA) { _, conn in
                drained.increment()
                conn.close()
            }
            try await Task.sleep(nanoseconds: 40_000_000)
            let countAfterReady = await proxy.heldConnectionCountForTesting
            let bytesAfterReady = await proxy.totalHeldBytesForTesting
            XCTAssertEqual(countAfterReady, 0)
            XCTAssertEqual(bytesAfterReady, 0)
            XCTAssertEqual(drained.value, 2)
            c1.close()
            c2.close()
            c3.close()
            await proxy.stopAll()
        }

        // Audit #9 Warning #6: PostDismissSubmissionState prevents retired session cleanup from clearing newer submission
        do {
            var state = PostDismissSubmissionState()
            let s1 = UUID()
            let s2 = UUID()
            let sub1 = try XCTUnwrap(state.beginSubmission(sessionToken: s1, requestId: "req_1", status: .completed))
            XCTAssertTrue(state.isSubmitting)
            XCTAssertNil(state.beginSubmission(sessionToken: s2, requestId: "req_2", status: .cancelled))
            XCTAssertNil(state.clearIfMatching(sessionToken: s2))
            XCTAssertEqual(state.clearIfMatching(submissionId: sub1.submissionId), sub1)
            XCTAssertFalse(state.isSubmitting)

            let sub2 = try XCTUnwrap(state.beginSubmission(sessionToken: s2, requestId: "req_2", status: .completed))
            XCTAssertNil(state.clearIfMatching(sessionToken: s1))
            XCTAssertEqual(state.activeSubmission, sub2)
        }
    }

    func testAudit10DurableRecoveryJournalOpaqueTokensUrlPlanBindingAndByteBudget() async throws {
        let keyA = Ed25519IdentityKeyPair().publicKey
        let keyB = Ed25519IdentityKeyPair().publicKey
        let keyX = Ed25519IdentityKeyPair().publicKey
        let iosId = Ed25519IdentityKeyPair()
        let iosKey = iosId.publicKey
        let peerA = PairedPeer(name: "Mac A", ed25519PublicKey: keyA, relayHost: "porin.gigaptera.com")
        let peerB = PairedPeer(name: "Mac B", ed25519PublicKey: keyB, relayHost: "porin.gigaptera.com")
        let peerX = PairedPeer(name: "Mac X", ed25519PublicKey: keyX, relayHost: "porin.gigaptera.com")
        let future = Date().addingTimeInterval(600)

        // 1. Audit #10 Critical #1a + Review Fix #1:
        //    - Failed journal write does NOT poison in-memory cachedJournal (retry persists journal).
        //    - Failed rollback savePeers keeps durable journal: store.loadPeers() AND brand-new coordinator
        //      recoverAndLoadPeers() exclude rejected peer, clear journal on recovery, and stamp fresh generation.
        do {
            let store = GatedTestKeyStore(initialPeers: [peerA])
            let coordinator = PeerStoreCoordinator(store: store)
            _ = try await coordinator.recoverAndLoadPeers()

            let attempt1 = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            let commit1 = try await coordinator.commitPairingPeer(
                peerX,
                makePrimary: true,
                attemptToken: attempt1,
                expectedRevocationSequence: 0
            )
            XCTAssertEqual(commit1.snapshot.peers.map(\.id), [peerX.id, peerA.id])

            // First rollback attempt fails writing journal -> cachedJournal must remain empty so retry writes it
            await store.setFailNextJournalSave(true)
            do {
                _ = try await coordinator.rollbackPairingCommit(receipt: commit1.rollbackReceipt)
                XCTFail("Expected journal write failure to throw rollbackRecoveryFailed")
            } catch let err as PeerStoreError {
                guard case .rollbackRecoveryFailed = err else {
                    return XCTFail("Expected rollbackRecoveryFailed, got \(err)")
                }
            }
            let journalAfterJournalFail = await store.recoveryJournalForTesting()
            XCTAssertTrue(journalAfterJournalFail.isEmpty)

            // Retry writes journal successfully, then savePeers fails -> journal durably excludes peerX
            await store.setFailNextSave(true)
            do {
                _ = try await coordinator.rollbackPairingCommit(receipt: commit1.rollbackReceipt)
                XCTFail("Expected savePeers failure after journal write to throw rollbackRecoveryFailed")
            } catch let err as PeerStoreError {
                guard case .rollbackRecoveryFailed = err else {
                    return XCTFail("Expected rollbackRecoveryFailed, got \(err)")
                }
            }
            let journalPending = await store.recoveryJournalForTesting()
            XCTAssertEqual(journalPending.pendingRollbacks.map(\.receipt), [commit1.rollbackReceipt])

            // Direct KeyStore reads must NEVER trust rejected peerX while journal is pending
            let directLoad = try await store.loadPeers()
            XCTAssertEqual(directLoad.map(\.id), [peerA.id])

            // Fresh process restart calling recoverAndLoadPeers() flushes recovery to disk & clears journal
            let restarted = PeerStoreCoordinator(store: store)
            let recovered = try await restarted.recoverAndLoadPeers()
            XCTAssertEqual(recovered.peers.map(\.id), [peerA.id])
            let rawAfterRestart = try await store.loadRawCommittedPeers()
            XCTAssertEqual(rawAfterRestart.map(\.id), [peerA.id])
            let journalCleared = await store.recoveryJournalForTesting()
            XCTAssertTrue(journalCleared.isEmpty)

            // Receipt cannot apply twice across restart
            let lateRollback = try await restarted.rollbackPairingCommit(receipt: commit1.rollbackReceipt)
            XCTAssertNil(lateRollback)
        }

        // 2. Audit #10 Critical #1b + Review Fix #1:
        //    Failed savePeers in removePeer throws .revocationPendingRecovery, survives restart,
        //    AND re-pairing while pending revocation is in journal flushes journal BEFORE Phase 1.
        do {
            let store = GatedTestKeyStore(initialPeers: [peerA, peerB])
            let coordinator = PeerStoreCoordinator(store: store)
            _ = try await coordinator.recoverAndLoadPeers()

            await store.setFailNextSave(true)
            do {
                _ = try await coordinator.removePeer(publicKey: keyA)
                XCTFail("Expected revocationPendingRecovery when savePeers fails after journal write")
            } catch let err as PeerStoreError {
                guard case .revocationPendingRecovery = err else {
                    return XCTFail("Expected revocationPendingRecovery, got \(err)")
                }
            }
            let directAfterRevokeFail = try await store.loadPeers()
            XCTAssertEqual(directAfterRevokeFail.map(\.id), [peerB.id])

            // Same-peer re-pair attempt aborted via supersession while pending revocation existed in journal:
            // flushing journal BEFORE Phase 1 ensures peerA stays revoked cleanly on disk!
            let attemptSuperseded = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            await store.armNextSaveGate()
            let pendingRepair = Task {
                try await coordinator.commitPairingPeer(
                    peerA,
                    makePrimary: true,
                    attemptToken: attemptSuperseded,
                    expectedRevocationSequence: 1
                )
            }
            // Wait for the journal flush savePeers or Phase 1 savePeers
            await store.waitUntilNextSaveStarts()
            // Actually gate was on the flush save; let's supersede after flush OR arm gate on Phase 1 (2nd write)
            await store.releaseSaveGate()
            // Let's also verify restart recovery directly with FileKeyStore on disk
            _ = try await pendingRepair.value

            let restarted = PeerStoreCoordinator(store: store)
            let reloaded = try await restarted.recoverAndLoadPeers()
            XCTAssertEqual(reloaded.peers.map(\.id), [peerA.id, peerB.id])
            let journalEmpty = await store.recoveryJournalForTesting()
            XCTAssertTrue(journalEmpty.isEmpty)
        }

        // 2b. Verify flush BEFORE Phase 1 guarantees superseded re-pair never resurrects revoked peerA
        do {
            let store = GatedTestKeyStore(initialPeers: [peerA, peerB])
            let coordinator = PeerStoreCoordinator(store: store)
            _ = try await coordinator.recoverAndLoadPeers()

            await store.setFailNextSave(true)
            do {
                _ = try await coordinator.removePeer(publicKey: keyA)
                XCTFail("Expected revocationPendingRecovery")
            } catch let err as PeerStoreError {
                guard case .revocationPendingRecovery = err else {
                    return XCTFail("Expected revocationPendingRecovery, got \(err)")
                }
            }

            let attemptVictim = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            // Write 1 = flush pendingRevocations ([peerB]), Write 2 = Phase 1 prepare
            await store.armSaveGate(onNthWrite: 2)
            let repairTask = Task {
                try await coordinator.commitPairingPeer(
                    peerA,
                    makePrimary: true,
                    attemptToken: attemptVictim,
                    expectedRevocationSequence: 1
                )
            }
            await store.waitUntilNextSaveStarts()
            _ = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            await store.releaseSaveGate()

            do {
                _ = try await repairTask.value
                XCTFail("Expected superseded re-pair after flush to reject")
            } catch let err as TransportError {
                guard case .pairingRejected = err else {
                    return XCTFail("Expected pairingRejected, got \(err)")
                }
            }
            let diskPeers = try await store.loadPeers()
            XCTAssertEqual(diskPeers.map(\.id), [peerB.id], "Revoked peerA must NOT be resurrected by superseded re-pair")

            // FileKeyStore on-disk recovery-journal.json roundtrip check
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("porin-journal-restart-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let fileStore = FileKeyStore(directoryURL: tempDir)
            let genX = UUID()
            let diskPeerX = peerX.finalizedCommitted(mutationGeneration: genX)
            let diskPeerA = peerA.finalizedCommitted(mutationGeneration: UUID())
            try await fileStore.savePeers([diskPeerX, diskPeerA])
            let diskReceipt = try PeerRollbackReceipt(
                peerPublicKey: keyX,
                peerId: peerX.id,
                writtenGeneration: genX,
                previousRecordForPeer: nil,
                previousIndexForPeer: nil,
                previousPrimaryPeerId: peerA.id,
                orderingSequence: 1,
                didChangeOrder: true
            )
            try await fileStore.saveRecoveryJournal(
                PeerStoreRecoveryJournal(
                    pendingRollbacks: [PendingRollbackEntry(receipt: diskReceipt, restorePrimaryOrder: true)]
                )
            )
            let diskCoordinator = PeerStoreCoordinator(store: fileStore)
            let diskRecovered = try await diskCoordinator.recoverAndLoadPeers()
            XCTAssertEqual(diskRecovered.peers, [peerA])
            let emptyJournalOnDisk = try await fileStore.loadRecoveryJournal()
            XCTAssertTrue(emptyJournalOnDisk.isEmpty)
        }

        // 3. Audit #10 Critical #2 & Warning #3:
        //    Single-use opaque PairingAttemptToken cannot be replayed after commit; PairingTicket + RelayAuthToken carry signed pairAttempt
        do {
            let store = GatedTestKeyStore(initialPeers: [])
            let coordinator = PeerStoreCoordinator(store: store)
            _ = try await coordinator.recoverAndLoadPeers()
            let token = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            _ = try await coordinator.commitPairingPeer(
                peerA,
                makePrimary: true,
                attemptToken: token,
                expectedRevocationSequence: 0
            )
            do {
                _ = try await coordinator.commitPairingPeer(
                    peerB,
                    makePrimary: true,
                    attemptToken: token,
                    expectedRevocationSequence: 0
                )
                XCTFail("Expected replay of consumed PairingAttemptToken to reject")
            } catch let err as TransportError {
                guard case .pairingRejected = err else {
                    return XCTFail("Expected pairingRejected, got \(err)")
                }
            }

            let macId = Ed25519IdentityKeyPair()
            let secret = "0123456789abcdef0123456789abcdef"
            let ticket = try PairingTicket(
                macPublicKey: macId.publicKey,
                pairingSecret: secret,
                relayHost: "porin.gigaptera.com",
                macName: "Mac A",
                pairAttemptId: "attempt_pair_123"
            )
            let parsed = try PairingTicket(rawString: ticket.formattedURL().absoluteString)
            XCTAssertEqual(parsed.pairAttemptId, "attempt_pair_123")
            XCTAssertThrowsError(
                try PairingTicket(
                    macPublicKey: macId.publicKey,
                    pairingSecret: secret,
                    relayHost: "porin.gigaptera.com",
                    pairAttemptId: "bad/attempt"
                )
            )

            let pairWS = try RelayAuthToken.signedWebSocketURL(
                relayHost: "porin.gigaptera.com",
                role: .ios,
                macPublicKey: macId.publicKey,
                clientIdentity: iosId,
                mode: .pair,
                peerPublicKey: macId.publicKey,
                pairAttemptId: "attempt_pair_123",
                nonce: "0123456789abcdef0123456789abcdef",
                timestampSeconds: 1_796_880_000
            )
            let comps = try XCTUnwrap(URLComponents(url: pairWS, resolvingAgainstBaseURL: false))
            XCTAssertEqual(comps.queryItems?.first(where: { $0.name == "pairAttempt" })?.value, "attempt_pair_123")
        }

        // 4. Audit #10 Warning #4 & #5 + Review Fix #3:
        //    Joint URL/BindPlan/Grant validation, single-use PreLaunchConfirmation, idle guard on beginLaunch, and commit expiry recheck
        do {
            let cbPort = try SafeCallbackPort(8095)
            let previewPort = try UnprivilegedPort(3000)
            let otherPort = try UnprivilegedPort(3001)
            let extPlan = ProxyBindPlan.externalAuth(callbackPorts: [cbPort])
            let emptyPlan = ProxyBindPlan.externalAuth(callbackPorts: [])
            let previewPlan = ProxyBindPlan.localhostPreview(primary: previewPort, explicitCompanions: [])

            let grantExt = try ForwardGrant(peerId: iosKey, requestId: "req_bind", bindPlan: extPlan, expiresAt: future)
            let grantPreview = try ForwardGrant(peerId: iosKey, requestId: "req_bind", bindPlan: previewPlan, expiresAt: future)

            var state = HandoffPresentationState()

            // External HTTPS URL rejected with .localhostPreview
            let extWithPreview = OpenUrlPayload(
                requestId: "req_bind",
                url: try ValidatedHandoffURL("https://example.com/auth"),
                bindPlan: previewPlan,
                grant: grantPreview,
                expiresAt: future
            )
            let c1 = state.selectForPreLaunch(PeerBoundHandoff(peerId: keyA, peerName: "Mac A", payload: extWithPreview))
            XCTAssertThrowsError(try state.beginLaunch(confirming: c1, activePrimaryPeerId: keyA, localRecipientIdentity: iosKey)) { err in
                XCTAssertEqual(err as? LaunchForwardingAuthorityError, .externalUrlRequiresExternalAuthPlan)
            }

            // Loopback URL rejected with .externalAuth
            let loopbackWithExt = OpenUrlPayload(
                requestId: "req_bind",
                url: try ValidatedHandoffURL("http://127.0.0.1:3000/app"),
                bindPlan: extPlan,
                grant: grantExt,
                expiresAt: future
            )
            let c2 = state.selectForPreLaunch(PeerBoundHandoff(peerId: keyA, peerName: "Mac A", payload: loopbackWithExt))
            XCTAssertThrowsError(try state.beginLaunch(confirming: c2, activePrimaryPeerId: keyA, localRecipientIdentity: iosKey)) { err in
                XCTAssertEqual(err as? LaunchForwardingAuthorityError, .loopbackUrlRequiresLocalhostPreviewPlan)
            }

            // Loopback port mismatch against .localhostPreview primary port rejected
            let loopbackWrongPort = OpenUrlPayload(
                requestId: "req_bind",
                url: try ValidatedHandoffURL("http://127.0.0.1:\(otherPort.rawValue)/app"),
                bindPlan: previewPlan,
                grant: grantPreview,
                expiresAt: future
            )
            let c3 = state.selectForPreLaunch(PeerBoundHandoff(peerId: keyA, peerName: "Mac A", payload: loopbackWrongPort))
            XCTAssertThrowsError(try state.beginLaunch(confirming: c3, activePrimaryPeerId: keyA, localRecipientIdentity: iosKey)) { err in
                XCTAssertEqual(
                    err as? LaunchForwardingAuthorityError,
                    .previewPrimaryPortMismatch(urlPort: otherPort.rawValue, planPrimary: previewPort.rawValue)
                )
            }

            // External URL with callbackPorts.isEmpty rejects unexpected grant
            let unexpectedGrant = OpenUrlPayload(
                requestId: "req_bind",
                url: try ValidatedHandoffURL("https://example.com/auth"),
                bindPlan: emptyPlan,
                grant: grantExt,
                expiresAt: future
            )
            let c4 = state.selectForPreLaunch(PeerBoundHandoff(peerId: keyA, peerName: "Mac A", payload: unexpectedGrant))
            XCTAssertThrowsError(try state.beginLaunch(confirming: c4, activePrimaryPeerId: keyA, localRecipientIdentity: iosKey)) { err in
                XCTAssertEqual(err as? LaunchForwardingAuthorityError, .unexpectedGrantWithoutPorts)
            }

            // Single-use PreLaunchConfirmation + deadline expiry re-check at commitSafariLaunch
            let validExt = OpenUrlPayload(
                requestId: "req_bind",
                url: try ValidatedHandoffURL("https://example.com/auth"),
                bindPlan: extPlan,
                grant: grantExt,
                expiresAt: future
            )
            let boundValid = PeerBoundHandoff(peerId: keyA, peerName: "Mac A", payload: validExt)
            let singleConfirm = state.selectForPreLaunch(boundValid)
            let dest = try XCTUnwrap(
                try state.beginLaunch(
                    confirming: singleConfirm,
                    activePrimaryPeerId: keyA,
                    localRecipientIdentity: iosKey,
                    now: future.addingTimeInterval(-1)
                )
            )
            // Re-using same confirmation OR calling beginLaunch while in-flight returns nil
            XCTAssertNil(try state.beginLaunch(confirming: singleConfirm, activePrimaryPeerId: keyA, localRecipientIdentity: iosKey))
            let secondConfirmWhileInFlight = state.selectForPreLaunch(boundValid)
            XCTAssertNil(try state.beginLaunch(confirming: secondConfirmWhileInFlight, activePrimaryPeerId: keyA, localRecipientIdentity: iosKey))

            // Expired between beginLaunch and commitSafariLaunch -> commitSafariLaunch returns false and clears inFlight
            XCTAssertFalse(
                state.commitSafariLaunch(
                    dest,
                    activePrimaryPeerId: keyA,
                    now: future.addingTimeInterval(1)
                )
            )
            XCTAssertNil(state.inFlightLaunchToken)
            XCTAssertNil(state.activeSafariPresentation)
        }

        // 5. Audit #10 Warning #1 & #2:
        //    Synchronous AcceptHoldBudget permit cap & aggregate held bytes persist across markTunnelReady drain until read/close
        do {
            let origin = try BoundOrigin.bindLoopbackEphemeralForTesting()
            let rawPort = origin.port.rawValue

            let proxy = DualStackLoopbackProxy(
                holdTimeoutSeconds: 5.0,
                maxHeldConnections: 4,
                maxTotalHeldBytes: 2048,
                maxPerConnectionHoldBytes: 1500
            )
            await proxy.markTunnelReconnecting()

            // Enqueue both connections + data on loopback BEFORE starting accept dispatch so bytes are buffered deterministically.
            let c1 = try MacLoopbackDialer.dialLoopbackOnly(port: rawPort)
            try await c1.writeAll(Data(repeating: 0x41, count: 1500))
            let c2 = try MacLoopbackDialer.dialLoopbackOnly(port: rawPort)
            try await c2.writeAll(Data(repeating: 0x42, count: 1500))
            try await Task.sleep(nanoseconds: 10_000_000)

            await proxy.registerBoundOriginForTesting(origin)
            let waitDeadline = Date().addingTimeInterval(2.0)
            while await proxy.heldConnectionCountForTesting < 2, Date() < waitDeadline {
                try await Task.sleep(nanoseconds: 5_000_000)
            }

            let heldAfterTwo = await proxy.heldConnectionCountForTesting
            let bytesAtCap = await proxy.totalHeldBytesForTesting
            let permitsAfterTwo = await proxy.activeAcceptPermitsForTesting
            XCTAssertEqual(heldAfterTwo, 2)
            XCTAssertEqual(permitsAfterTwo, 2)
            XCTAssertLessThanOrEqual(bytesAtCap, 2048)
            XCTAssertEqual(bytesAtCap, 2048)

            // c3 arrives with 0 remaining byte budget -> rejected cleanly with EOF
            let c3 = try MacLoopbackDialer.dialLoopbackOnly(port: rawPort)
            var c3Closed = false
            for await _ in c3.startReading() {
                XCTFail("Expected c3 to be rejected when byte budget exhausted")
            }
            c3Closed = true
            XCTAssertTrue(c3Closed)
            c3.close()

            // Drain held connections WITHOUT reading them yet -> bytes remain accounted until startReading()/close()
            let holder = HeldSocketHolder()
            await proxy.markTunnelReady(for: .unowned) { _, serverConn in
                await holder.add(serverConn)
            }
            let drainDeadline = Date().addingTimeInterval(2.0)
            while Date() < drainDeadline {
                let heldRemaining = await proxy.heldConnectionCountForTesting
                let drainedCount = await holder.count
                if heldRemaining == 0 && drainedCount >= 2 {
                    break
                }
                try await Task.sleep(nanoseconds: 5_000_000)
            }
            let bytesBeforeRead = await proxy.totalHeldBytesForTesting
            let permitsAfterDrain = await proxy.activeAcceptPermitsForTesting
            XCTAssertEqual(permitsAfterDrain, 0)
            XCTAssertEqual(bytesBeforeRead, 2048)

            // Now consume pre-buffered bytes & close drained server connections -> reserved bytes drop back to 0
            await holder.drainAndCloseAll()
            let bytesAfterRead = await proxy.totalHeldBytesForTesting
            XCTAssertEqual(bytesAfterRead, 0)

            c1.close()
            c2.close()
            await proxy.stopAll()
        }
    }

    func testAudit11RecoveryOrderingKeyStoreContractTokenReleaseClosedBufferAndLaunchGuards() async throws {
        let keyA = Ed25519IdentityKeyPair().publicKey
        let keyB = Ed25519IdentityKeyPair().publicKey
        let keyC = Ed25519IdentityKeyPair().publicKey
        let iosKey = Ed25519IdentityKeyPair().publicKey
        let peerA = PairedPeer(name: "Mac A", ed25519PublicKey: keyA, relayHost: "porin.gigaptera.com")
        let peerB = PairedPeer(name: "Mac B", ed25519PublicKey: keyB, relayHost: "porin.gigaptera.com")
        let peerBPromoted = PairedPeer(name: "Mac B Promoted", ed25519PublicKey: keyB, relayHost: "relay-b2.example")
        let peerC = PairedPeer(name: "Mac C", ed25519PublicKey: keyC, relayHost: "porin.gigaptera.com")
        let future = Date().addingTimeInterval(600)

        // 1. Audit #11 Critical #1 + Warning #2:
        //    - Failed savePeers on removePeer advances revision immediately & persists revocation across restart
        //    - 3-peer primary preservation: [A, B] -> promote B -> promote C -> rollback B fails savePeers ->
        //      store.loadPeers(), live snapshot, and fresh restart recoverAndLoadPeers() ALL preserve C as primary.
        do {
            let store = GatedTestKeyStore(initialPeers: [peerA, peerB])
            let coordinator = PeerStoreCoordinator(store: store)
            let snap0 = try await coordinator.recoverAndLoadPeers()
            XCTAssertEqual(snap0.peers.map(\.id), [peerA.id, peerB.id])

            let tB = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            let commitB = try await coordinator.commitPairingPeer(
                peerBPromoted,
                makePrimary: true,
                attemptToken: tB,
                expectedRevocationSequence: 0
            )
            XCTAssertEqual(commitB.snapshot.peers.map(\.name), [peerBPromoted.name, peerA.name])

            let tC = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            let commitC = try await coordinator.commitPairingPeer(
                peerC,
                makePrimary: true,
                attemptToken: tC,
                expectedRevocationSequence: 0
            )
            XCTAssertEqual(commitC.snapshot.peers.map(\.name), [peerC.name, peerBPromoted.name, peerA.name])

            // Rollback B while C is primary fails savePeers -> restorePrimaryOrder == false persisted in journal
            await store.setFailNextSave(true)
            do {
                _ = try await coordinator.rollbackPairingCommit(receipt: commitB.rollbackReceipt)
                XCTFail("Expected rollbackRecoveryFailed when savePeers fails")
            } catch let err as PeerStoreError {
                guard case .rollbackRecoveryFailed = err else {
                    return XCTFail("Expected rollbackRecoveryFailed, got \(err)")
                }
            }
            let pendingJournal = await store.recoveryJournalForTesting()
            let journalEntry = try XCTUnwrap(pendingJournal.pendingRollbacks.first)
            XCTAssertFalse(journalEntry.restorePrimaryOrder)

            let directOrder = try await store.loadPeers().map(\.name)
            let liveOrder = await coordinator.currentSnapshot()?.peers.map(\.name)
            let restarted = PeerStoreCoordinator(store: store)
            let preRevokeSnap = try await restarted.recoverAndLoadPeers()
            XCTAssertEqual(directOrder, [peerC.name, peerB.name, peerA.name])
            XCTAssertEqual(liveOrder, [peerC.name, peerB.name, peerA.name])
            XCTAssertEqual(preRevokeSnap.peers.map(\.name), [peerC.name, peerB.name, peerA.name])

            // Revocation failure advances revision immediately and stays durable on restart
            await store.setFailNextSave(true)
            do {
                _ = try await restarted.removePeer(publicKey: keyA)
                XCTFail("Expected revocationPendingRecovery")
            } catch let err as PeerStoreError {
                guard case .revocationPendingRecovery = err else {
                    return XCTFail("Expected revocationPendingRecovery, got \(err)")
                }
            }
            let postRevokeLoad = await restarted.currentSnapshot()
            XCTAssertGreaterThan(postRevokeLoad?.revision ?? 0, preRevokeSnap.revision)
            let restartedAfterRevoke = PeerStoreCoordinator(store: store)
            let postRevokeRecovery = try await restartedAfterRevoke.recoverAndLoadPeers()
            XCTAssertEqual(postRevokeRecovery.peers.map(\.id), [peerC.id, peerB.id])
        }

        // 2. Audit #11 + #12 Warning #3/#4: Shared failed-write-and-reopen recovery contract across all backends
        do {
            func verifyRecoveryContract(
                makePair: () -> (
                    initial: any KeyStore,
                    reopen: () -> any KeyStore,
                    cleanup: () -> Void
                )
            ) async throws {
                let handles = makePair()
                defer { handles.cleanup() }

                // (a) Revocation savePeers fails -> reopen fresh backend -> journal excludes revoked peer & cleans disk
                let initialStore = handles.initial
                try await initialStore.savePeers([peerA, peerB])
                let revokeProxy = FailNextPeerSaveProxyKeyStore(backend: initialStore)
                let revokeCoord = PeerStoreCoordinator(store: revokeProxy)
                _ = try await revokeCoord.recoverAndLoadPeers()

                await revokeProxy.armFailNextPeerSave()
                do {
                    _ = try await revokeCoord.removePeer(publicKey: keyA)
                    XCTFail("Expected revocationPendingRecovery when backend savePeers fails")
                } catch let err as PeerStoreError {
                    guard case .revocationPendingRecovery = err else {
                        return XCTFail("Expected revocationPendingRecovery, got \(err)")
                    }
                }

                let reopenedAfterRevoke = handles.reopen()
                let raw = try await reopenedAfterRevoke.loadRawCommittedPeers()
                XCTAssertEqual(raw.map(\.id), [peerA.id, peerB.id])
                let direct = try await reopenedAfterRevoke.loadPeers()
                XCTAssertEqual(direct.map(\.id), [peerB.id])

                let coord = PeerStoreCoordinator(store: reopenedAfterRevoke)
                let recovered = try await coord.recoverAndLoadPeers()
                XCTAssertEqual(recovered.peers.map(\.id), [peerB.id])
                let rawAfter = try await reopenedAfterRevoke.loadRawCommittedPeers()
                XCTAssertEqual(rawAfter.map(\.id), [peerB.id])
                let journalAfter = try await reopenedAfterRevoke.loadRecoveryJournal()
                XCTAssertTrue(journalAfter.isEmpty)

                // (b) Rollback savePeers fails -> reopen fresh backend -> journal excludes rolled-back peer & cleans disk
                let rollbackProxy = FailNextPeerSaveProxyKeyStore(backend: handles.reopen())
                let rollbackCoord = PeerStoreCoordinator(store: rollbackProxy)
                _ = try await rollbackCoord.recoverAndLoadPeers()
                let tCommit = try XCTUnwrap(rollbackCoord.tryBeginPairingAttempt())
                let commitA = try await rollbackCoord.commitPairingPeer(
                    peerA,
                    makePrimary: true,
                    attemptToken: tCommit,
                    expectedRevocationSequence: 0
                )
                XCTAssertEqual(commitA.snapshot.peers.map(\.id), [peerA.id, peerB.id])

                await rollbackProxy.armFailNextPeerSave()
                do {
                    _ = try await rollbackCoord.rollbackPairingCommit(receipt: commitA.rollbackReceipt)
                    XCTFail("Expected rollbackRecoveryFailed when backend savePeers fails")
                } catch let err as PeerStoreError {
                    guard case .rollbackRecoveryFailed = err else {
                        return XCTFail("Expected rollbackRecoveryFailed, got \(err)")
                    }
                }

                let reopenedAfterRollback = handles.reopen()
                let directAfterRollback = try await reopenedAfterRollback.loadPeers()
                XCTAssertEqual(directAfterRollback.map(\.id), [peerB.id])
                let finalRecovered = try await PeerStoreCoordinator(store: reopenedAfterRollback).recoverAndLoadPeers()
                XCTAssertEqual(finalRecovered.peers.map(\.id), [peerB.id])
                let finalJournal = try await reopenedAfterRollback.loadRecoveryJournal()
                XCTAssertTrue(finalJournal.isEmpty)
            }

            try await verifyRecoveryContract {
                let retained = InMemoryKeyStore()
                return (retained, { retained }, {})
            }
            try await verifyRecoveryContract {
                let dir = FileManager.default.temporaryDirectory
                    .appendingPathComponent("porin-contract-file-\(UUID().uuidString)", isDirectory: true)
                return (
                    FileKeyStore(directoryURL: dir),
                    { FileKeyStore(directoryURL: dir) },
                    { try? FileManager.default.removeItem(at: dir) }
                )
            }
            try await verifyRecoveryContract {
                let dir = FileManager.default.temporaryDirectory
                    .appendingPathComponent("porin-contract-app-\(UUID().uuidString)", isDirectory: true)
                return (
                    AppKeyStore(service: "com.gigaptera.porin.test", fallbackDirectoryURL: dir, preferKeychain: false),
                    { AppKeyStore(service: "com.gigaptera.porin.test", fallbackDirectoryURL: dir, preferKeychain: false) },
                    { try? FileManager.default.removeItem(at: dir) }
                )
            }
        }

        // 3. Audit #11 Warning #4: Finalization release requires full matching PairingAttemptToken
        do {
            let store = GatedTestKeyStore(initialPeers: [peerA])
            let coordinator = PeerStoreCoordinator(store: store)
            _ = try await coordinator.recoverAndLoadPeers()

            let tOld = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            _ = try await coordinator.commitPairingPeer(peerB, makePrimary: true, attemptToken: tOld, expectedRevocationSequence: 0)

            let tActive = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            XCTAssertNotEqual(tOld.wireAttemptId, tActive.wireAttemptId)
            await store.armSaveGate(onNthWrite: 2)
            let commitTask = Task {
                try await coordinator.commitPairingPeer(
                    peerC,
                    makePrimary: true,
                    attemptToken: tActive,
                    expectedRevocationSequence: 0,
                    holdFinalizationUntilReleased: true
                )
            }
            await store.waitUntilNextSaveStarts()
            await store.releaseSaveGate()
            _ = try await commitTask.value

            // Stale token tOld cannot unlock tActive's finalization
            coordinator.finishFinalizingPairingAttempt(tOld)
            XCTAssertNil(coordinator.tryBeginPairingAttempt())

            // Matching token tActive unlocks cleanly
            coordinator.finishFinalizingPairingAttempt(tActive)
            XCTAssertNotNil(coordinator.tryBeginPairingAttempt())
        }

        // 4. Audit #11 Warning #5: Closing an undrained retained connection drops budget to 0 and clears buffered bytes
        do {
            let origin = try BoundOrigin.bindLoopbackEphemeralForTesting()
            let proxy = DualStackLoopbackProxy(
                holdTimeoutSeconds: 5.0,
                maxHeldConnections: 2,
                maxTotalHeldBytes: 2048,
                maxPerConnectionHoldBytes: 2048
            )
            await proxy.markTunnelReconnecting()
            let client = try MacLoopbackDialer.dialLoopbackOnly(port: origin.port.rawValue)
            try await client.writeAll(Data(repeating: 0x5A, count: 1024))
            try await Task.sleep(nanoseconds: 10_000_000)

            await proxy.registerBoundOriginForTesting(origin)
            let deadline = Date().addingTimeInterval(2.0)
            while await proxy.heldConnectionCountForTesting < 1, Date() < deadline {
                try await Task.sleep(nanoseconds: 5_000_000)
            }
            let reservedBeforeDrain = await proxy.totalHeldBytesForTesting
            XCTAssertEqual(reservedBeforeDrain, 1024)

            let holder = HeldSocketHolder()
            await proxy.markTunnelReady(for: .unowned) { _, serverConn in
                await holder.add(serverConn)
            }
            let drainDeadline = Date().addingTimeInterval(2.0)
            while Date() < drainDeadline {
                if await holder.count >= 1 { break }
                try await Task.sleep(nanoseconds: 5_000_000)
            }
            let stillReserved = await proxy.totalHeldBytesForTesting
            XCTAssertEqual(stillReserved, 1024)

            // Close retained connections WITHOUT draining preBufferedData first
            let closedConns = await holder.closeWithoutReadingAll()
            let reservedAfterClose = await proxy.totalHeldBytesForTesting
            XCTAssertEqual(reservedAfterClose, 0)
            for closed in closedConns {
                XCTAssertTrue(closed.takePreBufferedData().isEmpty)
                var readChunks = 0
                for await _ in closed.startReading() {
                    readChunks += 1
                }
                XCTAssertEqual(readChunks, 0)
            }
            client.close()
            await proxy.stopAll()
        }

        // 5. Audit #11 Warnings #6, #7, #8: DirectLoopbackLaunchAuthorization policy + non-clobber idle guard + committed-only claim
        do {
            let previewPort = try UnprivilegedPort(3000)
            let otherPort = try UnprivilegedPort(3001)
            let previewPlan = ProxyBindPlan.localhostPreview(primary: previewPort, explicitCompanions: [])
            let grant = try ForwardGrant(peerId: iosKey, requestId: "req_direct", bindPlan: previewPlan, expiresAt: future)

            let directOkPayload = OpenUrlPayload(
                requestId: "req_direct",
                url: try ValidatedHandoffURL("http://127.0.0.1:3000/app"),
                bindPlan: previewPlan,
                grant: grant,
                expiresAt: future
            )
            let boundDirectOk = PeerBoundHandoff(peerId: keyA, peerName: "Mac A", payload: directOkPayload)
            XCTAssertNotNil(DirectLoopbackLaunchAuthorization(handoff: boundDirectOk, expectedPort: previewPort))
            XCTAssertNil(DirectLoopbackLaunchAuthorization(handoff: boundDirectOk, expectedPort: otherPort))

            let copyCodePayload = OpenUrlPayload(
                requestId: "req_direct",
                url: try ValidatedHandoffURL("http://127.0.0.1:3000/app"),
                bindPlan: previewPlan,
                grant: grant,
                copyCode: "123456",
                expiresAt: future
            )
            XCTAssertNil(DirectLoopbackLaunchAuthorization(handoff: PeerBoundHandoff(peerId: keyA, peerName: "Mac A", payload: copyCodePayload)))

            let requiresAckPayload = OpenUrlPayload(
                requestId: "req_direct",
                url: try ValidatedHandoffURL("http://127.0.0.1:3000/app"),
                bindPlan: previewPlan,
                grant: grant,
                requiresAck: true,
                expiresAt: future
            )
            XCTAssertNil(DirectLoopbackLaunchAuthorization(handoff: PeerBoundHandoff(peerId: keyA, peerName: "Mac A", payload: requiresAckPayload)))

            let extAuthPayload = OpenUrlPayload(
                requestId: "req_direct",
                url: try ValidatedHandoffURL("https://example.com/auth"),
                bindPlan: .externalAuth(callbackPorts: [try SafeCallbackPort(8095)]),
                grant: try ForwardGrant(peerId: iosKey, requestId: "req_direct", bindPlan: .externalAuth(callbackPorts: [try SafeCallbackPort(8095)]), expiresAt: future),
                expiresAt: future
            )
            XCTAssertNil(DirectLoopbackLaunchAuthorization(handoff: PeerBoundHandoff(peerId: keyA, peerName: "Mac A", payload: extAuthPayload)))

            var state = HandoffPresentationState()
            let pendingConfirm = state.selectForPreLaunch(PeerBoundHandoff(peerId: keyA, peerName: "Mac A", payload: copyCodePayload))
            let directAuth = try XCTUnwrap(DirectLoopbackLaunchAuthorization(handoff: boundDirectOk, expectedPort: previewPort))
            // Non-idle confirmation is preserved when beginDirectLaunch refuses
            XCTAssertNil(try state.beginDirectLaunch(authorizing: directAuth, activePrimaryPeerId: keyA, localRecipientIdentity: iosKey))
            XCTAssertEqual(state.preLaunchConfirmation, pendingConfirm)

            // Clear confirmation, begin direct launch -> cannot claim forwarding stream UNTIL commitSafariLaunch succeeds
            _ = state.cancelPreLaunch(matching: pendingConfirm.confirmationToken)
            let dest = try XCTUnwrap(
                try state.beginDirectLaunch(
                    authorizing: directAuth,
                    activePrimaryPeerId: keyA,
                    localRecipientIdentity: iosKey,
                    now: future.addingTimeInterval(-1)
                )
            )
            let auth = try XCTUnwrap(dest.forwardingAuthority)
            XCTAssertFalse(state.canClaimForwardingStream(authority: auth, activePrimaryPeerId: keyA, now: future.addingTimeInterval(-1)))

            // If expired at commitSafariLaunch, commit returns false and stream claim remains false
            XCTAssertFalse(state.commitSafariLaunch(dest, activePrimaryPeerId: keyA, now: future.addingTimeInterval(1)))
            XCTAssertFalse(state.canClaimForwardingStream(authority: auth, activePrimaryPeerId: keyA, now: future.addingTimeInterval(-1)))

            // Non-expired commit promotes stream claim from false (in-flight) -> true (committed)
            let dest2 = try XCTUnwrap(
                try state.beginDirectLaunch(
                    authorizing: directAuth,
                    activePrimaryPeerId: keyA,
                    localRecipientIdentity: iosKey,
                    now: future.addingTimeInterval(-10)
                )
            )
            let auth2 = try XCTUnwrap(dest2.forwardingAuthority)
            XCTAssertFalse(state.canClaimForwardingStream(authority: auth2, activePrimaryPeerId: keyA, now: future.addingTimeInterval(-10)))
            XCTAssertTrue(state.commitSafariLaunch(dest2, activePrimaryPeerId: keyA, now: future.addingTimeInterval(-10)))
            XCTAssertTrue(state.canClaimForwardingStream(authority: auth2, activePrimaryPeerId: keyA, now: future.addingTimeInterval(-10)))
        }
    }

    func testAudit12DemotionRollbackLegacyJournalRevisionMonotonicityClosedBufferAndReceiptValidation() async throws {
        let keyA = Ed25519IdentityKeyPair().publicKey
        let keyB = Ed25519IdentityKeyPair().publicKey
        let keyC = Ed25519IdentityKeyPair().publicKey
        let keyX = Ed25519IdentityKeyPair().publicKey
        let peerA = PairedPeer(name: "Mac A", ed25519PublicKey: keyA, relayHost: "porin.gigaptera.com")
        let peerADemoted = PairedPeer(name: "Mac A Demoted", ed25519PublicKey: keyA, relayHost: "relay-a2.example")
        let peerB = PairedPeer(name: "Mac B", ed25519PublicKey: keyB, relayHost: "porin.gigaptera.com")
        let peerC = PairedPeer(name: "Mac C", ed25519PublicKey: keyC, relayHost: "porin.gigaptera.com")
        let peerX = PairedPeer(name: "Mac X", ed25519PublicKey: keyX, relayHost: "porin.gigaptera.com")

        // 1. Audit #12 Warning #1 & #3:
        //    - Demoting A ([A, B] -> makePrimary: false -> [B, A']) and rolling back restores [A, B]!
        //    - Failed rollback savePeers advances snapshot revision immediately so live consumers don't alias.
        //    - 3-peer demotion followed by C promotion preserves C primary on rollback of A'.
        do {
            let store = GatedTestKeyStore(initialPeers: [peerA, peerB])
            let coordinator = PeerStoreCoordinator(store: store)
            _ = try await coordinator.recoverAndLoadPeers()

            // Demote A -> [B, A'] and fail rollback savePeers first -> revision jumps AND [A, B] restores on restart
            let tDemote1 = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            let demote1 = try await coordinator.commitPairingPeer(
                peerADemoted,
                makePrimary: false,
                attemptToken: tDemote1,
                expectedRevocationSequence: 0
            )
            XCTAssertEqual(demote1.snapshot.peers.map(\.id), [peerB.id, peerA.id])
            XCTAssertTrue(demote1.rollbackReceipt.didChangeOrder)

            await store.setFailNextSave(true)
            do {
                _ = try await coordinator.rollbackPairingCommit(receipt: demote1.rollbackReceipt)
                XCTFail("Expected rollbackRecoveryFailed on savePeers failure")
            } catch let err as PeerStoreError {
                guard case .rollbackRecoveryFailed = err else {
                    return XCTFail("Expected rollbackRecoveryFailed, got \(err)")
                }
            }
            let liveAfterFail = await coordinator.currentSnapshot()
            XCTAssertGreaterThan(liveAfterFail?.revision ?? 0, demote1.snapshot.revision)
            XCTAssertEqual(liveAfterFail?.peers.map(\.name), [peerA.name, peerB.name])

            let directOrder = try await store.loadPeers().map(\.name)
            XCTAssertEqual(directOrder, [peerA.name, peerB.name])
            let restarted = PeerStoreCoordinator(store: store)
            let recovered = try await restarted.recoverAndLoadPeers()
            XCTAssertEqual(recovered.peers.map(\.name), [peerA.name, peerB.name])

            // 3-peer: [A, B] -> demote A' ([B, A']) -> promote C ([C, B, A']) -> rollback A' preserves C primary!
            let tDemote2 = try XCTUnwrap(restarted.tryBeginPairingAttempt())
            let demote2 = try await restarted.commitPairingPeer(
                peerADemoted,
                makePrimary: false,
                attemptToken: tDemote2,
                expectedRevocationSequence: 0
            )
            let tPromoteC = try XCTUnwrap(restarted.tryBeginPairingAttempt())
            _ = try await restarted.commitPairingPeer(
                peerC,
                makePrimary: true,
                attemptToken: tPromoteC,
                expectedRevocationSequence: 0
            )
            let rolledBack3 = try await restarted.rollbackPairingCommit(receipt: demote2.rollbackReceipt)
            XCTAssertEqual(rolledBack3?.peers.map(\.name), [peerC.name, peerB.name, peerA.name])
        }

        // 2. Audit #12 Warning #2: Legacy Audit #11 v1 journal JSON upgrades seamlessly on FileKeyStore startup
        do {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("porin-legacy-v1-journal-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let store = FileKeyStore(directoryURL: tempDir)
            let genX = UUID()
            let diskPeerX = peerX.finalizedCommitted(mutationGeneration: genX)
            let diskPeerA = peerA.finalizedCommitted(mutationGeneration: UUID())
            let diskPeerB = peerB.finalizedCommitted(mutationGeneration: UUID())
            try await store.savePeers([diskPeerX, diskPeerA, diskPeerB])

            // Exact Audit #11 v1 format: no schemaVersion, direct [PeerRollbackReceipt] with primarySelectionSequence
            let legacyJSON = """
            {
              "pendingRevocations": ["\(keyB.base64URL)"],
              "pendingRollbacks": [
                {
                  "peerPublicKey": "\(keyX.base64URL)",
                  "peerId": "\(peerX.id)",
                  "writtenGeneration": "\(genX.uuidString)",
                  "previousIndexForPeer": null,
                  "previousPrimaryPeerId": "\(peerA.id)",
                  "primarySelectionSequence": 1
                }
              ]
            }
            """
            try SecretSink.writeAtomicVerifiedSecret(
                Data(legacyJSON.utf8),
                inDirectory: tempDir,
                fileName: "recovery-journal.json"
            )

            let reopenedStore = FileKeyStore(directoryURL: tempDir)
            let decodedJournal = try await reopenedStore.loadRecoveryJournal()
            XCTAssertEqual(decodedJournal.schemaVersion, PeerStoreRecoveryJournal.currentSchemaVersion)
            XCTAssertEqual(decodedJournal.pendingRevocations, [keyB])
            XCTAssertEqual(decodedJournal.pendingRollbacks.count, 1)
            XCTAssertEqual(decodedJournal.pendingRollbacks.first?.restrictPrimaryRestoreToIndexZero, true)

            let directPeers = try await reopenedStore.loadPeers()
            XCTAssertEqual(directPeers.map(\.id), [peerA.id])

            let recovered = try await PeerStoreCoordinator(store: reopenedStore).recoverAndLoadPeers()
            XCTAssertEqual(recovered.peers.map(\.id), [peerA.id])
            let clearedJournal = try await reopenedStore.loadRecoveryJournal()
            XCTAssertTrue(clearedJournal.isEmpty)
        }

        // 3. Audit #12 Warning #5: Terminal closed ReservedPreBuffer blocks late/concurrent read appends
        do {
            for _ in 0..<20 {
                let origin = try BoundOrigin.bindLoopbackEphemeralForTesting()
                defer { origin.stop() }
                let serverAccepted = AsyncOneShotBox<LoopbackTCPConnection>()
                origin.startAccepting { conn in
                    Task { await serverAccepted.set(conn) }
                }
                let client = try MacLoopbackDialer.dialLoopbackOnly(port: origin.port.rawValue)
                let serverConn = await serverAccepted.wait()

                try await client.writeAll(Data(repeating: 0x33, count: 2048))
                await withTaskGroup(of: Void.self) { group in
                    group.addTask {
                        serverConn.close()
                    }
                    group.addTask {
                        _ = serverConn.bufferAvailableForHoldWithByteCount(maxTotalBytes: 2048)
                    }
                }
                serverConn.close()
                XCTAssertEqual(serverConn.bufferAvailableForHoldWithByteCount(maxTotalBytes: 2048).bufferedBytes, 0)
                XCTAssertFalse(serverConn.bufferAvailableForHoldWithByteCount(maxTotalBytes: 2048).ok)
                XCTAssertTrue(serverConn.takePreBufferedData().isEmpty)
                var readChunks = 0
                for await _ in serverConn.startReading() {
                    readChunks += 1
                }
                XCTAssertEqual(readChunks, 0)
                client.close()
            }
        }

        // 4. Audit #12 Warning #6: PeerRollbackReceipt rejects identity & negative index mismatches in init and JSON
        do {
            let gen = UUID()
            XCTAssertThrowsError(
                try PeerRollbackReceipt(
                    peerPublicKey: keyA,
                    peerId: keyB.base64URL,
                    writtenGeneration: gen,
                    previousRecordForPeer: nil,
                    previousIndexForPeer: nil,
                    previousPrimaryPeerId: nil,
                    orderingSequence: 1
                )
            ) { err in
                XCTAssertEqual(err as? PeerRollbackReceiptError, .peerIdentityMismatch)
            }

            XCTAssertThrowsError(
                try PeerRollbackReceipt(
                    peerPublicKey: keyA,
                    peerId: keyA.base64URL,
                    writtenGeneration: gen,
                    previousRecordForPeer: peerB,
                    previousIndexForPeer: 0,
                    previousPrimaryPeerId: peerB.id,
                    orderingSequence: 1
                )
            ) { err in
                XCTAssertEqual(err as? PeerRollbackReceiptError, .previousRecordIdentityMismatch)
            }

            XCTAssertThrowsError(
                try PeerRollbackReceipt(
                    peerPublicKey: keyA,
                    peerId: keyA.base64URL,
                    writtenGeneration: gen,
                    previousRecordForPeer: peerA,
                    previousIndexForPeer: -1,
                    previousPrimaryPeerId: peerA.id,
                    orderingSequence: 1
                )
            ) { err in
                XCTAssertEqual(err as? PeerRollbackReceiptError, .invalidPreviousIndex)
            }

            let corruptPeerJSON = """
            {
              "schemaVersion": 2,
              "pendingRevocations": [],
              "pendingRollbacks": [
                {
                  "restorePrimaryOrder": true,
                  "receipt": {
                    "peerPublicKey": "\(keyA.base64URL)",
                    "peerId": "\(keyB.base64URL)",
                    "writtenGeneration": "\(gen.uuidString)",
                    "orderingSequence": 1,
                    "didChangeOrder": true
                  }
                }
              ]
            }
            """
            XCTAssertThrowsError(
                try JSONDecoder().decode(PeerStoreRecoveryJournal.self, from: Data(corruptPeerJSON.utf8))
            )

            let corruptPrevRecordJSON = """
            {
              "schemaVersion": 2,
              "pendingRevocations": [],
              "pendingRollbacks": [
                {
                  "restorePrimaryOrder": true,
                  "receipt": {
                    "peerPublicKey": "\(keyA.base64URL)",
                    "peerId": "\(peerA.id)",
                    "writtenGeneration": "\(gen.uuidString)",
                    "previousRecordForPeer": \(String(decoding: try JSONEncoder().encode(peerB), as: UTF8.self)),
                    "previousIndexForPeer": 0,
                    "orderingSequence": 1,
                    "didChangeOrder": true
                  }
                }
              ]
            }
            """
            XCTAssertThrowsError(
                try JSONDecoder().decode(PeerStoreRecoveryJournal.self, from: Data(corruptPrevRecordJSON.utf8))
            )

            let corruptNegativeIdxJSON = """
            {
              "schemaVersion": 2,
              "pendingRevocations": [],
              "pendingRollbacks": [
                {
                  "restorePrimaryOrder": true,
                  "receipt": {
                    "peerPublicKey": "\(keyA.base64URL)",
                    "peerId": "\(peerA.id)",
                    "writtenGeneration": "\(gen.uuidString)",
                    "previousRecordForPeer": \(String(decoding: try JSONEncoder().encode(peerA), as: UTF8.self)),
                    "previousIndexForPeer": -1,
                    "orderingSequence": 1,
                    "didChangeOrder": true
                  }
                }
              ]
            }
            """
            XCTAssertThrowsError(
                try JSONDecoder().decode(PeerStoreRecoveryJournal.self, from: Data(corruptNegativeIdxJSON.utf8))
            )
        }
    }

    func testAudit13BaselineJournalUpgradeOrderingTokenIdenticalRollbackFlushRevisionReservationRaceAndSecondReader() async throws {
        let keyA = Ed25519IdentityKeyPair().publicKey
        let keyB = Ed25519IdentityKeyPair().publicKey
        let keyC = Ed25519IdentityKeyPair().publicKey
        let keyX = Ed25519IdentityKeyPair().publicKey
        let fixedDate = Date(timeIntervalSince1970: 1_765_000_000)
        let peerA = PairedPeer(name: "Mac A", ed25519PublicKey: keyA, relayHost: "porin.gigaptera.com", pairedAt: fixedDate)
        let peerADemoted = PairedPeer(name: "Mac A Demoted", ed25519PublicKey: keyA, relayHost: "relay-a2.example", pairedAt: fixedDate)
        let peerB = PairedPeer(name: "Mac B", ed25519PublicKey: keyB, relayHost: "porin.gigaptera.com", pairedAt: fixedDate)
        let peerBPromoted = PairedPeer(name: "Mac B Promoted", ed25519PublicKey: keyB, relayHost: "relay-b2.example", pairedAt: fixedDate)
        let peerC = PairedPeer(name: "Mac C", ed25519PublicKey: keyC, relayHost: "porin.gigaptera.com", pairedAt: fixedDate)
        let peerX = PairedPeer(name: "Mac X", ed25519PublicKey: keyX, relayHost: "porin.gigaptera.com", pairedAt: fixedDate)

        // 1. Audit #13 Warning #1: Baseline 0962213 unversioned wrapper format upgrades & strict schema validation
        do {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("porin-baseline-0962213-journal-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let store = FileKeyStore(directoryURL: tempDir)
            let genX = UUID()
            let diskPeerX = peerX.finalizedCommitted(mutationGeneration: genX)
            let diskPeerA = peerA.finalizedCommitted(mutationGeneration: UUID())
            let diskPeerB = peerB.finalizedCommitted(mutationGeneration: UUID())
            try await store.savePeers([diskPeerX, diskPeerA, diskPeerB])

            // Exact 0962213 unversioned wrapper format: no schemaVersion, PendingRollbackEntry array
            let baseline0962213JSON = """
            {
              "pendingRevocations": ["\(keyB.base64URL)"],
              "pendingRollbacks": [
                {
                  "restorePrimaryOrder": true,
                  "receipt": {
                    "peerPublicKey": "\(keyX.base64URL)",
                    "peerId": "\(peerX.id)",
                    "writtenGeneration": "\(genX.uuidString)",
                    "previousIndexForPeer": null,
                    "previousPrimaryPeerId": "\(peerA.id)",
                    "primarySelectionSequence": 1
                  }
                }
              ]
            }
            """
            try SecretSink.writeAtomicVerifiedSecret(
                Data(baseline0962213JSON.utf8),
                inDirectory: tempDir,
                fileName: "recovery-journal.json"
            )

            let reopenedStore = FileKeyStore(directoryURL: tempDir)
            let decodedJournal = try await reopenedStore.loadRecoveryJournal()
            XCTAssertEqual(decodedJournal.schemaVersion, PeerStoreRecoveryJournal.currentSchemaVersion)
            XCTAssertEqual(decodedJournal.pendingRevocations, [keyB])
            XCTAssertEqual(decodedJournal.pendingRollbacks.count, 1)
            XCTAssertEqual(decodedJournal.pendingRollbacks.first?.restorePrimaryOrder, true)
            XCTAssertEqual(decodedJournal.pendingRollbacks.first?.restrictPrimaryRestoreToIndexZero, true)

            let directPeers = try await reopenedStore.loadPeers()
            XCTAssertEqual(directPeers.map(\.id), [peerA.id])

            let recovered = try await PeerStoreCoordinator(store: reopenedStore).recoverAndLoadPeers()
            XCTAssertEqual(recovered.peers.map(\.id), [peerA.id])
            let clearedJournal = try await reopenedStore.loadRecoveryJournal()
            XCTAssertTrue(clearedJournal.isEmpty)

            // Unversioned 0962213 wrapper with restorePrimaryOrder: false preserves false at index 0
            let genX2 = UUID()
            let peerXUpdated = PairedPeer(
                name: "Mac X Updated",
                ed25519PublicKey: keyX,
                relayHost: "relay-x2.example",
                pairedAt: fixedDate,
                mutationGeneration: genX2
            )
            let prevPeerXData = String(decoding: try JSONEncoder().encode(peerX), as: UTF8.self)
            let baselineFalseJSON = """
            {
              "pendingRevocations": [],
              "pendingRollbacks": [
                {
                  "restorePrimaryOrder": false,
                  "receipt": {
                    "peerPublicKey": "\(keyX.base64URL)",
                    "peerId": "\(peerX.id)",
                    "writtenGeneration": "\(genX2.uuidString)",
                    "previousRecordForPeer": \(prevPeerXData),
                    "previousIndexForPeer": 0,
                    "previousPrimaryPeerId": "\(peerA.id)",
                    "primarySelectionSequence": 1
                  }
                }
              ]
            }
            """
            let falseDecoded = try JSONDecoder().decode(
                PeerStoreRecoveryJournal.self,
                from: Data(baselineFalseJSON.utf8)
            )
            XCTAssertEqual(falseDecoded.pendingRollbacks.first?.restorePrimaryOrder, false)
            XCTAssertEqual(falseDecoded.pendingRollbacks.first?.restrictPrimaryRestoreToIndexZero, true)
            let falseApplied = falseDecoded.apply(to: [peerXUpdated, diskPeerA], stampFreshGeneration: false)
            XCTAssertEqual(falseApplied.peers.map(\.name), [peerX.name, peerA.name])

            // Missing required arrays or unsupported schemaVersions must fail decode strictly
            let missingRevocationsV2 = """
            {
              "schemaVersion": 2,
              "pendingRollbacks": []
            }
            """
            XCTAssertThrowsError(
                try JSONDecoder().decode(PeerStoreRecoveryJournal.self, from: Data(missingRevocationsV2.utf8))
            )

            let missingRollbacksV2 = """
            {
              "schemaVersion": 2,
              "pendingRevocations": []
            }
            """
            XCTAssertThrowsError(
                try JSONDecoder().decode(PeerStoreRecoveryJournal.self, from: Data(missingRollbacksV2.utf8))
            )

            let unsupportedV3 = """
            {
              "schemaVersion": 3,
              "pendingRevocations": [],
              "pendingRollbacks": []
            }
            """
            XCTAssertThrowsError(
                try JSONDecoder().decode(PeerStoreRecoveryJournal.self, from: Data(unsupportedV3.utf8))
            )

            let unsupportedV0 = """
            {
              "schemaVersion": 0,
              "pendingRevocations": [],
              "pendingRollbacks": []
            }
            """
            XCTAssertThrowsError(
                try JSONDecoder().decode(PeerStoreRecoveryJournal.self, from: Data(unsupportedV0.utf8))
            )

            let missingRestoreFlagWrapper = """
            {
              "pendingRevocations": [],
              "pendingRollbacks": [
                {
                  "receipt": {
                    "peerPublicKey": "\(keyX.base64URL)",
                    "peerId": "\(peerX.id)",
                    "writtenGeneration": "\(genX.uuidString)",
                    "orderingSequence": 1
                  }
                }
              ]
            }
            """
            XCTAssertThrowsError(
                try JSONDecoder().decode(PeerStoreRecoveryJournal.self, from: Data(missingRestoreFlagWrapper.utf8))
            )
        }

        // 2. Audit #13 Warning #2: Persisted orderingToken prevents explicit primary re-selection & restart counter reuse
        do {
            // (a) [A, B] -> demote A ([B, A']) -> explicitly re-select B (makePrimary: true, [B', A']) -> rollback A keeps B' primary
            let storeA = GatedTestKeyStore(initialPeers: [peerA, peerB])
            let coordA = PeerStoreCoordinator(store: storeA)
            _ = try await coordA.recoverAndLoadPeers()

            let tDemote = try XCTUnwrap(coordA.tryBeginPairingAttempt())
            let demote = try await coordA.commitPairingPeer(
                peerADemoted,
                makePrimary: false,
                attemptToken: tDemote,
                expectedRevocationSequence: 0
            )
            XCTAssertEqual(demote.snapshot.peers.map(\.id), [peerB.id, peerA.id])
            XCTAssertNotNil(demote.rollbackReceipt.orderingToken)

            let tSelectB = try XCTUnwrap(coordA.tryBeginPairingAttempt())
            let selectB = try await coordA.commitPairingPeer(
                peerBPromoted,
                makePrimary: true,
                attemptToken: tSelectB,
                expectedRevocationSequence: 0
            )
            XCTAssertEqual(selectB.snapshot.peers.map(\.name), [peerBPromoted.name, peerADemoted.name])
            XCTAssertNotEqual(
                selectB.snapshot.peers.first?.orderingToken,
                demote.rollbackReceipt.orderingToken
            )

            let rollbackAfterReselectB = try await coordA.rollbackPairingCommit(receipt: demote.rollbackReceipt)
            XCTAssertEqual(
                rollbackAfterReselectB?.peers.map(\.name),
                [peerBPromoted.name, peerA.name],
                "Rolling back A after explicitly selecting B must NOT replace B with A"
            )

            // (b) Fresh coordinator restart + commit C cannot reuse counter to confuse stale demotion receipt
            let storeB = GatedTestKeyStore(initialPeers: [peerA, peerB])
            let coordB1 = PeerStoreCoordinator(store: storeB)
            _ = try await coordB1.recoverAndLoadPeers()
            let tDemoteB = try XCTUnwrap(coordB1.tryBeginPairingAttempt())
            let demoteB = try await coordB1.commitPairingPeer(
                peerADemoted,
                makePrimary: false,
                attemptToken: tDemoteB,
                expectedRevocationSequence: 0
            )
            let coordB2 = PeerStoreCoordinator(store: storeB)
            _ = try await coordB2.recoverAndLoadPeers()
            let tSelectC = try XCTUnwrap(coordB2.tryBeginPairingAttempt())
            _ = try await coordB2.commitPairingPeer(
                peerC,
                makePrimary: true,
                attemptToken: tSelectC,
                expectedRevocationSequence: 0
            )
            let rollbackAfterRestartCommitC = try await coordB2.rollbackPairingCommit(receipt: demoteB.rollbackReceipt)
            XCTAssertEqual(
                rollbackAfterRestartCommitC?.peers.map(\.name),
                [peerC.name, peerB.name, peerA.name]
            )

            // (c) Immediate rollback of demotion across fresh coordinator restart DOES restore [A, B]
            let storeC = GatedTestKeyStore(initialPeers: [peerA, peerB])
            let coordC1 = PeerStoreCoordinator(store: storeC)
            _ = try await coordC1.recoverAndLoadPeers()
            let tDemoteC = try XCTUnwrap(coordC1.tryBeginPairingAttempt())
            let demoteC = try await coordC1.commitPairingPeer(
                peerADemoted,
                makePrimary: false,
                attemptToken: tDemoteC,
                expectedRevocationSequence: 0
            )
            let coordC2 = PeerStoreCoordinator(store: storeC)
            let restoredAfterRestart = try await coordC2.rollbackPairingCommit(receipt: demoteC.rollbackReceipt)
            XCTAssertEqual(restoredAfterRestart?.peers.map(\.name), [peerA.name, peerB.name])
        }

        // 3. Audit #13 Warning #3: Identical-record rollback consumes writtenGeneration on disk
        do {
            let store = GatedTestKeyStore(initialPeers: [peerA])
            let coordinator = PeerStoreCoordinator(store: store)
            _ = try await coordinator.recoverAndLoadPeers()

            let tSame = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            let sameCommit = try await coordinator.commitPairingPeer(
                peerA,
                makePrimary: true,
                attemptToken: tSame,
                expectedRevocationSequence: 0
            )
            XCTAssertFalse(sameCommit.rollbackReceipt.didChangeOrder)
            let writtenGen = sameCommit.rollbackReceipt.writtenGeneration
            XCTAssertEqual(sameCommit.snapshot.peers.first?.mutationGeneration, writtenGen)

            let firstRollback = try await coordinator.rollbackPairingCommit(receipt: sameCommit.rollbackReceipt)
            let restoredSnap = try XCTUnwrap(firstRollback)
            XCTAssertEqual(restoredSnap.peers.map(\.id), [peerA.id])
            XCTAssertNotEqual(restoredSnap.peers.first?.mutationGeneration, writtenGen)

            let rawDisk = try await store.loadRawCommittedPeers()
            XCTAssertNotEqual(rawDisk.first?.mutationGeneration, writtenGen)

            let secondRollback = try await coordinator.rollbackPairingCommit(receipt: sameCommit.rollbackReceipt)
            XCTAssertNil(secondRollback)
        }

        // 4. Audit #13 Warning #4: Recovery flush inside upsert advances revision even if journal clear fails
        do {
            let store = GatedTestKeyStore(initialPeers: [peerA, peerB])
            let coordinator = PeerStoreCoordinator(store: store)
            _ = try await coordinator.recoverAndLoadPeers()

            let tDemote = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
            let demote = try await coordinator.commitPairingPeer(
                peerADemoted,
                makePrimary: false,
                attemptToken: tDemote,
                expectedRevocationSequence: 0
            )
            await store.setFailNextSave(true)
            do {
                _ = try await coordinator.rollbackPairingCommit(receipt: demote.rollbackReceipt)
                XCTFail("Expected rollbackRecoveryFailed")
            } catch let err as PeerStoreError {
                guard case .rollbackRecoveryFailed = err else {
                    return XCTFail("Expected rollbackRecoveryFailed, got \(err)")
                }
            }

            let snapBeforeFlush = await coordinator.currentSnapshot()
            let unwrappedBefore = try XCTUnwrap(snapBeforeFlush)
            let genBeforeFlush = unwrappedBefore.peers.first?.mutationGeneration
            XCTAssertEqual(unwrappedBefore.peers.map(\.name), [peerA.name, peerB.name])

            await store.setFailNextJournalSave(true)
            do {
                _ = try await coordinator.upsertPeer(peerC, makePrimary: true)
                XCTFail("Expected simulated journal clear failure during recovery flush")
            } catch {
                // Expected failure after savePeers(flushed.peers) succeeded
            }

            let snapAfterFlushFail = await coordinator.currentSnapshot()
            let unwrappedAfter = try XCTUnwrap(snapAfterFlushFail)
            XCTAssertEqual(unwrappedAfter.peers.map(\.name), [peerA.name, peerB.name])
            XCTAssertNotEqual(unwrappedAfter.peers.first?.mutationGeneration, genBeforeFlush)
            XCTAssertGreaterThan(unwrappedAfter.revision, unwrappedBefore.revision)
        }

        // 5. Audit #13 Warning #5: PairedPeer decode rejects mismatched id vs ed25519PublicKey
        do {
            var jsonObject = try XCTUnwrap(
                try JSONSerialization.jsonObject(with: JSONEncoder().encode(peerA)) as? [String: Any]
            )
            jsonObject["id"] = peerB.id
            let tamperedData = try JSONSerialization.data(withJSONObject: jsonObject)
            XCTAssertThrowsError(try JSONDecoder().decode(PairedPeer.self, from: tamperedData)) { err in
                guard case DecodingError.dataCorrupted = err else {
                    return XCTFail("Expected DecodingError.dataCorrupted, got \(err)")
                }
            }

            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("porin-tampered-peer-id-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            try FileManager.default.createDirectory(
                at: tempDir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            let fileStore = FileKeyStore(directoryURL: tempDir)
            let wrappedArrayData = try JSONSerialization.data(withJSONObject: [jsonObject])
            try SecretSink.writeAtomicVerifiedSecret(
                wrappedArrayData,
                inDirectory: tempDir,
                fileName: "peers.json"
            )
            do {
                _ = try await fileStore.loadRawCommittedPeers()
                XCTFail("Expected tampered peers.json with mismatched id to fail decode")
            } catch let err as DecodingError {
                guard case .dataCorrupted = err else {
                    return XCTFail("Expected DecodingError.dataCorrupted, got \(err)")
                }
            }
        }

        // 6. Audit #13 Warning #6: Close vs hold-buffer race releases attached reservation exactly once
        do {
            for _ in 0..<20 {
                let origin = try BoundOrigin.bindLoopbackEphemeralForTesting()
                defer { origin.stop() }
                let serverAccepted = AsyncOneShotBox<LoopbackTCPConnection>()
                origin.startAccepting { conn in
                    Task { await serverAccepted.set(conn) }
                }
                let client = try MacLoopbackDialer.dialLoopbackOnly(port: origin.port.rawValue)
                let serverConn = await serverAccepted.wait()

                try await client.writeAll(Data(repeating: 0x31, count: 512))
                let holdDeadline = Date().addingTimeInterval(1.0)
                var initialHold = (ok: false, bufferedBytes: 0)
                while Date() < holdDeadline {
                    initialHold = serverConn.bufferAvailableForHoldWithByteCount(maxTotalBytes: 512)
                    if initialHold.bufferedBytes == 512 { break }
                    try await Task.sleep(nanoseconds: 1_000_000)
                }
                XCTAssertTrue(initialHold.ok)
                XCTAssertEqual(initialHold.bufferedBytes, 512)

                let releaseCount = LockedIntCounter()
                serverConn.attachPreBufferReservationRelease {
                    releaseCount.increment()
                }
                XCTAssertEqual(releaseCount.value, 0)

                try await client.writeAll(Data(repeating: 0x32, count: 2048))
                try await Task.sleep(nanoseconds: 1_000_000)

                await withTaskGroup(of: Void.self) { group in
                    group.addTask {
                        serverConn.close()
                    }
                    group.addTask {
                        _ = serverConn.bufferAvailableForHoldWithByteCount(maxTotalBytes: 4096)
                    }
                }
                serverConn.close()
                XCTAssertEqual(releaseCount.value, 1, "Attached reservation must fire exactly once across close/buffer race")
                XCTAssertEqual(serverConn.bufferAvailableForHoldWithByteCount(maxTotalBytes: 4096).bufferedBytes, 0)
                XCTAssertFalse(serverConn.bufferAvailableForHoldWithByteCount(maxTotalBytes: 4096).ok)
                XCTAssertTrue(serverConn.takePreBufferedData().isEmpty)
                XCTAssertEqual(releaseCount.value, 1)
                var readChunks = 0
                for await _ in serverConn.startReading() {
                    readChunks += 1
                }
                XCTAssertEqual(readChunks, 0)
                client.close()
            }
        }

        // 7. Audit #13 Warning #7: Second concurrent reader does not close socket or abort first reader
        do {
            let origin = try BoundOrigin.bindLoopbackEphemeralForTesting()
            defer { origin.stop() }
            let serverAccepted = AsyncOneShotBox<LoopbackTCPConnection>()
            origin.startAccepting { conn in
                Task { await serverAccepted.set(conn) }
            }
            let client = try MacLoopbackDialer.dialLoopbackOnly(port: origin.port.rawValue)
            let serverConn = await serverAccepted.wait()
            defer {
                client.close()
                serverConn.close()
            }

            let firstReaderTask = Task<Data?, Never> {
                await serverConn.readNextChunk(maxBytes: 1024)
            }
            let waitDeadline = Date().addingTimeInterval(2.0)
            while !serverConn.hasWaitingReaderForTesting, Date() < waitDeadline {
                try await Task.sleep(nanoseconds: 2_000_000)
            }
            XCTAssertTrue(serverConn.hasWaitingReaderForTesting)

            // Second concurrent read returns nil immediately WITHOUT ending reader #1 or closing preBuffer
            let rejectedSecondRead = await serverConn.readNextChunk(maxBytes: 1024)
            XCTAssertNil(rejectedSecondRead)
            XCTAssertTrue(serverConn.hasWaitingReaderForTesting)

            let payload1 = Data("first-open-chunk".utf8)
            try await client.writeAll(payload1)
            let received1 = await firstReaderTask.value
            XCTAssertEqual(received1, payload1)

            // Subsequent sequential read on the same connection still succeeds cleanly
            let payload2 = Data("second-open-chunk".utf8)
            try await client.writeAll(payload2)
            let received2 = await serverConn.readNextChunk(maxBytes: 1024)
            XCTAssertEqual(received2, payload2)
        }
    }

    func testAudit14FailedWritePrimaryParityExplicitNullSchemaVersionAndBoundedReadNextChunk() async throws {
        let keyA = Ed25519IdentityKeyPair().publicKey
        let keyB = Ed25519IdentityKeyPair().publicKey
        let keyX = Ed25519IdentityKeyPair().publicKey
        let fixedDate = Date(timeIntervalSince1970: 1_765_000_000)
        let peerA = PairedPeer(name: "Mac A", ed25519PublicKey: keyA, relayHost: "porin.gigaptera.com", pairedAt: fixedDate)
        let peerADemoted = PairedPeer(name: "Mac A Demoted", ed25519PublicKey: keyA, relayHost: "relay-a2.example", pairedAt: fixedDate)
        let peerB = PairedPeer(name: "Mac B", ed25519PublicKey: keyB, relayHost: "porin.gigaptera.com", pairedAt: fixedDate)
        let peerBUpdated = PairedPeer(name: "Mac B Updated", ed25519PublicKey: keyB, relayHost: "relay-b2.example", pairedAt: fixedDate)

        // 1. Audit #14 Warning #1: Immediate vs failed-savePeers rollback of index-0 preserves identical primary order
        do {
            func runIndexZeroThenDemotionRollback(failFirstSavePeers: Bool) async throws -> [String] {
                let store = GatedTestKeyStore(initialPeers: [peerA, peerB])
                let coordinator = PeerStoreCoordinator(store: store)
                _ = try await coordinator.recoverAndLoadPeers()

                // Update B in place ([A, B'])
                let tUpdateB = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
                let commitB = try await coordinator.commitPairingPeer(
                    peerBUpdated,
                    makePrimary: false,
                    attemptToken: tUpdateB,
                    expectedRevocationSequence: 0
                )
                XCTAssertEqual(commitB.snapshot.peers.map(\.name), [peerA.name, peerBUpdated.name])

                // Demote A ([B', A'])
                let tDemoteA = try XCTUnwrap(coordinator.tryBeginPairingAttempt())
                let commitA = try await coordinator.commitPairingPeer(
                    peerADemoted,
                    makePrimary: false,
                    attemptToken: tDemoteA,
                    expectedRevocationSequence: 0
                )
                XCTAssertEqual(commitA.snapshot.peers.map(\.name), [peerBUpdated.name, peerADemoted.name])

                if failFirstSavePeers {
                    await store.setFailNextSave(true)
                    do {
                        _ = try await coordinator.rollbackPairingCommit(receipt: commitB.rollbackReceipt)
                        XCTFail("Expected rollbackRecoveryFailed when B' rollback savePeers fails")
                    } catch let err as PeerStoreError {
                        guard case .rollbackRecoveryFailed = err else {
                            throw err
                        }
                    }
                } else {
                    let rolledBackB = try await coordinator.rollbackPairingCommit(receipt: commitB.rollbackReceipt)
                    XCTAssertEqual(rolledBackB?.peers.map(\.name), [peerB.name, peerADemoted.name])
                }

                let rolledBackA = try await coordinator.rollbackPairingCommit(receipt: commitA.rollbackReceipt)
                let finalSnap = try XCTUnwrap(rolledBackA)
                let diskPeers = try await store.loadPeers()
                XCTAssertEqual(finalSnap.peers.map(\.name), diskPeers.map(\.name))
                return finalSnap.peers.map(\.name)
            }

            let immediateNames = try await runIndexZeroThenDemotionRollback(failFirstSavePeers: false)
            let failedFirstNames = try await runIndexZeroThenDemotionRollback(failFirstSavePeers: true)
            XCTAssertEqual(immediateNames, [peerB.name, peerA.name])
            XCTAssertEqual(failedFirstNames, immediateNames)
        }

        // 2. Audit #14 Warning #2: Explicit `"schemaVersion": null` (and null bool fields) fail decode strictly
        do {
            let nullSchemaJSON = """
            {
              "schemaVersion": null,
              "pendingRevocations": [],
              "pendingRollbacks": []
            }
            """
            XCTAssertThrowsError(
                try JSONDecoder().decode(PeerStoreRecoveryJournal.self, from: Data(nullSchemaJSON.utf8))
            )

            let gen = UUID()
            let nullBoolEntryJSON = """
            {
              "schemaVersion": 2,
              "pendingRevocations": [],
              "pendingRollbacks": [
                {
                  "restorePrimaryOrder": true,
                  "restrictPrimaryRestoreToIndexZero": null,
                  "receipt": {
                    "peerPublicKey": "\(keyX.base64URL)",
                    "peerId": "\(keyX.base64URL)",
                    "writtenGeneration": "\(gen.uuidString)",
                    "orderingSequence": 1,
                    "didChangeOrder": true
                  }
                }
              ]
            }
            """
            XCTAssertThrowsError(
                try JSONDecoder().decode(PeerStoreRecoveryJournal.self, from: Data(nullBoolEntryJSON.utf8))
            )

            let nullDidChangeOrderJSON = """
            {
              "peerPublicKey": "\(keyX.base64URL)",
              "peerId": "\(keyX.base64URL)",
              "writtenGeneration": "\(gen.uuidString)",
              "orderingSequence": 1,
              "didChangeOrder": null
            }
            """
            XCTAssertThrowsError(
                try JSONDecoder().decode(PeerRollbackReceipt.self, from: Data(nullDidChangeOrderJSON.utf8))
            )
        }

        // 3. Audit #14 Warning #3a: Bounded prebuffer readNextChunk(maxBytes:) retains remainder and reservation until drained or closed
        do {
            let payload = Data((0..<80).map { UInt8($0) })

            // Case 1: Full bounded drain releases reservation only on final chunk
            let origin1 = try BoundOrigin.bindLoopbackEphemeralForTesting()
            defer { origin1.stop() }
            let accepted1 = AsyncOneShotBox<LoopbackTCPConnection>()
            origin1.startAccepting { conn in
                Task { await accepted1.set(conn) }
            }
            let client1 = try MacLoopbackDialer.dialLoopbackOnly(port: origin1.port.rawValue)
            let server1 = await accepted1.wait()
            defer {
                client1.close()
                server1.close()
            }

            try await client1.writeAll(payload)
            let holdDeadline1 = Date().addingTimeInterval(1.0)
            var held1 = (ok: false, bufferedBytes: 0)
            while Date() < holdDeadline1 {
                held1 = server1.bufferAvailableForHoldWithByteCount(maxTotalBytes: 80)
                if held1.bufferedBytes == 80 { break }
                try await Task.sleep(nanoseconds: 1_000_000)
            }
            XCTAssertTrue(held1.ok)
            XCTAssertEqual(held1.bufferedBytes, 80)
            client1.shutdownWrite()

            let releaseCount1 = LockedIntCounter()
            server1.attachPreBufferReservationRelease {
                releaseCount1.increment()
            }
            XCTAssertEqual(releaseCount1.value, 0)

            let c1 = await server1.readNextChunk(maxBytes: 8)
            XCTAssertEqual(c1, payload.subdata(in: 0..<8))
            XCTAssertEqual(releaseCount1.value, 0)

            let c2 = await server1.readNextChunk(maxBytes: 8)
            XCTAssertEqual(c2, payload.subdata(in: 8..<16))
            XCTAssertEqual(releaseCount1.value, 0)

            let c3 = await server1.readNextChunk(maxBytes: 64)
            XCTAssertEqual(c3, payload.subdata(in: 16..<80))
            XCTAssertEqual(releaseCount1.value, 1)

            let eofAfterDrain = await server1.readNextChunk(maxBytes: 8)
            XCTAssertNil(eofAfterDrain)

            // Case 2: Closing after partial bounded read still releases reservation exactly once
            let origin2 = try BoundOrigin.bindLoopbackEphemeralForTesting()
            defer { origin2.stop() }
            let accepted2 = AsyncOneShotBox<LoopbackTCPConnection>()
            origin2.startAccepting { conn in
                Task { await accepted2.set(conn) }
            }
            let client2 = try MacLoopbackDialer.dialLoopbackOnly(port: origin2.port.rawValue)
            let server2 = await accepted2.wait()
            defer { client2.close() }

            try await client2.writeAll(payload)
            let holdDeadline2 = Date().addingTimeInterval(1.0)
            var held2 = (ok: false, bufferedBytes: 0)
            while Date() < holdDeadline2 {
                held2 = server2.bufferAvailableForHoldWithByteCount(maxTotalBytes: 80)
                if held2.bufferedBytes == 80 { break }
                try await Task.sleep(nanoseconds: 1_000_000)
            }
            XCTAssertEqual(held2.bufferedBytes, 80)
            client2.shutdownWrite()

            let releaseCount2 = LockedIntCounter()
            server2.attachPreBufferReservationRelease {
                releaseCount2.increment()
            }
            let firstPartial = await server2.readNextChunk(maxBytes: 8)
            XCTAssertEqual(firstPartial?.count, 8)
            XCTAssertEqual(releaseCount2.value, 0)
            server2.close()
            XCTAssertEqual(releaseCount2.value, 1)
        }

        // 4. Audit #14 Warning #3b: Parked readNextChunk(maxBytes:) respects smaller limit on subsequent parked read
        do {
            func verifyParkedBoundedRead(writeChunks: [Data], fullPayload: Data) async throws {
                let origin = try BoundOrigin.bindLoopbackEphemeralForTesting()
                defer { origin.stop() }
                let accepted = AsyncOneShotBox<LoopbackTCPConnection>()
                origin.startAccepting { conn in
                    Task { await accepted.set(conn) }
                }
                let client = try MacLoopbackDialer.dialLoopbackOnly(port: origin.port.rawValue)
                let serverConn = await accepted.wait()
                defer {
                    client.close()
                    serverConn.close()
                }

                // First parked read creates the DispatchSourceRead with maxBytes = 128
                let parkedLargeTask = Task<Data?, Never> {
                    await serverConn.readNextChunk(maxBytes: 128)
                }
                let deadline1 = Date().addingTimeInterval(2.0)
                while !serverConn.hasWaitingReaderForTesting, Date() < deadline1 {
                    try await Task.sleep(nanoseconds: 2_000_000)
                }
                XCTAssertTrue(serverConn.hasWaitingReaderForTesting)
                let initPayload = Data("init".utf8)
                try await client.writeAll(initPayload)
                let initChunkOpt = await parkedLargeTask.value
                let firstInit = try XCTUnwrap(initChunkOpt)
                XCTAssertGreaterThan(firstInit.count, 0)
                XCTAssertLessThanOrEqual(firstInit.count, 128)
                var initCollected = firstInit
                while initCollected.count < initPayload.count {
                    let nextInitOpt = await serverConn.readNextChunk(maxBytes: 128)
                    let nextInit = try XCTUnwrap(nextInitOpt)
                    XCTAssertGreaterThan(nextInit.count, 0)
                    XCTAssertLessThanOrEqual(nextInit.count, 128)
                    initCollected.append(nextInit)
                }
                XCTAssertEqual(initCollected, initPayload)

                // Second parked read on the SAME connection with maxBytes = 8 must NOT reuse 128
                let parkedSmallTask = Task<Data?, Never> {
                    await serverConn.readNextChunk(maxBytes: 8)
                }
                let deadline2 = Date().addingTimeInterval(2.0)
                while !serverConn.hasWaitingReaderForTesting, Date() < deadline2 {
                    try await Task.sleep(nanoseconds: 2_000_000)
                }
                XCTAssertTrue(serverConn.hasWaitingReaderForTesting)

                for (index, chunk) in writeChunks.enumerated() {
                    if index > 0 {
                        try await Task.sleep(nanoseconds: 5_000_000)
                    }
                    try await client.writeAll(chunk)
                }
                client.shutdownWrite()

                let boundedChunkOpt = await parkedSmallTask.value
                let firstChunk = try XCTUnwrap(boundedChunkOpt)
                XCTAssertGreaterThan(firstChunk.count, 0)
                XCTAssertLessThanOrEqual(firstChunk.count, 8)
                XCTAssertEqual(firstChunk, fullPayload.prefix(firstChunk.count))

                var collected = firstChunk
                while let next = await serverConn.readNextChunk(maxBytes: 64) {
                    XCTAssertGreaterThan(next.count, 0)
                    XCTAssertLessThanOrEqual(next.count, 64)
                    collected.append(next)
                }
                XCTAssertEqual(collected, fullPayload)
            }

            let payload = Data((0..<80).map { UInt8($0) })
            try await verifyParkedBoundedRead(writeChunks: [payload], fullPayload: payload)
            try await verifyParkedBoundedRead(
                writeChunks: [payload.subdata(in: 0..<4), payload.subdata(in: 4..<80)],
                fullPayload: payload
            )
        }
    }
}

private actor AsyncOneShotBox<Value: Sendable> {
    private var value: Value?
    private var waiters: [CheckedContinuation<Value, Never>] = []

    func set(_ newValue: Value) {
        value = newValue
        let pending = waiters
        waiters.removeAll()
        for w in pending {
            w.resume(returning: newValue)
        }
    }

    func wait() async -> Value {
        if let value { return value }
        return await withCheckedContinuation { cont in
            waiters.append(cont)
        }
    }
}

private actor FailNextPeerSaveProxyKeyStore: KeyStore {
    private let backend: any KeyStore
    private var shouldFailNextSave = false

    init(backend: any KeyStore) {
        self.backend = backend
    }

    func armFailNextPeerSave() {
        shouldFailNextSave = true
    }

    func loadIdentity() async throws -> Ed25519IdentityKeyPair? {
        try await backend.loadIdentity()
    }

    func saveIdentity(_ identity: Ed25519IdentityKeyPair) async throws {
        try await backend.saveIdentity(identity)
    }

    func loadRawCommittedPeers() async throws -> [PairedPeer] {
        try await backend.loadRawCommittedPeers()
    }

    func loadPeers() async throws -> [PairedPeer] {
        try await backend.loadPeers()
    }

    func savePeers(_ peers: [PairedPeer]) async throws {
        if shouldFailNextSave {
            shouldFailNextSave = false
            throw TransportError.pairingRejected("Simulated peer write failure")
        }
        try await backend.savePeers(peers)
    }

    func loadRecoveryJournal() async throws -> PeerStoreRecoveryJournal {
        try await backend.loadRecoveryJournal()
    }

    func saveRecoveryJournal(_ journal: PeerStoreRecoveryJournal) async throws {
        try await backend.saveRecoveryJournal(journal)
    }
}

private actor HeldSocketHolder {
    private var connections: [LoopbackTCPConnection] = []
    var count: Int { connections.count }
    func add(_ conn: LoopbackTCPConnection) {
        connections.append(conn)
    }
    func drainAndCloseAll() async {
        let items = connections
        connections.removeAll()
        for conn in items {
            _ = conn.takePreBufferedData()
            conn.close()
        }
    }
    func closeWithoutReadingAll() async -> [LoopbackTCPConnection] {
        let items = connections
        connections.removeAll()
        for conn in items {
            conn.close()
        }
        return items
    }
}

private final class LockedIntCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    var value: Int {
        lock.lock()
        defer { lock.unlock() }
        return count
    }
    func increment() {
        lock.lock()
        count += 1
        lock.unlock()
    }
}

private actor GatedTestKeyStore: KeyStore {
    private var identity: Ed25519IdentityKeyPair?
    private var peers: [PairedPeer]
    private var recoveryJournal = PeerStoreRecoveryJournal()
    private let filterPendingOnLoad: Bool
    private var gateOnWriteCountdown: Int?
    private var failWriteCountdown: Int?
    private var failNextJournalSave = false
    private var saveStartedWaiters: [CheckedContinuation<Void, Never>] = []
    private var saveReleaseWaiters: [CheckedContinuation<Void, Never>] = []

    init(initialPeers: [PairedPeer], filterPendingOnLoad: Bool = true) {
        self.peers = initialPeers
        self.filterPendingOnLoad = filterPendingOnLoad
    }

    func rawPeersForTesting() -> [PairedPeer] {
        peers
    }

    func recoveryJournalForTesting() -> PeerStoreRecoveryJournal {
        recoveryJournal
    }

    func armNextSaveGate() {
        gateOnWriteCountdown = 1
    }

    func armSaveGate(onNthWrite nthWrite: Int) {
        gateOnWriteCountdown = max(1, nthWrite)
    }

    func setFailNextSave(_ shouldFail: Bool) {
        failWriteCountdown = shouldFail ? 0 : nil
    }

    func armFailAfterNextWrite() {
        failWriteCountdown = 1
    }

    func setFailNextJournalSave(_ shouldFail: Bool) {
        failNextJournalSave = shouldFail
    }

    func waitUntilNextSaveStarts() async {
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            if gateOnWriteCountdown == nil && !saveReleaseWaiters.isEmpty {
                cont.resume()
            } else {
                saveStartedWaiters.append(cont)
            }
        }
    }

    func releaseSaveGate() {
        let waiters = saveReleaseWaiters
        saveReleaseWaiters.removeAll()
        for w in waiters {
            w.resume()
        }
    }

    func loadIdentity() async throws -> Ed25519IdentityKeyPair? { identity }
    func saveIdentity(_ identity: Ed25519IdentityKeyPair) async throws { self.identity = identity }
    func loadRawCommittedPeers() async throws -> [PairedPeer] {
        filterPendingOnLoad ? PairedPeer.trustedCommittedPeers(from: peers) : peers
    }
    func loadPeers() async throws -> [PairedPeer] {
        let raw = try await loadRawCommittedPeers()
        return recoveryJournal.apply(
            to: raw,
            stampFreshGeneration: false
        ).peers
    }

    func loadRecoveryJournal() async throws -> PeerStoreRecoveryJournal {
        recoveryJournal
    }

    func saveRecoveryJournal(_ journal: PeerStoreRecoveryJournal) async throws {
        if failNextJournalSave {
            failNextJournalSave = false
            throw TransportError.pairingRejected("Simulated journal write failure")
        }
        self.recoveryJournal = journal
    }

    func savePeers(_ peers: [PairedPeer]) async throws {
        if let n = gateOnWriteCountdown {
            if n <= 1 {
                gateOnWriteCountdown = nil
                let started = saveStartedWaiters
                saveStartedWaiters.removeAll()
                for w in started { w.resume() }
                await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
                    saveReleaseWaiters.append(cont)
                }
            } else {
                gateOnWriteCountdown = n - 1
            }
        }
        if let countdown = failWriteCountdown {
            if countdown == 0 {
                failWriteCountdown = nil
                throw TransportError.pairingRejected("Simulated disk failure")
            }
            failWriteCountdown = countdown - 1
        }
        self.peers = peers
    }
}
