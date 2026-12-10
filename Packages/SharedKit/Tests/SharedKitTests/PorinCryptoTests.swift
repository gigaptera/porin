import CryptoKit
import Foundation
import XCTest
@testable import PorinCrypto

final class PorinCryptoTests: XCTestCase {
    func testEphemeralHandshakeAndDirectionalContiguousRecords() throws {
        let macIdentity = Ed25519IdentityKeyPair()
        let iosIdentity = Ed25519IdentityKeyPair()

        let macHS = try SessionHandshake(
            role: .mac,
            localIdentity: macIdentity,
            pinnedPeerIdentity: iosIdentity.publicKey
        )
        let iosHS = try SessionHandshake(
            role: .ios,
            localIdentity: iosIdentity,
            pinnedPeerIdentity: macIdentity.publicKey
        )

        let macAuth = try macHS.receivePeerOfferAndSign(iosHS.localOffer)
        let iosAuth = try iosHS.receivePeerOfferAndSign(macHS.localOffer)

        let macChannel = try macHS.finalize(peerAuth: iosAuth)
        let iosChannel = try iosHS.finalize(peerAuth: macAuth)

        // Single-use finalization: calling finalize or receivePeerOfferAndSign again MUST fail
        XCTAssertThrowsError(try macHS.finalize(peerAuth: iosAuth)) { error in
            XCTAssertEqual(error as? PorinCryptoError, .handshakeAlreadyFinalized)
        }
        XCTAssertThrowsError(try macHS.receivePeerOfferAndSign(iosHS.localOffer)) { error in
            XCTAssertEqual(error as? PorinCryptoError, .handshakeAlreadyFinalized)
        }

        let msg1 = Data("hello-from-mac-1".utf8)
        let msg2 = Data("hello-from-mac-2".utf8)
        let frame1 = try macChannel.seal(msg1)
        let frame2 = try macChannel.seal(msg2)

        // Shared reference shares the single monotonic counter (never duplicates nonces)
        let macChannelAlias = macChannel
        let msg3 = Data("hello-from-mac-3".utf8)
        let frame3 = try macChannelAlias.seal(msg3)

        XCTAssertEqual(try iosChannel.open(frame1), msg1)

        // Mid-stream gap (opening frame3 before frame2) MUST fail
        XCTAssertThrowsError(try iosChannel.open(frame3)) { error in
            XCTAssertEqual(error as? PorinCryptoError, .sequenceGap(expected: 2, actual: 3))
        }

        XCTAssertEqual(try iosChannel.open(frame2), msg2)
        XCTAssertEqual(try iosChannel.open(frame3), msg3)

        // Strict monotonic replay rejection
        XCTAssertThrowsError(try iosChannel.open(frame1)) { error in
            XCTAssertEqual(
                error as? PorinCryptoError,
                .nonMonotonicSequence(expectedGreaterThan: 3, actual: 1)
            )
        }
        XCTAssertThrowsError(try iosChannel.open(frame3)) { error in
            XCTAssertEqual(
                error as? PorinCryptoError,
                .nonMonotonicSequence(expectedGreaterThan: 3, actual: 3)
            )
        }

        // Reverse direction works independently
        let iosReply = Data("hello-from-ios".utf8)
        let replyFrame = try iosChannel.seal(iosReply)
        XCTAssertEqual(try macChannel.open(replyFrame), iosReply)
    }

    func testHandshakeRejectsUnpinnedPeerTamperedAuthAndMalformedOfferJSON() throws {
        let macIdentity = Ed25519IdentityKeyPair()
        let iosIdentity = Ed25519IdentityKeyPair()
        let attackerIdentity = Ed25519IdentityKeyPair()

        let macHS = try SessionHandshake(
            role: .mac,
            localIdentity: macIdentity,
            pinnedPeerIdentity: iosIdentity.publicKey
        )
        let attackerHS = try SessionHandshake(
            role: .ios,
            localIdentity: attackerIdentity,
            pinnedPeerIdentity: macIdentity.publicKey
        )

        XCTAssertThrowsError(try macHS.receivePeerOfferAndSign(attackerHS.localOffer)) { error in
            XCTAssertEqual(error as? PorinCryptoError, .peerIdentityMismatch)
        }

        let iosHS = try SessionHandshake(
            role: .ios,
            localIdentity: iosIdentity,
            pinnedPeerIdentity: macIdentity.publicKey
        )
        _ = try macHS.receivePeerOfferAndSign(iosHS.localOffer)
        var validAuth = try iosHS.receivePeerOfferAndSign(macHS.localOffer)
        var tamperedSig = validAuth.signature
        tamperedSig[0] ^= 0xFF
        validAuth = HandshakeAuth(signature: tamperedSig)

        XCTAssertThrowsError(try macHS.finalize(peerAuth: validAuth)) { error in
            XCTAssertEqual(error as? PorinCryptoError, .signatureVerificationFailed)
        }

        // Wire JSON decoding MUST enforce nonce16 == 16 and ephemeralPublicKeyRaw == 32 lengths
        let badNonceJSON = """
        {
          "protocolVersion": "porin-e2e-v1",
          "role": "ios",
          "nonce16": "\(Data([1, 2, 3]).base64EncodedString())",
          "identityPublicKey": "\(iosIdentity.publicKey.base64URL)",
          "ephemeralPublicKeyRaw": "\(Data(repeating: 7, count: 32).base64EncodedString())"
        }
        """
        XCTAssertThrowsError(
            try JSONDecoder().decode(HandshakeOffer.self, from: Data(badNonceJSON.utf8))
        )

        let badEphJSON = """
        {
          "protocolVersion": "porin-e2e-v1",
          "role": "ios",
          "nonce16": "\(Data(repeating: 9, count: 16).base64EncodedString())",
          "identityPublicKey": "\(iosIdentity.publicKey.base64URL)",
          "ephemeralPublicKeyRaw": "\(Data([4, 5, 6]).base64EncodedString())"
        }
        """
        XCTAssertThrowsError(
            try JSONDecoder().decode(HandshakeOffer.self, from: Data(badEphJSON.utf8))
        )
    }

    func testSealedPushBoxVerifiesPinnedSenderAndEnforcesCompactBudget() throws {
        let macIdentity = Ed25519IdentityKeyPair()
        let attackerIdentity = Ed25519IdentityKeyPair()
        let recipientPriv = Curve25519.KeyAgreement.PrivateKey()

        let claims = try PushNotificationClaims(
            requestId: "req_01JABC",
            macId: macIdentity.publicKey.shortID,
            verifiedHost: "accounts.google.com",
            primaryPort: 8085,
            sourceApp: "gcloud",
            title: "Google Cloud Login",
            hasCopyCode: false
        )

        let envelope = try SealedPushBox.seal(
            claims: claims,
            recipientX25519PublicKey: recipientPriv.publicKey.rawRepresentation,
            senderIdentity: macIdentity
        )
        let encodedBytes = try JSONEncoder().encode(envelope).count
        XCTAssertLessThanOrEqual(encodedBytes, SealedPushBox.maxSerializedEnvelopeBytes)

        let opened = try SealedPushBox.open(
            envelope: envelope,
            recipientPrivateKey: recipientPriv,
            pinnedSenderPublicKey: macIdentity.publicKey
        )
        XCTAssertEqual(opened, claims)

        // Wrong pinned sender key MUST reject before decryption
        XCTAssertThrowsError(
            try SealedPushBox.open(
                envelope: envelope,
                recipientPrivateKey: recipientPriv,
                pinnedSenderPublicKey: attackerIdentity.publicKey
            )
        ) { error in
            XCTAssertEqual(error as? PorinCryptoError, .signatureVerificationFailed)
        }

        // Oversized title must be rejected before exceeding APNs budget
        let oversized = try PushNotificationClaims(
            requestId: "req_huge",
            macId: macIdentity.publicKey.shortID,
            verifiedHost: "example.com",
            title: String(repeating: "A", count: 800)
        )
        XCTAssertThrowsError(
            try SealedPushBox.seal(
                claims: oversized,
                recipientX25519PublicKey: recipientPriv.publicKey.rawRepresentation,
                senderIdentity: macIdentity
            )
        ) { error in
            guard case .pushClaimsTooLarge = error as? PorinCryptoError else {
                return XCTFail("Expected pushClaimsTooLarge, got \(error)")
            }
        }
    }
}
