import CryptoKit
import Foundation

/// Compact notification metadata encrypted for APNs delivery.
/// Intentionally omits the full target URL so APNs payloads stay well under the 4,096-byte limit
/// and the iOS app always fetches the authoritative URL over E2E `GetRequest`.
public struct PushNotificationClaims: Sendable, Codable, Equatable {
    public static let maxHostLength = 253

    public let requestId: String
    public let macId: String
    public let verifiedHost: String
    public let primaryPort: UInt16?
    public let sourceApp: String?
    public let title: String?
    public let hasCopyCode: Bool

    public init(
        requestId: String,
        macId: String,
        verifiedHost: String,
        primaryPort: UInt16? = nil,
        sourceApp: String? = nil,
        title: String? = nil,
        hasCopyCode: Bool = false
    ) throws {
        guard !verifiedHost.isEmpty, verifiedHost.utf8.count <= Self.maxHostLength else {
            throw PorinCryptoError.invalidHostLength(verifiedHost.utf8.count)
        }
        self.requestId = requestId
        self.macId = macId
        self.verifiedHost = verifiedHost
        self.primaryPort = primaryPort
        self.sourceApp = sourceApp
        self.title = title
        self.hasCopyCode = hasCopyCode
    }
}

/// Sender-authenticated E2E encrypted push payload decrypted inside the iOS NSE.
public struct SealedPushEnvelope: Sendable, Codable, Equatable {
    public let ephemeralPublicKey: Data
    public let nonce: Data
    public let ciphertext: Data
    public let senderSignature: Data
}

/// Seals and opens E2E APNs push payloads with mandatory pinned sender Ed25519 verification.
public enum SealedPushBox {
    public static let maxSerializedEnvelopeBytes = 800
    private static let domainTag = Data("porin-push-v1".utf8)

    public static func seal(
        claims: PushNotificationClaims,
        recipientX25519PublicKey: Data,
        senderIdentity: Ed25519IdentityKeyPair
    ) throws -> SealedPushEnvelope {
        let recipientPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: recipientX25519PublicKey)
        let ephPriv = Curve25519.KeyAgreement.PrivateKey()
        let ephPubRaw = ephPriv.publicKey.rawRepresentation

        let sharedSecret = try ephPriv.sharedSecretFromKeyAgreement(with: recipientPub)
        var salt = Data()
        salt.append(ephPubRaw)
        salt.append(recipientPub.rawRepresentation)

        let symKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: domainTag,
            outputByteCount: 32
        )

        let plaintext = try JSONEncoder().encode(claims)
        let nonce = ChaChaPoly.Nonce()
        let aad = signedAAD(
            recipientPubRaw: recipientPub.rawRepresentation,
            ephemeralPubRaw: ephPubRaw
        )
        let sealed = try ChaChaPoly.seal(plaintext, using: symKey, nonce: nonce, authenticating: aad)

        var combinedCipher = Data(capacity: sealed.ciphertext.count + sealed.tag.count)
        combinedCipher.append(sealed.ciphertext)
        combinedCipher.append(sealed.tag)

        let nonceData = Data(nonce)
        let signedPayload = signaturePayload(aad: aad, nonce: nonceData, ciphertext: combinedCipher)
        let signature = try senderIdentity.sign(signedPayload)

        let envelope = SealedPushEnvelope(
            ephemeralPublicKey: ephPubRaw,
            nonce: nonceData,
            ciphertext: combinedCipher,
            senderSignature: signature
        )

        let encodedSize = try JSONEncoder().encode(envelope).count
        guard encodedSize <= maxSerializedEnvelopeBytes else {
            throw PorinCryptoError.pushClaimsTooLarge(
                byteCount: encodedSize,
                maxAllowed: maxSerializedEnvelopeBytes
            )
        }
        return envelope
    }

    /// Decrypts a push payload ONLY after verifying the pinned Mac Ed25519 sender signature.
    public static func open(
        envelope: SealedPushEnvelope,
        recipientPrivateKey: Curve25519.KeyAgreement.PrivateKey,
        pinnedSenderPublicKey: Ed25519PublicKey
    ) throws -> PushNotificationClaims {
        guard envelope.ephemeralPublicKey.count == 32 else {
            throw PorinCryptoError.invalidKeyLength(expected: 32, actual: envelope.ephemeralPublicKey.count)
        }
        guard envelope.nonce.count == 12 else {
            throw PorinCryptoError.invalidKeyLength(expected: 12, actual: envelope.nonce.count)
        }
        guard envelope.ciphertext.count >= 16 else {
            throw PorinCryptoError.ciphertextTooShort
        }

        let recipientPubRaw = recipientPrivateKey.publicKey.rawRepresentation
        let aad = signedAAD(
            recipientPubRaw: recipientPubRaw,
            ephemeralPubRaw: envelope.ephemeralPublicKey
        )
        let signedPayload = signaturePayload(
            aad: aad,
            nonce: envelope.nonce,
            ciphertext: envelope.ciphertext
        )

        // Verify pinned sender signature BEFORE ECDH or ChaChaPoly decryption.
        try pinnedSenderPublicKey.verify(signature: envelope.senderSignature, for: signedPayload)

        let ephPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: envelope.ephemeralPublicKey)
        let sharedSecret = try recipientPrivateKey.sharedSecretFromKeyAgreement(with: ephPub)
        var salt = Data()
        salt.append(envelope.ephemeralPublicKey)
        salt.append(recipientPubRaw)

        let symKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: domainTag,
            outputByteCount: 32
        )

        let splitIndex = envelope.ciphertext.index(envelope.ciphertext.endIndex, offsetBy: -16)
        let ct = envelope.ciphertext[envelope.ciphertext.startIndex..<splitIndex]
        let tag = envelope.ciphertext[splitIndex..<envelope.ciphertext.endIndex]

        let nonce = try ChaChaPoly.Nonce(data: envelope.nonce)
        let box = try ChaChaPoly.SealedBox(nonce: nonce, ciphertext: ct, tag: tag)
        let plaintext: Data
        do {
            plaintext = try ChaChaPoly.open(box, using: symKey, authenticating: aad)
        } catch {
            throw PorinCryptoError.decryptionFailed
        }
        return try JSONDecoder().decode(PushNotificationClaims.self, from: plaintext)
    }

    private static func signedAAD(recipientPubRaw: Data, ephemeralPubRaw: Data) -> Data {
        var aad = Data(domainTag)
        aad.append(recipientPubRaw)
        aad.append(ephemeralPubRaw)
        return aad
    }

    private static func signaturePayload(aad: Data, nonce: Data, ciphertext: Data) -> Data {
        var data = Data()
        data.append(aad)
        data.append(nonce)
        data.append(ciphertext)
        return data
    }
}
