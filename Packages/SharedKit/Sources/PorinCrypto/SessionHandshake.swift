import CryptoKit
import Foundation

/// Role of an endpoint within an E2E WebSocket session.
public enum PeerRole: String, Sendable, Codable {
    case mac
    case ios
}

/// Ephemeral key-agreement offer sent by each side on every new WebSocket connection.
public struct HandshakeOffer: Sendable, Codable, Equatable {
    public static let currentProtocol = "porin-e2e-v1"

    public let protocolVersion: String
    public let role: PeerRole
    public let nonce16: Data
    public let identityPublicKey: Ed25519PublicKey
    public let ephemeralPublicKeyRaw: Data

    public init(
        protocolVersion: String = HandshakeOffer.currentProtocol,
        role: PeerRole,
        nonce16: Data,
        identityPublicKey: Ed25519PublicKey,
        ephemeralPublicKeyRaw: Data
    ) throws {
        guard nonce16.count == 16 else {
            throw PorinCryptoError.invalidKeyLength(expected: 16, actual: nonce16.count)
        }
        guard ephemeralPublicKeyRaw.count == 32 else {
            throw PorinCryptoError.invalidKeyLength(expected: 32, actual: ephemeralPublicKeyRaw.count)
        }
        _ = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: ephemeralPublicKeyRaw)
        self.protocolVersion = protocolVersion
        self.role = role
        self.nonce16 = nonce16
        self.identityPublicKey = identityPublicKey
        self.ephemeralPublicKeyRaw = ephemeralPublicKeyRaw
    }

    private enum CodingKeys: String, CodingKey {
        case protocolVersion
        case role
        case nonce16
        case identityPublicKey
        case ephemeralPublicKeyRaw
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let protocolVersion = try container.decode(String.self, forKey: .protocolVersion)
        let role = try container.decode(PeerRole.self, forKey: .role)
        let nonce16 = try container.decode(Data.self, forKey: .nonce16)
        let identityPublicKey = try container.decode(Ed25519PublicKey.self, forKey: .identityPublicKey)
        let ephemeralPublicKeyRaw = try container.decode(Data.self, forKey: .ephemeralPublicKeyRaw)
        try self.init(
            protocolVersion: protocolVersion,
            role: role,
            nonce16: nonce16,
            identityPublicKey: identityPublicKey,
            ephemeralPublicKeyRaw: ephemeralPublicKeyRaw
        )
    }
}

/// Mutual Ed25519 signature authenticating the complete ephemeral handshake transcript.
public struct HandshakeAuth: Sendable, Codable, Equatable {
    public let signature: Data

    public init(signature: Data) {
        self.signature = signature
    }
}

/// SIGMA-style ephemeral X25519 + pinned Ed25519 handshake machine.
/// Enforces single-use finalization so session keys and zero-initialized send counters cannot be duplicated.
public final class SessionHandshake: @unchecked Sendable {
    public let role: PeerRole
    public let localIdentity: Ed25519IdentityKeyPair
    public let pinnedPeerIdentity: Ed25519PublicKey
    public let localOffer: HandshakeOffer
    private let lock = NSLock()
    private var localEphemeralPrivateRaw: Data
    private var remoteOffer: HandshakeOffer?
    private var isFinalized = false

    public init(role: PeerRole, localIdentity: Ed25519IdentityKeyPair, pinnedPeerIdentity: Ed25519PublicKey) throws {
        self.role = role
        self.localIdentity = localIdentity
        self.pinnedPeerIdentity = pinnedPeerIdentity

        let eph = Curve25519.KeyAgreement.PrivateKey()
        self.localEphemeralPrivateRaw = eph.rawRepresentation

        var randomBytes = [UInt8](repeating: 0, count: 16)
        let status = SecRandomCopyBytes(kSecRandomDefault, randomBytes.count, &randomBytes)
        precondition(status == errSecSuccess, "SecRandomCopyBytes failed")

        self.localOffer = try HandshakeOffer(
            role: role,
            nonce16: Data(randomBytes),
            identityPublicKey: localIdentity.publicKey,
            ephemeralPublicKeyRaw: eph.publicKey.rawRepresentation
        )
    }

    /// Validates the peer's offer and produces our signature over the canonical transcript.
    public func receivePeerOfferAndSign(_ offer: HandshakeOffer) throws -> HandshakeAuth {
        lock.lock()
        defer { lock.unlock() }
        guard !isFinalized else {
            throw PorinCryptoError.handshakeAlreadyFinalized
        }
        guard offer.protocolVersion == HandshakeOffer.currentProtocol else {
            throw PorinCryptoError.transcriptMismatch
        }
        guard offer.role != role else {
            throw PorinCryptoError.transcriptMismatch
        }
        guard offer.identityPublicKey == pinnedPeerIdentity else {
            throw PorinCryptoError.peerIdentityMismatch
        }
        self.remoteOffer = offer
        let transcript = try Self.canonicalTranscript(localOffer: localOffer, remoteOffer: offer)
        let sig = try localIdentity.sign(transcript)
        return HandshakeAuth(signature: sig)
    }

    /// Verifies the peer's signature and derives directional `ChaChaPoly` session keys (single-use).
    public func finalize(peerAuth: HandshakeAuth) throws -> EncryptedRecordSession {
        lock.lock()
        defer { lock.unlock() }
        guard !isFinalized else {
            throw PorinCryptoError.handshakeAlreadyFinalized
        }
        guard let remoteOffer else {
            throw PorinCryptoError.missingHandshakeOffer
        }
        let transcript = try Self.canonicalTranscript(localOffer: localOffer, remoteOffer: remoteOffer)
        try pinnedPeerIdentity.verify(signature: peerAuth.signature, for: transcript)

        let localEphPriv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: localEphemeralPrivateRaw)
        let remoteEphPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: remoteOffer.ephemeralPublicKeyRaw)
        let sharedSecret = try localEphPriv.sharedSecretFromKeyAgreement(with: remoteEphPub)

        let (macOffer, iosOffer) = role == .mac ? (localOffer, remoteOffer) : (remoteOffer, localOffer)
        var salt = Data()
        salt.append(macOffer.nonce16)
        salt.append(iosOffer.nonce16)

        let macToIosKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: Data("mac->ios".utf8),
            outputByteCount: 32
        )
        let iosToMacKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: Data("ios->mac".utf8),
            outputByteCount: 32
        )

        let sendKeyData = (role == .mac ? macToIosKey : iosToMacKey).withUnsafeBytes { Data($0) }
        let recvKeyData = (role == .mac ? iosToMacKey : macToIosKey).withUnsafeBytes { Data($0) }
        isFinalized = true
        localEphemeralPrivateRaw = Data()
        return EncryptedRecordSession(sendKeyData: sendKeyData, recvKeyData: recvKeyData)
    }

    private static func canonicalTranscript(localOffer: HandshakeOffer, remoteOffer: HandshakeOffer) throws -> Data {
        let (macOffer, iosOffer) = localOffer.role == .mac
            ? (localOffer, remoteOffer)
            : (remoteOffer, localOffer)
        guard macOffer.role == .mac, iosOffer.role == .ios else {
            throw PorinCryptoError.transcriptMismatch
        }
        var out = Data(HandshakeOffer.currentProtocol.utf8)
        out.append(macOffer.identityPublicKey.rawRepresentation)
        out.append(iosOffer.identityPublicKey.rawRepresentation)
        out.append(macOffer.ephemeralPublicKeyRaw)
        out.append(iosOffer.ephemeralPublicKeyRaw)
        out.append(macOffer.nonce16)
        out.append(iosOffer.nonce16)
        return out
    }
}

/// Authenticated encrypted record session with a single reference-owned monotonic 64-bit counter per direction.
public final class EncryptedRecordSession: @unchecked Sendable {
    private let lock = NSLock()
    private let sendKeyData: Data
    private let recvKeyData: Data
    private var nextSendSequence: UInt64 = 1
    private var lastReceivedSequence: UInt64 = 0

    internal init(sendKeyData: Data, recvKeyData: Data) {
        self.sendKeyData = sendKeyData
        self.recvKeyData = recvKeyData
    }

    /// Encrypts plaintext into `[8B seq BE][ciphertext + 16B tag]` and advances `nextSendSequence`.
    public func seal(_ plaintext: Data) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        guard nextSendSequence < UInt64.max else {
            throw PorinCryptoError.sequenceOverflow
        }
        let seq = nextSendSequence
        nextSendSequence += 1

        let seqHeader = Self.bigEndianBytes(seq)
        let nonce = try Self.makeNonce(sequence: seq)
        let key = SymmetricKey(data: sendKeyData)
        let sealed = try ChaChaPoly.seal(plaintext, using: key, nonce: nonce, authenticating: seqHeader)

        var frame = Data(capacity: 8 + sealed.ciphertext.count + sealed.tag.count)
        frame.append(seqHeader)
        frame.append(sealed.ciphertext)
        frame.append(sealed.tag)
        return frame
    }

    /// Decrypts `[8B seq BE][ciphertext + 16B tag]`, rejecting replays and mid-stream sequence gaps.
    public func open(_ frame: Data) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        // 8B sequence + minimum 16B Poly1305 tag = 24B
        guard frame.count >= 24 else {
            throw PorinCryptoError.ciphertextTooShort
        }
        let seqHeader = frame.prefix(8)
        let seq = Self.readUInt64BE(seqHeader)
        guard seq > lastReceivedSequence else {
            throw PorinCryptoError.nonMonotonicSequence(expectedGreaterThan: lastReceivedSequence, actual: seq)
        }
        let expectedNext = lastReceivedSequence + 1
        guard seq == expectedNext else {
            throw PorinCryptoError.sequenceGap(expected: expectedNext, actual: seq)
        }

        let tagStart = frame.count - 16
        let ciphertext = frame[frame.index(frame.startIndex, offsetBy: 8)..<frame.index(frame.startIndex, offsetBy: tagStart)]
        let tag = frame[frame.index(frame.startIndex, offsetBy: tagStart)..<frame.endIndex]

        let nonce = try Self.makeNonce(sequence: seq)
        let box = try ChaChaPoly.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
        let key = SymmetricKey(data: recvKeyData)

        let plaintext: Data
        do {
            plaintext = try ChaChaPoly.open(box, using: key, authenticating: seqHeader)
        } catch {
            throw PorinCryptoError.decryptionFailed
        }

        // Only advance replay watermark after tag authentication succeeds.
        lastReceivedSequence = seq
        return plaintext
    }

    private static func makeNonce(sequence: UInt64) throws -> ChaChaPoly.Nonce {
        var bytes = Data([0, 0, 0, 0])
        bytes.append(bigEndianBytes(sequence))
        return try ChaChaPoly.Nonce(data: bytes)
    }

    private static func bigEndianBytes(_ value: UInt64) -> Data {
        var be = value.bigEndian
        return withUnsafeBytes(of: &be) { Data($0) }
    }

    private static func readUInt64BE(_ data: Data) -> UInt64 {
        var value: UInt64 = 0
        for byte in data {
            value = (value << 8) | UInt64(byte)
        }
        return value
    }
}
