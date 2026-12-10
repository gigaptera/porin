import CryptoKit
import Foundation

/// Errors emitted by `PorinCrypto` primitives.
public enum PorinCryptoError: Error, Equatable, Sendable {
    case invalidKeyLength(expected: Int, actual: Int)
    case invalidBase64URL
    case signatureVerificationFailed
    case peerIdentityMismatch
    case transcriptMismatch
    case missingHandshakeOffer
    case handshakeAlreadyFinalized
    case nonMonotonicSequence(expectedGreaterThan: UInt64, actual: UInt64)
    case sequenceGap(expected: UInt64, actual: UInt64)
    case sequenceOverflow
    case ciphertextTooShort
    case decryptionFailed
    case invalidHostLength(Int)
    case pushClaimsTooLarge(byteCount: Int, maxAllowed: Int)
}

public extension Data {
    /// Encodes bytes using unpadded URL-safe Base64 (`RFC 4648 §5`).
    func base64URLEncodedString() -> String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Decodes an unpadded or padded URL-safe Base64 string.
    init?(base64URLEncoded string: String) {
        var base64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = base64.count % 4
        if remainder != 0 {
            base64 += String(repeating: "=", count: 4 - remainder)
        }
        self.init(base64Encoded: base64)
    }
}

/// Pinned Ed25519 public key identifying a paired Mac or iPhone peer.
public struct Ed25519PublicKey: Sendable, Hashable, Codable {
    public static let rawByteCount = 32

    public let rawRepresentation: Data

    public init(rawRepresentation: Data) throws {
        guard rawRepresentation.count == Self.rawByteCount else {
            throw PorinCryptoError.invalidKeyLength(
                expected: Self.rawByteCount,
                actual: rawRepresentation.count
            )
        }
        // Validate curve key construction on init.
        _ = try Curve25519.Signing.PublicKey(rawRepresentation: rawRepresentation)
        self.rawRepresentation = rawRepresentation
    }

    public init(base64URL: String) throws {
        guard let raw = Data(base64URLEncoded: base64URL) else {
            throw PorinCryptoError.invalidBase64URL
        }
        try self.init(rawRepresentation: raw)
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let encoded = try container.decode(String.self)
        try self.init(base64URL: encoded)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(base64URL)
    }

    /// Unguessable 256-bit base64url routing key for Worker / DO lookup.
    public var base64URL: String {
        rawRepresentation.base64URLEncodedString()
    }

    /// 8-character lowercase hex lookup hint used in `/r/<macShort>/<reqId>`.
    public var shortID: String {
        let digest = SHA256.hash(data: rawRepresentation)
        return digest.prefix(4).map { String(format: "%02x", $0) }.joined()
    }

    /// Verifies an Ed25519 signature over `payload`.
    public func verify(signature: Data, for payload: Data) throws {
        let key = try Curve25519.Signing.PublicKey(rawRepresentation: rawRepresentation)
        guard key.isValidSignature(signature, for: payload) else {
            throw PorinCryptoError.signatureVerificationFailed
        }
    }
}

/// Long-term Ed25519 signing identity keypair for a Mac or iPhone peer.
public struct Ed25519IdentityKeyPair: Sendable {
    public let privateKeyData: Data
    public let publicKey: Ed25519PublicKey

    public init() {
        let privateKey = Curve25519.Signing.PrivateKey()
        self.privateKeyData = privateKey.rawRepresentation
        self.publicKey = try! Ed25519PublicKey(rawRepresentation: privateKey.publicKey.rawRepresentation)
    }

    public init(rawPrivateKey: Data) throws {
        guard rawPrivateKey.count == Ed25519PublicKey.rawByteCount else {
            throw PorinCryptoError.invalidKeyLength(
                expected: Ed25519PublicKey.rawByteCount,
                actual: rawPrivateKey.count
            )
        }
        let privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: rawPrivateKey)
        self.privateKeyData = privateKey.rawRepresentation
        self.publicKey = try Ed25519PublicKey(rawRepresentation: privateKey.publicKey.rawRepresentation)
    }

    public func sign(_ payload: Data) throws -> Data {
        let privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: privateKeyData)
        return try privateKey.signature(for: payload)
    }
}
