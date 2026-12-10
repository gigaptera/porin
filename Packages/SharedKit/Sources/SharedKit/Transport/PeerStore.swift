import CryptoKit
import Darwin
import Foundation
import PorinCrypto
#if canImport(Security)
import Security
#endif

/// A paired Mac or iPhone peer pinned by its long-term Ed25519 identity key.
public struct PairedPeer: Sendable, Codable, Equatable {
    public let id: String
    public let name: String
    public let ed25519PublicKey: Ed25519PublicKey
    public let relayHost: String
    public let pairedAt: Date
    /// Non-nil only while a two-phase pairing commit is unfinalized on disk; excluded from trust reads.
    public let pendingCommitAttemptId: UUID?
    /// Fresh opaque generation assigned on every durable commit, upsert, restore, or rollback.
    public let mutationGeneration: UUID?
    /// Persisted opaque token rotated on every primary selection or order-changing commit/recovery.
    public let orderingToken: UUID?

    public init(
        name: String,
        ed25519PublicKey: Ed25519PublicKey,
        relayHost: String,
        pairedAt: Date = Date(),
        pendingCommitAttemptId: UUID? = nil,
        mutationGeneration: UUID? = nil,
        orderingToken: UUID? = nil
    ) {
        self.id = ed25519PublicKey.base64URL
        self.name = name
        self.ed25519PublicKey = ed25519PublicKey
        self.relayHost = relayHost
        self.pairedAt = pairedAt
        self.pendingCommitAttemptId = pendingCommitAttemptId
        self.mutationGeneration = mutationGeneration
        self.orderingToken = orderingToken
    }

    private enum CodingKeys: String, CodingKey {
        case id
        case name
        case ed25519PublicKey
        case relayHost
        case pairedAt
        case pendingCommitAttemptId
        case mutationGeneration
        case orderingToken
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let decodedId = try container.decode(String.self, forKey: .id)
        let decodedKey = try container.decode(Ed25519PublicKey.self, forKey: .ed25519PublicKey)
        guard decodedId == decodedKey.base64URL else {
            throw DecodingError.dataCorruptedError(
                forKey: .id,
                in: container,
                debugDescription: "PairedPeer id does not match ed25519PublicKey.base64URL"
            )
        }
        self.id = decodedId
        self.name = try container.decode(String.self, forKey: .name)
        self.ed25519PublicKey = decodedKey
        self.relayHost = try container.decode(String.self, forKey: .relayHost)
        self.pairedAt = try container.decode(Date.self, forKey: .pairedAt)
        self.pendingCommitAttemptId = try container.decodeIfPresent(UUID.self, forKey: .pendingCommitAttemptId)
        self.mutationGeneration = try container.decodeIfPresent(UUID.self, forKey: .mutationGeneration)
        self.orderingToken = try container.decodeIfPresent(UUID.self, forKey: .orderingToken)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(name, forKey: .name)
        try container.encode(ed25519PublicKey, forKey: .ed25519PublicKey)
        try container.encode(relayHost, forKey: .relayHost)
        try container.encode(pairedAt, forKey: .pairedAt)
        try container.encodeIfPresent(pendingCommitAttemptId, forKey: .pendingCommitAttemptId)
        try container.encodeIfPresent(mutationGeneration, forKey: .mutationGeneration)
        try container.encodeIfPresent(orderingToken, forKey: .orderingToken)
    }

    public var isTrustedCommitted: Bool {
        pendingCommitAttemptId == nil
    }

    public func markingPendingCommit(_ attemptId: UUID) -> PairedPeer {
        PairedPeer(
            name: name,
            ed25519PublicKey: ed25519PublicKey,
            relayHost: relayHost,
            pairedAt: pairedAt,
            pendingCommitAttemptId: attemptId,
            mutationGeneration: mutationGeneration,
            orderingToken: orderingToken
        )
    }

    public func finalizedCommitted(
        mutationGeneration: UUID? = nil,
        orderingToken: UUID? = nil
    ) -> PairedPeer {
        let resolvedGeneration = mutationGeneration ?? self.mutationGeneration
        let resolvedOrderingToken = orderingToken ?? self.orderingToken
        guard pendingCommitAttemptId != nil
            || self.mutationGeneration != resolvedGeneration
            || self.orderingToken != resolvedOrderingToken
        else { return self }
        return PairedPeer(
            name: name,
            ed25519PublicKey: ed25519PublicKey,
            relayHost: relayHost,
            pairedAt: pairedAt,
            pendingCommitAttemptId: nil,
            mutationGeneration: resolvedGeneration,
            orderingToken: resolvedOrderingToken
        )
    }

    public func withOrderingToken(_ orderingToken: UUID?) -> PairedPeer {
        guard self.orderingToken != orderingToken else { return self }
        return PairedPeer(
            name: name,
            ed25519PublicKey: ed25519PublicKey,
            relayHost: relayHost,
            pairedAt: pairedAt,
            pendingCommitAttemptId: pendingCommitAttemptId,
            mutationGeneration: mutationGeneration,
            orderingToken: orderingToken
        )
    }

    internal func hasIdenticalPersistedState(to other: PairedPeer) -> Bool {
        self == other
            && mutationGeneration == other.mutationGeneration
            && orderingToken == other.orderingToken
    }

    public static func trustedCommittedPeers(from raw: [PairedPeer]) -> [PairedPeer] {
        raw.filter(\.isTrustedCommitted)
    }

    public static func == (lhs: PairedPeer, rhs: PairedPeer) -> Bool {
        lhs.id == rhs.id
            && lhs.name == rhs.name
            && lhs.ed25519PublicKey == rhs.ed25519PublicKey
            && lhs.relayHost == rhs.relayHost
            && lhs.pairedAt == rhs.pairedAt
            && lhs.pendingCommitAttemptId == rhs.pendingCommitAttemptId
    }
}

public enum PairingTicketError: Error, Equatable, Sendable {
    case invalidURL
    case invalidSchemeOrHost
    case missingMacPublicKey
    case invalidMacPublicKey
    case invalidPairingSecret
    case missingRelayHost
    case invalidRelayHost
}

/// Pairing invitation encoded in QR codes and copyable CLI tickets (`porin pair`).
/// Binds the full 32-byte Ed25519 identity key so relay MITM during initial pairing is impossible.
public struct PairingTicket: Sendable, Equatable {
    public static let minSecretHexLength = 32 // 128 bits

    public let macPublicKey: Ed25519PublicKey
    public let pairingSecret: String
    public let relayHost: String
    public let macName: String?
    public let pairAttemptId: String?

    public init(
        macPublicKey: Ed25519PublicKey,
        pairingSecret: String,
        relayHost: String,
        macName: String? = nil,
        pairAttemptId: String? = nil
    ) throws {
        let trimmedSecret = pairingSecret.trimmingCharacters(in: .whitespacesAndNewlines)
        guard Self.isValidHexSecret(trimmedSecret) else {
            throw PairingTicketError.invalidPairingSecret
        }
        let cleanHost = try Self.sanitizeRelayHost(relayHost)
        let cleanAttempt = try Self.sanitizeAttemptId(pairAttemptId)
        self.macPublicKey = macPublicKey
        self.pairingSecret = trimmedSecret.lowercased()
        self.relayHost = cleanHost
        self.macName = macName
        self.pairAttemptId = cleanAttempt
    }

    public init(rawString: String) throws {
        guard let url = URL(string: rawString.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            throw PairingTicketError.invalidURL
        }
        try self.init(url: url)
    }

    public init(url: URL) throws {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.scheme?.lowercased() == "porin",
              components.host?.lowercased() == "pair"
        else {
            throw PairingTicketError.invalidSchemeOrHost
        }
        let query = Dictionary(
            (components.queryItems ?? []).compactMap { item in
                item.value.map { (item.name, $0) }
            },
            uniquingKeysWith: { first, _ in first }
        )
        guard let macPubStr = query["macPub"], !macPubStr.isEmpty else {
            throw PairingTicketError.missingMacPublicKey
        }
        let macKey: Ed25519PublicKey
        do {
            macKey = try Ed25519PublicKey(base64URL: macPubStr)
        } catch {
            throw PairingTicketError.invalidMacPublicKey
        }
        guard let secret = query["secret"], Self.isValidHexSecret(secret) else {
            throw PairingTicketError.invalidPairingSecret
        }
        guard let relay = query["relay"], !relay.isEmpty else {
            throw PairingTicketError.missingRelayHost
        }
        let cleanHost = try Self.sanitizeRelayHost(relay)
        let cleanAttempt = try Self.sanitizeAttemptId(query["attempt"])
        self.macPublicKey = macKey
        self.pairingSecret = secret.lowercased()
        self.relayHost = cleanHost
        self.macName = query["macName"]
        self.pairAttemptId = cleanAttempt
    }

    public func formattedURL() -> URL {
        var components = URLComponents()
        components.scheme = "porin"
        components.host = "pair"
        var items = [
            URLQueryItem(name: "macPub", value: macPublicKey.base64URL),
            URLQueryItem(name: "secret", value: pairingSecret),
            URLQueryItem(name: "relay", value: relayHost),
        ]
        if let macName, !macName.isEmpty {
            items.append(URLQueryItem(name: "macName", value: macName))
        }
        if let pairAttemptId, !pairAttemptId.isEmpty {
            items.append(URLQueryItem(name: "attempt", value: pairAttemptId))
        }
        components.queryItems = items
        return components.url!
    }

    private static func sanitizeAttemptId(_ raw: String?) throws -> String? {
        guard let raw else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        guard trimmed.count <= 64,
              trimmed.unicodeScalars.allSatisfy({ scalar in
                  (48...57).contains(scalar.value)
                      || (65...90).contains(scalar.value)
                      || (97...122).contains(scalar.value)
                      || scalar.value == 45
                      || scalar.value == 95
              })
        else {
            throw PairingTicketError.invalidURL
        }
        return trimmed
    }

    private static func isValidHexSecret(_ s: String) -> Bool {
        guard s.count >= minSecretHexLength, s.count % 2 == 0 else { return false }
        return s.unicodeScalars.allSatisfy { scalar in
            (48...57).contains(scalar.value)
                || (65...70).contains(scalar.value)
                || (97...102).contains(scalar.value)
        }
    }

    private static func sanitizeRelayHost(_ raw: String) throws -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty,
              !trimmed.contains("/"),
              !trimmed.contains("?"),
              !trimmed.contains("@"),
              !trimmed.contains(" ")
        else {
            throw PairingTicketError.invalidRelayHost
        }
        return trimmed
    }
}

/// Abstract persistence for peer identities, trusted peer allowlists, and durable recovery journals
/// (Keychain on Developer-signed builds, `0700`/`0600` FileKeyStore on CLI/Ad-hoc builds).
public protocol KeyStore: Sendable {
    func loadIdentity() async throws -> Ed25519IdentityKeyPair?
    func saveIdentity(_ identity: Ed25519IdentityKeyPair) async throws
    func loadPeers() async throws -> [PairedPeer]
    func loadRawCommittedPeers() async throws -> [PairedPeer]
    func savePeers(_ peers: [PairedPeer]) async throws
    func loadRecoveryJournal() async throws -> PeerStoreRecoveryJournal
    func saveRecoveryJournal(_ journal: PeerStoreRecoveryJournal) async throws
}

public actor InMemoryKeyStore: KeyStore {
    private var identity: Ed25519IdentityKeyPair?
    private var peers: [PairedPeer] = []
    private var recoveryJournal = PeerStoreRecoveryJournal()

    public init(
        identity: Ed25519IdentityKeyPair? = nil,
        peers: [PairedPeer] = [],
        recoveryJournal: PeerStoreRecoveryJournal = PeerStoreRecoveryJournal()
    ) {
        self.identity = identity
        self.peers = peers
        self.recoveryJournal = recoveryJournal
    }

    public func loadIdentity() async throws -> Ed25519IdentityKeyPair? { identity }
    public func saveIdentity(_ identity: Ed25519IdentityKeyPair) async throws { self.identity = identity }
    public func loadRawCommittedPeers() async throws -> [PairedPeer] {
        PairedPeer.trustedCommittedPeers(from: peers)
    }
    public func loadPeers() async throws -> [PairedPeer] {
        recoveryJournal.apply(
            to: peers,
            stampFreshGeneration: false
        ).peers
    }
    public func savePeers(_ peers: [PairedPeer]) async throws { self.peers = peers }
    public func loadRecoveryJournal() async throws -> PeerStoreRecoveryJournal { recoveryJournal }
    public func saveRecoveryJournal(_ journal: PeerStoreRecoveryJournal) async throws { self.recoveryJournal = journal }
}

/// Owner-only (`0700` dir / `0600` file) persistent store using verified directory-FD I/O.
public actor FileKeyStore: KeyStore {
    private let directoryURL: URL
    private let identityFileName = "identity.key"
    private let peersFileName = "peers.json"
    private let journalFileName = "recovery-journal.json"

    public init(directoryURL: URL) {
        self.directoryURL = directoryURL
    }

    public func loadIdentity() async throws -> Ed25519IdentityKeyPair? {
        guard let raw = try SecretSink.readVerifiedSecret(inDirectory: directoryURL, fileName: identityFileName) else {
            return nil
        }
        return try Ed25519IdentityKeyPair(rawPrivateKey: raw)
    }

    public func saveIdentity(_ identity: Ed25519IdentityKeyPair) async throws {
        try ensureSecureDirectory()
        try SecretSink.writeAtomicVerifiedSecret(
            identity.privateKeyData,
            inDirectory: directoryURL,
            fileName: identityFileName
        )
    }

    public func loadRawCommittedPeers() async throws -> [PairedPeer] {
        guard let data = try SecretSink.readVerifiedSecret(inDirectory: directoryURL, fileName: peersFileName) else {
            return []
        }
        return PairedPeer.trustedCommittedPeers(from: try JSONDecoder().decode([PairedPeer].self, from: data))
    }

    public func loadPeers() async throws -> [PairedPeer] {
        let raw = try await loadRawCommittedPeers()
        let journal = try await loadRecoveryJournal()
        guard !journal.isEmpty else { return raw }
        return journal.apply(
            to: raw,
            stampFreshGeneration: false
        ).peers
    }

    public func savePeers(_ peers: [PairedPeer]) async throws {
        try ensureSecureDirectory()
        let data = try JSONEncoder().encode(peers)
        try SecretSink.writeAtomicVerifiedSecret(
            data,
            inDirectory: directoryURL,
            fileName: peersFileName
        )
    }

    public func loadRecoveryJournal() async throws -> PeerStoreRecoveryJournal {
        guard let data = try SecretSink.readVerifiedSecret(inDirectory: directoryURL, fileName: journalFileName) else {
            return PeerStoreRecoveryJournal()
        }
        return try JSONDecoder().decode(PeerStoreRecoveryJournal.self, from: data)
    }

    public func saveRecoveryJournal(_ journal: PeerStoreRecoveryJournal) async throws {
        try ensureSecureDirectory()
        let data = try JSONEncoder().encode(journal)
        try SecretSink.writeAtomicVerifiedSecret(
            data,
            inDirectory: directoryURL,
            fileName: journalFileName
        )
    }

    private func ensureSecureDirectory() throws {
        if !FileManager.default.fileExists(atPath: directoryURL.path) {
            try FileManager.default.createDirectory(
                at: directoryURL,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        }
        var dirPath = directoryURL.path
        while dirPath.count > 1 && dirPath.hasSuffix("/") {
            dirPath.removeLast()
        }
        let dirFD = Darwin.open(dirPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        if dirFD < 0 {
            let err = errno
            if err == ELOOP {
                throw SecretSinkError.parentDirectoryIsSymlink
            }
            if err == ENOTDIR {
                var lst = stat()
                if Darwin.lstat(dirPath, &lst) == 0, (lst.st_mode & S_IFMT) == S_IFLNK {
                    throw SecretSinkError.parentDirectoryIsSymlink
                }
                throw SecretSinkError.parentDirectoryDoesNotExist
            }
            throw SecretSinkError.posixOpenFailed(errno: err)
        }
        defer { Darwin.close(dirFD) }

        var st = stat()
        guard Darwin.fstat(dirFD, &st) == 0 else {
            throw SecretSinkError.posixOpenFailed(errno: errno)
        }
        guard (st.st_mode & S_IFMT) == S_IFDIR else {
            throw SecretSinkError.parentDirectoryDoesNotExist
        }
        let uid = getuid()
        guard st.st_uid == uid else {
            throw SecretSinkError.insecureParentOwnership(expectedUID: uid, actualUID: st.st_uid)
        }
        if (st.st_mode & 0o077) != 0 {
            guard Darwin.fchmod(dirFD, 0o700) == 0 else {
                throw SecretSinkError.posixOpenFailed(errno: errno)
            }
        }
    }
}

public enum KeychainKeyStoreError: Error, Equatable, Sendable {
    case osStatus(OSStatus)
    case unexpectedItemFormat
}

public enum KeyStoreProfile: String, Sendable {
    case keychain = "Keychain"
    case file = "FileKeyStore (0700/0600)"
}

#if canImport(Security)
/// Keychain-backed store (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`) for Developer-signed builds.
public actor KeychainKeyStore: KeyStore {
    private let service: String
    private let identityAccount = "identity-ed25519"
    private let peersAccount = "paired-peers-v1"
    private let journalAccount = "recovery-journal-v1"

    public init(service: String) {
        self.service = service
    }

    public func loadIdentity() async throws -> Ed25519IdentityKeyPair? {
        guard let data = try loadData(account: identityAccount) else { return nil }
        return try Ed25519IdentityKeyPair(rawPrivateKey: data)
    }

    public func saveIdentity(_ identity: Ed25519IdentityKeyPair) async throws {
        try saveData(identity.privateKeyData, account: identityAccount)
    }

    public func loadRawCommittedPeers() async throws -> [PairedPeer] {
        guard let data = try loadData(account: peersAccount) else { return [] }
        return PairedPeer.trustedCommittedPeers(from: try JSONDecoder().decode([PairedPeer].self, from: data))
    }

    public func loadPeers() async throws -> [PairedPeer] {
        let raw = try await loadRawCommittedPeers()
        let journal = try await loadRecoveryJournal()
        guard !journal.isEmpty else { return raw }
        return journal.apply(
            to: raw,
            stampFreshGeneration: false
        ).peers
    }

    public func savePeers(_ peers: [PairedPeer]) async throws {
        let data = try JSONEncoder().encode(peers)
        try saveData(data, account: peersAccount)
    }

    public func loadRecoveryJournal() async throws -> PeerStoreRecoveryJournal {
        guard let data = try loadData(account: journalAccount) else {
            return PeerStoreRecoveryJournal()
        }
        return try JSONDecoder().decode(PeerStoreRecoveryJournal.self, from: data)
    }

    public func saveRecoveryJournal(_ journal: PeerStoreRecoveryJournal) async throws {
        let data = try JSONEncoder().encode(journal)
        try saveData(data, account: journalAccount)
    }

    private func loadData(account: String) throws -> Data? {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account,
            kSecReturnData: true,
            kSecMatchLimit: kSecMatchLimitOne,
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            guard let data = result as? Data else {
                throw KeychainKeyStoreError.unexpectedItemFormat
            }
            return data
        case errSecItemNotFound:
            return nil
        default:
            throw KeychainKeyStoreError.osStatus(status)
        }
    }

    private func saveData(_ data: Data, account: String) throws {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account,
        ]
        let update: [CFString: Any] = [
            kSecValueData: data,
        ]
        let status = SecItemUpdate(query as CFDictionary, update as CFDictionary)
        if status == errSecSuccess {
            return
        }
        guard status == errSecItemNotFound else {
            throw KeychainKeyStoreError.osStatus(status)
        }

        var insert = query
        insert[kSecValueData] = data
        insert[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let addStatus = SecItemAdd(insert as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw KeychainKeyStoreError.osStatus(addStatus)
        }
    }
}
#endif

/// Build-profile-aware `KeyStore` selector:
/// Fixes a single immutable backend at initialization:
/// - Developer-signed macOS and real iOS device builds use `KeychainKeyStore` only (surfacing Keychain errors directly).
/// - Unsigned/ad-hoc debug macOS builds, CLI, and unsigned iOS Simulator builds lacking Keychain entitlements use `FileKeyStore`.
public actor AppKeyStore: KeyStore {
    private let keychainStore: KeychainKeyStore?
    private let fileStore: FileKeyStore
    private let profile: KeyStoreProfile

    public init(service: String, fallbackDirectoryURL: URL, preferKeychain: Bool = true) {
        self.fileStore = FileKeyStore(directoryURL: fallbackDirectoryURL)
        #if canImport(Security)
        let selected = Self.selectInitialProfile(service: service, preferKeychain: preferKeychain)
        self.profile = selected
        self.keychainStore = (selected == .keychain) ? KeychainKeyStore(service: service) : nil
        #else
        self.keychainStore = nil
        self.profile = .file
        #endif
    }

    public func activeProfile() -> KeyStoreProfile {
        profile
    }

    public func loadIdentity() async throws -> Ed25519IdentityKeyPair? {
        if profile == .keychain, let keychainStore {
            return try await keychainStore.loadIdentity()
        }
        return try await fileStore.loadIdentity()
    }

    public func saveIdentity(_ identity: Ed25519IdentityKeyPair) async throws {
        if profile == .keychain, let keychainStore {
            try await keychainStore.saveIdentity(identity)
            return
        }
        try await fileStore.saveIdentity(identity)
    }

    public func loadRawCommittedPeers() async throws -> [PairedPeer] {
        if profile == .keychain, let keychainStore {
            return try await keychainStore.loadRawCommittedPeers()
        }
        return try await fileStore.loadRawCommittedPeers()
    }

    public func loadPeers() async throws -> [PairedPeer] {
        if profile == .keychain, let keychainStore {
            return try await keychainStore.loadPeers()
        }
        return try await fileStore.loadPeers()
    }

    public func savePeers(_ peers: [PairedPeer]) async throws {
        if profile == .keychain, let keychainStore {
            try await keychainStore.savePeers(peers)
            return
        }
        try await fileStore.savePeers(peers)
    }

    public func loadRecoveryJournal() async throws -> PeerStoreRecoveryJournal {
        if profile == .keychain, let keychainStore {
            return try await keychainStore.loadRecoveryJournal()
        }
        return try await fileStore.loadRecoveryJournal()
    }

    public func saveRecoveryJournal(_ journal: PeerStoreRecoveryJournal) async throws {
        if profile == .keychain, let keychainStore {
            try await keychainStore.saveRecoveryJournal(journal)
            return
        }
        try await fileStore.saveRecoveryJournal(journal)
    }

    public static func isDeveloperSignedMacBinary() -> Bool {
        #if os(macOS)
        var dynamicCode: SecCode?
        guard SecCodeCopySelf(SecCSFlags(), &dynamicCode) == errSecSuccess, let dyn = dynamicCode else {
            return false
        }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(dyn, SecCSFlags(), &staticCode) == errSecSuccess, let code = staticCode else {
            return false
        }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let dict = info as? [String: Any],
              let teamID = dict[kSecCodeInfoTeamIdentifier as String] as? String
        else {
            return false
        }
        return !teamID.isEmpty
        #else
        return false
        #endif
    }

    private static func selectInitialProfile(service: String, preferKeychain: Bool) -> KeyStoreProfile {
        guard preferKeychain else { return .file }
        #if os(macOS)
        return isDeveloperSignedMacBinary() ? .keychain : .file
        #elseif targetEnvironment(simulator)
        // Unsigned iOS Simulator binaries lack Keychain entitlements (-34018); probe once at startup.
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: "porin-entitlement-probe",
            kSecReturnData: false,
            kSecMatchLimit: kSecMatchLimitOne,
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        return (status == errSecMissingEntitlement) ? .file : .keychain
        #else
        return .keychain
        #endif
    }
}

public enum PeerStoreError: Error, Equatable, Sendable, LocalizedError {
    case rollbackRecoveryFailed(reason: String, underlyingDescription: String)
    case revocationNotPersisted(underlyingDescription: String)
    case revocationPendingRecovery(underlyingDescription: String)
    case startupRecoveryFailed(underlyingDescription: String)

    public var errorDescription: String? {
        switch self {
        case let .rollbackRecoveryFailed(reason, underlyingDescription):
            return "Peer store recovery failed after '\(reason)': \(underlyingDescription)"
        case let .revocationNotPersisted(underlyingDescription):
            return "Peer revocation could not be recorded to disk: \(underlyingDescription)"
        case let .revocationPendingRecovery(underlyingDescription):
            return "Peer revocation recorded in journal; final cleanup failed: \(underlyingDescription)"
        case let .startupRecoveryFailed(underlyingDescription):
            return "Peer store startup recovery failed: \(underlyingDescription)"
        }
    }
}

public struct PeerStoreSnapshot: Sendable, Equatable {
    public let peers: [PairedPeer]
    public let revision: UInt64

    public init(peers: [PairedPeer], revision: UInt64) {
        self.peers = peers
        self.revision = revision
    }
}

/// Opaque admission capability minted ONLY by `PeerStoreCoordinator.tryBeginPairingAttempt`.
public struct PairingAttemptToken: Sendable, Equatable {
    fileprivate let capabilityId: UUID
    public let sequence: UInt64
    public let wireAttemptId: String

    fileprivate init(capabilityId: UUID, sequence: UInt64, wireAttemptId: String) {
        self.capabilityId = capabilityId
        self.sequence = sequence
        self.wireAttemptId = wireAttemptId
    }
}

public enum PeerRollbackReceiptError: Error, Equatable, Sendable {
    case peerIdentityMismatch
    case previousRecordIdentityMismatch
    case invalidPreviousIndex
}

/// Durable, generation-bound receipt produced by a pairing commit for exact-position per-peer rollback.
public struct PeerRollbackReceipt: Sendable, Codable, Equatable {
    public let peerPublicKey: Ed25519PublicKey
    public let peerId: String
    public let writtenGeneration: UUID
    public let previousRecordForPeer: PairedPeer?
    public let previousIndexForPeer: Int?
    public let previousPrimaryPeerId: String?
    public let orderingSequence: UInt64
    public let orderingToken: UUID?
    public let didChangeOrder: Bool

    internal init(
        peerPublicKey: Ed25519PublicKey,
        peerId: String,
        writtenGeneration: UUID,
        previousRecordForPeer: PairedPeer?,
        previousIndexForPeer: Int?,
        previousPrimaryPeerId: String?,
        orderingSequence: UInt64 = 0,
        orderingToken: UUID? = nil,
        didChangeOrder: Bool = true
    ) throws {
        self.peerPublicKey = peerPublicKey
        self.peerId = peerId
        self.writtenGeneration = writtenGeneration
        self.previousRecordForPeer = previousRecordForPeer
        self.previousIndexForPeer = previousIndexForPeer
        self.previousPrimaryPeerId = previousPrimaryPeerId
        self.orderingSequence = orderingSequence
        self.orderingToken = orderingToken
        self.didChangeOrder = didChangeOrder
        try validateInvariants()
    }

    private enum CodingKeys: String, CodingKey {
        case peerPublicKey
        case peerId
        case writtenGeneration
        case previousRecordForPeer
        case previousIndexForPeer
        case previousPrimaryPeerId
        case orderingSequence
        case orderingToken
        case primarySelectionSequence
        case didChangeOrder
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.peerPublicKey = try container.decode(Ed25519PublicKey.self, forKey: .peerPublicKey)
        self.peerId = try container.decode(String.self, forKey: .peerId)
        self.writtenGeneration = try container.decode(UUID.self, forKey: .writtenGeneration)
        self.previousRecordForPeer = try container.decodeIfPresent(PairedPeer.self, forKey: .previousRecordForPeer)
        self.previousIndexForPeer = try container.decodeIfPresent(Int.self, forKey: .previousIndexForPeer)
        self.previousPrimaryPeerId = try container.decodeIfPresent(String.self, forKey: .previousPrimaryPeerId)
        let decodedToken = try container.decodeIfPresent(UUID.self, forKey: .orderingToken)
        let decodedSequence = try container.decodeIfPresent(UInt64.self, forKey: .orderingSequence)
        let legacySequence = try container.decodeIfPresent(UInt64.self, forKey: .primarySelectionSequence)
        guard decodedToken != nil || decodedSequence != nil || legacySequence != nil else {
            throw DecodingError.keyNotFound(
                CodingKeys.orderingToken,
                DecodingError.Context(
                    codingPath: decoder.codingPath,
                    debugDescription: "Missing orderingToken or orderingSequence"
                )
            )
        }
        self.orderingToken = decodedToken
        self.orderingSequence = decodedSequence ?? legacySequence ?? 0
        let didChangeOrder: Bool
        if container.contains(.didChangeOrder) {
            didChangeOrder = try container.decode(Bool.self, forKey: .didChangeOrder)
        } else {
            didChangeOrder = true
        }
        self.didChangeOrder = didChangeOrder
        do {
            try validateInvariants()
        } catch {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(
                    codingPath: decoder.codingPath,
                    debugDescription: "Invalid PeerRollbackReceipt invariants: \(error)"
                )
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(peerPublicKey, forKey: .peerPublicKey)
        try container.encode(peerId, forKey: .peerId)
        try container.encode(writtenGeneration, forKey: .writtenGeneration)
        try container.encodeIfPresent(previousRecordForPeer, forKey: .previousRecordForPeer)
        try container.encodeIfPresent(previousIndexForPeer, forKey: .previousIndexForPeer)
        try container.encodeIfPresent(previousPrimaryPeerId, forKey: .previousPrimaryPeerId)
        try container.encode(orderingSequence, forKey: .orderingSequence)
        try container.encodeIfPresent(orderingToken, forKey: .orderingToken)
        try container.encode(didChangeOrder, forKey: .didChangeOrder)
    }

    internal var isInternallyConsistent: Bool {
        (try? validateInvariants()) != nil
    }

    private func validateInvariants() throws {
        guard peerId == peerPublicKey.base64URL else {
            throw PeerRollbackReceiptError.peerIdentityMismatch
        }
        if let prev = previousRecordForPeer {
            guard prev.id == peerId && prev.ed25519PublicKey == peerPublicKey else {
                throw PeerRollbackReceiptError.previousRecordIdentityMismatch
            }
        }
        if let idx = previousIndexForPeer {
            guard idx >= 0 && previousRecordForPeer != nil else {
                throw PeerRollbackReceiptError.invalidPreviousIndex
            }
        }
    }
}

/// Persisted rollback intent including the ordering decision resolved at journal-write time so
/// direct reads, live snapshots, and startup recovery compute the identical primary peer.
public struct PendingRollbackEntry: Sendable, Codable, Equatable {
    public let receipt: PeerRollbackReceipt
    public let restorePrimaryOrder: Bool
    public let restrictPrimaryRestoreToIndexZero: Bool

    public init(
        receipt: PeerRollbackReceipt,
        restorePrimaryOrder: Bool,
        restrictPrimaryRestoreToIndexZero: Bool = false
    ) {
        self.receipt = receipt
        self.restorePrimaryOrder = restorePrimaryOrder
        self.restrictPrimaryRestoreToIndexZero = restrictPrimaryRestoreToIndexZero
    }

    private enum CodingKeys: String, CodingKey {
        case receipt
        case restorePrimaryOrder
        case restrictPrimaryRestoreToIndexZero
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.receipt = try container.decode(PeerRollbackReceipt.self, forKey: .receipt)
        self.restorePrimaryOrder = try container.decode(Bool.self, forKey: .restorePrimaryOrder)
        if container.contains(.restrictPrimaryRestoreToIndexZero) {
            self.restrictPrimaryRestoreToIndexZero = try container.decode(
                Bool.self,
                forKey: .restrictPrimaryRestoreToIndexZero
            )
        } else {
            self.restrictPrimaryRestoreToIndexZero = false
        }
    }
}

/// Result of idempotent journal resolution across startup recovery, direct reads, and coordinator decisions.
public struct PeerRecoveryResolution: Sendable, Equatable {
    public let peers: [PairedPeer]
    public let didChange: Bool
    public let didChangePrimary: Bool
    public let invalidatesOrderingToken: Bool

    public init(
        peers: [PairedPeer],
        didChange: Bool,
        didChangePrimary: Bool,
        invalidatesOrderingToken: Bool
    ) {
        self.peers = peers
        self.didChange = didChange
        self.didChangePrimary = didChangePrimary
        self.invalidatesOrderingToken = invalidatesOrderingToken
    }
}

/// Durable versioned write-ahead journal ensuring failed rollbacks or revocations never trust rejected
/// peers after restart and strictly migrating legacy unversioned/v1 journals on decode.
public struct PeerStoreRecoveryJournal: Sendable, Codable, Equatable {
    public static let currentSchemaVersion = 2

    public enum SupportedSchemaVersion: Int, Decodable, Sendable, Equatable {
        case v1 = 1
        case v2 = 2
    }

    public let schemaVersion: Int
    public var pendingRevocations: [Ed25519PublicKey]
    public var pendingRollbacks: [PendingRollbackEntry]

    public init(
        schemaVersion: Int = PeerStoreRecoveryJournal.currentSchemaVersion,
        pendingRevocations: [Ed25519PublicKey] = [],
        pendingRollbacks: [PendingRollbackEntry] = []
    ) {
        self.schemaVersion = schemaVersion
        self.pendingRevocations = pendingRevocations
        self.pendingRollbacks = pendingRollbacks
    }

    private enum CodingKeys: String, CodingKey {
        case schemaVersion
        case pendingRevocations
        case pendingRollbacks
    }

    private struct LegacyPendingRollbackEntry: Decodable {
        let migratedEntry: PendingRollbackEntry

        private enum WrapperCodingKeys: String, CodingKey {
            case receipt
            case restorePrimaryOrder
            case restrictPrimaryRestoreToIndexZero
        }

        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: WrapperCodingKeys.self)
            if container.contains(.receipt)
                || container.contains(.restorePrimaryOrder)
                || container.contains(.restrictPrimaryRestoreToIndexZero)
            {
                let receipt = try container.decode(PeerRollbackReceipt.self, forKey: .receipt)
                let restorePrimaryOrder = try container.decode(Bool.self, forKey: .restorePrimaryOrder)
                let restrict: Bool
                if container.contains(.restrictPrimaryRestoreToIndexZero) {
                    restrict = try container.decode(Bool.self, forKey: .restrictPrimaryRestoreToIndexZero)
                } else {
                    restrict = true
                }
                self.migratedEntry = PendingRollbackEntry(
                    receipt: receipt,
                    restorePrimaryOrder: restorePrimaryOrder,
                    restrictPrimaryRestoreToIndexZero: restrict
                )
            } else {
                let receipt = try PeerRollbackReceipt(from: decoder)
                self.migratedEntry = PendingRollbackEntry(
                    receipt: receipt,
                    restorePrimaryOrder: true,
                    restrictPrimaryRestoreToIndexZero: true
                )
            }
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let explicitVersion: SupportedSchemaVersion?
        if container.contains(.schemaVersion) {
            explicitVersion = try container.decode(SupportedSchemaVersion.self, forKey: .schemaVersion)
        } else {
            explicitVersion = nil
        }
        self.pendingRevocations = try container.decode(
            [Ed25519PublicKey].self,
            forKey: .pendingRevocations
        )
        if explicitVersion == .v2 {
            self.pendingRollbacks = try container.decode(
                [PendingRollbackEntry].self,
                forKey: .pendingRollbacks
            )
        } else {
            let legacy = try container.decode(
                [LegacyPendingRollbackEntry].self,
                forKey: .pendingRollbacks
            )
            self.pendingRollbacks = legacy.map(\.migratedEntry)
        }
        self.schemaVersion = Self.currentSchemaVersion
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(Self.currentSchemaVersion, forKey: .schemaVersion)
        try container.encode(pendingRevocations, forKey: .pendingRevocations)
        try container.encode(pendingRollbacks, forKey: .pendingRollbacks)
    }

    public var isEmpty: Bool {
        pendingRevocations.isEmpty && pendingRollbacks.isEmpty
    }

    /// Idempotent single recovery resolver used across startup, reads, baseline calculation, and retries.
    public func apply(
        to rawPeers: [PairedPeer],
        stampFreshGeneration: Bool
    ) -> PeerRecoveryResolution {
        let trustedRaw = PairedPeer.trustedCommittedPeers(from: rawPeers)
        guard !isEmpty else {
            return PeerRecoveryResolution(
                peers: trustedRaw,
                didChange: trustedRaw != rawPeers,
                didChangePrimary: false,
                invalidatesOrderingToken: false
            )
        }

        var next = trustedRaw
        let initialPrimaryId = trustedRaw.first?.id
        var didChangePrimary = false
        var didApplyRollback = false
        var didModifyIndexZero = false
        for entry in pendingRollbacks {
            let receipt = entry.receipt
            guard receipt.isInternallyConsistent,
                  let currentIdx = next.firstIndex(where: { $0.id == receipt.peerId }),
                  next[currentIdx].mutationGeneration == receipt.writtenGeneration
            else {
                continue
            }
            didApplyRollback = true
            let shouldRestorePrimaryOrder = entry.restorePrimaryOrder
                && (!entry.restrictPrimaryRestoreToIndexZero || currentIdx == 0)

            if let previousRecord = receipt.previousRecordForPeer {
                let targetGen = stampFreshGeneration ? UUID() : previousRecord.mutationGeneration
                let currentTokenAtIndexZero = (currentIdx == 0) ? next[currentIdx].orderingToken : nil
                let restoredBase = previousRecord
                    .finalizedCommitted(mutationGeneration: targetGen)
                    .withOrderingToken(shouldRestorePrimaryOrder ? nil : currentTokenAtIndexZero)
                if shouldRestorePrimaryOrder {
                    next.removeAll { $0.id == receipt.peerId }
                    let clampedIndex = max(0, min(receipt.previousIndexForPeer ?? next.count, next.count))
                    next.insert(restoredBase, at: clampedIndex)
                    if let prevPrimaryId = receipt.previousPrimaryPeerId,
                       let idx = next.firstIndex(where: { $0.id == prevPrimaryId }),
                       idx != 0
                    {
                        let primary = next.remove(at: idx)
                        next.insert(primary, at: 0)
                    }
                    didChangePrimary = true
                    didModifyIndexZero = true
                } else {
                    next[currentIdx] = restoredBase
                    if currentIdx == 0 {
                        didModifyIndexZero = true
                    }
                }
            } else {
                if currentIdx == 0 {
                    didModifyIndexZero = true
                }
                next.removeAll { $0.id == receipt.peerId }
                if shouldRestorePrimaryOrder,
                   let prevPrimaryId = receipt.previousPrimaryPeerId,
                   let idx = next.firstIndex(where: { $0.id == prevPrimaryId }),
                   idx != 0
                {
                    let primary = next.remove(at: idx)
                    next.insert(primary, at: 0)
                    didChangePrimary = true
                    didModifyIndexZero = true
                } else if shouldRestorePrimaryOrder && receipt.previousPrimaryPeerId != nil {
                    didChangePrimary = true
                }
            }
        }

        var didApplyRevocation = false
        if !pendingRevocations.isEmpty {
            let revokedSet = Set(pendingRevocations)
            if let currentFirst = next.first, revokedSet.contains(currentFirst.ed25519PublicKey) {
                didModifyIndexZero = true
            }
            let countBeforeRevoke = next.count
            next.removeAll { revokedSet.contains($0.ed25519PublicKey) }
            didApplyRevocation = (next.count != countBeforeRevoke)
        }

        let didChangeOrder = (next.map(\.id) != trustedRaw.map(\.id))
        let didChangeEffectivePrimary = didChangePrimary || (next.first?.id != initialPrimaryId)
        let invalidatesOrderingToken = didChangeOrder || didChangeEffectivePrimary || didModifyIndexZero
        if stampFreshGeneration, !next.isEmpty, invalidatesOrderingToken {
            let refreshedPrimary = next[0].withOrderingToken(UUID())
            next[0] = refreshedPrimary
            for idx in 1..<next.count where next[idx].orderingToken != nil {
                next[idx] = next[idx].withOrderingToken(nil)
            }
        }
        let didChange = didApplyRollback || didApplyRevocation || (next != rawPeers) || didChangeEffectivePrimary || didChangeOrder
        return PeerRecoveryResolution(
            peers: next,
            didChange: didChange,
            didChangePrimary: didChangeEffectivePrimary || didChangeOrder,
            invalidatesOrderingToken: invalidatesOrderingToken
        )
    }
}

public struct PeerStoreCommitResult: Sendable, Equatable {
    public let snapshot: PeerStoreSnapshot
    public let previousPeers: [PairedPeer]
    public let rollbackReceipt: PeerRollbackReceipt

    public init(
        snapshot: PeerStoreSnapshot,
        previousPeers: [PairedPeer],
        rollbackReceipt: PeerRollbackReceipt
    ) {
        self.snapshot = snapshot
        self.previousPeers = previousPeers
        self.rollbackReceipt = rollbackReceipt
    }
}

/// Synchronous lock-protected fence shared across MainActor transitions and actor-serialized
/// `PeerStoreCoordinator` writes so admission, single-use commit claims, and revocations linearize atomically.
private final class CoordinatorFence: @unchecked Sendable {
    private let lock = NSLock()
    private var nextAttemptSequence: UInt64 = 0
    private var activeAttempt: PairingAttemptToken?
    private var finalizingAttempt: PairingAttemptToken?
    private var peerRevocationSequences: [Ed25519PublicKey: UInt64] = [:]
    private var inFlightRevocations: [Ed25519PublicKey: Int] = [:]

    var isFinalizingPairingCommit: Bool {
        lock.lock()
        defer { lock.unlock() }
        return finalizingAttempt != nil
    }

    func tryBeginPairingAttempt() -> PairingAttemptToken? {
        lock.lock()
        defer { lock.unlock() }
        guard finalizingAttempt == nil else {
            return nil
        }
        nextAttemptSequence &+= 1
        let token = PairingAttemptToken(
            capabilityId: UUID(),
            sequence: nextAttemptSequence,
            wireAttemptId: UUID().uuidString
        )
        activeAttempt = token
        return token
    }

    func beginPeerRevocation(publicKey: Ed25519PublicKey) -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        inFlightRevocations[publicKey, default: 0] += 1
        let nextSeq = peerRevocationSequences[publicKey, default: 0] &+ 1
        peerRevocationSequences[publicKey] = nextSeq
        return nextSeq
    }

    func finishPeerRevocation(publicKey: Ed25519PublicKey) {
        lock.lock()
        defer { lock.unlock() }
        let remaining = (inFlightRevocations[publicKey] ?? 1) - 1
        if remaining <= 0 {
            inFlightRevocations.removeValue(forKey: publicKey)
        } else {
            inFlightRevocations[publicKey] = remaining
        }
    }

    func recordDirectRevocation(publicKey: Ed25519PublicKey, explicitSequence: UInt64?) {
        lock.lock()
        defer { lock.unlock() }
        if let explicitSequence {
            peerRevocationSequences[publicKey] = max(peerRevocationSequences[publicKey, default: 0], explicitSequence)
        } else {
            peerRevocationSequences[publicKey, default: 0] &+= 1
        }
    }

    func revocationSequence(for publicKey: Ed25519PublicKey) -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return peerRevocationSequences[publicKey, default: 0]
    }

    func checkCommitEligibility(
        peerKey: Ed25519PublicKey,
        expectedRevocationSequence: UInt64?,
        attemptToken: PairingAttemptToken?
    ) -> TransportError? {
        lock.lock()
        defer { lock.unlock() }
        return checkCommitEligibilityLocked(
            peerKey: peerKey,
            expectedRevocationSequence: expectedRevocationSequence,
            attemptToken: attemptToken
        )
    }

    /// Single durable linearization point: validates exact admitted token (not already finalized)
    /// and revocation, marks `finalizingAttemptId`, and consumes `activeAttempt` once.
    func claimCommit(
        peerKey: Ed25519PublicKey,
        expectedRevocationSequence: UInt64?,
        attemptToken: PairingAttemptToken?
    ) -> TransportError? {
        lock.lock()
        defer { lock.unlock() }
        if let rejection = checkCommitEligibilityLocked(
            peerKey: peerKey,
            expectedRevocationSequence: expectedRevocationSequence,
            attemptToken: attemptToken
        ) {
            return rejection
        }
        if let attemptToken {
            finalizingAttempt = attemptToken
            activeAttempt = nil
        }
        return nil
    }

    func endFinalizingCommit(token: PairingAttemptToken?) {
        guard let token else { return }
        lock.lock()
        defer { lock.unlock() }
        if finalizingAttempt == token {
            finalizingAttempt = nil
        }
    }

    private func checkCommitEligibilityLocked(
        peerKey: Ed25519PublicKey,
        expectedRevocationSequence: UInt64?,
        attemptToken: PairingAttemptToken?
    ) -> TransportError? {
        if let expectedRevocationSequence {
            if inFlightRevocations[peerKey, default: 0] > 0
                || peerRevocationSequences[peerKey, default: 0] != expectedRevocationSequence
            {
                return .pairingRejected("Peer revoked before pairing commit")
            }
        }
        if let attemptToken {
            guard finalizingAttempt == nil, activeAttempt == attemptToken else {
                return .pairingRejected("Pairing attempt superseded or unadmitted")
            }
        }
        return nil
    }
}

/// Strictly serialized peer-list coordinator backed by `PeerStoreRecoveryJournal` so
/// admission, finalization, revocations, rollbacks, and restarts share one durable truth.
public actor PeerStoreCoordinator {
    private let store: any KeyStore
    private let fence = CoordinatorFence()
    private var cachedRawPeers: [PairedPeer]?
    private var cachedJournal = PeerStoreRecoveryJournal()
    private var revision: UInt64 = 0
    private var isLocked = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    public init(store: any KeyStore) {
        self.store = store
    }

    nonisolated public var isFinalizingPairingCommit: Bool {
        fence.isFinalizingPairingCommit
    }

    public func currentSnapshot() -> PeerStoreSnapshot? {
        guard let cachedRawPeers else { return nil }
        let resolved = cachedJournal.apply(
            to: cachedRawPeers,
            stampFreshGeneration: false
        )
        return PeerStoreSnapshot(peers: resolved.peers, revision: revision)
    }

    private static func haveIdenticalPersistedState(_ lhs: [PairedPeer], _ rhs: [PairedPeer]) -> Bool {
        guard lhs.count == rhs.count else { return false }
        for (a, b) in zip(lhs, rhs) where !a.hasIdenticalPersistedState(to: b) {
            return false
        }
        return true
    }

    /// Single actor-isolated state transition for cached peers, recovery journal, and `revision`.
    @discardableResult
    private func commitCachedState(
        rawPeers: [PairedPeer],
        journal: PeerStoreRecoveryJournal,
        alwaysAdvanceRevision: Bool = false
    ) -> PeerStoreSnapshot {
        let previousEffective: [PairedPeer]? = cachedRawPeers.map {
            cachedJournal.apply(to: $0, stampFreshGeneration: false).peers
        }
        let nextEffective = journal.apply(to: rawPeers, stampFreshGeneration: false).peers
        cachedRawPeers = rawPeers
        cachedJournal = journal
        let stateChanged = previousEffective.map { !Self.haveIdenticalPersistedState($0, nextEffective) } ?? true
        if alwaysAdvanceRevision || stateChanged {
            revision &+= 1
        }
        return PeerStoreSnapshot(peers: nextEffective, revision: revision)
    }

    nonisolated public func revocationSequence(for publicKey: Ed25519PublicKey) -> UInt64 {
        fence.revocationSequence(for: publicKey)
    }

    public var queuedWaiterCount: Int {
        waiters.count
    }

    /// Atomically verifies no pairing commit is finalizing and mints a single-use `PairingAttemptToken`.
    nonisolated public func tryBeginPairingAttempt() -> PairingAttemptToken? {
        fence.tryBeginPairingAttempt()
    }

    /// Releases the finalization guard held across commit-to-app handoff using full token equality.
    nonisolated public func finishFinalizingPairingAttempt(_ token: PairingAttemptToken) {
        fence.endFinalizingCommit(token: token)
    }

    /// Synchronously marks peer revocation active before queued mutations can run.
    nonisolated public func beginPeerRevocation(publicKey: Ed25519PublicKey) -> UInt64 {
        fence.beginPeerRevocation(publicKey: publicKey)
    }

    /// Startup recovery entry point: resolves any pending durable rollback/revocation journal
    /// entries on disk BEFORE returning trusted peers (refuses startup on recovery failure).
    public func recoverAndLoadPeers() async throws -> PeerStoreSnapshot {
        await acquireLock()
        defer { releaseLock() }
        let journal = try await store.loadRecoveryJournal()
        let rawCommitted = PairedPeer.trustedCommittedPeers(from: try await store.loadRawCommittedPeers())

        if !journal.isEmpty {
            let resolved = journal.apply(
                to: rawCommitted,
                stampFreshGeneration: true
            )
            do {
                try await store.savePeers(resolved.peers)
                commitCachedState(rawPeers: resolved.peers, journal: journal, alwaysAdvanceRevision: true)
                try await store.saveRecoveryJournal(PeerStoreRecoveryJournal())
            } catch {
                throw PeerStoreError.startupRecoveryFailed(underlyingDescription: error.localizedDescription)
            }
            return commitCachedState(rawPeers: resolved.peers, journal: PeerStoreRecoveryJournal())
        }

        return commitCachedState(rawPeers: rawCommitted, journal: journal, alwaysAdvanceRevision: true)
    }

    /// Reads trusted committed peers while consulting any persisted recovery journal.
    public func loadPeers() async throws -> PeerStoreSnapshot {
        await acquireLock()
        defer { releaseLock() }
        let journal = try await store.loadRecoveryJournal()
        let rawCommitted = PairedPeer.trustedCommittedPeers(from: try await store.loadRawCommittedPeers())
        return commitCachedState(rawPeers: rawCommitted, journal: journal, alwaysAdvanceRevision: true)
    }

    public func upsertPeer(
        _ peer: PairedPeer,
        makePrimary: Bool = true,
        expectedRevocationSequence: UInt64? = nil
    ) async throws -> PeerStoreSnapshot {
        try await upsertPeerReturningCommitResult(
            peer,
            makePrimary: makePrimary,
            expectedRevocationSequence: expectedRevocationSequence,
            attemptToken: nil,
            holdFinalizationUntilReleased: false
        ).snapshot
    }

    public func commitPairingPeer(
        _ peer: PairedPeer,
        makePrimary: Bool = true,
        attemptToken: PairingAttemptToken,
        expectedRevocationSequence: UInt64,
        holdFinalizationUntilReleased: Bool = false
    ) async throws -> PeerStoreCommitResult {
        try await upsertPeerReturningCommitResult(
            peer,
            makePrimary: makePrimary,
            expectedRevocationSequence: expectedRevocationSequence,
            attemptToken: attemptToken,
            holdFinalizationUntilReleased: holdFinalizationUntilReleased
        )
    }

    /// Publishes durable journal intent and atomically advances `revision` so live snapshots never alias
    /// two distinct peer lists under the same revision.
    private func publishDurableJournal(
        rawPeers: [PairedPeer],
        journal: PeerStoreRecoveryJournal,
        mapError: (Error) -> Error
    ) async throws {
        do {
            try await store.saveRecoveryJournal(journal)
        } catch {
            throw mapError(error)
        }
        commitCachedState(rawPeers: rawPeers, journal: journal, alwaysAdvanceRevision: true)
    }

    /// Durable, retryable, generation-bound per-peer rollback:
    /// records rollback intent and resolved ordering in the durable journal FIRST so
    /// direct reads, live snapshots, and restarts remain identical even if `savePeers` fails.
    public func rollbackPairingCommit(receipt: PeerRollbackReceipt) async throws -> PeerStoreSnapshot? {
        await acquireLock()
        defer { releaseLock() }
        guard receipt.isInternallyConsistent else {
            return nil
        }
        let (rawBaseline, baseJournal) = try await loadRawAndJournal()

        let alreadyInJournal = baseJournal.pendingRollbacks.contains(where: { $0.receipt == receipt })
        let matchingIndex = rawBaseline.firstIndex {
            $0.id == receipt.peerId && $0.mutationGeneration == receipt.writtenGeneration
        }
        guard alreadyInJournal || matchingIndex != nil else {
            return nil
        }

        var activeJournal = baseJournal
        if !alreadyInJournal && matchingIndex != nil {
            let preResolved = baseJournal.apply(to: rawBaseline, stampFreshGeneration: false)
            let effectiveOrderingToken: UUID? = preResolved.invalidatesOrderingToken
                ? nil
                : rawBaseline.first?.orderingToken
            let restorePrimaryOrder: Bool
            if receipt.didChangeOrder,
               let receiptToken = receipt.orderingToken,
               let currentToken = effectiveOrderingToken
            {
                restorePrimaryOrder = (currentToken == receiptToken)
            } else {
                restorePrimaryOrder = false
            }
            activeJournal.pendingRollbacks.append(
                PendingRollbackEntry(receipt: receipt, restorePrimaryOrder: restorePrimaryOrder)
            )
            try await publishDurableJournal(rawPeers: rawBaseline, journal: activeJournal) { error in
                PeerStoreError.rollbackRecoveryFailed(
                    reason: "Failed to persist rollback recovery journal",
                    underlyingDescription: error.localizedDescription
                )
            }
        }

        let resolved = activeJournal.apply(
            to: rawBaseline,
            stampFreshGeneration: true
        )
        if !resolved.didChange {
            activeJournal.pendingRollbacks.removeAll { $0.receipt == receipt }
            do {
                try await store.saveRecoveryJournal(activeJournal)
                commitCachedState(rawPeers: rawBaseline, journal: activeJournal)
            } catch {
                // Keep cachedJournal synced with what remains on disk.
            }
            return nil
        }

        do {
            try await store.savePeers(resolved.peers)
        } catch {
            throw PeerStoreError.rollbackRecoveryFailed(
                reason: "Rollback persistence failed",
                underlyingDescription: error.localizedDescription
            )
        }

        do {
            try await store.saveRecoveryJournal(PeerStoreRecoveryJournal())
            return commitCachedState(
                rawPeers: resolved.peers,
                journal: PeerStoreRecoveryJournal(),
                alwaysAdvanceRevision: true
            )
        } catch {
            // Peers are already recovered on disk; retain cachedJournal if journal clear fails.
            return commitCachedState(
                rawPeers: resolved.peers,
                journal: activeJournal,
                alwaysAdvanceRevision: true
            )
        }
    }

    private func loadRawAndJournal() async throws -> (rawPeers: [PairedPeer], journal: PeerStoreRecoveryJournal) {
        let rawPeers: [PairedPeer]
        if let cachedRawPeers {
            rawPeers = cachedRawPeers
        } else {
            rawPeers = PairedPeer.trustedCommittedPeers(from: try await store.loadRawCommittedPeers())
        }
        let journal: PeerStoreRecoveryJournal
        if cachedRawPeers != nil {
            journal = cachedJournal
        } else {
            journal = try await store.loadRecoveryJournal()
        }
        return (rawPeers, journal)
    }

    private func upsertPeerReturningCommitResult(
        _ peer: PairedPeer,
        makePrimary: Bool,
        expectedRevocationSequence: UInt64?,
        attemptToken: PairingAttemptToken?,
        holdFinalizationUntilReleased: Bool
    ) async throws -> PeerStoreCommitResult {
        await acquireLock()
        defer { releaseLock() }
        if let rejection = fence.checkCommitEligibility(
            peerKey: peer.ed25519PublicKey,
            expectedRevocationSequence: expectedRevocationSequence,
            attemptToken: attemptToken
        ) {
            throw rejection
        }

        var (baseline, baseJournal) = try await loadRawAndJournal()
        if !baseJournal.isEmpty {
            let flushed = baseJournal.apply(
                to: baseline,
                stampFreshGeneration: true
            )
            try await store.savePeers(flushed.peers)
            commitCachedState(rawPeers: flushed.peers, journal: baseJournal)
            try await store.saveRecoveryJournal(PeerStoreRecoveryJournal())
            commitCachedState(rawPeers: flushed.peers, journal: PeerStoreRecoveryJournal())
            baseline = flushed.peers
        }
        let previousIndex = baseline.firstIndex { $0.id == peer.id }
        let previousRecord = previousIndex.map { baseline[$0] }
        let previousPrimaryPeerId = baseline.first?.id

        let writtenGeneration = UUID()
        let committedPeer = peer.finalizedCommitted(mutationGeneration: writtenGeneration).withOrderingToken(nil)
        var finalized = baseline
        finalized.removeAll { $0.id == peer.id }
        if makePrimary {
            finalized.insert(committedPeer, at: 0)
        } else {
            finalized.append(committedPeer)
        }
        let didChangeOrder = (baseline.map(\.id) != finalized.map(\.id))
        let shouldRotateOrderingToken = didChangeOrder || makePrimary
        if !finalized.isEmpty {
            if shouldRotateOrderingToken {
                finalized[0] = finalized[0].withOrderingToken(UUID())
            } else if finalized[0].orderingToken == nil, let existingToken = baseline.first?.orderingToken {
                finalized[0] = finalized[0].withOrderingToken(existingToken)
            }
            for idx in 1..<finalized.count where finalized[idx].orderingToken != nil {
                finalized[idx] = finalized[idx].withOrderingToken(nil)
            }
        }

        // Construct and validate the rollback receipt BEFORE Phase 1 / claimCommit so post-Phase-2 finalization cannot throw.
        let receipt = try PeerRollbackReceipt(
            peerPublicKey: peer.ed25519PublicKey,
            peerId: peer.id,
            writtenGeneration: writtenGeneration,
            previousRecordForPeer: previousRecord,
            previousIndexForPeer: previousIndex,
            previousPrimaryPeerId: previousPrimaryPeerId,
            orderingToken: finalized.first?.orderingToken,
            didChangeOrder: didChangeOrder
        )

        if attemptToken != nil || expectedRevocationSequence != nil {
            // Two-phase commit with single commit-linearization point at claimCommit():
            // Phase 1 writes unfinalized candidate while keeping `baseline` intact.
            let pendingId = attemptToken?.capabilityId ?? UUID()
            let prepared = baseline + [committedPeer.markingPendingCommit(pendingId)]
            try await store.savePeers(prepared)

            if let postPrepareRejection = fence.claimCommit(
                peerKey: peer.ed25519PublicKey,
                expectedRevocationSequence: expectedRevocationSequence,
                attemptToken: attemptToken
            ) {
                commitCachedState(rawPeers: baseline, journal: PeerStoreRecoveryJournal())
                do {
                    try await store.savePeers(baseline)
                } catch {
                    throw PeerStoreError.rollbackRecoveryFailed(
                        reason: "\(postPrepareRejection)",
                        underlyingDescription: error.localizedDescription
                    )
                }
                throw postPrepareRejection
            }

            // Phase 2 promotes to finalized committed peers. If Phase 2 fails to write, disk
            // holds only the unfinalized Phase 1 record which trust reads exclude across restarts.
            do {
                try await store.savePeers(finalized)
            } catch {
                fence.endFinalizingCommit(token: attemptToken)
                throw error
            }
            if !holdFinalizationUntilReleased {
                fence.endFinalizingCommit(token: attemptToken)
            }
        } else {
            try await store.savePeers(finalized)
        }

        let snapshot = commitCachedState(
            rawPeers: finalized,
            journal: PeerStoreRecoveryJournal(),
            alwaysAdvanceRevision: true
        )
        return PeerStoreCommitResult(
            snapshot: snapshot,
            previousPeers: baseline,
            rollbackReceipt: receipt
        )
    }

    public func removePeer(
        publicKey: Ed25519PublicKey,
        revocationSequence: UInt64? = nil,
        recordRevocation: Bool = true,
        fromTrackedRevocation: Bool = false
    ) async throws -> PeerStoreSnapshot {
        await acquireLock()
        defer {
            if fromTrackedRevocation {
                fence.finishPeerRevocation(publicKey: publicKey)
            }
            releaseLock()
        }
        if recordRevocation && !fromTrackedRevocation {
            fence.recordDirectRevocation(publicKey: publicKey, explicitSequence: revocationSequence)
        }

        let (rawBaseline, baseJournal) = try await loadRawAndJournal()
        var nextJournal = baseJournal
        if !nextJournal.pendingRevocations.contains(publicKey) {
            nextJournal.pendingRevocations.append(publicKey)
        }
        try await publishDurableJournal(rawPeers: rawBaseline, journal: nextJournal) { error in
            PeerStoreError.revocationNotPersisted(underlyingDescription: error.localizedDescription)
        }

        let recovered = nextJournal.apply(
            to: rawBaseline,
            stampFreshGeneration: true
        )
        do {
            try await store.savePeers(recovered.peers)
        } catch {
            throw PeerStoreError.revocationPendingRecovery(underlyingDescription: error.localizedDescription)
        }

        do {
            try await store.saveRecoveryJournal(PeerStoreRecoveryJournal())
            return commitCachedState(
                rawPeers: recovered.peers,
                journal: PeerStoreRecoveryJournal(),
                alwaysAdvanceRevision: true
            )
        } catch {
            // Revoked peers are already removed from disk; keep cachedJournal synced with disk.
            return commitCachedState(
                rawPeers: recovered.peers,
                journal: nextJournal,
                alwaysAdvanceRevision: true
            )
        }
    }

    private func acquireLock() async {
        if !isLocked {
            isLocked = true
            return
        }
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            waiters.append(cont)
        }
    }

    private func releaseLock() {
        // Direct handoff keeps isLocked = true so newly arriving callers cannot barge ahead of FIFO waiters.
        if !waiters.isEmpty {
            let nextWaiter = waiters.removeFirst()
            nextWaiter.resume()
        } else {
            isLocked = false
        }
    }
}
