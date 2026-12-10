import Foundation
import PorinCrypto

/// Explicit, type-safe binding scope preventing `PortList` from ever being auto-forwarded.
public enum ProxyBindPlan: Sendable, Codable, Equatable {
    case externalAuth(callbackPorts: Set<SafeCallbackPort>)
    case localhostPreview(primary: UnprivilegedPort, explicitCompanions: Set<UnprivilegedPort>)

    public var allowedPorts: Set<UnprivilegedPort> {
        switch self {
        case let .externalAuth(callbackPorts):
            return Set(callbackPorts.map(\.port))
        case let .localhostPreview(primary, explicitCompanions):
            var set = explicitCompanions
            set.insert(primary)
            return set
        }
    }
}

/// Errors thrown when authorizing an incoming `STREAM_OPEN` against active grants.
public enum ForwardGrantError: Error, Equatable, Sendable {
    case unknownGrant(UUID)
    case peerMismatch
    case portNotGranted(UInt16)
    case grantExpired
    case grantRevoked
}

/// Scoped, time-bounded forwarding authorization binding peer, request, and ports.
public struct ForwardGrant: Sendable, Codable, Equatable {
    public let grantId: UUID
    public let peerId: Ed25519PublicKey
    public let requestId: String
    public let allowedPorts: Set<UnprivilegedPort>
    public let expectedCallbackPaths: [UInt16: String]
    public let expiresAt: Date

    public init(
        grantId: UUID = UUID(),
        peerId: Ed25519PublicKey,
        requestId: String,
        bindPlan: ProxyBindPlan,
        expectedCallbackPaths: [UInt16: String] = [:],
        expiresAt: Date
    ) throws {
        var validatedPorts = Set<UnprivilegedPort>()
        switch bindPlan {
        case let .externalAuth(callbackPorts):
            for p in callbackPorts {
                validatedPorts.insert(try PortPolicy.validateLoopbackPort(p.rawValue, isCompanion: true))
            }
        case let .localhostPreview(primary, explicitCompanions):
            validatedPorts.insert(try PortPolicy.validateLoopbackPort(primary.rawValue, isCompanion: false))
            for c in explicitCompanions where c != primary {
                validatedPorts.insert(try PortPolicy.validateLoopbackPort(c.rawValue, isCompanion: true))
            }
        }
        self.grantId = grantId
        self.peerId = peerId
        self.requestId = requestId
        self.allowedPorts = validatedPorts
        self.expectedCallbackPaths = expectedCallbackPaths
        self.expiresAt = expiresAt
    }
}

/// Thread-safe registry validating every Mac-side `STREAM_OPEN` request.
public actor ForwardGrantStore {
    private var grants: [UUID: ForwardGrant] = [:]
    private var revokedIDs: Set<UUID> = []

    public init() {}

    public func requestId(forGrantId grantId: UUID) -> String? {
        grants[grantId]?.requestId
    }

    public func register(_ grant: ForwardGrant) {
        grants[grant.grantId] = grant
        revokedIDs.remove(grant.grantId)
    }

    public func revoke(grantId: UUID) {
        grants.removeValue(forKey: grantId)
        revokedIDs.insert(grantId)
    }

    public func revokeAll(forRequestId requestId: String) {
        let matching = grants.values.filter { $0.requestId == requestId }.map(\.grantId)
        for id in matching {
            revoke(grantId: id)
        }
    }

    /// Revokes ONLY grants bound to `peerId` and returns their distinct request IDs.
    @discardableResult
    public func revokeAll(forPeerId peerId: Ed25519PublicKey) -> [String] {
        let matching = grants.values.filter { $0.peerId == peerId }
        var seenReqIDs = Set<String>()
        var requestIDs: [String] = []
        for grant in matching {
            if seenReqIDs.insert(grant.requestId).inserted {
                requestIDs.append(grant.requestId)
            }
            revoke(grantId: grant.grantId)
        }
        return requestIDs
    }

    public func revokeAll() {
        let allIDs = Array(grants.keys)
        for id in allIDs {
            revoke(grantId: id)
        }
    }

    public func authorize(
        grantId: UUID,
        peerId: Ed25519PublicKey,
        port rawPort: UInt16,
        now: Date = Date()
    ) throws -> ForwardGrant {
        if revokedIDs.contains(grantId) {
            throw ForwardGrantError.grantRevoked
        }
        guard let grant = grants[grantId] else {
            throw ForwardGrantError.unknownGrant(grantId)
        }
        guard grant.peerId == peerId else {
            throw ForwardGrantError.peerMismatch
        }
        guard grant.expiresAt > now else {
            throw ForwardGrantError.grantExpired
        }
        guard let port = try? PortPolicy.validateLoopbackPort(rawPort),
              grant.allowedPorts.contains(port)
        else {
            throw ForwardGrantError.portNotGranted(rawPort)
        }
        return grant
    }
}
