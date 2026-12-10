import Foundation

/// Errors enforcing unprivileged loopback port boundaries on iOS and Mac.
public enum PortPolicyError: Error, Equatable, Sendable {
    case privilegedPortUnsupportedOnIOS(UInt16)
    case zeroPortInvalid
    case blockedSystemPort(UInt16)
    case blockedCompanionDaemonPort(UInt16)
}

/// Port guaranteed to lie in the iOS-bindable unprivileged range `1024...65535`.
public struct UnprivilegedPort: Sendable, Hashable, Codable, Comparable {
    public let rawValue: UInt16

    public init(_ rawValue: UInt16) throws {
        guard rawValue != 0 else {
            throw PortPolicyError.zeroPortInvalid
        }
        guard rawValue >= 1024 else {
            throw PortPolicyError.privilegedPortUnsupportedOnIOS(rawValue)
        }
        self.rawValue = rawValue
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(UInt16.self)
        try self.init(raw)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }

    public static func < (lhs: UnprivilegedPort, rhs: UnprivilegedPort) -> Bool {
        lhs.rawValue < rhs.rawValue
    }
}

/// Unprivileged loopback port vetted against both system ports and companion local dev daemons.
/// Required for all automatically discovered OAuth callbacks and companion port bindings.
public struct SafeCallbackPort: Sendable, Hashable, Codable, Comparable {
    public let port: UnprivilegedPort

    public var rawValue: UInt16 { port.rawValue }

    public init(_ rawValue: UInt16) throws {
        self.port = try PortPolicy.validateLoopbackPort(rawValue, isCompanion: true)
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(UInt16.self)
        try self.init(raw)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }

    public static func < (lhs: SafeCallbackPort, rhs: SafeCallbackPort) -> Bool {
        lhs.rawValue < rhs.rawValue
    }
}

/// Denylist policy protecting dangerous system services and local dev daemons.
public enum PortPolicy {
    /// System ports always blocked from loopback forwarding by default.
    public static let blockedSystemPorts: Set<UInt16> = [
        22,    // SSH
        445,   // SMB
        548,   // AFP
        3283,  // Apple Remote Desktop
        5900,  // VNC / Screen Sharing
    ]

    /// Additional unauthenticated local dev daemons blocked from automatic companion binding.
    public static let blockedCompanionDaemonPorts: Set<UInt16> = blockedSystemPorts.union([
        2375,  // Docker daemon plaintext API
        5432,  // PostgreSQL
        6379,  // Redis
        9222,  // Chrome DevTools remote debugging
        11434, // Ollama local API
        27017, // MongoDB
    ])

    /// Validates a loopback port for forwarding (`isCompanion: true` applies stricter dev-daemon blocks).
    public static func validateLoopbackPort(_ rawPort: UInt16, isCompanion: Bool = false) throws -> UnprivilegedPort {
        if blockedSystemPorts.contains(rawPort) {
            throw PortPolicyError.blockedSystemPort(rawPort)
        }
        if isCompanion && blockedCompanionDaemonPorts.contains(rawPort) {
            throw PortPolicyError.blockedCompanionDaemonPort(rawPort)
        }
        return try UnprivilegedPort(rawPort)
    }
}
