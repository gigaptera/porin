import Foundation

/// Default control socket location (`~/Library/Application Support/porin/run/control.sock`).
public enum ControlSocketEndpoint {
    public static func defaultDirectoryURL() -> URL {
        let appSupport = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
        return appSupport
            .appendingPathComponent("porin", isDirectory: true)
            .appendingPathComponent("run", isDirectory: true)
    }

    public static func defaultSocketURL() -> URL {
        defaultDirectoryURL().appendingPathComponent("control.sock", isDirectory: false)
    }

    public static func defaultKeyStoreURL() -> URL {
        let appSupport = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
        return appSupport
            .appendingPathComponent("porin", isDirectory: true)
            .appendingPathComponent("keys", isDirectory: true)
    }
}

public enum IPCAction: String, Sendable, Codable {
    case pair
    case link
    case open
    case wait
    case ports
    case status
}

/// Bounded IPC timeout invariants enforced identically across CLI and MacApp.
public enum IPCBounds {
    public static let minTimeoutSeconds = 1
    public static let maxTimeoutSeconds = 86_400
    public static let defaultTimeoutSeconds = 300

    public static func validatedTimeoutSeconds(_ raw: Int) -> Int? {
        (minTimeoutSeconds...maxTimeoutSeconds).contains(raw) ? raw : nil
    }
}

public struct IPCRequest: Sendable, Codable {
    public let action: IPCAction
    public let url: String?
    public let title: String?
    public let note: String?
    public let copyCode: String?
    public let companionPorts: [UInt16]?
    public let push: Bool?
    public let wait: Bool?
    public let timeoutSeconds: Int?
    public let requestId: String?
    public let relayHost: String?
    public let macName: String?
    public let isSSHInvocation: Bool?

    public init(
        action: IPCAction,
        url: String? = nil,
        title: String? = nil,
        note: String? = nil,
        copyCode: String? = nil,
        companionPorts: [UInt16]? = nil,
        push: Bool? = nil,
        wait: Bool? = nil,
        timeoutSeconds: Int? = nil,
        requestId: String? = nil,
        relayHost: String? = nil,
        macName: String? = nil,
        isSSHInvocation: Bool? = nil
    ) {
        self.action = action
        self.url = url
        self.title = title
        self.note = note
        self.copyCode = copyCode
        self.companionPorts = companionPorts
        self.push = push
        self.wait = wait
        self.timeoutSeconds = timeoutSeconds
        self.requestId = requestId
        self.relayHost = relayHost
        self.macName = macName
        self.isSSHInvocation = isSSHInvocation
    }
}

public struct IPCResponse: Sendable, Codable {
    public let ok: Bool
    public let status: String
    public let requestId: String?
    public let link: String?
    public let deepLink: String?
    public let expiresAt: Date?
    public let pairingTicket: String?
    public let macShortId: String?
    public let macPublicKey: String?
    public let relayHost: String?
    public let routingMode: RoutingMode?
    public let tunnelState: String?
    public let ports: [DiscoveredPort]?
    public let observationScope: PortObservationScope?
    public let skippedCount: Int?
    public let outcome: HandoffOutcome?
    public let error: String?

    public init(
        ok: Bool,
        status: String,
        requestId: String? = nil,
        link: String? = nil,
        deepLink: String? = nil,
        expiresAt: Date? = nil,
        pairingTicket: String? = nil,
        macShortId: String? = nil,
        macPublicKey: String? = nil,
        relayHost: String? = nil,
        routingMode: RoutingMode? = nil,
        tunnelState: String? = nil,
        ports: [DiscoveredPort]? = nil,
        observationScope: PortObservationScope? = nil,
        skippedCount: Int? = nil,
        outcome: HandoffOutcome? = nil,
        error: String? = nil
    ) {
        self.ok = ok
        self.status = status
        self.requestId = requestId
        self.link = link
        self.deepLink = deepLink
        self.expiresAt = expiresAt
        self.pairingTicket = pairingTicket
        self.macShortId = macShortId
        self.macPublicKey = macPublicKey
        self.relayHost = relayHost
        self.routingMode = routingMode
        self.tunnelState = tunnelState
        self.ports = ports
        self.observationScope = observationScope
        self.skippedCount = skippedCount
        self.outcome = outcome
        self.error = error
    }
}
