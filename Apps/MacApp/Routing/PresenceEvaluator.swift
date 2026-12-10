import CoreGraphics
import Foundation
import SharedKit

public struct PresenceSnapshot: Sendable, Equatable {
    public let sessionDictPresent: Bool
    public let isOnConsole: Bool
    public let isScreenLocked: Bool
    public let onlineAwakeDisplayCount: Int
    public let hidIdleSeconds: TimeInterval
    public let isSSHInvocation: Bool

    public init(
        sessionDictPresent: Bool,
        isOnConsole: Bool,
        isScreenLocked: Bool,
        onlineAwakeDisplayCount: Int,
        hidIdleSeconds: TimeInterval,
        isSSHInvocation: Bool
    ) {
        self.sessionDictPresent = sessionDictPresent
        self.isOnConsole = isOnConsole
        self.isScreenLocked = isScreenLocked
        self.onlineAwakeDisplayCount = onlineAwakeDisplayCount
        self.hidIdleSeconds = hidIdleSeconds
        self.isSSHInvocation = isSSHInvocation
    }
}

public enum RoutingDestination: String, Sendable, Equatable {
    case desktopBrowser
    case remotePhone
}

/// Pure, headless-safe presence evaluator.
/// Unconditionally routes to `.remotePhone` whenever the console session is absent, locked,
/// has zero awake physical displays, or is triggered from an SSH invocation.
public enum PresenceEvaluator {
    public static let defaultIdleThresholdSeconds: TimeInterval = 90

    public static func evaluate(
        mode: RoutingMode,
        snapshot: PresenceSnapshot,
        idleThresholdSeconds: TimeInterval = defaultIdleThresholdSeconds
    ) -> RoutingDestination {
        switch mode {
        case .mac:
            return .desktopBrowser
        case .phone:
            return .remotePhone
        case .auto:
            if !snapshot.sessionDictPresent
                || !snapshot.isOnConsole
                || snapshot.isScreenLocked
                || snapshot.onlineAwakeDisplayCount == 0
                || snapshot.isSSHInvocation
                || snapshot.hidIdleSeconds >= idleThresholdSeconds
            {
                return .remotePhone
            }
            return .desktopBrowser
        }
    }

    public static func captureLiveSnapshot(isSSHInvocation: Bool = false) -> PresenceSnapshot {
        let sessionDict = CGSessionCopyCurrentDictionary() as? [String: Any]
        let sessionDictPresent = sessionDict != nil
        let isOnConsole = sessionDict?["kCGSSessionOnConsoleKey"] as? Bool ?? false
        let isScreenLocked = sessionDict?["CGSSessionScreenIsLocked"] as? Bool ?? false

        var displayCount: UInt32 = 0
        var displays = [CGDirectDisplayID](repeating: 0, count: 16)
        var awakeCount = 0
        if CGGetOnlineDisplayList(UInt32(displays.count), &displays, &displayCount) == .success {
            for idx in 0..<Int(displayCount) {
                if CGDisplayIsAsleep(displays[idx]) == 0 {
                    awakeCount += 1
                }
            }
        }

        let idleSeconds: TimeInterval
        if let anyInput = CGEventType(rawValue: ~0) {
            idleSeconds = CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: anyInput)
        } else {
            idleSeconds = .infinity
        }

        return PresenceSnapshot(
            sessionDictPresent: sessionDictPresent,
            isOnConsole: isOnConsole,
            isScreenLocked: isScreenLocked,
            onlineAwakeDisplayCount: awakeCount,
            hidIdleSeconds: idleSeconds,
            isSSHInvocation: isSSHInvocation
        )
    }
}
