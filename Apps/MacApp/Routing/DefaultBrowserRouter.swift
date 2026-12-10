import AppKit
import Foundation

public enum BrowserRouterError: Error, Equatable, Sendable {
    case selfRecursionRejected
    case applicationNotFound(String)
    case bundleMismatch(expected: String, actual: String?)
}

/// Verified external desktop browser target that can NEVER refer to `porin` itself.
public struct FallbackBrowser: Sendable, Hashable, Identifiable {
    public var id: String { bundleIdentifier }
    public let bundleIdentifier: String
    public let displayName: String
    public let applicationURL: URL

    public init(
        bundleIdentifier: String,
        displayName: String,
        applicationURL: URL,
        selfBundleIdentifier: String? = Bundle.main.bundleIdentifier
    ) throws {
        if let selfBundleIdentifier, bundleIdentifier == selfBundleIdentifier {
            throw BrowserRouterError.selfRecursionRejected
        }
        guard FileManager.default.fileExists(atPath: applicationURL.path) else {
            throw BrowserRouterError.applicationNotFound(applicationURL.path)
        }
        let actualID = Bundle(url: applicationURL)?.bundleIdentifier
        guard actualID == bundleIdentifier else {
            throw BrowserRouterError.bundleMismatch(expected: bundleIdentifier, actual: actualID)
        }
        self.bundleIdentifier = bundleIdentifier
        self.displayName = displayName
        self.applicationURL = applicationURL
    }
}

/// Routes local desktop URL opens safely to an external browser without infinite loops.
@MainActor
public enum DefaultBrowserRouter {
    public static let knownCandidateBundleIDs: [(id: String, label: String)] = [
        ("com.google.Chrome", "Google Chrome"),
        ("company.thebrowser.Browser", "Arc"),
        ("com.apple.Safari", "Safari"),
        ("com.brave.Browser", "Brave Browser"),
        ("org.mozilla.firefox", "Firefox"),
    ]

    public static func installedFallbackBrowsers() -> [FallbackBrowser] {
        var result: [FallbackBrowser] = []
        for candidate in knownCandidateBundleIDs {
            if let appURL = NSWorkspace.shared.urlForApplication(withBundleIdentifier: candidate.id),
               let verified = try? FallbackBrowser(
                   bundleIdentifier: candidate.id,
                   displayName: candidate.label,
                   applicationURL: appURL
               )
            {
                result.append(verified)
            }
        }
        return result
    }

    public static func systemSafariFallback() -> FallbackBrowser? {
        let safariPaths = [
            "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app",
            "/Applications/Safari.app",
        ]
        for path in safariPaths {
            let url = URL(fileURLWithPath: path)
            if let browser = try? FallbackBrowser(
                bundleIdentifier: "com.apple.Safari",
                displayName: "Safari",
                applicationURL: url
            ) {
                return browser
            }
        }
        return nil
    }

    /// Reads the current system default handler for `https://` to verify registration status.
    public static func currentSystemDefaultHTTPHandlerBundleID() -> String? {
        guard let probeURL = URL(string: "https://example.com"),
              let appURL = NSWorkspace.shared.urlForApplication(toOpen: probeURL)
        else {
            return nil
        }
        return Bundle(url: appURL)?.bundleIdentifier
    }

    /// Opens `url` in `preferred` (or verified Safari fallback), strictly forbidding self-recursion.
    public static func openLocally(url: URL, preferred: FallbackBrowser?) async throws {
        let target: FallbackBrowser
        if let preferred,
           let reverified = try? FallbackBrowser(
               bundleIdentifier: preferred.bundleIdentifier,
               displayName: preferred.displayName,
               applicationURL: preferred.applicationURL
           )
        {
            target = reverified
        } else if let safari = systemSafariFallback() {
            target = safari
        } else {
            throw BrowserRouterError.applicationNotFound("No valid external browser available")
        }

        let config = NSWorkspace.OpenConfiguration()
        config.activates = true
        _ = try await NSWorkspace.shared.open([url], withApplicationAt: target.applicationURL, configuration: config)
    }
}
