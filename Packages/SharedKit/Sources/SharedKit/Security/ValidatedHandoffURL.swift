import Foundation

/// Errors raised when validating an untrusted handoff URL.
public enum URLValidationError: Error, Equatable, Sendable {
    case invalidURL
    case unsupportedScheme(String)
    case externalHTTPForbidden
    case userInfoForbidden
    case missingHost
    case blockedLoopbackPort(PortPolicyError)
}

/// Validated handoff URL safe to display and present to `SFSafariViewController`.
/// Enforces `https://` for external sites, `http://` only for loopback, rejects `userinfo`,
/// flags IDN Punycode hosts, and enforces `PortPolicy` on loopback destinations.
public struct ValidatedHandoffURL: Sendable, Hashable, Codable {
    public let url: URL
    public let verifiedHost: String
    public let isLoopback: Bool
    public let isPunycodeIDN: Bool
    public let loopbackPort: UnprivilegedPort?

    public init(_ rawString: String) throws {
        guard let url = URL(string: rawString) else {
            throw URLValidationError.invalidURL
        }
        try self.init(url: url)
    }

    public init(url: URL) throws {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            throw URLValidationError.invalidURL
        }
        let scheme = (components.scheme ?? "").lowercased()
        guard scheme == "http" || scheme == "https" else {
            throw URLValidationError.unsupportedScheme(scheme)
        }
        if components.user != nil || components.password != nil
            || components.percentEncodedUser != nil || components.percentEncodedPassword != nil
        {
            throw URLValidationError.userInfoForbidden
        }
        guard let rawHost = components.host, !rawHost.isEmpty else {
            throw URLValidationError.missingHost
        }

        // Prefer ASCII punycode form so homograph domains (`xn--...`) are always visible.
        let asciiHost = (components.encodedHost ?? rawHost).lowercased()
        let isLoopback = Self.isLoopbackHost(asciiHost)

        if scheme == "http" && !isLoopback {
            throw URLValidationError.externalHTTPForbidden
        }

        let validatedLoopbackPort: UnprivilegedPort?
        if isLoopback {
            let resolvedPort: UInt16
            if let explicit = components.port {
                guard explicit > 0, explicit <= Int(UInt16.max) else {
                    throw URLValidationError.blockedLoopbackPort(.zeroPortInvalid)
                }
                resolvedPort = UInt16(explicit)
            } else {
                resolvedPort = (scheme == "https") ? 443 : 80
            }
            do {
                validatedLoopbackPort = try PortPolicy.validateLoopbackPort(resolvedPort)
            } catch let portErr as PortPolicyError {
                throw URLValidationError.blockedLoopbackPort(portErr)
            }
        } else {
            validatedLoopbackPort = nil
        }

        let hasPunycodeLabel = asciiHost
            .split(separator: ".")
            .contains { $0.hasPrefix("xn--") }
        let nonASCII = !rawHost.canBeConverted(to: .ascii)

        self.url = url
        self.verifiedHost = asciiHost
        self.isLoopback = isLoopback
        self.isPunycodeIDN = hasPunycodeLabel || nonASCII
        self.loopbackPort = validatedLoopbackPort
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
        try self.init(raw)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(url.absoluteString)
    }

    public static func isLoopbackHost(_ host: String) -> Bool {
        let normalized = host.lowercased()
        return normalized == "localhost"
            || normalized == "127.0.0.1"
            || normalized == "::1"
            || normalized == "[::1]"
    }
}
