import Foundation

/// Callback target extracted from known OAuth redirect query parameters.
public struct ExtractedCallbackTarget: Sendable, Hashable {
    public let port: SafeCallbackPort
    public let path: String

    public init(port: SafeCallbackPort, path: String) {
        self.port = port
        self.path = path
    }
}

public enum RedirectExtractionError: Error, Equatable, Sendable {
    case privilegedCallbackPort(UInt16)
}

/// Extracts loopback callback ports and paths from known redirect query parameters.
/// Explicitly treats `state` as opaque (never decoded or parsed) and bounds recursion depth.
public enum RedirectUriPortExtractor {
    public static let knownRedirectKeys: Set<String> = [
        "redirect_uri",
        "callback",
        "return_to",
        "next",
        "continue",
        "url",
    ]
    public static let maxRecursionDepth = 2
    public static let maxParameterValueLength = 4096

    public static func extract(from url: URL) throws -> [ExtractedCallbackTarget] {
        var results: [ExtractedCallbackTarget] = []
        try collect(from: url, depth: 0, into: &results)
        return results
    }

    private static func collect(
        from url: URL,
        depth: Int,
        into results: inout [ExtractedCallbackTarget]
    ) throws {
        guard depth <= maxRecursionDepth,
              depth == 0 || Self.isHttpOrHttps(url),
              let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
        else {
            return
        }

        // If this URL itself points to a loopback HTTP(S) endpoint inside a redirect parameter (depth > 0), record it.
        if depth > 0,
           let host = components.host,
           ValidatedHandoffURL.isLoopbackHost(host),
           let scheme = components.scheme?.lowercased(),
           scheme == "http" || scheme == "https"
        {
            let rawPort: UInt16
            if let explicitPort = components.port, explicitPort > 0, explicitPort <= Int(UInt16.max) {
                rawPort = UInt16(explicitPort)
            } else {
                rawPort = (scheme == "https") ? 443 : 80
            }
            guard rawPort >= 1024 else {
                throw RedirectExtractionError.privilegedCallbackPort(rawPort)
            }
            let port = try SafeCallbackPort(rawPort)
            let path = components.path.isEmpty ? "/" : components.path
            let target = ExtractedCallbackTarget(port: port, path: path)
            if !results.contains(target) {
                results.append(target)
            }
        }

        guard let queryItems = components.queryItems, depth < maxRecursionDepth else {
            return
        }

        for item in queryItems {
            let key = item.name.lowercased()
            // Never inspect `state` — it is opaque to OAuth clients/relays.
            guard key != "state", knownRedirectKeys.contains(key) else {
                continue
            }
            guard let rawValue = item.value,
                  !rawValue.isEmpty,
                  rawValue.utf8.count <= maxParameterValueLength
            else {
                continue
            }

            if let nested = URL(string: rawValue), Self.isHttpOrHttps(nested) {
                try collect(from: nested, depth: depth + 1, into: &results)
            } else if let decoded = rawValue.removingPercentEncoding,
                      decoded != rawValue,
                      decoded.utf8.count <= maxParameterValueLength,
                      let nested = URL(string: decoded),
                      Self.isHttpOrHttps(nested)
            {
                try collect(from: nested, depth: depth + 1, into: &results)
            }
        }
    }

    private static func isHttpOrHttps(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased() else { return false }
        return scheme == "http" || scheme == "https"
    }
}
