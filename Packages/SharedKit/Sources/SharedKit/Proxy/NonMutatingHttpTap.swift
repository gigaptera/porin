import Foundation

/// Result of inspecting HTTP/1.x first lines without mutating any wire bytes.
public struct HttpTapObservation: Sendable, Equatable {
    public let matchedPath: String
    public let statusCode: Int
    public let hasOAuthError: Bool

    public var isPositiveCallback: Bool {
        !hasOAuthError && (200...399).contains(statusCode)
    }
}

/// Non-mutating read-only HTTP/1.x request/response line inspector for OAuth callback ports.
/// Ignores `OPTIONS`, `/favicon.ico`, and non-HTTP traffic (TLS/WebSocket/raw TCP).
public struct NonMutatingHttpTap: Sendable {
    public let expectedPath: String

    public init(expectedPath: String) {
        self.expectedPath = expectedPath.isEmpty ? "/" : expectedPath
    }

    public func inspectExchange(clientToServer: Data, serverToClient: Data) -> HttpTapObservation? {
        guard let requestLine = Self.firstAsciiLine(in: clientToServer) else {
            return nil
        }
        let reqParts = requestLine.split(separator: " ", omittingEmptySubsequences: true)
        guard reqParts.count == 3, reqParts[2].hasPrefix("HTTP/1.") else {
            return nil
        }

        let method = reqParts[0].uppercased()
        let rawTarget = String(reqParts[1])
        guard method != "OPTIONS" else {
            return nil
        }

        // Parse request-target path & query safely.
        let targetComponents = URLComponents(string: "http://localhost" + (rawTarget.hasPrefix("/") ? rawTarget : "/" + rawTarget))
        let path = targetComponents?.path ?? "/"
        guard path != "/favicon.ico", path == expectedPath else {
            return nil
        }

        guard let responseLine = Self.firstAsciiLine(in: serverToClient) else {
            return nil
        }
        let respParts = responseLine.split(separator: " ", omittingEmptySubsequences: true)
        guard respParts.count >= 2,
              respParts[0].hasPrefix("HTTP/1."),
              let statusCode = Int(respParts[1])
        else {
            return nil
        }

        let hasOAuthError = targetComponents?.queryItems?.contains { item in
            item.name.lowercased() == "error" && !(item.value ?? "").isEmpty
        } ?? false

        return HttpTapObservation(
            matchedPath: path,
            statusCode: statusCode,
            hasOAuthError: hasOAuthError
        )
    }

    private static func firstAsciiLine(in data: Data) -> String? {
        // Limit line search to 8 KiB to avoid scanning large binary/non-HTTP payloads.
        let prefix = data.prefix(8192)
        guard let lfIndex = prefix.firstIndex(of: 0x0A) else {
            return nil
        }
        var lineData = prefix[prefix.startIndex..<lfIndex]
        if lineData.last == 0x0D {
            lineData = lineData.dropLast()
        }
        return String(data: lineData, encoding: .ascii)
    }
}
