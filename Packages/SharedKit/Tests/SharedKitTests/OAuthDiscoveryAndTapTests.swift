import Foundation
import XCTest
@testable import SharedKit

final class OAuthDiscoveryAndTapTests: XCTestCase {
    func testRedirectUriPortExtractorIgnoresOpaqueState() throws {
        // Real nested redirect_uri extracted, while localhost URL inside `state` MUST be ignored.
        let raw = "https://accounts.google.com/o/oauth2/v2/auth"
            + "?client_id=abc"
            + "&redirect_uri=http%3A%2F%2F127.0.0.1%3A8085%2Foauth%2Fcallback"
            + "&state=redirect_uri%3Dhttp%3A%2F%2F127.0.0.1%3A9999%2Ffake"
        let url = try XCTUnwrap(URL(string: raw))
        let targets = try RedirectUriPortExtractor.extract(from: url)

        XCTAssertEqual(targets.count, 1)
        XCTAssertEqual(targets.first?.port.rawValue, 8085)
        XCTAssertEqual(targets.first?.path, "/oauth/callback")

        // Privileged callback port < 1024 explicitly fails
        let privURL = try XCTUnwrap(URL(string: "https://auth.example.com/authorize?redirect_uri=http%3A%2F%2Flocalhost%2Fcb"))
        XCTAssertThrowsError(try RedirectUriPortExtractor.extract(from: privURL)) { error in
            XCTAssertEqual(error as? RedirectExtractionError, .privilegedCallbackPort(80))
        }

        // Unauthenticated local dev daemon ports in redirect_uri MUST be rejected at extraction
        for blockedPort in [2375, 5432, 6379, 9222, 11434, 27017] {
            let daemonRaw = "https://auth.example.com/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A\(blockedPort)%2Fcb"
            let daemonURL = try XCTUnwrap(URL(string: daemonRaw))
            XCTAssertThrowsError(try RedirectUriPortExtractor.extract(from: daemonURL)) { error in
                XCTAssertEqual(error as? PortPolicyError, .blockedCompanionDaemonPort(UInt16(blockedPort)))
            }
        }

        // Non-HTTP(S) schemes inside redirect parameters (e.g. ws:// or custom://) are ignored even with nested HTTP redirect params
        let wsURL = try XCTUnwrap(URL(string: "https://auth.example.com/authorize?redirect_uri=ws%3A%2F%2Flocalhost%3A8080%2Fcb"))
        XCTAssertTrue(try RedirectUriPortExtractor.extract(from: wsURL).isEmpty)

        let nestedCustomRaw = "https://auth.example.com/authorize"
            + "?redirect_uri=custom%3A%2F%2Fapp%2Fcb%3Fnext%3Dhttp%253A%252F%252F127.0.0.1%253A8085%252Foauth"
        let nestedCustomURL = try XCTUnwrap(URL(string: nestedCustomRaw))
        XCTAssertTrue(try RedirectUriPortExtractor.extract(from: nestedCustomURL).isEmpty)
    }

    func testNonMutatingHttpTapFourCaseOAuthContract() {
        let tap = NonMutatingHttpTap(expectedPath: "/callback")
        let okResp = Data("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>Done</html>".utf8)

        // 1. CORS OPTIONS preflight -> ignored
        let req1 = Data("OPTIONS /callback HTTP/1.1\r\nHost: localhost:8085\r\n\r\n".utf8)
        XCTAssertNil(tap.inspectExchange(clientToServer: req1, serverToClient: okResp))

        // 2. Browser favicon probe -> ignored
        let req2 = Data("GET /favicon.ico HTTP/1.1\r\nHost: localhost:8085\r\n\r\n".utf8)
        XCTAssertNil(tap.inspectExchange(clientToServer: req2, serverToClient: okResp))

        // 3. OAuth user denial returning HTTP 200 HTML -> MUST report hasOAuthError = true
        let req3 = Data("GET /callback?error=access_denied HTTP/1.1\r\nHost: localhost:8085\r\n\r\n".utf8)
        let obs3 = tap.inspectExchange(clientToServer: req3, serverToClient: okResp)
        XCTAssertNotNil(obs3)
        XCTAssertEqual(obs3?.hasOAuthError, true)
        XCTAssertEqual(obs3?.isPositiveCallback, false)

        // 4. Valid OAuth callback returning HTTP 200 HTML -> positive callback observation
        let req4 = Data("GET /callback?code=valid_auth_code&state=xyz HTTP/1.1\r\nHost: localhost:8085\r\n\r\n".utf8)
        let obs4 = tap.inspectExchange(clientToServer: req4, serverToClient: okResp)
        XCTAssertNotNil(obs4)
        XCTAssertEqual(obs4?.hasOAuthError, false)
        XCTAssertEqual(obs4?.isPositiveCallback, true)
        XCTAssertEqual(obs4?.statusCode, 200)

        // Non-HTTP TLS ClientHello passes silently with nil
        let tlsHello = Data([0x16, 0x03, 0x01, 0x00, 0x20])
        XCTAssertNil(tap.inspectExchange(clientToServer: tlsHello, serverToClient: Data()))
    }
}
