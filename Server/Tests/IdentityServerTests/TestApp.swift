import CryptoKit
import Foundation
import Synchronization
import Testing
import IdentityServer

/// A clock that a test can move.
final class TestClock: Sendable {
    private let time = Mutex(Date(timeIntervalSince1970: 1_800_000_000))

    var now: Date { time.withLock { $0 } }

    func advance(by seconds: TimeInterval) {
        time.withLock { $0 += seconds }
    }
}

/// Plays the app and the person signing in, without a network.
struct TestApp {
    // The known pair from RFC 7636, appendix B.
    static let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    static let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

    let clock = TestClock()
    let server: IdentityServer

    init() {
        let clock = clock
        server = IdentityServer(now: { clock.now })
    }

    static let question = [
        "response_type": "code",
        "client_id": "signet-demo",
        "redirect_uri": "io.github.tommyonew.signet:/callback",
        "scope": "openid",
        "state": "state-1",
        "nonce": "nonce-1",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    ]

    /// Opens the sign-in page. A nil value leaves that parameter out.
    func openPage(changing changes: [String: String?] = [:]) async -> HTTPResponse {
        var question = Self.question
        for (name, value) in changes { question[name] = value }
        return await server.respond(to: HTTPRequest(method: "GET", path: "/authorize", query: form(question)))
    }

    func signIn(on page: HTTPResponse, user: String = "ayu", password: String = "made-up-1") async throws -> HTTPResponse {
        let html = String(decoding: page.body, as: UTF8.self)
        let ticket = try #require(html.firstMatch(of: /name="ticket" value="([A-Za-z0-9_-]+)"/)).1
        let answer = ["ticket": String(ticket), "user": user, "password": password]
        return await server.respond(to: HTTPRequest(method: "POST", path: "/authorize", body: Data(form(answer).utf8)))
    }

    func code() async throws -> String {
        let answer = try await signIn(on: openPage())
        return try #require(callback(answer)["code"])
    }

    /// Asks for tokens. A nil value leaves that parameter out.
    func redeem(_ code: String, changing changes: [String: String?] = [:]) async -> HTTPResponse {
        var question = [
            "grant_type": "authorization_code",
            "code": code,
            "client_id": "signet-demo",
            "redirect_uri": "io.github.tommyonew.signet:/callback",
            "code_verifier": Self.verifier,
        ]
        for (name, value) in changes { question[name] = value }
        return await server.respond(to: HTTPRequest(method: "POST", path: "/token", body: Data(form(question).utf8)))
    }
}

/// The parameters of the address that an answer sends the browser to.
func callback(_ response: HTTPResponse) throws -> [String: String] {
    let address = try #require(response.headers["Location"])
    let parts = try #require(URLComponents(string: address))
    #expect(address.hasPrefix("io.github.tommyonew.signet:/callback?"))
    return Dictionary((parts.queryItems ?? []).map { ($0.name, $0.value ?? "") }) { first, _ in first }
}

func form(_ values: [String: String]) -> String {
    let plain = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
    return values.sorted { $0.key < $1.key }
        .map { "\($0.key)=\($0.value.addingPercentEncoding(withAllowedCharacters: plain) ?? "")" }
        .joined(separator: "&")
}

func json(_ response: HTTPResponse) throws -> [String: Any] {
    try #require(JSONSerialization.jsonObject(with: response.body) as? [String: Any])
}

/// Decodes Base64 with the URL alphabet and no padding.
func decoded(_ text: some StringProtocol) -> Data? {
    var plain = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    while plain.count % 4 != 0 { plain += "=" }
    return Data(base64Encoded: plain)
}
