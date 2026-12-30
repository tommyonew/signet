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

    /// The S256 challenge for a verifier.
    static func challenge(for verifier: String) -> String {
        Data(SHA256.hash(data: Data(verifier.utf8))).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    let clock = TestClock()
    let server: IdentityServer

    init(settings: Settings = Settings()) {
        let clock = clock
        server = IdentityServer(settings: settings, now: { clock.now })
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
        let ticket = try present(html.firstMatch(of: /name="ticket" value="([A-Za-z0-9_-]+)"/)).1
        let answer = ["ticket": String(ticket), "user": user, "password": password]
        return await server.respond(to: HTTPRequest(method: "POST", path: "/authorize", body: Data(form(answer).utf8)))
    }

    func code(changing changes: [String: String?] = [:]) async throws -> String {
        let answer = try await signIn(on: openPage(changing: changes))
        return try present(callback(answer)["code"])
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

// A failed check prints its whole expression with every value in it. Codes, tokens, tickets and keys must never
// be among them, so a check holds only plain facts: a status, a name, a count, or a value that a test made up.
// A response describes itself by its status.

/// Unwraps a value. `#require` would print what the value was looked up in, such as a page with its ticket.
func present<Value>(_ value: Value?, sourceLocation: SourceLocation = #_sourceLocation) throws -> Value {
    guard let value else {
        Issue.record("a value is missing", sourceLocation: sourceLocation)
        throw Missing()
    }
    return value
}

struct Missing: Error {}

extension HTTPResponse: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "response \(status)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["status": status]) }

    var leavesThePage: Bool { headers["Location"] != nil }
}

/// The parameters of the address that an answer sends the browser to.
func callback(_ response: HTTPResponse) throws -> [String: String] {
    try #require(response.leavesThePage)
    let address = response.headers["Location"] ?? ""
    let isTheApp = address.hasPrefix("io.github.tommyonew.signet:/callback?")
    #expect(isTheApp)
    let items = URLComponents(string: address)?.queryItems ?? []
    return Dictionary(items.map { ($0.name, $0.value ?? "") }) { first, _ in first }
}

func form(_ values: [String: String]) -> String {
    let plain = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
    return values.sorted { $0.key < $1.key }
        .map { "\($0.key)=\($0.value.addingPercentEncoding(withAllowedCharacters: plain) ?? "")" }
        .joined(separator: "&")
}

func json(_ response: HTTPResponse) throws -> [String: Any] {
    try present(JSONSerialization.jsonObject(with: response.body) as? [String: Any])
}

/// The names in a JSON answer, without the values.
func names(_ response: HTTPResponse) throws -> [String] {
    try json(response).keys.sorted()
}

/// Decodes Base64 with the URL alphabet and no padding.
func decoded(_ text: some StringProtocol) -> Data? {
    var plain = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    while plain.count % 4 != 0 { plain += "=" }
    return Data(base64Encoded: plain)
}
