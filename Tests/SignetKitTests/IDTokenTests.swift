import CryptoKit
import Foundation
import SignetData
import SignetDomain
import SignetKit
import Testing

/// Plays the server's signing key. Every value of a claim is written as JSON, and nil leaves the claim out.
struct Signer: Sendable {
    static let time = 1_800_000_000

    private let key = P256.Signing.PrivateKey()

    static func claims(at time: Int = time) -> [String: String?] {
        [
            "iss": #""https://localhost:8443""#, "aud": #""signet-demo""#, "sub": #""ayu""#, "nonce": #""nonce-1""#,
            "iat": "\(time)", "exp": "\(time + 300)",
        ]
    }

    static let header: [String: String?] = ["alg": #""ES256""#, "kid": #""key-1""#, "typ": #""JWT""#]

    static func json(_ fields: [String: String?]) -> Data {
        Data("{\(fields.compactMap { name, value in value.map { "\"\(name)\":\($0)" } }.sorted().joined(separator: ","))}".utf8)
    }

    /// The part of a token that gets signed.
    static func text(header: [String: String?] = [:], claims: [String: String?] = [:], at time: Int = time) -> String {
        let header = json(Self.header.merging(header) { $1 }), claims = json(Self.claims(at: time).merging(claims) { $1 })
        return "\(header.base64URL).\(claims.base64URL)"
    }

    func signature(for text: String) throws -> P256.Signing.ECDSASignature {
        try key.signature(for: Data(text.utf8))
    }

    func token(header: [String: String?] = [:], claims: [String: String?] = [:], at time: Int = time) throws -> String {
        let text = Self.text(header: header, claims: claims, at: time)
        return try "\(text).\(signature(for: text).rawRepresentation.base64URL)"
    }

    /// A token whose two parts are written exactly like this. The names must be right in both, so that only the way they
    /// are written can be wrong.
    func rawToken(header: Data = json(header), claims: Data = json(claims())) throws -> String {
        let text = "\(header.base64URL).\(claims.base64URL)"
        return try "\(text).\(signature(for: text).rawRepresentation.base64URL)"
    }

    /// What the server publishes about this key.
    func publicForm(changing changes: [String: String?] = [:]) -> String {
        let point = key.publicKey.rawRepresentation
        let form: [String: String?] = [
            "kid": #""key-1""#, "kty": #""EC""#, "crv": #""P-256""#, "alg": #""ES256""#, "use": #""sig""#,
            "x": "\"\(point.prefix(32).base64URL)\"", "y": "\"\(point.suffix(32).base64URL)\"",
        ]
        return String(decoding: Self.json(form.merging(changes) { $1 }), as: UTF8.self)
    }

    func keys(changing changes: [String: String?] = [:]) throws -> [ServerKey] {
        try JSONDecoder().decode([ServerKey].self, from: Data("[\(publicForm(changing: changes))]".utf8))
    }

    var publicPoint: Data { key.publicKey.x963Representation }
}

@Suite("The ID token")
struct IDTokenTests {
    private let signer = Signer()

    /// The user that a token names, or nil if the token is refused. Any other error fails the test.
    private func user(in token: String, keys: [ServerKey]? = nil) throws -> String? {
        let rules = IDTokenRules(issuer: "https://localhost:8443", clientID: "signet-demo")
        do {
            return try rules.user(
                in: token, nonce: "nonce-1", keys: keys ?? signer.keys(), now: Date(timeIntervalSince1970: TimeInterval(Signer.time)))
        } catch SignInError.untrustedIDToken {
            return nil
        }
    }

    @Test("names the user if everything in it is right", arguments: [
        [:],
        ["aud": #"["signet-demo"]"#],
        // The two clocks may differ by 60 seconds.
        ["iat": "1800000060"],
        ["exp": "1799999941"],
        ["more": "[1,2]"],
    ] as [[String: String?]])
    func honest(claims: [String: String?]) throws {
        let user = try user(in: signer.token(claims: claims))
        #expect(user == "ayu")
    }

    @Test("is refused without a signature", arguments: ["none", "None", "ES256"])
    func unsigned(algorithm: String) throws {
        let text = Signer.text(header: ["alg": "\"\(algorithm)\""])
        for token in [text, text + ".", text + ".AA"] {
            let user = try user(in: token)
            #expect(user == nil)
        }
    }

    @Test("is refused with an old nonce or none", arguments: [#""nonce-0""#, "\"\"", nil])
    func oldNonce(nonce: String?) throws {
        let user = try user(in: signer.token(claims: ["nonce": nonce]))
        #expect(user == nil)
    }

    @Test("of a refresh has no nonce, and can’t be one of a sign-in")
    func refreshed() throws {
        let rules = IDTokenRules(issuer: "https://localhost:8443", clientID: "signet-demo"), keys = try signer.keys()
        let now = Date(timeIntervalSince1970: TimeInterval(Signer.time))
        let user = try rules.user(in: signer.token(claims: ["nonce": nil]), nonce: nil, keys: keys, now: now)
        #expect(user == "ayu")
        let ofASignIn = try signer.token()
        #expect(throws: SignInError.untrustedIDToken) { _ = try rules.user(in: ofASignIn, nonce: nil, keys: keys, now: now) }
    }

    @Test("is refused if it is signed by another key")
    func otherKey() throws {
        let user = try user(in: Signer().token())
        #expect(user == nil)
    }

    @Test("is refused if it was changed after it was signed")
    func changed() throws {
        let honest = try signer.token().split(separator: ".")
        let forged = Signer.json(Signer.claims().merging(["sub": #""bima""#]) { $1 }).base64URL
        let user = try user(in: "\(honest[0]).\(forged).\(honest[2])")
        #expect(user == nil)
    }

    @Test("is refused if a claim is wrong or missing", arguments: [
        ["iss": #""https://other.example""#], ["iss": #""https://localhost:8443/""#], ["iss": nil],
        ["aud": #""signet-neighbour""#], ["aud": #"["signet-demo","signet-neighbour"]"#], ["aud": "[]"], ["aud": nil],
        ["sub": "\"\""], ["sub": nil],
        ["exp": "1799999940"], ["exp": #""1800000300""#], ["exp": nil],
        ["iat": "1800000061"], ["iat": nil],
    ] as [[String: String?]])
    func wrongClaim(claims: [String: String?]) throws {
        let user = try user(in: signer.token(claims: claims))
        #expect(user == nil)
    }

    @Test("has no say in how it is checked", arguments: [
        ["alg": #""none""#], ["alg": #""HS256""#], ["alg": #""RS256""#], ["alg": #""es256""#], ["alg": nil],
        ["kid": #""key-2""#], ["kid": nil],
        // RFC 7515: a reader must refuse a token that asks for something it doesn't know.
        ["crit": #"["exp"]"#], ["crit": "null"], ["crit": "[]"],
    ] as [[String: String?]])
    func wrongHeader(header: [String: String?]) throws {
        let user = try user(in: signer.token(header: header))
        #expect(user == nil)
    }

    @Test("is refused if the public key was used as a secret")
    func publicKeyAsSecret() throws {
        let text = Signer.text(header: ["alg": #""HS256""#])
        let code = HMAC<SHA256>.authenticationCode(for: Data(text.utf8), using: SymmetricKey(data: signer.publicPoint))
        let user = try user(in: "\(text).\(Data(code).base64URL)")
        #expect(user == nil)
    }

    @Test("is refused if it isn’t written as RFC 7515 asks")
    func wrongForm() throws {
        let token = try signer.token(), text = Signer.text()
        let inOtherForm = try signer.signature(for: text).derRepresentation.base64URL
        for wrong in ["", ".", "..", "a.b.c", token + ".", "." + token, token + "=", token + "\n", " " + token, "\(text).\(inOtherForm)"] {
            let user = try user(in: wrong)
            #expect(user == nil)
        }
    }

    @Test("is refused with a line break inside a part", arguments: ["\n", "\r\n", " ", "\t"])
    func brokenLine(gap: String) throws {
        let parts = try signer.token().split(separator: ".").map(String.init)
        for wrong in parts.indices {
            let token = parts.enumerated().map { $0 == wrong ? $1.prefix(8) + gap + $1.dropFirst(8) : $1 }.joined(separator: ".")
            let user = try user(in: token)
            #expect(user == nil)
        }
    }

    /// RFC 7515 forbids two equal names in a header. Two readers could disagree on which of them counts.
    @Test("is refused if a name appears twice", arguments: [
        #""alg":"none""#, #""alg":"ES256""#, #""\u0061lg":"none""#, #""kid":"key-2""#, #""more":{"a":1,"a":2}"#, #""more":[{"a":1,"a":1}]"#,
    ])
    func repeatedHeader(field: String) throws {
        let honest = String(decoding: Signer.json(Signer.header), as: UTF8.self).dropFirst().dropLast()
        for header in ["{\(field),\(honest)}", "{\(honest),\(field)}"] {
            let user = try user(in: signer.rawToken(header: Data(header.utf8)))
            #expect(user == nil)
        }
    }

    @Test("is refused if a claim appears twice", arguments: [
        #""sub":"bima""#, #""nonce":"nonce-0""#, #""aud":"signet-neighbour""#, #""exp":1"#, #""\u0065xp":1"#, #""iss":"https://localhost:8443""#,
    ])
    func repeatedClaim(field: String) throws {
        let honest = String(decoding: Signer.json(Signer.claims()), as: UTF8.self).dropFirst().dropLast()
        for claims in ["{\(field),\(honest)}", "{\(honest),\(field)}"] {
            let user = try user(in: signer.rawToken(claims: Data(claims.utf8)))
            #expect(user == nil)
        }
    }

    @Test("is refused if it isn’t written as strictly as JSON asks")
    func looseForm() throws {
        let header = Signer.json(Signer.header), claims = Signer.json(Signer.claims())
        let mark = Data([0xEF, 0xBB, 0xBF])
        func loose(_ json: Data) throws -> [Data] {
            let text = String(decoding: json, as: UTF8.self)
            return try [
                mark + json, #require(text.data(using: .utf16)), #require(text.data(using: .utf16LittleEndian)),
                Data((text.dropLast() + ",}").utf8), Data((text + "{}").utf8), Data("[\(text)]".utf8), Data((text.dropLast()).utf8),
            ]
        }
        for wrong in try loose(header) {
            let user = try user(in: signer.rawToken(header: wrong))
            #expect(user == nil)
        }
        for wrong in try loose(claims) {
            let user = try user(in: signer.rawToken(claims: wrong))
            #expect(user == nil)
        }
    }

    /// Swift finds these two spellings of one letter equal. The standards ask for the same characters.
    @Test("is refused if a name in it is only spelled alike", arguments: ["iss", "aud", "nonce", "kid"])
    func spelledAlike(name: String) throws {
        let word = "caf\u{E9}", alike = "cafe\u{301}"
        let rules = IDTokenRules(issuer: name == "iss" ? word : "https://localhost:8443", clientID: name == "aud" ? word : "signet-demo")
        let keys = try signer.keys(changing: name == "kid" ? ["kid": "\"\(word)\""] : [:])
        func user(_ spelling: String) throws -> String {
            let field = [name: "\"\(spelling)\""] as [String: String?]
            let token = try name == "kid" ? signer.token(header: field) : signer.token(claims: field)
            return try rules.user(
                in: token, nonce: name == "nonce" ? word : "nonce-1", keys: keys, now: Date(timeIntervalSince1970: TimeInterval(Signer.time)))
        }
        let same = try user(word)
        #expect(same == "ayu")
        #expect(throws: SignInError.untrustedIDToken) { _ = try user(alike) }
    }

    @Test("is refused if the server’s key isn’t made for it", arguments: [
        ["kty": #""RSA""#], ["crv": #""P-384""#], ["alg": #""ES384""#], ["use": #""enc""#], ["kid": nil],
        ["x": nil], ["y": #""AA""#],
    ] as [[String: String?]])
    func wrongKey(changes: [String: String?]) throws {
        let user = try user(in: signer.token(), keys: signer.keys(changing: changes))
        #expect(user == nil)
    }

    @Test("is checked with the right key among several")
    func severalKeys() throws {
        let others = try Signer().keys() + Signer().keys(changing: ["kid": #""key-2""#])
            + JSONDecoder().decode([ServerKey].self, from: Data(#"[{"kty":"RSA","kid":"key-1","n":"AQAB","e":"AQAB"}]"#.utf8))
        let user = try user(in: signer.token(), keys: others + signer.keys())
        #expect(user == "ayu")
        let withoutIt = try self.user(in: signer.token(), keys: others)
        #expect(withoutIt == nil)
        let withoutAny = try self.user(in: signer.token(), keys: [])
        #expect(withoutAny == nil)
    }
}

/// Plays the whole server: it gives a token for any code, and publishes a key.
actor SigningServer {
    private(set) var questions: [String] = []
    private let token: String
    private let keys: @Sendable () throws -> (status: Int, body: String)

    init(token: String, keys: @escaping @Sendable () throws -> (status: Int, body: String)) {
        self.token = token
        self.keys = keys
    }

    func send(_ request: URLRequest) async throws -> (Data, URLResponse) {
        let address = try #require(request.url)
        questions.append("\(request.httpMethod ?? "") \(address.absoluteString) \(request.httpBody == nil ? "empty" : "full")")
        let (status, body) = address.path() == "/keys"
            ? try keys() : (200, FakeServer.tokens.replacingOccurrences(of: "id-1", with: token))
        let response = try #require(HTTPURLResponse(url: address, statusCode: status, httpVersion: nil, headerFields: nil))
        return (Data(body.utf8), response)
    }
}

/// Nothing here says that the library should check the token. It has to do so by itself.
@MainActor
@Suite("The library and the ID token")
struct CheckedSignInTests {
    private let signer = Signer()
    private let now = Int(Date().timeIntervalSince1970)

    private func signIn(_ server: SigningServer) async throws -> Session {
        try await SignetClient(settings: .test, newValues: { .madeUp }, vault: .test, send: server.send).signIn { _, _ in
            try #require(URL(string: "io.github.tommyonew.signet:/callback?code=code-1&state=state-1"))
        }
    }

    /// An app can't leave the check out, because its only way to make a client puts the check in.
    @Test("checks the ID token in every app")
    func asAnAppGetsIt() {
        let isChecked = SignetClient(settings: .test).reader is IDTokenCheck
        #expect(isChecked)
    }

    @Test("asks for the server’s keys and says who signed in")
    func user() async throws {
        let keys = "{\"keys\":[\(signer.publicForm())]}"
        let server = SigningServer(token: try signer.token(at: now)) { (200, keys) }
        let user = try await signIn(server).user
        #expect(user == "ayu")
        let questions = await server.questions
        #expect(questions == ["POST https://localhost:8443/token full", "GET https://localhost:8443/keys empty"])
    }

    @Test("gives no session for a token that isn’t right", arguments: [
        ["nonce": #""nonce-0""#], ["aud": #""signet-neighbour""#], ["iss": #""https://other.example""#], ["exp": "1"],
    ] as [[String: String?]])
    func wrongToken(claims: [String: String?]) async throws {
        let keys = "{\"keys\":[\(signer.publicForm())]}"
        let server = SigningServer(token: try signer.token(claims: claims, at: now)) { (200, keys) }
        await #expect(throws: SignInError.untrustedIDToken) { _ = try await signIn(server) }
    }

    @Test("gives no session for a token that the server’s key didn’t sign")
    func otherKey() async throws {
        let keys = "{\"keys\":[\(Signer().publicForm())]}"
        let server = SigningServer(token: try signer.token(at: now)) { (200, keys) }
        await #expect(throws: SignInError.untrustedIDToken) { _ = try await signIn(server) }
    }

    @Test("gives no session without the server’s keys", arguments: [
        (500, "", .refusedByServer), (404, #"{"keys":[]}"#, .refusedByServer),
        (200, "", .unreadableAnswer), (200, "[]", .unreadableAnswer), (200, #"{"keys":[]}"#, .untrustedIDToken),
        // RFC 7517 forbids two equal names here too.
        (200, #"{"keys":[],"keys":[]}"#, .unreadableAnswer),
    ] as [(Int, String, SignInError)])
    func noKeys(status: Int, body: String, expected: SignetDomain.SignInError) async throws {
        let server = SigningServer(token: try signer.token(at: now)) { (status, body) }
        await #expect(throws: expected) { _ = try await signIn(server) }
    }

    @Test("says so when the server’s keys can’t be reached")
    func keysNotReached() async throws {
        let server = SigningServer(token: try signer.token(at: now)) { throw URLError(.networkConnectionLost) }
        await #expect(throws: SignInError.serverNotReached) { _ = try await signIn(server) }
    }
}
