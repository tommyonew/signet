import Foundation
import SignetData
import SignetDomain
import SignetKit
import Testing

/// Plays the server's token address and remembers what it was asked.
actor FakeServer {
    private(set) var questions: [URLRequest] = []
    private let status: Int
    private let body: String

    static let tokens = #"{"access_token":"access-1","refresh_token":"refresh-1","id_token":"id-1","token_type":"Bearer","expires_in":300}"#

    init(status: Int = 200, body: String = tokens) {
        self.status = status
        self.body = body
    }

    func send(_ request: URLRequest) async throws -> (Data, URLResponse) {
        questions.append(request)
        let address = try #require(request.url)
        let response = try #require(HTTPURLResponse(url: address, statusCode: status, httpVersion: nil, headerFields: nil))
        return (Data(body.utf8), response)
    }
}

/// Takes any ID token. These tests are about the steps around it, and `IDTokenTests` is about the token.
private struct AnyToken: IDTokenReader {
    func user(in token: String, nonce: String?) -> String { "ayu" }
}

@MainActor
@Suite("The library")
struct SignetClientTests {
    private let answer = "io.github.tommyonew.signet:/callback?code=code-1&state=state-1"

    private func client(_ server: FakeServer) -> SignetClient {
        SignetClient(settings: .test, newValues: { .madeUp }, reader: AnyToken(), vault: .test, send: server.send)
    }

    @Test("opens the page and swaps the code for tokens")
    func signIn() async throws {
        let server = FakeServer()
        var opened: [String] = []
        let session = try await client(server).signIn { page, scheme in
            opened += [page.path(), scheme]
            return try #require(URL(string: answer))
        }
        #expect(opened == ["/authorize", "io.github.tommyonew.signet"])
        let tokens = await session.tokens
        let isRight = tokens.access == "access-1" && tokens.refresh == "refresh-1" && tokens.id == "id-1"
        #expect(isRight)

        let questions = await server.questions
        try #require(questions.count == 1)
        let question = questions[0]
        #expect(question.httpMethod == "POST")
        #expect(question.url?.absoluteString == "https://localhost:8443/token")
        #expect(question.value(forHTTPHeaderField: "Content-Type") == "application/x-www-form-urlencoded")
        let fields = String(decoding: question.httpBody ?? Data(), as: UTF8.self).split(separator: "&").sorted()
        #expect(fields == [
            "client_id=signet-demo",
            "code=code-1",
            "code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "grant_type=authorization_code",
            "redirect_uri=io.github.tommyonew.signet%3A%2Fcallback",
        ])
    }

    @Test("uses new values for every sign-in")
    func newValues() async {
        let client = SignetClient(settings: .test, vault: .test, send: FakeServer().send)
        var pages = Set<URL>()
        for _ in 0..<3 {
            _ = try? await client.signIn { page, _ in
                pages.insert(page)
                throw CancellationError()
            }
        }
        let different = pages.count
        #expect(different == 3)
    }

    @Test("sends nothing for an answer from another sign-in")
    func oldAnswer() async {
        let server = FakeServer()
        await #expect(throws: SignInError.answerFromAnotherSignIn) {
            _ = try await client(server).signIn { _, _ in
                try #require(URL(string: "io.github.tommyonew.signet:/callback?code=code-0&state=state-0"))
            }
        }
        let sent = await server.questions.count
        #expect(sent == 0)
    }

    @Test("sends nothing when the page was closed or never shown", arguments: [
        (CancellationError() as any Error, SignInError.cancelled), (URLError(.unknown), .pageNotShown),
    ])
    func noAnswer(problem: any Error, expected: SignetDomain.SignInError) async {
        let server = FakeServer()
        await #expect(throws: expected) {
            _ = try await client(server).signIn { _, _ in throw problem }
        }
        let sent = await server.questions.count
        #expect(sent == 0)
    }

    @Test("gives no session without a full answer from the server", arguments: [
        (400, #"{"error":"invalid_grant"}"#, .refusedByServer),
        (400, FakeServer.tokens, .refusedByServer),
        (303, FakeServer.tokens, .refusedByServer),
        (500, "", .refusedByServer),
        (200, "", .unreadableAnswer),
        (200, "[]", .unreadableAnswer),
        (200, FakeServer.tokens.replacingOccurrences(of: "Bearer", with: "mac"), .unreadableAnswer),
        (200, FakeServer.tokens.replacingOccurrences(of: "{", with: #"{"id_token":"id-0","#), .unreadableAnswer),
        (200, FakeServer.tokens.replacingOccurrences(of: "id_token", with: "x"), .unreadableAnswer),
        (200, FakeServer.tokens.replacingOccurrences(of: "refresh_token", with: "x"), .unreadableAnswer),
        (200, FakeServer.tokens.replacingOccurrences(of: "access-1", with: ""), .unreadableAnswer),
        (200, FakeServer.tokens.replacingOccurrences(of: "refresh-1", with: ""), .unreadableAnswer),
        (200, FakeServer.tokens.replacingOccurrences(of: "id-1", with: ""), .unreadableAnswer),
    ] as [(Int, String, SignInError)])
    func badAnswer(status: Int, body: String, expected: SignetDomain.SignInError) async {
        let server = FakeServer(status: status, body: body)
        await #expect(throws: expected) {
            _ = try await client(server).signIn { _, _ in try #require(URL(string: answer)) }
        }
    }

    @Test("says so when the server can’t be reached")
    func noServer() async {
        let client = SignetClient(settings: .test, newValues: { .madeUp }, vault: .test, send: { _ in throw URLError(.cannotConnectToHost) })
        await #expect(throws: SignInError.serverNotReached) {
            _ = try await client.signIn { _, _ in try #require(URL(string: answer)) }
        }
    }

    @Test("doesn’t blame the server when the sign-in is cancelled")
    func cancelled() async {
        let client = SignetClient(settings: .test, newValues: { .madeUp }, vault: .test, send: { _ in
            withUnsafeCurrentTask { $0?.cancel() }
            throw URLError(.cancelled)
        })
        let signIn = Task { try await client.signIn { _, _ in try #require(URL(string: answer)) } }
        await #expect(throws: SignInError.cancelled) { _ = try await signIn.value }
    }

    @Test("never shows a token or a secret value when it is printed")
    func printing() async throws {
        let session = try await client(FakeServer()).signIn { _, _ in try #require(URL(string: answer)) }
        let attempt = try SignInAttempt(settings: .test, values: .madeUp)
        var text = ""
        for thing in await [session, session.tokens, attempt, attempt.values, attempt.values.proof] as [Any] {
            text += "\(thing) \(String(reflecting: thing)) "
            dump(thing, to: &text)
        }
        let found = ["access-1", "refresh-1", "id-1", "state-1", "nonce-1", "dBjftJeZ4CVP", "E9Melhoa2Owv"].filter { text.contains($0) }
        #expect(found.isEmpty)
    }
}

/// Answers every request with a step to another address.
private final class Redirector: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        guard let address = request.url, let other = URL(string: "https://other.example/token"),
              let step = HTTPURLResponse(url: address, statusCode: 307, httpVersion: nil, headerFields: ["Location": other.absoluteString]),
              let end = HTTPURLResponse(url: address, statusCode: 200, httpVersion: nil, headerFields: nil) else { return }
        if address.host() == "localhost" {
            client?.urlProtocol(self, wasRedirectedTo: URLRequest(url: other), redirectResponse: step)
        }
        client?.urlProtocol(self, didReceive: address.host() == "localhost" ? step : end, cacheStoragePolicy: .notAllowed)
        client?.urlProtocolDidFinishLoading(self)
    }
}

@Suite("The network")
struct HTTPSTests {
    @Test("never follows the server to another address")
    func redirect() async throws {
        let settings = URLSessionConfiguration.ephemeral
        settings.protocolClasses = [Redirector.self]
        let address = try #require(URL(string: "https://localhost/token"))
        let (_, response) = try await HTTPS(check: PinCheck(pins: []), settings: settings).send(URLRequest(url: address))
        let status = (response as? HTTPURLResponse)?.statusCode
        #expect(status == 307)
    }

    @Test("keeps no cookies, no copies of answers and no passwords")
    func keepsNothing() {
        let settings = URLSessionConfiguration.default
        _ = HTTPS(check: PinCheck(pins: []), settings: settings)
        let stores = [settings.httpCookieStorage, settings.urlCache, settings.urlCredentialStorage] as [AnyObject?]
        let kept = stores.compactMap { $0 }.count
        #expect(kept == 0)
    }

    @Test("gives up on a server that is silent or slow")
    func timeLimits() {
        let settings = URLSessionConfiguration.default
        _ = HTTPS(check: PinCheck(pins: []), settings: settings)
        #expect(settings.timeoutIntervalForRequest <= 15)
        #expect(settings.timeoutIntervalForResource <= 30)
    }
}
