import Foundation
import SignetData
import SignetDomain
import SignetDrills
import SignetKit
import Testing

/// Plays a server that spends a refresh token with each use, as the real one does. Its tokens carry a number, and its
/// ID tokens are just the user's name.
actor RotatingServer {
    enum Mood { case honest, silent, broken, over, odd }

    /// The refresh tokens that came in, in this order.
    private(set) var asked: [String] = []
    private(set) var lastForm: [Substring] = []
    private var number = 1
    private var mood = Mood.honest
    private var life: Int
    private var user = "ayu"
    private var isHeld = false
    private var waiting: [CheckedContinuation<Void, Never>] = []

    /// - Parameter life: how many seconds an access token is good. After a refresh, it is always 300.
    init(life: Int = 300) { self.life = life }

    func becomes(_ mood: Mood) { self.mood = mood }
    func names(_ user: String) { self.user = user }

    /// Keeps the answers to a refresh back until `letGo`.
    func hold() { isHeld = true }
    func letGo() {
        isHeld = false
        waiting.forEach { $0.resume() }
        waiting = []
    }

    func send(_ request: URLRequest) async throws -> (Data, URLResponse) {
        let address = try #require(request.url)
        let form = String(decoding: request.httpBody ?? Data(), as: UTF8.self).split(separator: "&").sorted()
        func answer(_ status: Int, _ body: String) throws -> (Data, URLResponse) {
            let response = try #require(HTTPURLResponse(url: address, statusCode: status, httpVersion: nil, headerFields: nil))
            return (Data(body.utf8), response)
        }
        guard form.contains("grant_type=refresh_token") else { return try answer(200, tokens(life: life)) }

        lastForm = form
        let token = form.first { $0.hasPrefix("refresh_token=") }?.dropFirst("refresh_token=".count)
        let good = "refresh-\(number)"
        asked.append(String(token ?? ""))
        if isHeld { await withCheckedContinuation { waiting.append($0) } }
        switch mood {
        case .silent: throw URLError(.networkConnectionLost)
        case .broken: return try answer(503, "")
        case .odd: return try answer(400, #"{"error":"invalid_request"}"#)
        case .honest where token == good[...]:
            number += 1
            return try answer(200, tokens(life: 300))
        case .honest, .over: return try answer(400, #"{"error":"invalid_grant"}"#)
        }
    }

    private func tokens(life: Int) -> String {
        #"{"access_token":"access-\#(number)","refresh_token":"refresh-\#(number)","id_token":"\#(user)","token_type":"Bearer","expires_in":\#(life)}"#
    }
}

/// Takes any ID token by its word, and remembers which nonce it was asked for.
private actor WordReader: IDTokenReader {
    private(set) var nonces: [String?] = []
    private var problem: SignetDomain.SignInError?

    func fails(with problem: SignetDomain.SignInError?) { self.problem = problem }

    func user(in token: String, nonce: String?) throws(SignetDomain.SignInError) -> String {
        nonces.append(nonce)
        if let problem { throw problem }
        return token
    }
}

@MainActor
@Suite("A session")
struct RefreshTests {
    private let phone = ModelPhone()
    private let reader = WordReader()

    private func client(_ server: RotatingServer, phone: ModelPhone? = nil) -> SignetClient {
        SignetClient(
            settings: .test, newValues: { .madeUp }, reader: reader, vault: Vault(settings: .test, store: phone ?? self.phone), send: server.send)
    }

    private func signIn(_ client: SignetClient) async throws -> Session {
        try await client.signIn { _, _ in try #require(URL(string: "io.github.tommyonew.signet:/callback?code=code-1&state=state-1")) }
    }

    /// Gives the other tasks a chance to get as far as they can.
    private func settle() async { for _ in 0..<200 { await Task.yield() } }

    @Test("sends one request for ten refreshes at once")
    func tenAtOnce() async throws {
        let server = RotatingServer(life: 0)
        let session = try await signIn(client(server))
        await server.hold()
        let calls = (0..<10).map { _ in Task { try await session.accessToken() } }
        await settle()
        await server.letGo()
        var tokens: [String] = []
        for call in calls { try await tokens.append(call.value) }
        #expect(tokens == Array(repeating: "access-2", count: 10))
        let asked = await server.asked
        #expect(asked == ["refresh-1"])
    }

    @Test("uses the newest refresh token each time, and stores it")
    func rotation() async throws {
        let server = RotatingServer()
        let session = try await signIn(client(server))
        for number in 1...3 {
            let tokens = try await session.keeper.newTokens()
            #expect(tokens.refresh == "refresh-\(number + 1)")
            let contents = await phone.contents
            #expect(contents == ["refresh-\(number + 1)"])
        }
        let asked = await server.asked
        #expect(asked == ["refresh-1", "refresh-2", "refresh-3"])
        let form = await server.lastForm
        #expect(form == ["client_id=signet-demo", "grant_type=refresh_token", "refresh_token=refresh-3"])
        let locks = await phone.locks
        #expect(locks == [.enrolledNow])
    }

    @Test("fetches a new access token only shortly before the old one ends", arguments: [(0, true), (29, true), (60, false), (300, false)])
    func life(seconds: Int, isRefreshed: Bool) async throws {
        let server = RotatingServer(life: seconds)
        let session = try await signIn(client(server))
        let token = try await session.accessToken()
        #expect(token == (isRefreshed ? "access-2" : "access-1"))
        // The new one is good for a while.
        let again = try await session.accessToken()
        #expect(again == token)
        let asked = await server.asked.count
        #expect(asked == (isRefreshed ? 1 : 0))
    }

    @Test("goes on for the others when one of them stops waiting")
    func cancelledCaller() async throws {
        let server = RotatingServer(life: 0)
        let session = try await signIn(client(server))
        await server.hold()
        let first = Task { try await session.accessToken() }, second = Task { try await session.accessToken() }
        await settle()
        first.cancel()
        await server.letGo()
        let token = try await second.value
        #expect(token == "access-2")
    }

    @Test("is over when the server says so, and nothing stays on the phone")
    func over() async throws {
        let server = RotatingServer()
        let session = try await signIn(client(server))
        await server.becomes(.over)
        await #expect(throws: SignInError.sessionEnded) { try await session.keeper.newTokens() }
        let contents = await phone.contents
        #expect(contents.isEmpty)
        // It stays over, also the access token that would still be good, and nobody asks the server again.
        await server.becomes(.honest)
        await #expect(throws: SignInError.sessionEnded) { _ = try await session.accessToken() }
        await #expect(throws: SignInError.sessionEnded) { try await session.keeper.newTokens() }
        let asked = await server.asked.count
        #expect(asked == 1)
    }

    @Test("survives a server that can’t be reached or has a problem", arguments: [
        (.silent, .serverNotReached), (.broken, .refusedByServer), (.odd, .refusedByServer),
    ] as [(RotatingServer.Mood, SignInError)])
    func trouble(mood: RotatingServer.Mood, expected: SignetDomain.SignInError) async throws {
        let server = RotatingServer()
        let session = try await signIn(client(server))
        await server.becomes(mood)
        await #expect(throws: expected) { try await session.keeper.newTokens() }
        let contents = await phone.contents
        #expect(contents == ["refresh-1"])
        await server.becomes(.honest)
        let tokens = try await session.keeper.newTokens()
        #expect(tokens.access == "access-2")
    }

    @Test("stays the session of the same user")
    func otherUser() async throws {
        let server = RotatingServer()
        let session = try await signIn(client(server))
        await server.names("bima")
        await #expect(throws: SignInError.untrustedIDToken) { try await session.keeper.newTokens() }
        await #expect(throws: SignInError.untrustedIDToken) { _ = try await session.accessToken() }
        let contents = await phone.contents
        #expect(contents.isEmpty)
        let nonces = await reader.nonces
        #expect(nonces == ["nonce-1", nil])
    }

    /// The old refresh token is spent by then, so the new one must not get lost.
    @Test("keeps the new refresh token if the server’s keys can’t be reached, but gives no access token")
    func noKeys() async throws {
        let server = RotatingServer(life: 0)
        let session = try await signIn(client(server))
        await reader.fails(with: .serverNotReached)
        await #expect(throws: SignInError.serverNotReached) { _ = try await session.accessToken() }
        let contents = await phone.contents
        #expect(contents == ["refresh-2"])
        await reader.fails(with: nil)
        let token = try await session.accessToken()
        #expect(token == "access-3")
    }

    @Test("isn’t stored again by a refresh that ends after the user has signed out")
    func signOut() async throws {
        let server = RotatingServer()
        let client = client(server), session = try await signIn(client)
        await server.hold()
        let refresh = Task { try await session.keeper.newTokens() }
        await settle()
        let signOut = Task { try await client.signOut() }
        await settle()
        await server.letGo()
        try await signOut.value
        await #expect(throws: SignInError.sessionEnded) { _ = try await refresh.value }
        await #expect(throws: SignInError.sessionEnded) { _ = try await session.accessToken() }
        let contents = await phone.contents
        #expect(contents.isEmpty)
    }

    @Test("makes room for a newer one, and can’t store anything over it")
    func newerSignIn() async throws {
        let server = RotatingServer(), other = RotatingServer()
        await other.names("bima")
        let client = client(server), old = try await signIn(client)
        await server.hold()
        let refresh = Task { try await old.keeper.newTokens() }
        await settle()
        let next = Task { try await signIn(client) }
        await settle()
        await server.letGo()
        let new = try await next.value
        _ = try? await refresh.value
        await #expect(throws: SignInError.sessionEnded) { _ = try await old.accessToken() }
        let current = await new.tokens.refresh, contents = await phone.contents
        #expect(contents == [current])
    }

    /// A refresh stores the new token for the faces that are enrolled now. So it must not do that after a change, or the
    /// new face could open it.
    @Test("ends when a face is added while the app runs")
    func newFace() async throws {
        let server = RotatingServer()
        let session = try await signIn(client(server))
        await phone.enroll("bima")
        await #expect(throws: SignInError.nothingStored) { try await session.keeper.newTokens() }
        await #expect(throws: SignInError.nothingStored) { _ = try await session.accessToken() }
        let contents = await phone.contents
        #expect(contents.isEmpty)
    }

    @Test("goes on in memory on a phone that can’t store it")
    func notStored() async throws {
        let server = RotatingServer(), phone = ModelPhone(hasPasscode: false)
        let session = try await signIn(client(server, phone: phone))
        let tokens = try await session.keeper.newTokens()
        #expect(tokens.access == "access-2")
        let contents = await phone.contents
        #expect(contents.isEmpty)
    }

    @Test("opens in a later start of the app with new tokens, and says whose it is")
    func unlock() async throws {
        let server = RotatingServer()
        _ = try await signIn(client(server))
        let later = client(server)
        // Two taps ask once, and use the stored token once.
        let calls = (0..<2).map { _ in Task { try await later.unlock(reason: "Test") } }
        for call in calls {
            let session = try await call.value
            #expect(session.user == "ayu")
            let token = try await session.accessToken()
            #expect(token == "access-2")
        }
        let asked = await server.asked, questions = await phone.questions.count, contents = await phone.contents
        #expect(asked == ["refresh-1"])
        #expect(questions == 1)
        #expect(contents == ["refresh-2"])
    }

    @Test("goes on when the user unlocks it while it runs")
    func unlockTwice() async throws {
        let server = RotatingServer()
        let client = client(server), session = try await signIn(client)
        let same = try await client.unlock(reason: "Test")
        #expect(same.user == "ayu")
        let asked = await server.asked.count
        #expect(asked == 0)
        try await session.keeper.newTokens()
        let tokens = await same.tokens
        #expect(tokens.refresh == "refresh-2")
    }

    @Test("can be opened again after a first try without a server")
    func unlockOffline() async throws {
        let server = RotatingServer()
        _ = try await signIn(client(server))
        let later = client(server)
        await server.becomes(.silent)
        await #expect(throws: SignInError.serverNotReached) { _ = try await later.unlock(reason: "Test") }
        let isStored = await later.hasStoredSignIn
        #expect(isStored)
        await server.becomes(.honest)
        let user = try await later.unlock(reason: "Test").user
        #expect(user == "ayu")
    }

    @Test("can’t be opened after the server has ended it")
    func unlockOver() async throws {
        let server = RotatingServer()
        _ = try await signIn(client(server))
        await server.becomes(.over)
        let later = client(server)
        await #expect(throws: SignInError.sessionEnded) { _ = try await later.unlock(reason: "Test") }
        let isStored = await later.hasStoredSignIn
        #expect(!isStored)
    }

    @Test("never shows a token when it is printed")
    func printing() async throws {
        let session = try await signIn(client(RotatingServer()))
        var text = "\(session) \(String(reflecting: session)) "
        dump(session, to: &text)
        dump(session.keeper, to: &text)
        let isSecret = !text.contains("access-1") && !text.contains("refresh-1")
        #expect(isSecret)
    }
}
