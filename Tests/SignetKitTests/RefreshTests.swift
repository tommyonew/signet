import Foundation
import SignetData
import SignetDomain
import SignetDrills
import SignetKit
import Testing

/// Plays a server that spends a refresh token with each use, as the real one does. Its tokens carry a number, and its
/// ID tokens are just the user's name.
actor RotatingServer {
    /// A slow server is honest, but takes five seconds, unless the app gives the request up.
    enum Mood { case honest, silent, broken, over, odd, slow, garbled, forbidding, impostor }

    /// The refresh tokens that came in, in this order.
    private(set) var asked: [String] = []
    private(set) var lastForm: [Substring] = []
    /// How many requests the app gave up.
    private(set) var givenUp = 0
    private var number = 1
    private var mood = Mood.honest
    private let life: Int
    private let laterLife: Int
    private var user = "ayu"
    private var delay = Duration.zero
    private var isHeld = false
    private var waiting: [CheckedContinuation<Void, Never>] = []

    /// - Parameters:
    ///   - life: how many seconds the access token of a sign-in is good.
    ///   - laterLife: the same for the one of a refresh.
    init(life: Int = 300, laterLife: Int = 300) {
        self.life = life
        self.laterLife = laterLife
    }

    func becomes(_ mood: Mood) { self.mood = mood }
    func names(_ user: String) { self.user = user }
    func takes(_ delay: Duration) { self.delay = delay }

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
        try await Task.sleep(for: delay)
        guard form.contains("grant_type=refresh_token") else {
            guard mood != .impostor else { throw URLError(.cancelled) }
            return try answer(200, tokens(life: life))
        }

        lastForm = form
        let token = form.first { $0.hasPrefix("refresh_token=") }?.dropFirst("refresh_token=".count)
        let good = "refresh-\(number)"
        asked.append(String(token ?? ""))
        if isHeld { await withCheckedContinuation { waiting.append($0) } }
        if mood == .slow {
            do {
                try await Task.sleep(for: .seconds(5))
            } catch {
                givenUp += 1
                throw URLError(.cancelled)
            }
        }
        switch mood {
        case .silent: throw URLError(.networkConnectionLost)
        case .broken: return try answer(503, "")
        case .odd: return try answer(400, #"{"error":"invalid_request"}"#)
        case .garbled: return try answer(200, "{}")
        case .impostor: throw URLError(.cancelled)
        case .forbidding: return try answer(403, #"{"error":"invalid_grant"}"#)
        case .honest where token == good[...], .slow where token == good[...]:
            number += 1
            return try answer(200, tokens(life: laterLife))
        case .honest, .slow, .over: return try answer(400, #"{"error":"invalid_grant"}"#)
        }
    }

    private func tokens(life: Int) -> String {
        #"{"access_token":"access-\#(number)","refresh_token":"refresh-\#(number)","id_token":"\#(user)","token_type":"Bearer","expires_in":\#(life)}"#
    }
}

/// A phone that takes its time with one kind of call, has no room for a new item, or can't delete any more.
private actor SlowPhone: ItemStore {
    enum Call { case open, remove }

    let phone = ModelPhone()
    private var slow: Call?
    private var isFull = false, isStuck = false
    private var waiting: [CheckedContinuation<Void, Never>] = []

    /// Keeps the end of an `open`, or the start of a `remove`, back until `letGo`.
    func hold(_ call: Call) { slow = call }
    func letGo() {
        slow = nil
        waiting.forEach { $0.resume() }
        waiting = []
    }
    /// Whether a call is being kept back.
    var isBusy: Bool { !waiting.isEmpty }
    func isFullNow() { isFull = true }
    func isStuckNow() { isStuck = true }

    private func wait(for call: Call) async {
        if slow == call { await withCheckedContinuation { waiting.append($0) } }
    }

    func add(_ item: Data, as name: String, lock: ItemLock) async throws(ItemError) {
        guard !isFull else { throw .refused }
        try await phone.add(item, as: name, lock: lock)
    }

    func open(_ name: String, reason: String) async throws(ItemError) -> Data {
        let item = try await phone.open(name, reason: reason)
        await wait(for: .open)
        return item
    }

    func holds(_ name: String) async -> Bool { await phone.holds(name) }

    func replace(_ item: Data, as name: String, lock: ItemLock) async throws(ItemError) {
        guard !isFull else { throw .refused }
        try await phone.replace(item, as: name, lock: lock)
    }

    func remove(_ name: String) async throws(ItemError) {
        await wait(for: .remove)
        guard !isStuck else { throw .refused }
        await phone.remove(name)
    }
}

/// Takes any ID token by its word, and remembers which nonce it was asked for.
private actor WordReader: IDTokenReader {
    private(set) var nonces: [String?] = []
    private var problem: SignetDomain.SignInError?
    private var delay = Duration.zero

    func takes(_ delay: Duration) { self.delay = delay }
    func fails(with problem: SignetDomain.SignInError?) { self.problem = problem }

    func user(in token: String, nonce: String?) async throws(SignetDomain.SignInError) -> String {
        nonces.append(nonce)
        try? await Task.sleep(for: delay)
        if let problem { throw problem }
        return token
    }
}

@MainActor
@Suite("A session")
struct RefreshTests {
    private let phone = ModelPhone()
    private let reader = WordReader()

    private func client(_ server: RotatingServer, phone: (any ItemStore)? = nil) -> SignetClient {
        SignetClient(
            settings: .test, newValues: { .madeUp }, reader: reader, vault: Vault(settings: .test, store: phone ?? self.phone), send: server.send)
    }

    private func signIn(_ client: SignetClient) async throws -> Session {
        try await client.signIn { _, _ in try #require(URL(string: "io.github.tommyonew.signet:/callback?code=code-1&state=state-1")) }
    }

    /// Gives the other tasks a chance to get as far as they can.
    private func settle() async { try? await Task.sleep(for: .milliseconds(200)) }

    /// Waits until something has happened, for ten seconds at most.
    private func wait(until hasHappened: () async -> Bool) async {
        for _ in 0..<1000 {
            if await hasHappened() { return }
            try? await Task.sleep(for: .milliseconds(10))
        }
    }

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

    /// The app can't know when the server answered, so it counts from its own question, and not from the end of its checks.
    @Test("counts the life of an access token from the question", arguments: [false, true], [false, true])
    func slowAnswer(isRefresh: Bool, isServerSlow: Bool) async throws {
        let server = isRefresh ? RotatingServer(life: 0, laterLife: 31) : RotatingServer(life: 31)
        if isServerSlow { await server.takes(.milliseconds(1500)) } else { await reader.takes(.milliseconds(1500)) }
        let session = try await signIn(client(server))
        if isRefresh { try await session.keeper.newTokens() }
        await server.takes(.zero)
        await reader.takes(.zero)
        let token = try await session.accessToken()
        #expect(token == (isRefresh ? "access-3" : "access-2"))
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
        (.garbled, .unreadableAnswer), (.forbidding, .refusedByServer), (.impostor, .untrustedServer),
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

    /// The browser has shown the page of some server by then, and it doesn't know the pins. So the user has to hear more than
    /// that the library sent nothing.
    @Test("doesn’t begin with a server that the app doesn’t know, and says that the page may have been a wrong one too")
    func wrongServerAtSignIn() async throws {
        let server = RotatingServer()
        await server.becomes(.impostor)
        await #expect(throws: SignInError.untrustedServerAtSignIn) { _ = try await signIn(client(server)) }
        await server.becomes(.honest)
        await reader.fails(with: .untrustedServer)
        await #expect(throws: SignInError.untrustedServerAtSignIn) { _ = try await signIn(client(server)) }
        let contents = await phone.contents
        #expect(contents.isEmpty)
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

    @Test("tells two spellings of the same letter apart in a name")
    func spelling() async throws {
        let server = RotatingServer()
        await server.names("ren\u{E9}")
        let session = try await signIn(client(server))
        await server.names("rene\u{301}")
        await #expect(throws: SignInError.untrustedIDToken) { try await session.keeper.newTokens() }
    }

    @Test("holds no token after its end", arguments: [false, true])
    func empty(isEndedByServer: Bool) async throws {
        let server = RotatingServer()
        let client = client(server), session = try await signIn(client)
        if isEndedByServer {
            await server.becomes(.over)
            _ = try? await session.keeper.newTokens()
        } else {
            try await client.signOut()
        }
        let tokens = await session.tokens
        let isEmpty = tokens.access.isEmpty && tokens.refresh.isEmpty && tokens.id.isEmpty
        #expect(isEmpty)
    }

    @Test("leaves the way free after a sign-out that failed", .timeLimit(.minutes(1)))
    func failedSignOut() async throws {
        let server = RotatingServer(), phone = SlowPhone()
        let client = client(server, phone: phone)
        _ = try await signIn(client)
        await phone.isStuckNow()
        for _ in 1...2 { await #expect(throws: SignInError.notForgotten) { try await client.signOut() } }
    }

    /// The old refresh token is spent by then, so the new one must not get lost.
    @Test("keeps the new refresh token if the server’s keys can’t be reached, but gives no access token", arguments: [0, 300])
    func noKeys(life: Int) async throws {
        let server = RotatingServer(life: life)
        let session = try await signIn(client(server))
        await reader.fails(with: .serverNotReached)
        await #expect(throws: SignInError.serverNotReached) { try await session.keeper.newTokens() }
        let contents = await phone.contents
        #expect(contents == ["refresh-2"])
        // The second one came with an ID token that nobody has checked, so the app never gets it.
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
        let server = RotatingServer()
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

    /// Otherwise a slow server would hold up the sign-out.
    @Test("is over at once for whoever waits for a refresh, or for an unlock, while the user signs out", arguments: [false, true])
    func signOutWhileWaiting(isUnlock: Bool) async throws {
        let server = RotatingServer(), first = client(server), session = try await signIn(first)
        let client = isUnlock ? client(server) : first
        await server.becomes(.slow)
        let waiting = Task {
            if isUnlock { _ = try await client.unlock(reason: "Test") } else { _ = try await session.keeper.newTokens() }
        }
        await wait { await !server.asked.isEmpty }
        try await client.signOut()
        await #expect(throws: SignInError.sessionEnded) { try await waiting.value }
        let asked = await server.asked, givenUp = await server.givenUp, contents = await phone.contents
        #expect(asked == ["refresh-1"])
        #expect(givenUp == 1)
        #expect(contents.isEmpty)
    }

    @Test("makes room for a sign-in that waited behind its own")
    func twoSignIns() async throws {
        let server = RotatingServer(), phone = SlowPhone()
        let client = client(server, phone: phone)
        await phone.hold(.remove)
        let first = Task { try await signIn(client) }
        await wait { await phone.isBusy }
        let second = Task { try await signIn(client) }
        await settle()
        await phone.letGo()
        let old = try await first.value, new = try await second.value
        await #expect(throws: SignInError.sessionEnded) { _ = try await old.accessToken() }
        let token = try await new.accessToken()
        #expect(token == "access-1")
    }

    @Test("doesn’t come back if the phone couldn’t delete it when it ended")
    func endedButStored() async throws {
        let server = RotatingServer(), phone = SlowPhone()
        let client = client(server, phone: phone), session = try await signIn(client)
        await phone.isStuckNow()
        await server.becomes(.over)
        await #expect(throws: SignInError.sessionEnded) { try await session.keeper.newTokens() }
        await #expect(throws: SignInError.sessionEnded) { _ = try await client.unlock(reason: "Test") }
    }

    @Test("doesn’t begin with a face that the phone recognised only after the user has signed out")
    func signOutBeforeFace() async throws {
        let server = RotatingServer(), phone = SlowPhone()
        _ = try await signIn(client(server, phone: phone))
        let later = client(server, phone: phone)
        await phone.hold(.open)
        let unlock = Task { try await later.unlock(reason: "Test") }
        await wait { await phone.isBusy }
        let signOut = Task { try await later.signOut() }
        await settle()
        await phone.letGo()
        try await signOut.value
        await #expect(throws: SignInError.sessionEnded) { _ = try await unlock.value }
        let asked = await server.asked, contents = await phone.phone.contents
        #expect(asked.isEmpty)
        #expect(contents.isEmpty)
    }

    @Test("doesn’t begin while a sign-out is going on")
    func unlockDuringSignOut() async throws {
        let server = RotatingServer(), phone = SlowPhone()
        _ = try await signIn(client(server, phone: phone))
        let later = client(server, phone: phone)
        await phone.hold(.remove)
        let signOut = Task { try await later.signOut() }
        await wait { await phone.isBusy }
        let unlock = Task { try await later.unlock(reason: "Test") }
        await settle()
        await phone.letGo()
        try await signOut.value
        await #expect(throws: SignInError.nothingStored) { _ = try await unlock.value }
        let asked = await server.asked
        #expect(asked.isEmpty)
    }

    /// Otherwise there would be two sessions, and the older one could store its tokens over the newer one's.
    @Test("is the new one if the user unlocks while a sign-in is being stored")
    func unlockDuringSignIn() async throws {
        let server = RotatingServer(), phone = SlowPhone()
        _ = try await signIn(client(server, phone: phone))
        let later = client(server, phone: phone)
        await phone.hold(.remove)
        let signIn = Task { try await signIn(later) }
        await wait { await phone.isBusy }
        let unlock = Task { try await later.unlock(reason: "Test") }
        await settle()
        await phone.letGo()
        let new = try await signIn.value, unlocked = try await unlock.value
        let isSame = unlocked.keeper === new.keeper
        #expect(isSame)
        let asked = await server.asked
        #expect(asked.isEmpty)
    }

    @Test("says that it isn’t kept if the phone has no room for the new token")
    func unlockWithoutRoom() async throws {
        let server = RotatingServer(), phone = SlowPhone()
        let first = try await signIn(client(server, phone: phone))
        #expect(first.isKept)
        await phone.isFullNow()
        let session = try await client(server, phone: phone).unlock(reason: "Test")
        #expect(!session.isKept)
        let token = try await session.accessToken()
        #expect(token == "access-2")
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
        let server = RotatingServer(), phone = SlowPhone()
        _ = try await signIn(client(server, phone: phone))
        let later = client(server, phone: phone)
        // Two taps ask once, and use the stored token once. The second one comes while the phone still asks.
        await phone.hold(.open)
        let first = Task { try await later.unlock(reason: "Test") }
        await wait { await phone.isBusy }
        let second = Task { try await later.unlock(reason: "Test") }
        await settle()
        await phone.letGo()
        for call in [first, second] {
            let session = try await call.value
            #expect(session.user == "ayu")
            let token = try await session.accessToken()
            #expect(token == "access-2")
        }
        let asked = await server.asked, questions = await phone.phone.questions.count, contents = await phone.phone.contents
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
