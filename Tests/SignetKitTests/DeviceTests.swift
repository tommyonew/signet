import Foundation
import SignetData
import SignetDomain
import SignetDrills
import SignetKit
import Testing

/// Plays the server's sensitive action, and gives new tokens. Its access tokens carry a number.
private actor TransferServer {
    enum Answer { case done, tooOldOnce, tooOld, newSignIn, deviceRefused, broken }

    /// What came to the sensitive action: the two headers of the library.
    private(set) var asked: [(authorization: String?, device: String?)] = []
    private(set) var paths: [String] = []
    private var number = 1
    private let answer: Answer
    /// So many requests are refused, and only after all of them have come. The last one of them is refused when another one
    /// has used the new token already.
    private let refused: Int

    init(_ answer: Answer, refused: Int = 0) {
        self.answer = answer
        self.refused = refused
    }

    /// Waits for five seconds at most, so that a broken library fails a test and doesn't hang it.
    private func wait(until isDone: () -> Bool) async throws {
        for _ in 1...500 where !isDone() { try await Task.sleep(for: .milliseconds(10)) }
    }

    func send(_ request: URLRequest) async throws -> (Data, URLResponse) {
        let address = try #require(request.url)
        func reply(_ status: Int, _ body: String) throws -> (Data, URLResponse) {
            (Data(body.utf8), try #require(HTTPURLResponse(url: address, statusCode: status, httpVersion: nil, headerFields: nil)))
        }
        paths.append(address.path())
        if address.path() == "/token" {
            let form = String(decoding: request.httpBody ?? Data(), as: UTF8.self)
            if form.contains("grant_type=refresh_token") { number += 1 }
            return try reply(200, #"{"access_token":"access-\#(number)","refresh_token":"refresh-\#(number)","id_token":"ayu","token_type":"Bearer","expires_in":300}"#)
        }
        asked.append((request.value(forHTTPHeaderField: "Authorization"), request.value(forHTTPHeaderField: "Signet-Device")))
        let place = asked.count
        if place <= refused {
            try await wait { asked.count >= refused }
            if place == refused { try await wait { asked.contains { $0.authorization == "Bearer access-2" } } }
            return try reply(401, #"{"error":"invalid_token"}"#)
        }
        switch answer {
        case .done: return try reply(200, "done")
        case .tooOldOnce where number > 1: return try reply(200, "done")
        case .tooOldOnce, .tooOld: return try reply(401, #"{"error":"invalid_token"}"#)
        case .newSignIn: return try reply(401, #"{"error":"insufficient_user_authentication"}"#)
        case .deviceRefused: return try reply(403, #"{"error":"device_refused"}"#)
        case .broken: return try reply(503, "")
        }
    }
}

/// A phone that can take its time to delete something.
private actor SlowPhone: ItemStore {
    private let phone: ModelPhone
    private var isHeldUp = false
    private var removal: CheckedContinuation<Void, Never>?

    init(_ phone: ModelPhone) { self.phone = phone }

    func holdsUpTheNextRemoval() { isHeldUp = true }
    /// Waits until something is being deleted, for five seconds at most.
    func isRemoving() async throws -> Bool {
        for _ in 1...500 where removal == nil { try await Task.sleep(for: .milliseconds(10)) }
        return removal != nil
    }
    func goesOn() {
        removal?.resume()
        removal = nil
    }

    func add(_ item: Data, as name: String, lock: ItemLock) async throws(ItemError) { try await phone.add(item, as: name, lock: lock) }
    func replace(_ item: Data, as name: String, lock: ItemLock) async throws(ItemError) { try await phone.replace(item, as: name, lock: lock) }
    func open(_ name: String, reason: String) async throws(ItemError) -> Data { try await phone.open(name, reason: reason) }
    func holds(_ name: String) async -> Bool { await phone.holds(name) }
    func remove(_ name: String) async throws(ItemError) {
        if isHeldUp {
            isHeldUp = false
            await withCheckedContinuation { removal = $0 }
        }
        await phone.remove(name)
    }
}

private struct WordReader: IDTokenReader {
    func user(in token: String, nonce: String?) -> String { token }
}

@MainActor
@Suite("A request to the app’s own server")
struct DeviceTests {
    private let phone = ModelPhone()

    private func signIn(_ server: TransferServer, on device: MadeUpDevice = MadeUpDevice()) async throws -> Session {
        try await SignetClient(
            settings: .test, newValues: { .madeUp }, reader: WordReader(), vault: Vault(settings: .test, store: phone), device: device, send: server.send
        ).signIn { _, _ in try #require(URL(string: "io.github.tommyonew.signet:/callback?code=code-1&state=state-1")) }
    }

    private func transfer(to address: String = "https://localhost:8443/transfer") throws -> URLRequest {
        var request = URLRequest(url: try #require(URL(string: address)))
        request.httpMethod = "POST"
        return request
    }

    @Test("carries the access token and what the library saw, and decides nothing", arguments: [
        (MadeUpDevice(), "files=no; sandbox=no; libraries=no; debugger=no"),
        (MadeUpDevice(files: true), "files=yes; sandbox=no; libraries=no; debugger=no"),
        (MadeUpDevice(sandbox: true), "files=no; sandbox=yes; libraries=no; debugger=no"),
        (MadeUpDevice(libraries: true), "files=no; sandbox=no; libraries=yes; debugger=no"),
        (MadeUpDevice(debugger: true), "files=no; sandbox=no; libraries=no; debugger=yes"),
    ])
    func report(device: MadeUpDevice, expected: String) async throws {
        let server = TransferServer(.done)
        let answer = try await signIn(server, on: device).send(transfer())
        // Also with every sign, the server is asked, and its answer counts.
        #expect(answer.status == 200)
        #expect(answer.body == Data("done".utf8))
        let asked = await server.asked
        try #require(asked.count == 1)
        #expect(asked[0].authorization == "Bearer access-1")
        #expect(asked[0].device == expected)
    }

    @Test("reads the phone anew each time")
    func fresh() async throws {
        let device = MadeUpDevice()
        let server = TransferServer(.done), session = try await signIn(server, on: device)
        _ = try await session.send(transfer())
        device.becomes(debugger: true)
        _ = try await session.send(transfer())
        let reports = await server.asked.map(\.device)
        #expect(reports == ["files=no; sandbox=no; libraries=no; debugger=no", "files=no; sandbox=no; libraries=no; debugger=yes"])
    }

    @Test("ends the session when the server wants a new sign-in")
    func newSignIn() async throws {
        let session = try await signIn(TransferServer(.newSignIn))
        await #expect(throws: SignInError.newSignInNeeded) { _ = try await session.send(transfer()) }
        await #expect(throws: SignInError.newSignInNeeded) { _ = try await session.accessToken() }
        let contents = await phone.contents
        #expect(contents.isEmpty)
    }

    @Test("says so when the server refuses this phone, and the session goes on")
    func refused() async throws {
        let session = try await signIn(TransferServer(.deviceRefused))
        await #expect(throws: SignInError.deviceRefused) { _ = try await session.send(transfer()) }
        let token = try await session.accessToken()
        #expect(token == "access-1")
    }

    @Test("fetches one new access token if the server doesn’t take the old one any more")
    func tooOld() async throws {
        let once = TransferServer(.tooOldOnce)
        let answer = try await signIn(once).send(transfer())
        #expect(answer.status == 200)
        let tokens = await once.asked.map(\.authorization)
        #expect(tokens == ["Bearer access-1", "Bearer access-2"])

        // It doesn't try for ever.
        let never = TransferServer(.tooOld), session = try await signIn(never)
        await #expect(throws: SignInError.refusedByServer) { _ = try await session.send(transfer()) }
        let count = await never.asked.count
        #expect(count == 2)
    }

    /// The tenth refusal comes when the new token is there already.
    @Test("fetches one new access token when ten requests are refused")
    func tenAtOnce() async throws {
        let server = TransferServer(.done, refused: 10), session = try await signIn(server), request = try transfer()
        let statuses = try await withThrowingTaskGroup(of: Int.self) { group in
            for _ in 1...10 { group.addTask { try await session.send(request).status } }
            var statuses: [Int] = []
            for try await status in group { statuses.append(status) }
            return statuses
        }
        #expect(statuses == Array(repeating: 200, count: 10))
        // One for the sign-in and one for the new token.
        let count = await server.paths.filter { $0 == "/token" }.count
        #expect(count == 2)
    }

    /// The server ends a session while the user signs in again. The phone deletes the old token slowly, and must not
    /// delete the new one with it.
    @Test("doesn’t cost the next sign-in its place on the phone when the server ends the session")
    func nextSignIn() async throws {
        let slow = SlowPhone(phone), server = TransferServer(.newSignIn)
        let client = SignetClient(
            settings: .test, newValues: { .madeUp }, reader: WordReader(), vault: Vault(settings: .test, store: slow), device: MadeUpDevice(), send: server.send)
        let answer = try #require(URL(string: "io.github.tommyonew.signet:/callback?code=code-1&state=state-1"))
        let old = try await client.signIn { _, _ in answer }, request = try transfer()
        await slow.holdsUpTheNextRemoval()
        let ending = Task { () -> SignInError? in
            do throws(SignInError) { _ = try await old.send(request); return nil } catch { return error }
        }
        try #require(await slow.isRemoving())
        let next = Task { try await client.signIn { _, _ in answer } }
        // Time enough for a sign-in that doesn't wait.
        try await Task.sleep(for: .milliseconds(200))
        await slow.goesOn()
        #expect(await ending.value == .newSignInNeeded)
        let session = try await next.value
        #expect(session.isKept)
        let count = await phone.contents.count
        #expect(count == 1)
    }

    @Test("gives every other answer to the app")
    func other() async throws {
        let answer = try await signIn(TransferServer(.broken)).send(transfer())
        #expect(answer.status == 503)
    }

    /// The access token must not go anywhere else, also not by a mistake in the app.
    @Test("goes to that server only", arguments: [
        "https://example.com/transfer", "https://localhost/transfer", "https://localhost:8444/transfer",
        "http://localhost:8443/transfer", "https://localhost.example.com:8443/transfer", "https://user@localhost:8443/transfer", "/transfer",
    ])
    func elsewhere(address: String) async throws {
        let server = TransferServer(.done), session = try await signIn(server)
        await #expect(throws: SignInError.unusableSettings) { _ = try await session.send(transfer(to: address)) }
        let count = await server.asked.count
        #expect(count == 0)
    }
}

@Suite("The signs of a changed phone")
struct DeviceSignTests {
    @Test("include every library that a known tool puts into an app", arguments: [
        ("/usr/lib/libobjc.A.dylib", false), ("/System/Library/Frameworks/UIKit.framework/UIKit", false),
        ("/private/var/containers/Bundle/Application/1/Signet.app/Signet", false),
        ("/Library/MobileSubstrate/MobileSubstrate.dylib", true), ("/var/jb/usr/lib/libellekit.dylib", true),
        ("/usr/lib/libhooker.dylib", true), ("/private/var/tmp/FridaGadget.dylib", true), ("/usr/lib/SUBSTITUTE-loader.dylib", true),
    ])
    func libraries(path: String, isForeign: Bool) {
        #expect(ThisDevice.isInjected(path) == isForeign)
    }

    @Test("are the real ones in every app")
    func asAnAppGetsIt() {
        #expect(SignetClient(settings: .test).device is ThisDevice)
    }
}
