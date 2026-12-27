import CryptoKit
import Foundation
import Testing
import IdentityServer

@Suite("The sign-in page")
struct SignInPageTests {
    @Test("returns to the app with a code and the same state")
    func signIn() async throws {
        let app = TestApp()
        let page = await app.openPage(changing: ["state": "a b&c=d/ë"])
        #expect(page.status == 200)
        let type = page.headers["Content-Type"]
        #expect(type == "text/html; charset=utf-8")
        let answer = try await app.signIn(on: page)
        #expect(answer.status == 303)
        let values = try callback(answer)
        let hasTheState = values["state"] == "a b&c=d/ë"
        #expect(hasTheState)
        let hasCode = values["code"]?.isEmpty == false
        #expect(hasCode)
        let error = values["error"]
        #expect(error == nil)
    }

    @Test("gives no code for a wrong name or password", arguments: [
        ("ayu", "made-up-2"), ("ayu", ""), ("nobody", "made-up-1"), ("", ""),
    ])
    func wrongPassword(user: String, password: String) async throws {
        let app = TestApp()
        let page = await app.openPage()
        let answer = try await app.signIn(on: page, user: user, password: password)
        #expect(answer.status == 401)
        #expect(!answer.leavesThePage)
        // The control: the same page still takes the right password.
        let right = try await app.signIn(on: page)
        #expect(right.status == 303)
    }

    @Test("can be used once, and for ten minutes")
    func ticket() async throws {
        let app = TestApp()
        let page = await app.openPage()
        let first = try await app.signIn(on: page)
        #expect(first.status == 303)
        let second = try await app.signIn(on: page)
        #expect(second.status == 400)

        let old = await app.openPage()
        app.clock.advance(by: 600)
        let tooLate = try await app.signIn(on: old)
        #expect(tooLate.status == 400)
    }

    @Test("never sends anyone to an unknown address", arguments: [
        ["redirect_uri": "https://example.com/callback"],
        ["redirect_uri": "io.github.tommyonew.signet:/callback/more"],
        ["redirect_uri": nil],
        ["client_id": "another-app"],
        ["client_id": nil],
    ] as [[String: String?]])
    func unknownAddress(change: [String: String?]) async {
        let answer = await TestApp().openPage(changing: change)
        #expect(answer.status == 400)
        #expect(!answer.leavesThePage)
    }

    @Test("refuses a question that misses a protection", arguments: [
        ["code_challenge": nil],
        ["code_challenge": "too-short"],
        ["code_challenge": String(repeating: "+", count: 43)],
        ["code_challenge_method": nil],
        ["code_challenge_method": "plain"],
        ["nonce": nil],
        ["nonce": ""],
        ["response_type": "token"],
        ["scope": "profile"],
    ] as [[String: String?]])
    func missingProtection(change: [String: String?]) async throws {
        let answer = await TestApp().openPage(changing: change)
        #expect(answer.status == 303)
        let values = try callback(answer)
        let hasCode = values["code"] != nil, error = values["error"] ?? "", hasTheState = values["state"] == "state-1"
        #expect(!error.isEmpty)
        #expect(hasTheState)
        #expect(!hasCode)
    }

    @Test("tells a missing answer type from an unknown one", arguments: [
        (nil, "invalid_request"), ("", "invalid_request"), ("token", "unsupported_response_type"),
    ] as [(String?, String)])
    func answerType(type: String?, expected: String) async throws {
        let error = try await callback(TestApp().openPage(changing: ["response_type": type]))["error"]
        #expect(error == expected)
    }

    @Test("refuses a question without a state")
    func missingState() async throws {
        let answer = await TestApp().openPage(changing: ["state": nil])
        #expect(answer.status == 303)
        let error = try callback(answer)["error"]
        #expect(error == "invalid_request")
    }

    @Test("shows nothing that came from outside")
    func injection() async throws {
        let app = TestApp()
        let page = await app.openPage(changing: ["state": "<script>x</script>", "nonce": "<b>y</b>"])
        #expect(page.status == 200)
        let refused = try await app.signIn(on: page, user: "<i>z</i>")
        for body in [page.body, refused.body] {
            let html = String(decoding: body, as: UTF8.self)
            let found = ["<script", "<b>y", "<i>z"].filter { html.contains($0) }
            #expect(found.isEmpty)
        }
        let policy = page.headers["Content-Security-Policy"] ?? ""
        #expect(policy.hasPrefix("default-src 'none'"))
    }

    @Test("allows its own style and no other")
    func style() async throws {
        let page = await TestApp().openPage()
        let html = String(decoding: page.body, as: UTF8.self)
        let style = try present(html.firstMatch(of: /<style>(.*)<\/style>/)).1
        let hash = Data(SHA256.hash(data: Data(style.utf8))).base64EncodedString()
        let policy = page.headers["Content-Security-Policy"] ?? ""
        #expect(policy.contains("style-src 'sha256-\(hash)';"))
    }

    @Test("tells the browser not to guess what it is")
    func guessing() async {
        let guess = await TestApp().openPage().headers["X-Content-Type-Options"]
        #expect(guess == "nosniff")
    }

    @Test("refuses a parameter that appears twice", arguments: ["&state=state-2", "&state="])
    func twice(more: String) async {
        let query = form(TestApp.question) + more
        let answer = await TestApp().server.respond(to: HTTPRequest(method: "GET", path: "/authorize", query: query))
        #expect(answer.status == 400)
        #expect(!answer.leavesThePage)
    }

    @Test("is the only thing at its address", arguments: [
        ("PUT", "/authorize", 405), ("GET", "/token", 405), ("POST", "/keys", 405), ("GET", "/", 404), ("GET", "/authorize/", 404),
    ])
    func otherAddresses(method: String, path: String, status: Int) async {
        let answer = await TestApp().server.respond(to: HTTPRequest(method: method, path: path))
        #expect(answer.status == status)
        let namesTheMethods = answer.headers["Allow"] != nil
        #expect(namesTheMethods == (status == 405))
    }
}
