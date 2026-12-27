import CryptoKit
import Foundation
import Testing
import IdentityServer

@Suite("A code from the sign-in page")
struct CodeTests {
    @Test("gets no token without the right PKCE verifier")
    func verifier() async throws {
        let app = TestApp()
        let wrong: [String?] = [
            nil,
            "",
            "short",
            TestApp.challenge,
            String(TestApp.verifier.dropLast()) + "l",
            String(repeating: "a", count: 129),
        ]
        for verifier in wrong {
            let answer = try await app.redeem(app.code(), changing: ["code_verifier": verifier])
            #expect(answer.status == 400)
            let names = try names(answer)
            #expect(names == ["error"])
        }

        // The control: the same steps with the right verifier do get tokens.
        let answer = try await app.redeem(app.code())
        #expect(answer.status == 200)
        let tokens = try json(answer)
        let texts = tokens.filter { $0.value is String }.keys.sorted()
        #expect(texts == ["access_token", "id_token", "refresh_token", "token_type"])
        let isBearer = tokens["token_type"] as? String == "Bearer"
        #expect(isBearer)
    }

    @Test("needs a verifier of 43 to 128 characters", arguments: [(42, 400), (43, 200), (128, 200), (129, 400)])
    func verifierLength(length: Int, status: Int) async throws {
        let app = TestApp(), verifier = String(repeating: "a", count: length)
        // The challenge fits the verifier, so only its length can be the reason.
        let code = try await app.code(changing: ["code_challenge": TestApp.challenge(for: verifier)])
        let answer = await app.redeem(code, changing: ["code_verifier": verifier])
        #expect(answer.status == status)
    }

    @Test("works once")
    func once() async throws {
        let app = TestApp()
        let code = try await app.code()
        let first = await app.redeem(code)
        #expect(first.status == 200)
        let second = await app.redeem(code)
        #expect(second.status == 400)
        let error = try json(second)["error"] as? String
        #expect(error == "invalid_grant")
    }

    @Test("is spent by a wrong attempt")
    func spent() async throws {
        let app = TestApp()
        let code = try await app.code()
        let wrong = await app.redeem(code, changing: ["code_verifier": TestApp.challenge])
        #expect(wrong.status == 400)
        let right = await app.redeem(code)
        #expect(right.status == 400)
    }

    @Test("lasts 60 seconds")
    func expiry() async throws {
        let app = TestApp()
        let early = try await app.code()
        app.clock.advance(by: 59)
        let inTime = await app.redeem(early)
        #expect(inTime.status == 200)

        let late = try await app.code()
        app.clock.advance(by: 60)
        let tooLate = await app.redeem(late)
        #expect(tooLate.status == 400)
    }

    @Test("belongs to one app and one callback address", arguments: [
        ["client_id": "another-app"],
        ["client_id": nil],
        ["redirect_uri": "io.github.tommyonew.signet:/other"],
        ["redirect_uri": nil],
        ["grant_type": "password"],
        ["grant_type": nil],
    ] as [[String: String?]])
    func binding(change: [String: String?]) async throws {
        let app = TestApp()
        let answer = try await app.redeem(app.code(), changing: change)
        #expect(answer.status == 400)
        let names = try names(answer)
        #expect(names == ["error"])
    }

    @Test("must exist")
    func unknown() async {
        let answer = await TestApp().redeem("made-up-code")
        #expect(answer.status == 400)
    }

    @Test("gets the error that RFC 6749 names", arguments: [
        ("code", nil, "invalid_request"),
        ("code_verifier", nil, "invalid_request"),
        ("redirect_uri", nil, "invalid_request"),
        ("grant_type", nil, "invalid_request"),
        ("client_id", nil, "invalid_request"),
        // RFC 6749 treats a parameter without a value as a missing one.
        ("code", "", "invalid_request"),
        ("code_verifier", "", "invalid_request"),
        ("redirect_uri", "", "invalid_request"),
        ("grant_type", "", "invalid_request"),
        ("client_id", "", "invalid_request"),
        ("grant_type", "password", "unsupported_grant_type"),
        ("code", "made-up-code", "invalid_grant"),
        ("code_verifier", TestApp.challenge, "invalid_grant"),
    ] as [(String, String?, String)])
    func errors(name: String, value: String?, expected: String) async throws {
        let app = TestApp()
        let error = try await json(app.redeem(app.code(), changing: [name: value]))["error"] as? String
        #expect(error == expected)
    }

    @Test("gives an answer that is never cached")
    func caching() async throws {
        let app = TestApp()
        let tokens = try await app.redeem(app.code()).headers["Cache-Control"]
        #expect(tokens == "no-store")
        let page = await app.openPage().headers["Cache-Control"]
        #expect(page == "no-store")
    }
}
