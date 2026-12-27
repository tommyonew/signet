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
            #expect(try Set(json(answer).keys) == ["error"])
        }

        // The control: the same steps with the right verifier do get tokens.
        let answer = try await app.redeem(app.code())
        #expect(answer.status == 200)
        let tokens = try json(answer)
        #expect(tokens["access_token"] is String)
        #expect(tokens["refresh_token"] is String)
        #expect(tokens["id_token"] is String)
        #expect(tokens["token_type"] as? String == "Bearer")
    }

    @Test("works once")
    func once() async throws {
        let app = TestApp()
        let code = try await app.code()
        #expect(await app.redeem(code).status == 200)
        let second = await app.redeem(code)
        #expect(second.status == 400)
        #expect(try json(second)["error"] as? String == "invalid_grant")
    }

    @Test("is spent by a wrong attempt")
    func spent() async throws {
        let app = TestApp()
        let code = try await app.code()
        #expect(await app.redeem(code, changing: ["code_verifier": TestApp.challenge]).status == 400)
        #expect(await app.redeem(code).status == 400)
    }

    @Test("lasts 60 seconds")
    func expiry() async throws {
        let app = TestApp()
        let early = try await app.code()
        app.clock.advance(by: 59)
        #expect(await app.redeem(early).status == 200)

        let late = try await app.code()
        app.clock.advance(by: 60)
        #expect(await app.redeem(late).status == 400)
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
        #expect(try Set(json(answer).keys) == ["error"])
    }

    @Test("must exist")
    func unknown() async {
        #expect(await TestApp().redeem("made-up-code").status == 400)
    }

    @Test("gives an answer that is never cached")
    func caching() async throws {
        let app = TestApp()
        #expect(try await app.redeem(app.code()).headers["Cache-Control"] == "no-store")
        #expect(await app.openPage().headers["Cache-Control"] == "no-store")
    }
}
