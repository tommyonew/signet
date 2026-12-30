import Foundation
import Testing
import IdentityServer

extension TestApp {
    /// Signs in and gives the refresh token.
    func signedIn(changing changes: [String: String?] = [:]) async throws -> String {
        try await refreshToken(in: redeem(code(changing: changes), changing: changes.filter { $0.key == "client_id" || $0.key == "redirect_uri" }))
    }

    func refreshToken(in answer: HTTPResponse) throws -> String {
        try present(json(answer)["refresh_token"] as? String)
    }

    /// Asks for new tokens. A nil value leaves that parameter out.
    func refresh(_ token: String, changing changes: [String: String?] = [:]) async -> HTTPResponse {
        var question = ["grant_type": "refresh_token", "refresh_token": token, "client_id": "signet-demo"]
        for (name, value) in changes { question[name] = value }
        return await server.respond(to: HTTPRequest(method: "POST", path: "/token", body: Data(form(question).utf8)))
    }
}

@Suite("A refresh token")
struct RefreshTests {
    @Test("gives new tokens, and another refresh token each time")
    func rotation() async throws {
        let app = TestApp()
        var seen = [try await app.signedIn()]
        for _ in 1...3 {
            let answer = try await app.refresh(present(seen.last))
            #expect(answer.status == 200)
            let texts = try json(answer).filter { $0.value is String }.keys.sorted()
            #expect(texts == ["access_token", "id_token", "refresh_token", "token_type"])
            seen.append(try app.refreshToken(in: answer))
        }
        let different = Set(seen).count
        #expect(different == 4)
    }

    /// The server can't know whether the thief or the app comes second, so it trusts neither.
    @Test("ends the whole session when it comes a second time")
    func reuse() async throws {
        let app = TestApp()
        let stolen = try await app.signedIn()
        let current = try await app.refreshToken(in: app.refresh(stolen))

        let attack = await app.refresh(stolen)
        #expect(attack.status == 400)
        let error = try json(attack)["error"] as? String
        #expect(error == "invalid_grant")

        let honest = await app.refresh(current)
        #expect(honest.status == 400)
    }

    @Test("ends the session also when an older one comes back")
    func olderReuse() async throws {
        let app = TestApp()
        let first = try await app.signedIn()
        let second = try await app.refreshToken(in: app.refresh(first))
        let third = try await app.refreshToken(in: app.refresh(second))
        _ = await app.refresh(first)
        let answer = await app.refresh(third)
        #expect(answer.status == 400)
    }

    @Test("doesn’t end another session of the same user")
    func otherSession() async throws {
        let app = TestApp()
        let stolen = try await app.signedIn(), other = try await app.signedIn()
        _ = await app.refresh(stolen)
        _ = await app.refresh(stolen)
        let answer = await app.refresh(other)
        #expect(answer.status == 200)
    }

    /// The control for D4: this server doesn't notice the second use.
    @Test("works again and again if the server was told to forget")
    func weakened() async throws {
        let app = TestApp(settings: Settings(noticesReuse: false))
        let stolen = try await app.signedIn()
        let current = try await app.refreshToken(in: app.refresh(stolen))
        let attack = await app.refresh(stolen)
        #expect(attack.status == 200)
        let honest = await app.refresh(current)
        #expect(honest.status == 200)
    }

    @Test("belongs to the app that signed in, and a wrong app doesn’t spend it")
    func otherApp() async throws {
        let app = TestApp()
        let token = try await app.signedIn()
        let wrong = await app.refresh(token, changing: ["client_id": "signet-neighbour"])
        #expect(wrong.status == 400)
        let right = await app.refresh(token)
        #expect(right.status == 200)
    }

    @Test("gets the error that RFC 6749 names", arguments: [
        ("refresh_token", nil, "invalid_request"), ("refresh_token", "", "invalid_request"),
        ("client_id", nil, "invalid_request"), ("client_id", "", "invalid_request"),
        ("refresh_token", "made-up", "invalid_grant"), ("client_id", "another-app", "invalid_grant"),
    ] as [(String, String?, String)])
    func errors(name: String, value: String?, expected: String) async throws {
        let app = TestApp()
        let answer = try await app.refresh(app.signedIn(), changing: [name: value])
        #expect(answer.status == 400)
        let error = try json(answer)["error"] as? String
        #expect(error == expected)
    }

    @Test("names the same user in a new ID token, without a nonce")
    func identity() async throws {
        let app = TestApp()
        let token = try await app.signedIn()
        app.clock.advance(by: 100)
        let answer = await app.refresh(token)
        let text = try present(json(answer)["id_token"] as? String)
        let part = try present(text.split(separator: ".").dropFirst().first)
        let claims = try present(JSONSerialization.jsonObject(with: present(decoded(part))) as? [String: Any])
        let names = claims.keys.sorted()
        #expect(names == ["aud", "exp", "iat", "iss", "sub"])
        let user = claims["sub"] as? String, time = claims["iat"] as? Int
        #expect(user == "ayu")
        #expect(time == 1_800_000_100)
    }
}
