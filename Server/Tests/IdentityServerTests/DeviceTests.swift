import Foundation
import Testing
import IdentityServer

extension TestApp {
    static let clean = "files=no; sandbox=no; libraries=no; debugger=no"

    func tokens(in answer: HTTPResponse) throws -> (access: String, refresh: String) {
        (try present(json(answer)["access_token"] as? String), try refreshToken(in: answer))
    }

    func signedInWithTokens() async throws -> (access: String, refresh: String) {
        try await tokens(in: redeem(code()))
    }

    /// Asks for the sensitive action. Nil leaves the token or the report out.
    func transfer(_ token: String?, report: String? = clean, method: String = "POST") async -> HTTPResponse {
        await server.respond(to: HTTPRequest(
            method: method, path: "/transfer", authorization: token.map { "Bearer \($0)" }, device: report))
    }
}

@Suite("The sensitive action")
struct DeviceTests {
    /// Otherwise a changed app would only have to leave the report out.
    @Test("treats a missing report as the worst one")
    func missing() async throws {
        let app = TestApp()
        let token = try await app.signedInWithTokens().access
        let without = await app.transfer(token, report: nil)
        let worst = await app.transfer(token, report: "files=yes; sandbox=yes; libraries=yes; debugger=yes")
        #expect(without.status == 403)
        #expect(worst.status == 403)
        let isSame = without.body == worst.body
        #expect(isSame)
        // The control: the same token with a clean report.
        let clean = await app.transfer(token)
        #expect(clean.status == 200)
    }

    @Test("is refused with any sign of a jailbreak, and needs a new sign-in with a debugger", arguments: [
        ("files=yes; sandbox=no; libraries=no; debugger=no", 403, "device_refused"),
        ("files=no; sandbox=yes; libraries=no; debugger=no", 403, "device_refused"),
        ("files=no; sandbox=no; libraries=yes; debugger=no", 403, "device_refused"),
        ("files=no; sandbox=no; libraries=no; debugger=yes", 401, "insufficient_user_authentication"),
        ("files=yes; sandbox=no; libraries=no; debugger=yes", 403, "device_refused"),
    ])
    func signs(report: String, status: Int, error: String) async throws {
        let app = TestApp()
        let answer = try await app.transfer(app.signedInWithTokens().access, report: report)
        #expect(answer.status == status)
        let found = try json(answer)["error"] as? String
        #expect(found == error)
    }

    @Test("treats a report that it can’t read as the worst one", arguments: [
        "", "files=no", "files=no; sandbox=no; libraries=no", "files=no; sandbox=no; libraries=no; debugger=maybe",
        "files=no; sandbox=no; libraries=no; debugger=", "files=no; files=no; sandbox=no; libraries=no; debugger=no",
        "files=yes; files=no; sandbox=no; libraries=no; debugger=no", "files=no; sandbox=no; libraries=no; debugger=no; root=no",
        "files=no, sandbox=no, libraries=no, debugger=no", "FILES=no; sandbox=no; libraries=no; debugger=no", "clean",
    ])
    func unreadable(report: String) async throws {
        let app = TestApp()
        let answer = try await app.transfer(app.signedInWithTokens().access, report: report)
        #expect(answer.status == 403)
    }

    /// Whoever sits in the debugger may have read the tokens, so all of them are worthless afterwards.
    @Test("ends the session when there is a debugger")
    func debugger() async throws {
        let app = TestApp()
        let tokens = try await app.signedInWithTokens(), other = try await app.signedInWithTokens()
        _ = await app.transfer(tokens.access, report: "files=no; sandbox=no; libraries=no; debugger=yes")
        let again = await app.transfer(tokens.access)
        #expect(again.status == 401)
        let refresh = await app.refresh(tokens.refresh)
        #expect(refresh.status == 400)
        // Another session of the same user goes on.
        let elsewhere = await app.transfer(other.access)
        #expect(elsewhere.status == 200)
    }

    @Test("needs a good access token before it looks at the report")
    func token() async throws {
        let app = TestApp()
        let tokens = try await app.signedInWithTokens()
        for wrong in ["made-up", tokens.refresh, ""] {
            let answer = await app.transfer(wrong)
            #expect(answer.status == 401)
            let reason = answer.headers["WWW-Authenticate"] == #"Bearer error="invalid_token""#
            #expect(reason)
        }
        // The right token, but not as a Bearer token.
        for wrong in ["Basic \(tokens.access)", tokens.access, " \(tokens.access)", "Bearer\(tokens.access)", "Bearer  \(tokens.access)", "Bearer"] {
            let answer = await app.server.respond(to: HTTPRequest(method: "POST", path: "/transfer", authorization: wrong, device: TestApp.clean))
            #expect(answer.status == 401)
        }
        // RFC 6750, section 3.1: without any token, the answer names no error.
        let without = await app.transfer(nil)
        #expect(without.status == 401)
        let isPlain = without.headers["WWW-Authenticate"] == "Bearer"
        #expect(isPlain)

        app.clock.advance(by: 299)
        let late = await app.transfer(tokens.access)
        #expect(late.status == 200)
        app.clock.advance(by: 1)
        let tooLate = await app.transfer(tokens.access)
        #expect(tooLate.status == 401)
    }

    @Test("is closed to every token of a session that ended because one was stolen")
    func stolen() async throws {
        let app = TestApp()
        let first = try await app.signedInWithTokens()
        let second = try await app.tokens(in: app.refresh(first.refresh))
        _ = await app.refresh(first.refresh)
        for token in [first.access, second.access] {
            let answer = await app.transfer(token)
            #expect(answer.status == 401)
        }
    }

    /// The control for D6 and D7.
    @Test("believes everybody if the server was told to ignore the reports, but still needs a token")
    func weakened() async throws {
        let app = TestApp(settings: Settings(readsReports: false))
        let token = try await app.signedInWithTokens().access
        for report in [nil, "files=yes; sandbox=yes; libraries=yes; debugger=yes", "files=no; sandbox=no; libraries=no; debugger=yes"] {
            let answer = await app.transfer(token, report: report)
            #expect(answer.status == 200)
        }
        let without = await app.transfer(nil)
        #expect(without.status == 401)
    }

    @Test("is a POST")
    func method() async throws {
        let app = TestApp()
        let answer = try await app.transfer(app.signedInWithTokens().access, method: "GET")
        #expect(answer.status == 405)
    }
}
