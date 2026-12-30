import Foundation
import SignetDomain
import Testing

// A failed check prints its whole expression with every value in it. So a check holds only plain facts and values
// that a test made up, never a real code, token or verifier.

extension SignInSettings {
    static let test = SignInSettings(
        issuer: "https://localhost:8443", clientID: "signet-demo", callback: "io.github.tommyonew.signet:/callback",
        // Made up. No test in this file or with a fake server gets as far as a real key.
        pins: [Data(repeating: 1, count: 32).base64EncodedString(), Data(repeating: 2, count: 32).base64EncodedString()])
}

extension SignInValues {
    // The verifier is the known one from RFC 7636, appendix B.
    static let madeUp = SignInValues(
        state: "state-1", nonce: "nonce-1", proof: ProofKey(verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"))
}

@Suite("PKCE")
struct ProofKeyTests {
    @Test("turns the known verifier into the known challenge")
    func knownPair() {
        #expect(SignInValues.madeUp.proof.challenge == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
    }
}

@Suite("The values of a sign-in")
struct SignInValuesTests {
    @Test("are long, fit into an address and are never used twice")
    func fresh() {
        let all = (0..<20).map { _ in SignInValues() }.flatMap { [$0.state, $0.nonce, $0.proof.verifier] }
        // RFC 7636 asks for 43 to 128 of these characters. 43 of them hold 256 random bits.
        let badOnes = all.filter { $0.wholeMatch(of: /[A-Za-z0-9_-]{43}/) == nil }.count
        #expect(badOnes == 0)
        let different = Set(all).count
        #expect(different == 60)
    }
}

@Suite("A sign-in")
struct SignInAttemptTests {
    private func attempt() throws -> SignInAttempt {
        try SignInAttempt(settings: .test, values: .madeUp)
    }

    private func answer(_ text: String) throws -> URL {
        try #require(URL(string: text))
    }

    @Test("asks for a code with S256, the state and the nonce")
    func page() throws {
        let page = try attempt().page
        let parts = try #require(URLComponents(url: page, resolvingAgainstBaseURL: false))
        #expect(parts.scheme == "https" && parts.host == "localhost" && parts.port == 8443 && parts.path == "/authorize")
        let fields = Dictionary(grouping: parts.queryItems ?? [], by: \.name).mapValues { $0.map { $0.value ?? "" } }
        #expect(fields == [
            "response_type": ["code"],
            "client_id": ["signet-demo"],
            "redirect_uri": ["io.github.tommyonew.signet:/callback"],
            "scope": ["openid"],
            "state": ["state-1"],
            "nonce": ["nonce-1"],
            "code_challenge": ["E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"],
            "code_challenge_method": ["S256"],
        ])
        #expect(try attempt().callbackScheme == "io.github.tommyonew.signet")
    }

    @Test("never puts the verifier into the address")
    func verifierStays() throws {
        let page = try attempt().page.absoluteString
        #expect(!page.contains("dBjftJeZ4CVP"))
    }

    @Test("writes every value so that it can’t add another one")
    func escaping() throws {
        var settings = SignInSettings.test
        settings.clientID = "a+b&scope=x y"
        let page = try SignInAttempt(settings: settings, values: .madeUp).page.absoluteString
        #expect(page.contains("client_id=a%2Bb%26scope%3Dx%20y&"))
    }

    @Test("takes the code from its own answer", arguments: [
        ("io.github.tommyonew.signet:/callback?code=code-1&state=state-1", "code-1"),
        ("io.github.tommyonew.signet:/callback?state=state-1&code=a%2Bb+c%26d&more=x", "a+b c&d"),
        ("IO.GitHub.TommyOneW.Signet:/callback?code=code-1&state=state-1", "code-1"),
    ])
    func rightAnswer(text: String, expected: String) throws {
        let code = try attempt().code(from: answer(text))
        #expect(code == expected)
    }

    @Test("refuses an answer that isn’t its own", arguments: [
        "?code=code-1&state=state-0",
        "?code=code-1&state=STATE-1",
        "?code=code-1&state=state-1x",
        "?code=code-1&state=",
        "?code=code-1",
        "?error=access_denied&state=state-0",
        "?error=access_denied",
        "",
    ])
    func oldAnswer(query: String) throws {
        let attempt = try attempt(), answer = try answer("io.github.tommyonew.signet:/callback" + query)
        #expect(throws: SignInError.answerFromAnotherSignIn) { _ = try attempt.code(from: answer) }
    }

    @Test("refuses a state that is only spelled alike")
    func spelledAlike() throws {
        let attempt = try SignInAttempt(settings: .test, values: SignInValues(state: "caf\u{E9}", nonce: "nonce-1", proof: SignInValues.madeUp.proof))
        let same = try attempt.code(from: answer("io.github.tommyonew.signet:/callback?code=code-1&state=caf%C3%A9"))
        #expect(same == "code-1")
        let alike = try answer("io.github.tommyonew.signet:/callback?code=code-1&state=cafe%CC%81")
        #expect(throws: SignInError.answerFromAnotherSignIn) { _ = try attempt.code(from: alike) }
    }

    @Test("refuses an answer that it can’t read", arguments: [
        "io.github.tommyonew.signet:/callback?state=state-1",
        "io.github.tommyonew.signet:/callback?state=state-1&code=",
        "io.github.tommyonew.signet:/callback?code=code-1&state=state-1&state=state-1",
        "io.github.tommyonew.signet:/callback?code=code-1&state=state-1&code=code-2",
        "io.github.tommyonew.signet:/callback?code=%FF&state=state-1",
        "io.github.tommyonew.signet:/other?code=code-1&state=state-1",
        "io.github.tommyonew.signet:/callback/?code=code-1&state=state-1",
        "io.github.tommyonew.signet://callback?code=code-1&state=state-1",
        "io.github.tommyonew.signet://host/callback?code=code-1&state=state-1",
        "io.github.tommyonew.other:/callback?code=code-1&state=state-1",
        "https://localhost/callback?code=code-1&state=state-1",
        "io.github.tommyonew.signet:/callback?code=code-1&state=state-1#more",
    ])
    func unreadable(text: String) throws {
        let attempt = try attempt(), answer = try answer(text)
        #expect(throws: SignInError.unreadableAnswer) { _ = try attempt.code(from: answer) }
    }

    @Test("compares the whole callback address", arguments: [
        ("signet-test://app:80/callback", true), ("signet-test://app:81/callback", false), ("signet-test://app/callback", false),
        ("signet-test://user@app:80/callback", false),
    ])
    func wholeAddress(address: String, isRight: Bool) throws {
        var settings = SignInSettings.test
        settings.callback = "Signet-Test://app:80/callback"
        let attempt = try SignInAttempt(settings: settings, values: .madeUp)
        let answer = try answer(address + "?code=code-1&state=state-1")
        let isTaken = (try? attempt.code(from: answer)) != nil
        #expect(isTaken == isRight)
    }

    @Test("says so when the server refused")
    func refused() throws {
        let attempt = try attempt()
        let answer = try answer("io.github.tommyonew.signet:/callback?error=access_denied&state=state-1&code=code-1")
        #expect(throws: SignInError.refusedByServer) { _ = try attempt.code(from: answer) }
    }

    @Test("opens the page below the server’s address", arguments: [
        ("https://localhost:8443", "/authorize"), ("https://localhost:8443/", "/authorize"),
        ("https://localhost:8443/a", "/a/authorize"), ("https://localhost:8443/a/", "/a/authorize"),
    ])
    func path(issuer: String, expected: String) throws {
        var settings = SignInSettings.test
        settings.issuer = issuer
        let path = try SignInAttempt(settings: settings, values: .madeUp).page.path()
        #expect(path == expected)
    }

    @Test("needs an https server and a callback address of its own", arguments: [
        ("http://localhost:8443", "io.github.tommyonew.signet:/callback"),
        ("localhost:8443", "io.github.tommyonew.signet:/callback"),
        ("https://", "io.github.tommyonew.signet:/callback"),
        ("https://localhost?x=1", "io.github.tommyonew.signet:/callback"),
        ("https://localhost#x", "io.github.tommyonew.signet:/callback"),
        ("", "io.github.tommyonew.signet:/callback"),
        ("https://localhost:8443", "/callback"),
        ("https://localhost:8443", "http://localhost/callback"),
        ("https://localhost:8443", "HTTPS://localhost/callback"),
        ("https://localhost:8443", "io.github.tommyonew.signet:/callback?x=1"),
        ("https://localhost:8443", "io.github.tommyonew.signet:/callback#x"),
        ("https://localhost:8443", ""),
    ])
    func settings(issuer: String, callback: String) {
        let settings = SignInSettings(issuer: issuer, clientID: "signet-demo", callback: callback, pins: SignInSettings.test.pins)
        #expect(throws: SignInError.unusableSettings) { _ = try SignInAttempt(settings: settings, values: .madeUp) }
    }
}
