import Foundation
import SignetData
import SignetDomain

extension SignInSettings {
    /// The test server on this Mac, which the simulator reaches as `localhost`.
    static let testServer = SignInSettings(
        issuer: "https://localhost:8443", clientID: "signet-demo", callback: "io.github.tommyonew.signet:/callback",
        // `make setup` makes new keys on every Mac, and the app's build puts their pins into its `Info.plist`.
        pins: Set((Bundle.main.object(forInfoDictionaryKey: "SignetPins") as? String ?? "").split(separator: " ").map(String.init)))

    /// A second test server with two defences off: it accepts a refresh token again and again, and it does the sensitive
    /// action whatever a phone reports about itself.
    static let forgetfulServer = SignInSettings(
        issuer: "https://localhost:8444", clientID: testServer.clientID, callback: testServer.callback, pins: testServer.pins)
}

/// Somebody at the sign-in page. It fills in the form as a browser would, without a screen.
struct Visitor: Sendable {
    enum Problem: Error { case noPage, noForm, noAnswer }

    let name: String
    let password: String

    // The made-up users of the test server.
    static let ayu = Visitor(name: "ayu", password: "made-up-1")
    static let bima = Visitor(name: "bima", password: "made-up-2")

    /// Signs in on a page and returns the address that the server sends the browser to.
    func signIn(on page: URL) async throws -> URL {
        let (html, shown) = try await HTTPS.outsideTheApp.send(URLRequest(url: page))
        guard (shown as? HTTPURLResponse)?.statusCode == 200 else { throw Problem.noPage }
        let form = String(decoding: html, as: UTF8.self)
        guard let ticket = form.firstMatch(of: /name="ticket" value="([A-Za-z0-9_-]+)"/)?.1,
              var target = URLComponents(url: page, resolvingAgainstBaseURL: false) else { throw Problem.noForm }
        target.query = nil
        guard let address = target.url else { throw Problem.noForm }

        var request = URLRequest(url: address)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data(Form.write(["ticket": String(ticket), "user": name, "password": password]).utf8)
        let (_, answer) = try await HTTPS.outsideTheApp.send(request)
        guard let answer = answer as? HTTPURLResponse, answer.statusCode == 303,
              let next = answer.value(forHTTPHeaderField: "Location").flatMap({ URL(string: $0) })
        else { throw Problem.noAnswer }
        return next
    }
}
