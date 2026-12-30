import CryptoKit
import Foundation

/// The rules of the test server, without any network.
public actor IdentityServer {
    static let ticketLife: TimeInterval = 600
    static let codeLife: TimeInterval = 60
    static let tokenLife = 300

    /// What an app asked for when it opened the sign-in page.
    private struct Question {
        var client: String
        var address: String
        var challenge: String
        var state: String
        var nonce: String
    }

    private struct Ticket {
        var question: Question
        var ends: Date
    }

    private struct Code {
        var question: Question
        var user: String
        var ends: Date
    }

    private struct Tokens: Encodable {
        var access_token: String
        var refresh_token: String
        var id_token: String
        var token_type = "Bearer"
        var expires_in = IdentityServer.tokenLife
    }

    private let settings: Settings
    private let now: @Sendable () -> Date
    private let key = SigningKey()
    private var tickets: [String: Ticket] = [:]
    private var codes: [String: Code] = [:]

    public init(settings: Settings = Settings(), now: @escaping @Sendable () -> Date = { Date() }) {
        self.settings = settings
        self.now = now
    }

    public func respond(to request: HTTPRequest) -> HTTPResponse {
        var response = switch (request.method, request.path) {
        case ("GET", "/authorize"): openPage(request)
        case ("POST", "/authorize"): signIn(request)
        case ("POST", "/token"): redeem(request)
        case ("GET", "/keys"): json(200, ["keys": [key.publicForm]])
        case (_, "/authorize"): HTTPResponse(status: 405, headers: ["Allow": "GET, POST"])
        case (_, "/token"): HTTPResponse(status: 405, headers: ["Allow": "POST"])
        case (_, "/keys"): HTTPResponse(status: 405, headers: ["Allow": "GET"])
        default: HTTPResponse(status: 404)
        }
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response
    }

    // MARK: The sign-in page

    private func openPage(_ request: HTTPRequest) -> HTTPResponse {
        guard let values = Form.read(request.query) else {
            return SignInPage.problem("The app’s question can’t be read.")
        }
        // An unknown app or address gets a page here. Sending the browser there would help an attacker.
        guard let client = values["client_id"], let address = settings.apps[client], values["redirect_uri"] == address else {
            return SignInPage.problem("This app or its address isn’t known here.")
        }
        let state = values["state"] ?? ""
        func refuse(_ error: String) -> HTTPResponse {
            sendBack(to: address, state.isEmpty ? ["error": error] : ["error": error, "state": state])
        }
        guard let type = values["response_type"] else { return refuse("invalid_request") }
        guard type == "code" else { return refuse("unsupported_response_type") }
        guard (values["scope"] ?? "").split(separator: " ").contains("openid") else { return refuse("invalid_scope") }
        guard !state.isEmpty, let nonce = values["nonce"],
              values["code_challenge_method"] == "S256",
              let challenge = values["code_challenge"], challenge.utf8.count == 43, challenge.isBase64URL
        else { return refuse("invalid_request") }

        let time = now()
        tickets = tickets.filter { $0.value.ends > time }
        let ticket = Random.token()
        tickets[ticket] = Ticket(
            question: Question(client: client, address: address, challenge: challenge, state: state, nonce: nonce),
            ends: time + Self.ticketLife)
        return SignInPage.response(ticket: ticket)
    }

    private func signIn(_ request: HTTPRequest) -> HTTPResponse {
        guard let values = Form.read(String(decoding: request.body, as: UTF8.self)),
              let id = values["ticket"], let ticket = tickets[id], ticket.ends > now() else {
            return SignInPage.problem("This page is too old or was used before.")
        }
        guard let user = values["user"], let password = settings.users[user], password == values["password"] else {
            return SignInPage.response(ticket: id, status: 401)
        }
        tickets[id] = nil

        let time = now()
        codes = codes.filter { $0.value.ends > time }
        let code = Random.token()
        codes[code] = Code(question: ticket.question, user: user, ends: time + Self.codeLife)
        return sendBack(to: ticket.question.address, ["code": code, "state": ticket.question.state])
    }

    private func sendBack(to address: String, _ values: [String: String]) -> HTTPResponse {
        let query = values.sorted { $0.key < $1.key }.map { "\($0.key)=\(Form.escape($0.value))" }.joined(separator: "&")
        return HTTPResponse(status: 303, headers: ["Location": "\(address)?\(query)"])
    }

    // MARK: Tokens

    private func redeem(_ request: HTTPRequest) -> HTTPResponse {
        guard let values = Form.read(String(decoding: request.body, as: UTF8.self)), let grant = values["grant_type"] else {
            return json(400, ["error": "invalid_request"])
        }
        guard grant == "authorization_code" else {
            return json(400, ["error": "unsupported_grant_type"])
        }
        // A code is spent by any attempt, so nobody can try a second verifier.
        let found = values["code"].flatMap { codes.removeValue(forKey: $0) }
        guard values["code"] != nil, let client = values["client_id"], let address = values["redirect_uri"],
              let verifier = values["code_verifier"] else {
            return json(400, ["error": "invalid_request"])
        }
        guard let code = found, code.ends > now(), client == code.question.client, address == code.question.address,
              (43...128).contains(verifier.utf8.count),
              Data(SHA256.hash(data: Data(verifier.utf8))).base64URL == code.question.challenge
        else { return json(400, ["error": "invalid_grant"]) }

        let time = Int(now().timeIntervalSince1970)
        do {
            return try json(200, Tokens(
                access_token: Random.token(),
                refresh_token: Random.token(),
                id_token: key.token(for: SigningKey.Claims(
                    iss: settings.issuer, sub: code.user, aud: code.question.client, nonce: code.question.nonce,
                    iat: time, exp: time + Self.tokenLife))))
        } catch {
            return json(500, ["error": "server_error"])
        }
    }

    private func json(_ status: Int, _ value: some Encodable) -> HTTPResponse {
        guard let body = try? JSONEncoder().encode(value) else { return HTTPResponse(status: 500) }
        return HTTPResponse(status: status, headers: ["Content-Type": "application/json"], body: body)
    }
}
