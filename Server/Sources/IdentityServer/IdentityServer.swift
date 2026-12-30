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

    /// Everything that began with one sign-in. It has one good refresh token at a time.
    private struct Session {
        var client: String
        var user: String
    }

    private struct RefreshToken {
        var session: UUID
        var isSpent = false
    }

    private struct AccessToken {
        var session: UUID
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
    private var sessions: [UUID: Session] = [:]
    private var refreshTokens: [String: RefreshToken] = [:]
    private var accessTokens: [String: AccessToken] = [:]

    public init(settings: Settings = Settings(), now: @escaping @Sendable () -> Date = { Date() }) {
        self.settings = settings
        self.now = now
    }

    public func respond(to request: HTTPRequest) -> HTTPResponse {
        var response = switch (request.method, request.path) {
        case ("GET", "/authorize"): openPage(request)
        case ("POST", "/authorize"): signIn(request)
        case ("POST", "/token"): giveTokens(request)
        case ("GET", "/keys"): json(200, ["keys": [key.publicForm]])
        case ("POST", "/transfer"): transfer(request)
        case (_, "/authorize"): HTTPResponse(status: 405, headers: ["Allow": "GET, POST"])
        case (_, "/token"): HTTPResponse(status: 405, headers: ["Allow": "POST"])
        case (_, "/keys"): HTTPResponse(status: 405, headers: ["Allow": "GET"])
        case (_, "/transfer"): HTTPResponse(status: 405, headers: ["Allow": "POST"])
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

    private func giveTokens(_ request: HTTPRequest) -> HTTPResponse {
        guard let values = Form.read(String(decoding: request.body, as: UTF8.self)), let grant = values["grant_type"] else {
            return json(400, ["error": "invalid_request"])
        }
        return switch grant {
        case "authorization_code": redeem(values)
        case "refresh_token": refresh(values)
        default: json(400, ["error": "unsupported_grant_type"])
        }
    }

    private func redeem(_ values: [String: String]) -> HTTPResponse {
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

        let session = UUID()
        sessions[session] = Session(client: code.question.client, user: code.user)
        return newTokens(for: session, nonce: code.question.nonce)
    }

    private func refresh(_ values: [String: String]) -> HTTPResponse {
        guard let text = values["refresh_token"], let client = values["client_id"] else {
            return json(400, ["error": "invalid_request"])
        }
        guard let token = refreshTokens[text], sessions[token.session]?.client == client else {
            return json(400, ["error": "invalid_grant"])
        }
        // A spent token comes back only if two hold it, and one of them stole it. Nobody can tell who, so the session
        // ends for both. RFC 9700 describes this in section 4.14.2.
        if token.isSpent, settings.noticesReuse {
            end(token.session)
            return json(400, ["error": "invalid_grant"])
        }
        refreshTokens[text]?.isSpent = true
        return newTokens(for: token.session, nonce: nil)
    }

    private func newTokens(for id: UUID, nonce: String?) -> HTTPResponse {
        guard let session = sessions[id] else { return json(500, ["error": "server_error"]) }
        let start = now(), time = Int(start.timeIntervalSince1970), refreshToken = Random.token(), accessToken = Random.token()
        do {
            let answer = try json(200, Tokens(
                access_token: accessToken,
                refresh_token: refreshToken,
                id_token: key.token(for: SigningKey.Claims(
                    iss: settings.issuer, sub: session.user, aud: session.client, nonce: nonce,
                    iat: time, exp: time + Self.tokenLife))))
            refreshTokens[refreshToken] = RefreshToken(session: id)
            accessTokens = accessTokens.filter { $0.value.ends > start }
            accessTokens[accessToken] = AccessToken(session: id, ends: start + TimeInterval(Self.tokenLife))
            return answer
        } catch {
            return json(500, ["error": "server_error"])
        }
    }

    /// Afterwards no token of this session is worth anything.
    private func end(_ session: UUID) {
        sessions[session] = nil
        refreshTokens = refreshTokens.filter { $0.value.session != session }
        accessTokens = accessTokens.filter { $0.value.session != session }
    }

    // MARK: The sensitive action

    /// Moves no money. It stands for anything that an app wouldn't let everybody do.
    private func transfer(_ request: HTTPRequest) -> HTTPResponse {
        guard let header = request.authorization else { return unauthorized() }
        let words = header.split(separator: " ", maxSplits: 1, omittingEmptySubsequences: false)
        guard words.count == 2, words[0].lowercased() == "bearer", let token = accessTokens[String(words[1])], token.ends > now()
        else { return unauthorized("invalid_token") }
        guard settings.readsReports else { return json(200, ["result": "done"]) }
        switch (request.device.flatMap(DeviceReport.init) ?? .worst).verdict {
        case .allow:
            return json(200, ["result": "done"])
        case .newSignIn:
            end(token.session)
            // RFC 9470 names this error for a server that wants a new sign-in before it goes on.
            return unauthorized("insufficient_user_authentication")
        case .refuse:
            return json(403, ["error": "device_refused"])
        }
    }

    /// RFC 6750, section 3: a refusal names its reason, unless there was no token at all.
    private func unauthorized(_ error: String? = nil) -> HTTPResponse {
        var answer = json(401, error.map { ["error": $0] } ?? [:])
        answer.headers["WWW-Authenticate"] = error.map { "Bearer error=\"\($0)\"" } ?? "Bearer"
        return answer
    }

    private func json(_ status: Int, _ value: some Encodable) -> HTTPResponse {
        guard let body = try? JSONEncoder().encode(value) else { return HTTPResponse(status: 500) }
        return HTTPResponse(status: status, headers: ["Content-Type": "application/json"], body: body)
    }
}
