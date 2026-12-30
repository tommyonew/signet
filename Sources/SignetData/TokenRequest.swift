import Foundation
import SignetDomain

/// Asks the server for tokens.
package struct TokenRequest: Sendable {
    private struct Answer: Decodable {
        let access_token: String
        let refresh_token: String
        let id_token: String
        let token_type: String
        let expires_in: Int
    }

    private struct Refusal: Decodable {
        let error: String
    }

    private let settings: SignInSettings
    private let send: HTTPS.Send

    package init(settings: SignInSettings, send: @escaping HTTPS.Send) {
        self.settings = settings
        self.send = send
    }

    /// Swaps the code of a sign-in for tokens.
    package func tokens(for code: String, proof: ProofKey) async throws(SignInError) -> Tokens {
        let start = ContinuousClock.now
        let (status, body) = try await ask([
            "grant_type": "authorization_code",
            "code": code,
            "client_id": settings.clientID,
            "redirect_uri": settings.callback,
            "code_verifier": proof.verifier,
        ])
        guard status == 200 else { throw .refusedByServer }
        return try Self.tokens(in: body, askedAt: start)
    }

    /// Swaps a refresh token for new tokens. The old one is spent then, also if the answer gets lost on its way.
    package func tokens(refreshing token: String) async throws(SignInError) -> Tokens {
        let start = ContinuousClock.now
        let (status, body) = try await ask([
            "grant_type": "refresh_token",
            "refresh_token": token,
            "client_id": settings.clientID,
        ])
        // RFC 6749 names this error for a token that is spent, unknown or too old. Any other refusal may pass.
        if status == 400, StrictJSON.read(Refusal.self, from: body)?.error == "invalid_grant" { throw .sessionEnded }
        guard status == 200 else { throw .refusedByServer }
        return try Self.tokens(in: body, askedAt: start)
    }

    private func ask(_ fields: KeyValuePairs<String, String>) async throws(SignInError) -> (status: Int?, body: Data) {
        var request = URLRequest(url: try settings.address("token"))
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data(Form.write(fields).utf8)
        return try await HTTPS.answer(to: request, send: send)
    }

    /// - Parameter start: when the app asked. The life of the access token is counted from there, because the app can't
    ///   know when the server answered. So it ends a little too early here, and never too late.
    private static func tokens(in body: Data, askedAt start: ContinuousClock.Instant) throws(SignInError) -> Tokens {
        guard let answer = StrictJSON.read(Answer.self, from: body),
              answer.token_type.lowercased() == "bearer", answer.expires_in >= 0,
              !answer.access_token.isEmpty, !answer.refresh_token.isEmpty, !answer.id_token.isEmpty
        else { throw .unreadableAnswer }
        return Tokens(
            access: answer.access_token, refresh: answer.refresh_token, id: answer.id_token,
            end: start + .seconds(answer.expires_in))
    }
}
