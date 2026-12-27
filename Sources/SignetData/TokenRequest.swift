import Foundation
import SignetDomain

/// Swaps the code of a sign-in for tokens.
package struct TokenRequest: Sendable {
    private struct Answer: Decodable {
        let access_token: String
        let refresh_token: String
        let id_token: String
        let token_type: String
    }

    private let settings: SignInSettings
    private let send: HTTPS.Send

    package init(settings: SignInSettings, send: @escaping HTTPS.Send) {
        self.settings = settings
        self.send = send
    }

    package func tokens(for code: String, proof: ProofKey) async throws(SignInError) -> Tokens {
        var request = URLRequest(url: try settings.address("token"))
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data(Form.write([
            "grant_type": "authorization_code",
            "code": code,
            "client_id": settings.clientID,
            "redirect_uri": settings.callback,
            "code_verifier": proof.verifier,
        ]).utf8)

        let body: Data, response: URLResponse
        do {
            (body, response) = try await send(request)
        } catch {
            throw Task.isCancelled ? .cancelled : .serverNotReached
        }
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw .refusedByServer }
        // The decoder's own error could quote the answer, so it goes no further.
        guard let answer = try? JSONDecoder().decode(Answer.self, from: body),
              answer.token_type.lowercased() == "bearer",
              !answer.access_token.isEmpty, !answer.refresh_token.isEmpty, !answer.id_token.isEmpty
        else { throw .unreadableAnswer }
        return Tokens(access: answer.access_token, refresh: answer.refresh_token, id: answer.id_token)
    }
}
