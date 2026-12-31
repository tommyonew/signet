import Foundation
import SignetData
import SignetDomain

/// Sends the app's own requests to the server, with the access token and a report about the phone.
struct ServerRequests: Sendable {
    private struct Refusal: Decodable {
        let error: String
    }

    let settings: SignInSettings
    let device: any DeviceSigns
    let send: HTTPS.Send

    func send(_ request: URLRequest, with keeper: TokenKeeper) async throws(SignInError) -> ServerAnswer {
        guard let address = request.url, settings.isOnServer(address) else { throw .unusableSettings }
        let token = try await keeper.accessToken()
        var answer = try await ask(request, token: token)
        if refusal(in: answer, 401) == "invalid_token" {
            answer = try await ask(request, token: try await keeper.accessToken(insteadOf: token))
            // The token is new, so another one wouldn't help.
            if refusal(in: answer, 401) == "invalid_token" { throw .refusedByServer }
        }
        if refusal(in: answer, 401) == "insufficient_user_authentication" {
            await keeper.serverWantsNewSignIn()
            throw .newSignInNeeded
        }
        if refusal(in: answer, 403) == "device_refused" { throw .deviceRefused }
        return answer
    }

    private func ask(_ request: URLRequest, token: String) async throws(SignInError) -> ServerAnswer {
        var request = request
        // Apple reserves this header for its own ways to sign in, and could drop it one day. None of them sends a Bearer token,
        // so there is no other way. The server would then refuse the request.
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        request.setValue(DeviceReport(device).text, forHTTPHeaderField: DeviceReport.header)
        let (status, body) = try await HTTPS.answer(to: request, send: send)
        guard let status else { throw .unreadableAnswer }
        return ServerAnswer(status: status, body: body)
    }

    /// The server's reason. The first two are standard names, from RFC 6750 and RFC 9470.
    private func refusal(in answer: ServerAnswer, _ status: Int) -> String? {
        answer.status == status ? StrictJSON.read(Refusal.self, from: answer.body)?.error : nil
    }
}
