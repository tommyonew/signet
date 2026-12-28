import Foundation
import SignetDomain

/// Checks an ID token with the keys that the server publishes now.
package struct IDTokenCheck: IDTokenReader {
    private struct KeyList: Decodable {
        let keys: [ServerKey]
    }

    private let settings: SignInSettings
    private let send: HTTPS.Send

    package init(settings: SignInSettings, send: @escaping HTTPS.Send) {
        self.settings = settings
        self.send = send
    }

    /// The user that the token names, if the token is right.
    package func user(in token: String, nonce: String) async throws(SignInError) -> String {
        let body = try await HTTPS.body(of: URLRequest(url: try settings.address("keys")), send: send)
        guard let list = try? JSONDecoder().decode(KeyList.self, from: body) else { throw .unreadableAnswer }
        return try IDTokenRules(issuer: settings.issuer, clientID: settings.clientID)
            .user(in: token, nonce: nonce, keys: list.keys, now: Date())
    }
}
