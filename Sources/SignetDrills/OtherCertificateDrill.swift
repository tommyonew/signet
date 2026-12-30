import Foundation
import SignetData
import SignetDomain
import SignetKit

extension Drill {
    /// Somebody leads the app to their own server while Ayu is signed in. Its certificate is for the right name and from
    /// an authority that the phone trusts, so the phone's own check lets it pass. Whoever gets the app's refresh token
    /// there has Ayu's session.
    static let otherCertificate = Drill(
        id: "D1", title: "Swaps the server’s certificate for one the phone also trusts", weakness: "with only the phone’s own check",
        attacks: [Attack(name: "another trusted certificate", defence: "the app doesn’t know its key, and nothing was sent", make: swapServer)])

    @MainActor
    private static func swapServer(_ version: Version) async -> Outcome {
        let send = switch version {
        // The network of a client that is made as every app makes it.
        case .real: SignetClient(settings: .testServer).send
        case .weakened: HTTPS(check: AnyTrustedKey()).send
        }
        let road = Road(), phone = ModelPhone()
        let client = SignetClient(settings: .testServer, vault: Vault(settings: .testServer, store: phone)) { request in
            try await send(road.leads(request))
        }
        let session: Session
        do throws(SignInError) {
            session = try await client.signIn { page, _ in try await Visitor.ayu.signIn(on: page) }
        } catch {
            return .unclear("Ayu couldn't sign in on the right server: \(error)")
        }

        await road.turns(toImpostor: true)
        // Another part of the app has talked to the impostor already. The phone trusts it, and iOS may remember the connection.
        // The library must refuse it all the same.
        guard let keys = try? SignInSettings.testServer.address("keys"),
              let (_, answer) = try? await HTTPS.outsideTheApp.send(road.leads(URLRequest(url: keys))),
              (answer as? HTTPURLResponse)?.statusCode == 200 else { return .unclear("no impostor answers that the phone trusts") }

        do throws(SignInError) {
            try await session.keeper.newTokens()
            return .succeeded
        } catch .untrustedServer {
        } catch {
            return .unclear("stopped by something else: \(error)")
        }

        // The impostor is the same server behind another certificate, so a refresh token that it got would be spent now.
        // If the token still works on the right server, it was never sent. The user also goes on without a new sign-in.
        await road.turns(toImpostor: false)
        do throws(SignInError) {
            try await session.keeper.newTokens()
            return .refused
        } catch {
            return .unclear("the refresh token was sent, or the app can't go on: \(error)")
        }
    }
}

/// Where the requests to the test server end up. The attacker changes that, and the app doesn't notice.
private actor Road {
    private var isTurned = false

    func turns(toImpostor isTurned: Bool) { self.isTurned = isTurned }

    func leads(_ request: URLRequest) -> URLRequest {
        guard isTurned, let address = request.url, var parts = URLComponents(url: address, resolvingAgainstBaseURL: false) else { return request }
        parts.port = 8445
        var other = request
        other.url = parts.url
        return other
    }
}
