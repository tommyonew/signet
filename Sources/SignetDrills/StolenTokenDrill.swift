import SignetData
import SignetDomain
import SignetKit

extension Drill {
    /// Somebody has copied Ayu's refresh token, and uses it after the app has. The server can't tell which of the two is
    /// the thief, so it ends the session for both. The defence is the server's, and so is the weakened version.
    static let stolenToken = Drill(
        id: "D4", title: "Uses a stolen refresh token after the app has used it", weakness: "on a server that accepts spent tokens",
        attacks: [Attack(name: "a spent refresh token", defence: "the server ended the whole session", make: useStolenToken)])

    @MainActor
    private static func useStolenToken(_ version: Version) async -> Outcome {
        let settings = version == .real ? SignInSettings.testServer : .forgetfulServer
        let phone = ModelPhone()
        let client = SignetClient(settings: settings, vault: Vault(settings: settings, store: phone), send: HTTPS.app.send)
        let session: Session, stolen: String
        do throws(SignInError) {
            session = try await client.signIn { page, _ in try await Visitor.ayu.signIn(on: page) }
            stolen = await session.tokens.refresh
            guard try await session.keeper.newTokens().refresh != stolen else { return .unclear("the app got the same refresh token again") }
        } catch {
            return .unclear("Ayu couldn't sign in and refresh: \(error)")
        }

        do throws(SignInError) {
            // The thief has no app, so this goes to the server without one.
            _ = try await TokenRequest(settings: settings, send: HTTPS.outsideTheApp.send).tokens(refreshing: stolen)
            return .succeeded
        } catch .sessionEnded {
        } catch {
            return .unclear("stopped by something else: \(error)")
        }

        // The thief could also have been first. So the token that the app holds must be worthless too.
        do throws(SignInError) {
            try await session.keeper.newTokens()
            return .unclear("the thief was refused, but the session goes on")
        } catch .sessionEnded {
        } catch {
            return .unclear("the app's refresh was stopped by something else: \(error)")
        }
        guard await phone.contents.isEmpty else { return .unclear("the phone still keeps a token of the ended session") }
        do throws(SignInError) {
            let again = try await client.signIn { page, _ in try await Visitor.ayu.signIn(on: page) }
            return again.user == Visitor.ayu.name ? .refused : .unclear("somebody else is signed in")
        } catch {
            return .unclear("Ayu can't sign in again: \(error)")
        }
    }
}
