import Foundation
import SignetData
import SignetDomain
import SignetKit

extension Drill {
    /// The attacker keeps the answer of an earlier sign-in, made as somebody else, and sends it into a new one.
    /// If the app took it, the user would work in the attacker's account without knowing it.
    static let oldAnswer = Drill(
        id: "D3",
        attack: "Replays an old sign-in answer",
        defence: "its state belongs to another sign-in",
        weakness: "with the same secret values in every sign-in"
    ) { version in
        let client: SignetClient
        switch version {
        case .real:
            client = SignetClient(settings: .testServer)
        case .weakened:
            let always = SignInValues()
            client = SignetClient(settings: .testServer, newValues: { always }, send: HTTPS.shared.send)
        }

        var oldAnswer: URL?
        do throws(SignInError) {
            _ = try await client.signIn { page, _ in
                oldAnswer = try await Visitor.bima.signIn(on: page)
                // The app never gets this answer, so its code is still good.
                throw CancellationError()
            }
        } catch .cancelled {
        } catch {
            return .unclear("the first sign-in failed: \(error)")
        }
        guard let oldAnswer else { return .unclear("the attacker got no answer to keep") }

        do throws(SignInError) {
            _ = try await client.signIn { _, _ in oldAnswer }
            return .succeeded
        } catch .answerFromAnotherSignIn {
            return .refused
        } catch {
            return .unclear("stopped by something else: \(error)")
        }
    }
}
