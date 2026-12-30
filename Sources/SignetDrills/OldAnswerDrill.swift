import Foundation
import SignetData
import SignetDomain
import SignetKit

extension Drill {
    /// The attacker keeps an answer of an earlier sign-in, made as Bima, and sends it into a new one. If the app took
    /// it, the user would work in the attacker's account without knowing it.
    static let oldAnswer = Drill(
        id: "D3", title: "Replays an old sign-in answer", weakness: "with the same secret values in every sign-in",
        attacks: [
            Attack(name: "an old code", defence: "its state belongs to another sign-in", make: replayCode),
            Attack(name: "an old ID token", defence: "its nonce belongs to another sign-in", make: replayToken),
        ])

    /// The real library makes new values for every sign-in. The weakened one always uses the same.
    private static func client(_ version: Version, send: @escaping HTTPS.Send) -> SignetClient {
        let vault = Vault(settings: .testServer, store: ModelPhone())
        switch version {
        case .real:
            return SignetClient(settings: .testServer, vault: vault, send: send)
        case .weakened:
            let always = SignInValues()
            return SignetClient(settings: .testServer, newValues: { always }, vault: vault, send: send)
        }
    }

    /// Sends the address that the page gave at the end of the earlier sign-in.
    @MainActor
    private static func replayCode(_ version: Version) async -> Outcome {
        let client = client(version, send: HTTPS.shared.send)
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

        return await outcome(refusal: .answerFromAnotherSignIn) { () throws(SignInError) in
            try await client.signIn { _, _ in oldAnswer }
        }
    }

    /// Sends the server's old answer with the tokens, while Ayu signs in.
    @MainActor
    private static func replayToken(_ version: Version) async -> Outcome {
        let kept = Kept()
        let client = client(version, send: TokenAnswer.changed { await kept.firstOf($0) })
        do throws(SignInError) {
            // The library takes this answer now, so later only its age can be wrong.
            let session = try await client.signIn { page, _ in try await Visitor.bima.signIn(on: page) }
            guard session.user == Visitor.bima.name else { return .unclear("the first sign-in names somebody else") }
        } catch {
            return .unclear("the first sign-in failed: \(error)")
        }
        return await outcome(refusal: .untrustedIDToken) { () throws(SignInError) in
            try await client.signIn { page, _ in try await Visitor.ayu.signIn(on: page) }
        }
    }

    /// The attack has succeeded if the app now works in Bima's account.
    @MainActor
    private static func outcome(refusal: SignInError, of signIn: @MainActor () async throws(SignInError) -> Session) async -> Outcome {
        do throws(SignInError) {
            return try await signIn().user == Visitor.bima.name ? .succeeded : .unclear("the old answer was not used")
        } catch {
            return error == refusal ? .refused : .unclear("stopped by something else: \(error)")
        }
    }
}

/// Keeps the first answer, and gives it every time.
private actor Kept {
    private var first: Data?

    func firstOf(_ answer: Data) -> Data {
        let kept = first ?? answer
        first = kept
        return kept
    }
}
