import AuthenticationServices
import SignetKit
import SwiftUI

struct HomeView: View {
    private enum Step {
        case signedOut, signingIn, signedIn(Session), failed(SignInError)
    }

    @Environment(\.webAuthenticationSession) private var browser
    @State private var step = Step.signedOut

    private let client = SignetClient(settings: .demo)

    var body: some View {
        VStack(spacing: 24) {
            Text("Signet")
                .font(.largeTitle.bold())
                .accessibilityAddTraits(.isHeader)
            Text(message)
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
                .accessibilityIdentifier("message")
            switch step {
            case .signedIn(let session):
                Text("User: \(session.user)")
                Button("Sign out") { step = .signedOut }
                    .buttonStyle(.bordered)
            case .signingIn:
                ProgressView()
            case .signedOut, .failed:
                Button("Sign in") { signIn() }
                    .buttonStyle(.borderedProminent)
            }
        }
        .padding()
    }

    private var message: String {
        switch step {
        case .signedOut: "You are signed out."
        case .signingIn: "Waiting for the sign-in page."
        case .signedIn: "You are signed in."
        case .failed(let error): error.message
        }
    }

    private func signIn() {
        step = .signingIn
        Task {
            do throws(SignInError) {
                step = .signedIn(try await client.signIn(with: browser))
            } catch {
                step = .failed(error)
            }
        }
    }
}
