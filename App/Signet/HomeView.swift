import AuthenticationServices
import SignetKit
import SwiftUI

struct HomeView: View {
    private enum Step {
        case starting, signedOut, signingIn, signedIn(Session)
        /// The phone keeps a sign-in of an earlier start of the app.
        case locked, unlocking, unlocked
        case failed(SignInError)
    }

    @Environment(\.webAuthenticationSession) private var browser
    @State private var step = Step.starting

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
                signOutButton
            case .starting, .signingIn, .unlocking:
                ProgressView()
            case .locked, .failed(.notUnlocked):
                Button("Unlock") { unlock() }
                    .buttonStyle(.borderedProminent)
                signOutButton
            case .unlocked, .failed(.notForgotten):
                signOutButton
            case .signedOut, .failed:
                Button("Sign in") { signIn() }
                    .buttonStyle(.borderedProminent)
            }
        }
        .padding()
        .task {
            guard case .starting = step else { return }
            step = await client.hasStoredSignIn ? .locked : .signedOut
        }
    }

    private var signOutButton: some View {
        Button("Sign out") {
            run { () throws(SignInError) in
                try await client.signOut()
                return .signedOut
            }
        }
        .buttonStyle(.bordered)
    }

    private var message: String {
        switch step {
        case .starting: ""
        case .signedOut: "You are signed out."
        case .signingIn: "Waiting for the sign-in page."
        case .signedIn(let session):
            session.isKept ? "You are signed in." : "You are signed in. This iPhone couldn’t save your sign-in. Please check that it has a passcode and Face ID or Touch ID."
        case .locked: "Your sign-in is saved on this iPhone."
        case .unlocking: "Waiting for Face ID or Touch ID."
        case .unlocked: "Your saved sign-in is open."
        case .failed(let error): error.message
        }
    }

    private func signIn() {
        step = .signingIn
        run { () throws(SignInError) in .signedIn(try await client.signIn(with: browser)) }
    }

    private func unlock() {
        step = .unlocking
        run { () throws(SignInError) in
            _ = try await client.unlock(reason: "Opens your saved sign-in.")
            return .unlocked
        }
    }

    private func run(_ work: @escaping @MainActor () async throws(SignInError) -> Step) {
        Task {
            do throws(SignInError) {
                step = try await work()
            } catch {
                step = .failed(error)
            }
        }
    }
}
