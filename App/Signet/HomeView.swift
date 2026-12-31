import AuthenticationServices
import SignetKit
import SwiftUI

struct HomeView: View {
    private enum Step {
        case starting, signedOut, signingIn, signedIn(Session)
        /// The phone keeps a sign-in of an earlier start of the app.
        case locked, unlocking, unlocked(Session)
        /// The phone may still keep the sign-in, and then the user can try again.
        case failed(SignInError, isStored: Bool)
    }

    @Environment(\.webAuthenticationSession) private var browser
    @State private var step = Step.starting
    /// What became of the sensitive action.
    @State private var result = ""
    @State private var isTransferring = false
    /// Counts the sign-outs, so that a late answer doesn't show up in the next session.
    @State private var signOuts = 0

    /// One for as long as the app runs, also when SwiftUI makes this view again.
    private static let client = SignetClient(settings: .demo)
    private var client: SignetClient { Self.client }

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
            case .signedIn(let session), .unlocked(let session):
                Text("User: \(session.user)")
                Button("Transfer") { transfer(in: session) }
                    .buttonStyle(.borderedProminent)
                    .disabled(isTransferring)
                if !result.isEmpty {
                    Text(result)
                        .multilineTextAlignment(.center)
                        .accessibilityIdentifier("result")
                }
                signOutButton
            case .starting, .signingIn, .unlocking:
                ProgressView()
            case .locked, .failed(_, isStored: true):
                Button("Unlock") { unlock() }
                    .buttonStyle(.borderedProminent)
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
            step = .starting
            signOuts += 1
            isTransferring = false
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
        case .signedIn(let session): "You are signed in." + warning(for: session)
        case .locked: "Your sign-in is saved on this iPhone."
        case .unlocking: "Opening your saved sign-in."
        case .unlocked(let session): "Your saved sign-in is open." + warning(for: session)
        case .failed(let error, _): error.message
        }
    }

    private func warning(for session: Session) -> String {
        session.isKept ? "" : " This iPhone couldn’t save your sign-in for the next time. Please check that it has a passcode and Face ID or Touch ID."
    }

    private func signIn() {
        result = ""
        step = .signingIn
        run { () throws(SignInError) in .signedIn(try await client.signIn(with: browser)) }
    }

    private func unlock() {
        result = ""
        step = .unlocking
        run { () throws(SignInError) in
            .unlocked(try await client.unlock(reason: "Opens your saved sign-in."))
        }
    }

    /// The library reports what it saw on this phone, and the server decides.
    private func transfer(in session: Session) {
        guard let request = URLRequest.transfer else { return }
        result = ""
        isTransferring = true
        let before = signOuts
        Task {
            let text: String, next: Step?
            do throws(SignInError) {
                let status = try await session.send(request).status
                text = status == 200 ? "The server did it. No money moved, because this is a test." : "The server didn’t do it (\(status))."
                next = nil
            } catch {
                text = error.message
                next = error.endsTheSession ? .failed(error, isStored: await client.hasStoredSignIn) : nil
            }
            // If the user has signed out meanwhile, this isn't about the session on the screen any more.
            guard signOuts == before else { return }
            isTransferring = false
            result = text
            if let next { step = next }
        }
    }

    private func run(_ work: @escaping @MainActor () async throws(SignInError) -> Step) {
        Task {
            do throws(SignInError) {
                step = try await work()
            } catch {
                step = .failed(error, isStored: await client.hasStoredSignIn)
            }
        }
    }
}
