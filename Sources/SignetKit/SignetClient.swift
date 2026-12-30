import AuthenticationServices
import Foundation
import SignetData
import SignetDomain
import SwiftUI

public typealias SignInSettings = SignetDomain.SignInSettings
public typealias SignInError = SignetDomain.SignInError

/// A signed-in user. It describes itself without its tokens.
public struct Session: Sendable, Hidden {
    /// The server's name for the user, from the checked ID token.
    public let user: String
    package let tokens: Tokens
}

/// Signs users in.
public struct SignetClient: Sendable {
    /// Shows a page and returns the address that it sends the browser to.
    package typealias Browser = @MainActor (_ page: URL, _ callbackScheme: String) async throws -> URL

    private let settings: SignInSettings
    private let newValues: @Sendable () -> SignInValues
    private let reader: any IDTokenReader
    private let send: HTTPS.Send

    public init(settings: SignInSettings) {
        self.init(settings: settings, send: HTTPS.shared.send)
    }

    /// Without another `reader`, every ID token goes through `IDTokenCheck`.
    package init(
        settings: SignInSettings, newValues: @escaping @Sendable () -> SignInValues = { SignInValues() },
        reader: (any IDTokenReader)? = nil, send: @escaping HTTPS.Send
    ) {
        self.settings = settings
        self.newValues = newValues
        self.reader = reader ?? IDTokenCheck(settings: settings, send: send)
        self.send = send
    }

    /// Opens the sign-in page in the system's browser and waits until the user has signed in.
    ///
    /// The app never sees the page or the password. The browser shares no cookies with Safari, so each sign-in asks
    /// for the password again.
    /// - Parameter browser: SwiftUI's `webAuthenticationSession` from the environment.
    @MainActor
    public func signIn(with browser: WebAuthenticationSession) async throws(SignInError) -> Session {
        try await signIn { page, scheme in
            try await browser.authenticate(using: page, callbackURLScheme: scheme, preferredBrowserSession: .ephemeral)
        }
    }

    @MainActor
    package func signIn(opening browser: Browser) async throws(SignInError) -> Session {
        let attempt = try SignInAttempt(settings: settings, values: newValues())
        let answer: URL
        do {
            answer = try await browser(attempt.page, attempt.callbackScheme)
        } catch is CancellationError {
            throw .cancelled
        } catch let error as ASWebAuthenticationSessionError where error.code == .canceledLogin {
            throw .cancelled
        } catch {
            throw .pageNotShown
        }
        let code = try attempt.code(from: answer)
        let tokens = try await TokenRequest(settings: settings, send: send).tokens(for: code, proof: attempt.values.proof)
        return Session(user: try await reader.user(in: tokens.id, nonce: attempt.values.nonce), tokens: tokens)
    }
}
