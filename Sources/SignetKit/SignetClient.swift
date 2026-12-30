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
    /// Whether the phone keeps the sign-in for the next start of the app. It can't do that without a passcode, or
    /// without Face ID or Touch ID.
    public let isKept: Bool
    package let tokens: Tokens
}

/// A sign-in of an earlier start of the app. It describes itself without its token.
public struct StoredSignIn: Sendable, Hidden {
    package let refresh: String
}

/// Signs users in.
public struct SignetClient: Sendable {
    /// Shows a page and returns the address that it sends the browser to.
    package typealias Browser = @MainActor (_ page: URL, _ callbackScheme: String) async throws -> URL

    private let settings: SignInSettings
    private let newValues: @Sendable () -> SignInValues
    package let reader: any IDTokenReader
    package let vault: Vault
    private let send: HTTPS.Send

    /// Keeps the sign-in in the Keychain, behind Face ID or Touch ID. For Face ID, the app's `Info.plist` must say why, under
    /// `NSFaceIDUsageDescription`.
    public init(settings: SignInSettings) {
        self.init(settings: settings, vault: Vault(settings: settings, store: Keychain()), send: HTTPS.shared.send)
    }

    /// Without another `reader`, every ID token goes through `IDTokenCheck`.
    package init(
        settings: SignInSettings, newValues: @escaping @Sendable () -> SignInValues = { SignInValues() },
        reader: (any IDTokenReader)? = nil, vault: Vault, send: @escaping HTTPS.Send
    ) {
        self.settings = settings
        self.newValues = newValues
        self.reader = reader ?? IDTokenCheck(settings: settings, send: send)
        self.vault = vault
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
        let user = try await reader.user(in: tokens.id, nonce: attempt.values.nonce)
        // Only now is it clear who signed in, so nothing is stored before.
        return Session(user: user, isKept: try await vault.keep(tokens.refresh), tokens: tokens)
    }

    /// Whether the phone keeps a sign-in of an earlier start of the app. It asks the user for nothing.
    public var hasStoredSignIn: Bool {
        get async { await vault.holdsToken }
    }

    /// Opens the stored sign-in with a face or finger that was enrolled when the user signed in.
    /// - Parameter reason: tells the user why the phone asks. It should be short and not name the app.
    public func unlock(reason: String) async throws(SignInError) -> StoredSignIn {
        StoredSignIn(refresh: try await vault.token(reason: reason))
    }

    /// Forgets the stored sign-in.
    public func signOut() async throws(SignInError) {
        try await vault.forget()
    }
}
