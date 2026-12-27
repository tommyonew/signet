import Foundation
import SignetData
import SignetDomain

public typealias SignInSettings = SignetDomain.SignInSettings
public typealias SignInError = SignetDomain.SignInError

/// A signed-in user.
public struct Session: Sendable {
    package let tokens: Tokens
}

/// Signs users in.
public struct SignetClient: Sendable {
    /// Shows a page and returns the address that it sends the browser to.
    package typealias Browser = @MainActor (_ page: URL, _ callbackScheme: String) async throws -> URL

    package init(
        settings: SignInSettings, newValues: @escaping @Sendable () -> SignInValues = { SignInValues() },
        send: @escaping HTTPS.Send
    ) {}

    @MainActor
    package func signIn(opening browser: Browser) async throws(SignInError) -> Session {
        Session(tokens: Tokens(access: "", refresh: "", id: ""))
    }
}
