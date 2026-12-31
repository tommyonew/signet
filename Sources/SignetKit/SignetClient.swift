import AuthenticationServices
import Foundation
import SignetData
import SignetDomain
import SwiftUI

public typealias SignInSettings = SignetDomain.SignInSettings
public typealias SignInError = SignetDomain.SignInError

/// What the server answered to a request of the app. It describes itself without its contents.
public struct ServerAnswer: Sendable, Hidden {
    /// The HTTP status.
    public let status: Int
    public let body: Data
}

/// A signed-in user. It describes itself without its tokens.
public struct Session: Sendable, Hidden {
    /// The server's name for the user, from the checked ID token.
    public let user: String
    /// Whether the phone kept the sign-in when this session began. It can't do that without a passcode, or without
    /// Face ID or Touch ID. `SignetClient.hasStoredSignIn` says how it is now.
    public let isKept: Bool
    package let keeper: TokenKeeper
    let requests: ServerRequests

    /// The access token for your requests to the server. It stays in memory. If it is about to end, this fetches a new
    /// one first, and ten calls at once send one request.
    public func accessToken() async throws(SignInError) -> String {
        try await keeper.accessToken()
    }

    /// Sends a request to your server, only if its key is one that the app knows. The request gets the access token and a
    /// report of what the library saw on this phone. The server decides what the phone may do.
    ///
    /// Every answer comes back, whatever its status is, but for three refusals. `newSignInNeeded` and `deviceRefused` are
    /// thrown at once. If the server doesn't take the access token any more, the request goes out a second time with a new
    /// one. Only if the server refuses that one too, this throws `refusedByServer`.
    /// - Parameter request: its address must be on the same server as `SignInSettings.issuer`, or this throws
    ///   `unusableSettings`. A body belongs in `httpBody`.
    public func send(_ request: URLRequest) async throws(SignInError) -> ServerAnswer {
        try await requests.send(request, with: keeper)
    }

    package var tokens: Tokens {
        get async { await keeper.tokens }
    }
}

/// Signs users in. Use one client for each server, and keep it for as long as the app runs, because it makes sure that
/// there is one session at a time.
public struct SignetClient: Sendable {
    /// Shows a page and returns the address that it sends the browser to.
    package typealias Browser = @MainActor (_ page: URL, _ callbackScheme: String) async throws -> URL

    private let settings: SignInSettings
    private let newValues: @Sendable () -> SignInValues
    package let reader: any IDTokenReader
    package let vault: Vault
    package let device: any DeviceSigns
    package let send: HTTPS.Send
    private let current: CurrentSession

    /// Keeps the sign-in in the Keychain, behind Face ID or Touch ID. For Face ID, the app's `Info.plist` must say why, under
    /// `NSFaceIDUsageDescription`.
    public init(settings: SignInSettings) {
        self.init(settings: settings, vault: Vault(settings: settings, store: Keychain()), send: HTTPS(check: PinCheck(pins: settings.pins)).send)
    }

    /// Without another `reader`, every ID token goes through `IDTokenCheck`. Without another `device`, the signs are the real ones.
    package init(
        settings: SignInSettings, newValues: @escaping @Sendable () -> SignInValues = { SignInValues() },
        reader: (any IDTokenReader)? = nil, vault: Vault, device: any DeviceSigns = DeviceReadings(), send: @escaping HTTPS.Send
    ) {
        self.settings = settings
        self.newValues = newValues
        self.reader = reader ?? IDTokenCheck(settings: settings, send: send)
        self.vault = vault
        self.device = device
        self.send = send
        current = CurrentSession(vault: vault, requests: ServerRequests(settings: settings, device: device, send: send))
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
        let tokens: Tokens, user: String
        do throws(SignInError) {
            tokens = try await request.tokens(for: code, proof: attempt.values.proof)
            user = try await reader.user(in: tokens.id, nonce: attempt.values.nonce)
        } catch {
            throw error == .untrustedServer ? .untrustedServerAtSignIn : error
        }
        // Only now is it clear who signed in, so nothing is stored before.
        let keeper = try await current.begin(storing: tokens.refresh) { [request, reader, vault] in
            TokenKeeper(tokens: tokens, user: user, isStored: $0, request: request, reader: reader, vault: vault)
        }
        return await current.session(of: user, keeper)
    }

    private var request: TokenRequest { TokenRequest(settings: settings, send: send) }

    /// Whether the phone keeps a sign-in of an earlier start of the app. It asks the user for nothing.
    public var hasStoredSignIn: Bool {
        get async { await vault.holdsToken }
    }

    /// Opens the stored sign-in with a face or finger that was enrolled when the user signed in, and fetches new tokens.
    /// If the session is still running, it goes on as it is.
    /// - Parameter reason: tells the user why the phone asks. It should be short and not name the app.
    public func unlock(reason: String) async throws(SignInError) -> Session {
        try await current.unlock(reason: reason) { [request, reader, vault] in
            TokenKeeper(stored: $0, request: request, reader: reader, vault: vault)
        }
    }

    /// Ends the session in the app and forgets the stored sign-in. The server isn't told.
    public func signOut() async throws(SignInError) {
        try await current.end()
    }
}
