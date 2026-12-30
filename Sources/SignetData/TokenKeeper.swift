import SignetDomain

/// The tokens of one session, in memory. It swaps them for new ones when that is needed, and never twice at once: a
/// second request with the same refresh token would look like a thief's, and the server would end the session.
package actor TokenKeeper: Hidden {
    /// So long before its end an access token counts as too old, because a request takes time.
    private static let margin = Duration.seconds(30)

    private let request: TokenRequest
    private let reader: any IDTokenReader
    private let vault: Vault
    /// Whether the phone keeps the refresh token.
    package private(set) var isStored: Bool
    private var refresh: Task<Result<Tokens, SignInError>, Never>?
    /// Deletes the stored sign-in after the server has ended the session.
    private var closing: Task<Void, Never>?
    /// Why the session is over. Then no token leaves this object any more.
    private var end: SignInError?

    /// Nil until the first refresh of a stored sign-in has shown whose it is.
    package private(set) var user: String?
    package private(set) var tokens: Tokens
    private var tooOld: ContinuousClock.Instant

    package init(tokens: Tokens, user: String, isStored: Bool, request: TokenRequest, reader: any IDTokenReader, vault: Vault) {
        self.tokens = tokens
        self.user = user
        self.isStored = isStored
        self.request = request
        self.reader = reader
        self.vault = vault
        tooOld = tokens.end - Self.margin
    }

    /// Begins with a refresh token from the vault, and nothing else.
    package init(stored token: String, request: TokenRequest, reader: any IDTokenReader, vault: Vault) {
        tokens = Tokens(access: "", refresh: token, id: "", end: .now)
        isStored = true
        self.request = request
        self.reader = reader
        self.vault = vault
        tooOld = .now
    }

    package var isOver: Bool { end != nil }

    /// An access token that is still good for a while.
    package func accessToken() async throws(SignInError) -> String {
        if let end { throw end }
        guard .now >= tooOld else { return tokens.access }
        return try await newTokens().access
    }

    /// Another access token than the one that the server just refused.
    package func accessToken(insteadOf refused: String) async throws(SignInError) -> String {
        if let end { throw end }
        // Another request may have fetched a new one already.
        guard tokens.access == refused else { return try await accessToken() }
        return try await newTokens().access
    }

    /// Fetches new tokens. Whoever asks while that is going on waits for the same ones.
    @discardableResult
    package func newTokens() async throws(SignInError) -> Tokens {
        if let end { throw end }
        let running = refresh ?? Task { await fetch() }
        refresh = running
        return try await running.value.get()
    }

    /// Ends the session here. A refresh that is going on gives up, and when this returns, it can't store anything any more.
    package func finish() async {
        end = end ?? .sessionEnded
        refresh?.cancel()
        _ = await refresh?.value
        await closing?.value
        tokens = .none
    }

    /// The server wants a new sign-in, so this session is over, and the stored sign-in with it.
    package func serverWantsNewSignIn() async {
        // After a sign-out or another sign-in, the vault isn't this session's any more.
        guard end == nil else { return }
        end = .newSignInNeeded
        refresh?.cancel()
        // `finish` waits for this too, so it can't delete the token of the next sign-in.
        let deletion = Task {
            _ = await refresh?.value
            tokens = .none
            if isStored { try? await vault.forget() }
        }
        closing = deletion
        await deletion.value
    }

    private func fetch() async -> Result<Tokens, SignInError> {
        defer { refresh = nil }
        do throws(SignInError) {
            let new = try await request.tokens(refreshing: tokens.refresh)
            // The old refresh token is spent now, so the new one is taken over even if the server's keys can't be reached
            // for the check below. The access token isn't handed out then, and the next call tries again.
            tokens = new
            tooOld = .now
            if isStored { isStored = try await vault.renew(new.refresh) }
            let name = try await reader.user(in: new.id, nonce: nil)
            // OpenID Connect Core 1.0, section 12.2: it must still be the same user.
            guard user?.isExactly(name) != false else { throw .untrustedIDToken }
            if let end { throw end }
            user = name
            tooOld = new.end - Self.margin
            return .success(new)
        } catch {
            await close(because: error)
            // A sign-out cancels the request, but whoever waits here has to know that the session is over.
            return .failure(end ?? error)
        }
    }

    /// Some errors end the session for good. After the others, another try may work.
    private func close(because error: SignInError) async {
        guard end == nil, [.sessionEnded, .untrustedIDToken, .nothingStored].contains(error) else { return }
        end = error
        tokens = .none
        if isStored { try? await vault.forget() }
    }
}
