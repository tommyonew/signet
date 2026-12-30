/// Why a sign-in ended without a session. No case carries text from outside, so none can carry a code or a token.
public enum SignInError: Error, Equatable, Sendable, CaseIterable {
    /// The user closed the sign-in page.
    case cancelled
    /// The sign-in page could not be shown.
    case pageNotShown
    /// The answer belongs to another sign-in, perhaps an old one that somebody sends again.
    case answerFromAnotherSignIn
    /// The answer has not the form that it should have.
    case unreadableAnswer
    /// The ID token isn't one that this server signed for this app and this sign-in, or its time has passed.
    case untrustedIDToken
    case refusedByServer
    case serverNotReached
    /// The settings hold no `https` address or no usable callback address.
    case unusableSettings
}
