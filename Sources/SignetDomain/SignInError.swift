/// Why there is no session, or why one didn't end. No case carries text from outside, so none can carry a code or a token.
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
    /// No sign-in is stored that this phone can open: there never was one, or a face or finger was added or removed
    /// since. The user has to sign in again.
    case nothingStored
    /// The stored sign-in stays locked, because the face didn't match or the user closed the question. It is still there.
    case notUnlocked
    /// The session is over, and the user has to sign in again. The server ends it when a refresh token comes back
    /// that was used before, because then somebody has a copy. A sign-out or a newer sign-in ends it too.
    case sessionEnded
    /// The phone didn't delete the stored sign-in.
    case notForgotten
}
