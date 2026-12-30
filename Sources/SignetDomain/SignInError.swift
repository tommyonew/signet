/// Why there is no session, or why one didn't end. No case carries text from outside, so none can carry a code or a token.
public enum SignInError: Error, Equatable, Sendable, CaseIterable {
    /// The user closed the sign-in page, or the app cancelled the task that waited for the library.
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
    /// The phone doesn't trust the server's certificate, or the app doesn't know its key. The library sent it nothing.
    case untrustedServer
    /// The same at a sign-in, which is worse. The user has just used a sign-in page in the system's browser, and the browser
    /// checks only the certificate. If that page came from the wrong server too, it knows the password now. So tell the
    /// user to change it.
    case untrustedServerAtSignIn
    /// The settings hold no `https` address, no usable callback address, or fewer than two good pins. Or a request with the
    /// access token was meant for another server.
    case unusableSettings
    /// No sign-in is stored that this phone can open: there never was one, or a face or finger was added or removed
    /// since. The user has to sign in again.
    case nothingStored
    /// The stored sign-in stays locked, because the face didn't match or the user closed the question. It is still there.
    case notUnlocked
    /// The session is over, and the user has to sign in again. The server ends it when a refresh token comes back
    /// that was used before, because then somebody has a copy. A sign-out or a newer sign-in ends it too.
    case sessionEnded
    /// The server wants the user to sign in again before it goes on, for example because it heard of a debugger. The session
    /// is over.
    case newSignInNeeded
    /// The server refuses this request from this phone, because it heard of signs of a jailbreak. The session goes on.
    case deviceRefused
    /// The phone didn't delete the stored sign-in.
    case notForgotten
}
