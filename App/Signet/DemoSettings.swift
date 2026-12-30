import SignetKit

extension SignInSettings {
    /// The test server that `make server` starts on this Mac.
    static let demo = SignInSettings(
        issuer: "https://localhost:8443", clientID: "signet-demo", callback: "io.github.tommyonew.signet:/callback")
}

extension SignInError {
    /// What the user reads.
    var message: String {
        switch self {
        case .cancelled: "You closed the sign-in page."
        case .pageNotShown: "The sign-in page could not be opened."
        case .answerFromAnotherSignIn: "This answer belongs to another sign-in, so it was refused. Please try again."
        case .unreadableAnswer: "The server’s answer makes no sense, so it was refused."
        case .untrustedIDToken: "The server’s proof of who you are was refused. If this happens again, check the date and time on this iPhone."
        case .refusedByServer: "The server refused the sign-in."
        case .serverNotReached: "The server can’t be reached."
        case .unusableSettings: "This app’s server address is wrong."
        case .nothingStored: "Your saved sign-in can’t be opened any more. This happens when a face or finger was added or removed. Please sign in again."
        case .notUnlocked: "Your saved sign-in stays locked."
        case .sessionEnded: "Your session has ended. Somebody else may have used your sign-in, so please sign in again."
        case .notForgotten: "This iPhone didn’t delete your saved sign-in. Please try again."
        }
    }
}
