import Foundation
import SignetKit

extension SignInSettings {
    private static var address: String {
        #if DEBUG
        // An interface test sends the app to an impostor. The pins stay the same, so the app must notice.
        if let other = UserDefaults.standard.string(forKey: "issuer") { return other }
        #endif
        return "https://localhost:8443"
    }

    /// The test server that `make server` starts on this Mac.
    static let demo = SignInSettings(
        issuer: address, clientID: "signet-demo", callback: "io.github.tommyonew.signet:/callback",
        pins: Set((Bundle.main.object(forInfoDictionaryKey: "SignetPins") as? String ?? "").split(separator: " ").map(String.init)))
}

extension URLRequest {
    /// The sensitive action of the test server. It moves no money.
    static var transfer: URLRequest? {
        guard let address = URL(string: SignInSettings.demo.issuer + "/transfer") else { return nil }
        var request = URLRequest(url: address)
        request.httpMethod = "POST"
        return request
    }
}

extension SignInError {
    /// Whether the user has to sign in again. After the other errors, the session goes on.
    var endsTheSession: Bool {
        [.newSignInNeeded, .sessionEnded, .untrustedIDToken, .nothingStored].contains(self)
    }

    /// What the user reads.
    var message: String {
        switch self {
        case .cancelled: "You closed the sign-in page."
        case .pageNotShown: "The sign-in page could not be opened."
        case .answerFromAnotherSignIn: "This answer belongs to another sign-in, so it was refused. Please try again."
        case .unreadableAnswer: "The server’s answer makes no sense, so it was refused."
        case .untrustedIDToken: "The server’s proof of who you are was refused. If this happens again, check the date and time on this iPhone."
        case .refusedByServer: "The server doesn’t accept your sign-in."
        case .serverNotReached: "The server can’t be reached."
        case .untrustedServer: "This isn’t the server that this app knows, so the app sent it nothing. Somebody may be listening in on this network, or the date on this iPhone is wrong."
        case .untrustedServerAtSignIn: "This isn’t the server that this app knows, so you aren’t signed in. The page where you typed your password may have been a wrong one too. Please change your password from another network."
        case .unusableSettings: "This app wasn’t set up right: its server address or the server’s keys are missing or wrong."
        case .nothingStored: "Your saved sign-in can’t be opened any more. This happens when a face or finger was added or removed. Please sign in again."
        case .notUnlocked: "Your saved sign-in stays locked."
        case .sessionEnded: "Your session has ended. Somebody else may have used your sign-in, so please sign in again."
        case .newSignInNeeded: "The server wants you to sign in again before it goes on. This happens when a debugger looks into the app."
        case .deviceRefused: "The server doesn’t do this for this iPhone, because it looks jailbroken."
        case .notForgotten: "This iPhone didn’t delete your saved sign-in. Please try again."
        }
    }
}
