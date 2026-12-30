import Foundation

/// What the app says about the phone it runs on, such as `files=no; sandbox=no; libraries=no; debugger=no`. It is only
/// as honest as the app, because a changed app can send whatever it likes.
struct DeviceReport {
    enum Verdict { case allow, newSignIn, refuse }

    private enum Sign: String, CaseIterable {
        /// Files of known jailbreak tools.
        case files
        /// The app could write outside its sandbox.
        case sandbox
        /// Libraries in the app that aren't its own.
        case libraries
        case debugger
    }

    private var seen: Set<Sign>

    /// What counts when there is no report, or none that can be read. Otherwise it would pay to leave it out.
    static let worst = DeviceReport(seen: Set(Sign.allCases))

    private init(seen: Set<Sign>) { self.seen = seen }

    /// Nil unless each sign is there exactly once, with a yes or a no, and nothing else.
    init?(_ text: String) {
        seen = []
        var answered: Set<Sign> = []
        for part in text.components(separatedBy: "; ") {
            let words = part.split(separator: "=", omittingEmptySubsequences: false)
            guard words.count == 2, let sign = Sign(rawValue: String(words[0])), answered.insert(sign).inserted else { return nil }
            switch words[1] {
            case "yes": seen.insert(sign)
            case "no": break
            default: return nil
            }
        }
        guard answered.count == Sign.allCases.count else { return nil }
    }

    /// On a jailbroken phone, a new sign-in would help nobody. With a debugger, somebody may have read the tokens, and new
    /// ones need the password.
    var verdict: Verdict {
        if seen.isEmpty { return .allow }
        return seen == [.debugger] ? .newSignIn : .refuse
    }
}
