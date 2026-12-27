import Foundation

/// One sign-in, from the address of its page to the code in its answer.
package struct SignInAttempt: Sendable {
    package let settings: SignInSettings
    package let values: SignInValues
    /// The address of the sign-in page.
    package let page: URL
    package let callbackScheme: String

    package init(settings: SignInSettings, values: SignInValues) throws(SignInError) {
        guard let page = URL(string: settings.issuer) else { throw .unusableSettings }
        self.settings = settings
        self.values = values
        self.page = page
        callbackScheme = ""
    }

    /// The code in an answer, if the answer belongs to this sign-in.
    package func code(from answer: URL) throws(SignInError) -> String { "" }
}
