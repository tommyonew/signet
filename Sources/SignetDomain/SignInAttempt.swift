import Foundation

/// One sign-in, from the address of its page to the code in its answer.
package struct SignInAttempt: Sendable, Hidden {
    package let values: SignInValues
    /// The address of the sign-in page.
    package let page: URL
    package let callbackScheme: String
    private let callback: URLComponents

    package init(settings: SignInSettings, values: SignInValues) throws(SignInError) {
        guard let callback = settings.callbackParts, let scheme = callback.scheme else { throw .unusableSettings }
        self.callback = callback
        self.values = values
        callbackScheme = scheme
        page = try settings.address("authorize", query: Form.write([
            "response_type": "code",
            "client_id": settings.clientID,
            "redirect_uri": settings.callback,
            "scope": "openid",
            "state": values.state,
            "nonce": values.nonce,
            "code_challenge": values.proof.challenge,
            "code_challenge_method": "S256",
        ]))
    }

    /// The code in an answer, if the answer belongs to this sign-in.
    package func code(from answer: URL) throws(SignInError) -> String {
        guard var address = URLComponents(url: answer, resolvingAgainstBaseURL: false),
              let fields = Form.read(address.percentEncodedQuery ?? "") else { throw .unreadableAnswer }
        address.percentEncodedQuery = nil
        address.scheme = address.scheme?.lowercased()
        guard address == callback else { throw .unreadableAnswer }
        // The state comes first. Nothing else in the answer counts before it is clear whose answer it is.
        guard fields["state"]?.isExactly(values.state) == true else { throw .answerFromAnotherSignIn }
        guard fields["error"] == nil else { throw .refusedByServer }
        guard let code = fields["code"] else { throw .unreadableAnswer }
        return code
    }
}
