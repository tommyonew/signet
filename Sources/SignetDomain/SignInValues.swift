/// The values that belong to one sign-in and to no other.
package struct SignInValues: Sendable, Hidden {
    /// Comes back with the answer, and shows that the answer belongs to this sign-in.
    package let state: String
    /// Comes back inside the ID token, and shows that the token belongs to this sign-in.
    package let nonce: String
    package let proof: ProofKey

    package init(state: String, nonce: String, proof: ProofKey) {
        self.state = state
        self.nonce = nonce
        self.proof = proof
    }

    /// New values from the system's random source.
    package init() {
        self.init(state: Random.text(), nonce: Random.text(), proof: ProofKey(verifier: Random.text()))
    }
}
