import CryptoKit
import Foundation

/// The proof key of RFC 7636. The sign-in page sees only the challenge. The verifier stays in the app until it
/// swaps the code for tokens, so a stolen code is worth nothing.
package struct ProofKey: Sendable, Hidden {
    package let verifier: String

    package init(verifier: String) { self.verifier = verifier }

    package var challenge: String { Data(SHA256.hash(data: Data(verifier.utf8))).base64URL }
}
