import Foundation
import Security
import SignetData
import SignetDomain

/// The weakened check: like most apps, it takes every server that the phone trusts.
package struct AnyTrustedKey: ServerCheck {
    package init() {}

    package func accepts(_ trust: SecTrust) -> Bool { SecTrustEvaluateWithError(trust, nil) }
}

extension HTTPS {
    /// How the drills use the network where the pins don't matter: as a browser, or as an attacker.
    static let outsideTheApp = HTTPS(check: AnyTrustedKey())
    /// The network as an app gets it.
    static let app = HTTPS(check: PinCheck(pins: SignInSettings.testServer.pins))
}
