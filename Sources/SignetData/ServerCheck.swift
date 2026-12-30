import Foundation
import Security
import SignetDomain

/// Decides whether a server is the right one, before anything is sent to it.
package protocol ServerCheck: Sendable {
    func accepts(_ trust: SecTrust) -> Bool
}

/// Takes a server only if the phone trusts its certificate and the app knows its key. The phone's own check comes first,
/// so the pins can only refuse more than it does.
package struct PinCheck: ServerCheck {
    private let pins: Set<String>

    package init(pins: Set<String>) { self.pins = pins }

    package func accepts(_ trust: SecTrust) -> Bool {
        guard SecTrustEvaluateWithError(trust, nil), let key = SecTrustCopyKey(trust), let pin = Pin.value(of: key) else { return false }
        return pins.contains(pin)
    }
}
