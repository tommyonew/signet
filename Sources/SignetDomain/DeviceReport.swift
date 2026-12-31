/// Reads the four signs that a phone was changed or that somebody watches the app. Each sign is read anew every time.
package protocol DeviceSigns: Sendable {
    /// Files of known jailbreak tools.
    var hasToolFiles: Bool { get }
    /// The app could write outside its sandbox.
    var leavesItsSandbox: Bool { get }
    /// Libraries in the app that a known tool put there.
    var hasInjectedLibraries: Bool { get }
    var hasDebugger: Bool { get }
}

/// What the library saw, for the server. The library decides nothing with it, because a changed app could change that
/// decision too. For the same reason the server can't rely on the report: a changed app can send a clean one.
package struct DeviceReport: Sendable {
    /// The header that carries it.
    package static let header = "Signet-Device"
    package let text: String

    package init(_ device: any DeviceSigns) {
        let signs = [
            ("files", device.hasToolFiles), ("sandbox", device.leavesItsSandbox),
            ("libraries", device.hasInjectedLibraries), ("debugger", device.hasDebugger),
        ]
        text = signs.map { $0 + "=" + ($1 ? "yes" : "no") }.joined(separator: "; ")
    }
}
