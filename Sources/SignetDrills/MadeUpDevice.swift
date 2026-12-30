import os
import SignetDomain

/// A phone with the signs that a drill or a test gives it.
package final class MadeUpDevice: DeviceSigns, CustomStringConvertible {
    private struct Signs {
        var files, sandbox, libraries, debugger: Bool
    }

    private let signs: OSAllocatedUnfairLock<Signs>

    package init(files: Bool = false, sandbox: Bool = false, libraries: Bool = false, debugger: Bool = false) {
        signs = OSAllocatedUnfairLock(initialState: Signs(files: files, sandbox: sandbox, libraries: libraries, debugger: debugger))
    }

    /// Changes the signs that are named, and leaves the others as they are.
    package func becomes(files: Bool? = nil, sandbox: Bool? = nil, libraries: Bool? = nil, debugger: Bool? = nil) {
        signs.withLock {
            $0.files = files ?? $0.files
            $0.sandbox = sandbox ?? $0.sandbox
            $0.libraries = libraries ?? $0.libraries
            $0.debugger = debugger ?? $0.debugger
        }
    }

    package var hasToolFiles: Bool { signs.withLock(\.files) }
    package var leavesItsSandbox: Bool { signs.withLock(\.sandbox) }
    package var hasInjectedLibraries: Bool { signs.withLock(\.libraries) }
    package var hasDebugger: Bool { signs.withLock(\.debugger) }

    package var description: String { DeviceReport(self).text }
}
