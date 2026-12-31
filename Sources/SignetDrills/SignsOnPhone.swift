import Foundation
import SignetData
import SignetDomain

/// The device checks on a real iPhone, where all four readings are real. The phone can't reach the test server, so this shows
/// what the library would report: nothing at first, and then the debugger that `scripts/drill-iphone` attaches.
enum SignsOnPhone {
    static func watch() async -> Bool {
        let device = DeviceReadings(), first = DeviceReport(device).text
        say("D7  Without a debugger, the library reports: \(first)")
        guard first == "files=no; sandbox=no; libraries=no; debugger=no" else {
            say("        On an iPhone that nobody changed, there should be no sign.")
            return false
        }
        say("DEBUGGER WANTED \(getpid()).")
        // The debugger reads a part of the system from the phone first, so it may need a while.
        for _ in 1...3000 where !device.hasDebugger { try? await Task.sleep(for: .milliseconds(100)) }
        let second = DeviceReport(device).text
        say("D7  With a debugger, the library reports: \(second)")
        return second == "files=no; sandbox=no; libraries=no; debugger=yes"
    }

    /// Writes a line at once, so that the script sees it in time.
    private static func say(_ line: String) {
        print(line)
        fflush(nil)
    }
}
