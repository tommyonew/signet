import Darwin
import Foundation
import MachO
import SignetDomain

/// The phone that the app runs on. An app on the simulator is a process of the Mac and sees the Mac's files, so real
/// readings would always look like a jailbreak there. Three of the four are made up on it, and always clean.
package struct DeviceReadings: DeviceSigns {
    package static let toolFiles = [
        "/Applications/Cydia.app", "/Applications/Sileo.app", "/Applications/Zebra.app", "/var/jb",
        "/Library/MobileSubstrate/MobileSubstrate.dylib", "/usr/lib/libhooker.dylib", "/usr/lib/libellekit.dylib",
        "/usr/sbin/frida-server", "/private/var/lib/apt", "/private/var/lib/cydia", "/etc/apt", "/usr/sbin/sshd", "/bin/bash",
    ]
    /// Parts of the names of injected libraries, in lower case. They are long enough to leave `BlackFriday.framework` alone,
    /// because an app's own libraries are looked at too.
    package static let toolLibraries = [
        "mobilesubstrate", "cydiasubstrate", "libsubstrate", "substrateloader", "substrateinserter", "libsubstitute",
        "substitute-", "ellekit", "libhooker", "tweakinject", "fridagadget", "frida-", "libfrida", "cynject", "sslkillswitch", "/var/jb/",
    ]

    /// It belongs to the user that every app runs as, so only the sandbox forbids a write there. The top folder is on a
    /// volume that nobody can write to, and a write there would fail on a jailbroken phone too.
    package static let forbiddenFolder = "/private/var/mobile"

    package init() {}

    #if os(iOS) && !targetEnvironment(simulator)
    package var hasToolFiles: Bool {
        Self.toolFiles.contains { FileManager.default.fileExists(atPath: $0) }
    }

    package var leavesItsSandbox: Bool {
        let place = URL(filePath: Self.forbiddenFolder).appending(path: UUID().uuidString)
        guard (try? Data().write(to: place, options: .withoutOverwriting)) != nil else { return false }
        try? FileManager.default.removeItem(at: place)
        return true
    }

    /// Another thread may load a library meanwhile. Then its name can be missing, and the next reading finds it. An
    /// app that unloads libraries with `dlclose` must not do that during a reading, because the names go with them.
    package var hasInjectedLibraries: Bool {
        (0..<_dyld_image_count()).contains { number in
            _dyld_get_image_name(number).map { Self.isInjected(String(cString: $0)) } ?? false
        }
    }
    #else
    package var hasToolFiles: Bool { false }
    package var leavesItsSandbox: Bool { false }
    package var hasInjectedLibraries: Bool { false }
    #endif

    /// Always false in a debug build, or nobody could work on the app.
    package var hasDebugger: Bool {
        #if DEBUG
        false
        #else
        Self.isTraced
        #endif
    }

    package static func isInjected(_ path: String) -> Bool {
        let path = path.lowercased()
        return toolLibraries.contains { path.contains($0) }
    }

    /// The system marks a process that somebody traces. If it doesn't answer, that counts as a debugger, because an
    /// app may always ask this about itself.
    package static var isTraced: Bool {
        var question = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        var answer = kinfo_proc(), size = MemoryLayout<kinfo_proc>.stride
        guard sysctl(&question, UInt32(question.count), &answer, &size, nil, 0) == 0, size > 0 else { return true }
        return answer.kp_proc.p_flag & P_TRACED != 0
    }
}
