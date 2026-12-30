import Testing
import IdentityServer

@Suite("The start-up flags")
struct ArgumentsTests {
    @Test("keep the server on this Mac unless asked")
    func reach() throws {
        let plain = try #require(Arguments([]))
        #expect(plain.reach == .thisMac && plain.port == 8443 && plain.folder == "certs")
        let open = try #require(Arguments(["--lan", "--port", "9000", "--certs", "/tmp/x"]))
        #expect(open.reach == .localNetwork && open.port == 9000 && open.folder == "/tmp/x")
    }

    @Test("keep the defences on unless a drill needs one off")
    func defences() throws {
        let plain = try #require(Arguments([]))
        #expect(plain.noticesReuse && plain.readsReports)
        let weakened = try #require(Arguments(["--accept-spent-tokens"]))
        #expect(!weakened.noticesReuse && weakened.readsReports)
        let deaf = try #require(Arguments(["--ignore-device-reports"]))
        #expect(deaf.noticesReuse && !deaf.readsReports)
    }

    @Test("give the server a second port with another key only if a drill asks")
    func impostor() throws {
        let plain = try #require(Arguments([]))
        #expect(plain.impostorPort == nil)
        let two = try #require(Arguments(["--impostor-port", "8445"]))
        #expect(two.impostorPort == 8445 && two.port == 8443)
    }

    @Test("are refused when they make no sense", arguments: [
        ["--impostor-port"], ["--impostor-port", "0"], ["--impostor-port", "8443"],
        ["--open"], ["--port"], ["--port", "none"], ["--port", "70000"], ["--port", "0"], ["--certs"], ["extra"],
    ])
    func nonsense(words: [String]) {
        #expect(Arguments(words) == nil)
    }
}
