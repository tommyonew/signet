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
        #expect(plain.noticesReuse)
        let weakened = try #require(Arguments(["--accept-spent-tokens"]))
        #expect(!weakened.noticesReuse)
    }

    @Test("are refused when they make no sense", arguments: [
        ["--open"], ["--port"], ["--port", "none"], ["--port", "70000"], ["--port", "0"], ["--certs"], ["extra"],
    ])
    func nonsense(words: [String]) {
        #expect(Arguments(words) == nil)
    }
}
