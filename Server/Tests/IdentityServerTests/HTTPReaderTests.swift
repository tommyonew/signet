import Foundation
import Testing
import IdentityServer

@Suite("The HTTP reader")
struct HTTPReaderTests {
    private func read(_ text: String) -> HTTPReader.Progress {
        var reader = HTTPReader()
        return reader.add(Data(text.utf8))
    }

    @Test("reads a question and a form")
    func whole() {
        #expect(read("GET /authorize?a=1&b=%20 HTTP/1.1\r\nHost: localhost\r\n\r\n")
            == .done(HTTPRequest(method: "GET", path: "/authorize", query: "a=1&b=%20")))
        #expect(read("POST /token HTTP/1.1\r\nHost: localhost\r\ncontent-length: 3\r\n\r\na=1")
            == .done(HTTPRequest(method: "POST", path: "/token", body: Data("a=1".utf8))))
        #expect(read("POST /token HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n")
            == .done(HTTPRequest(method: "POST", path: "/token")))
    }

    @Test("reads the access token and the device report, and no other header")
    func headers() {
        #expect(read("POST /transfer HTTP/1.1\r\nHost: a\r\nauthorization:  Bearer t-1 \r\nSignet-Device: files=no\r\nX: y\r\nContent-Length: 0\r\n\r\n")
            == .done(HTTPRequest(method: "POST", path: "/transfer", authorization: "Bearer t-1", device: "files=no")))
    }

    @Test("waits until everything has arrived")
    func pieces() {
        let bytes = Data("POST /token HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\na=1".utf8)
        var reader = HTTPReader()
        for byte in bytes.dropLast() { #expect(reader.add(Data([byte])) == .needsMore) }
        #expect(reader.add(bytes.suffix(1)) == .done(HTTPRequest(method: "POST", path: "/token", body: Data("a=1".utf8))))
    }

    // Each finished head has one good Host, except in the last two cases, so only its own mistake can be the reason.
    @Test("refuses what it can’t read safely", arguments: [
        ("nonsense\r\nHost: a\r\n\r\n", 400),
        ("GET /a /b HTTP/1.1\r\nHost: a\r\n\r\n", 400),
        ("GET / HTTP/1.1 more\r\nHost: a\r\n\r\n", 400),
        (" / HTTP/1.1\r\nHost: a\r\n\r\n", 400),
        ("GET http://localhost/ HTTP/1.1\r\nHost: a\r\n\r\n", 400),
        ("GET / FTP/1.1\r\nHost: a\r\n\r\n", 400),
        ("GET / HTTP/1.0\r\nHost: a\r\n\r\n", 505),
        ("GET / HTTP/1.1\r\nHost: a\r\nnocolon\r\n\r\n", 400),
        ("GET / HTTP/1.1\r\nHost: a\r\n: no name\r\n\r\n", 400),
        ("GET / HTTP/1.1\r\nHost: a\r\nHost : a\r\n\r\n", 400),
        ("GET / HTTP/1.1\r\nHost: a\r\n folded: a\r\n\r\n", 400),
        ("GET / HTTP/1.1\r\nHost: a\r\nBad: \u{0}\r\n\r\n", 400),
        ("POST / HTTP/1.1\r\nHost: a\r\n\r\n", 411),
        ("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +1\r\n\r\na", 400),
        ("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: -1\r\n\r\n", 400),
        ("POST / HTTP/1.1\r\nHost: a\r\nContent-Length:\r\n\r\n", 400),
        ("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na", 400),
        ("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 65537\r\n\r\n", 413),
        ("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 99999999999999999999\r\n\r\n", 413),
        ("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n", 501),
        ("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\nab", 400),
        ("GET / HTTP/1.1\r\nHost: a\r\nX: \(String(repeating: "a", count: 16_384))\r\n\r\n", 431),
        ("GET /\(String(repeating: "a", count: 16_384))", 431),
        ("GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer a\r\nAuthorization: Bearer b\r\n\r\n", 400),
        ("GET / HTTP/1.1\r\nHost: a\r\nSignet-Device: a\r\nsignet-device: b\r\n\r\n", 400),
        ("GET / HTTP/1.1\r\n\r\n", 400),
        ("GET / HTTP/1.1\r\nHost: a\r\nHost: a\r\n\r\n", 400),
    ])
    func refused(text: String, status: Int) {
        #expect(read(text) == .refused(status))
    }

    @Test("refuses a head that isn’t text")
    func bytes() {
        var reader = HTTPReader()
        #expect(reader.add(Data("GET / HTTP/1.1\r\nHost: a\r\nX: ".utf8) + [0xFF] + Data("\r\n\r\n".utf8)) == .refused(400))
    }
}
