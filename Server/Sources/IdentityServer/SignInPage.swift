import CryptoKit
import Foundation

/// The page where a made-up user signs in. It shows nothing that came from outside,
/// so nobody can put their own HTML into it.
enum SignInPage {
    private static let style = """
        body{font:17px -apple-system,sans-serif;max-width:22rem;margin:3rem auto;padding:0 1rem}\
        input,button{display:block;box-sizing:border-box;width:100%;margin:.35rem 0 1rem;padding:.7rem;font:inherit}\
        :root{color-scheme:light dark}
        """

    static func response(ticket: String, status: Int = 200) -> HTTPResponse {
        let wrong = status == 200 ? "" : #"<p role="alert">That name and password don’t match.</p>"#
        return page(status: status, body: """
            <h1>Sign in</h1>
            <p>This is Signet’s test server. Its users are made up.</p>
            \(wrong)
            <form method="post" action="/authorize">
            <input type="hidden" name="ticket" value="\(ticket)">
            <label>Name <input name="user" autocomplete="off" autocapitalize="none" autocorrect="off"></label>
            <label>Password <input name="password" type="password" autocomplete="off"></label>
            <button>Sign in</button>
            </form>
            """)
    }

    static func problem(_ text: StaticString) -> HTTPResponse {
        page(status: 400, body: "<h1>This sign-in can’t go on</h1><p>\(text)</p>")
    }

    private static func page(status: Int, body: String) -> HTTPResponse {
        let html = """
            <!doctype html><html lang="en"><head><meta charset="utf-8">\
            <meta name="viewport" content="width=device-width"><title>Signet test server</title>\
            <style>\(style)</style></head><body>
            \(body)
            </body></html>
            """
        let hash = Data(SHA256.hash(data: Data(style.utf8))).base64EncodedString()
        return HTTPResponse(status: status, headers: [
            "Content-Type": "text/html; charset=utf-8",
            "Content-Security-Policy": "default-src 'none'; style-src 'sha256-\(hash)'; base-uri 'none'; frame-ancestors 'none'",
            "Referrer-Policy": "no-referrer",
        ], body: Data(html.utf8))
    }
}
