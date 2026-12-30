import Foundation
import SignetDomain

/// Sends requests to the server, after a check of the server's key. It keeps no cookies and no copies of answers, and it
/// never follows the server to another address, because a code or a token would go there too.
package final class HTTPS: Sendable {
    package typealias Send = @Sendable (URLRequest) async throws -> (Data, URLResponse)

    private let session: URLSession

    package init(check: any ServerCheck, settings: URLSessionConfiguration = .ephemeral) {
        settings.httpCookieStorage = nil
        settings.urlCache = nil
        settings.urlCredentialStorage = nil
        settings.timeoutIntervalForRequest = 15
        settings.timeoutIntervalForResource = 30
        session = URLSession(configuration: settings, delegate: Guard(check: check), delegateQueue: nil)
    }

    /// Without this, the session and its delegate would live until the app ends.
    deinit { session.finishTasksAndInvalidate() }

    package func send(_ request: URLRequest) async throws -> (Data, URLResponse) {
        try await session.data(for: request)
    }

    /// Sends a request and gives the body of the answer, if the server agreed.
    static func body(of request: URLRequest, send: Send) async throws(SignInError) -> Data {
        let (status, body) = try await answer(to: request, send: send)
        guard status == 200 else { throw .refusedByServer }
        return body
    }

    package static func answer(to request: URLRequest, send: Send) async throws(SignInError) -> (status: Int?, body: Data) {
        do {
            let (body, response) = try await send(request)
            return ((response as? HTTPURLResponse)?.statusCode, body)
        } catch {
            guard !Task.isCancelled else { throw .cancelled }
            throw Self.isAboutTheServersKey(error) ? .untrustedServer : .serverNotReached
        }
    }

    /// A refused server ends the request as `cancelled`, and here nobody else cancels one. The other codes are the
    /// system's own refusals.
    private static func isAboutTheServersKey(_ error: any Error) -> Bool {
        guard let code = (error as? URLError)?.code else { return false }
        return [
            .cancelled, .serverCertificateUntrusted, .serverCertificateHasBadDate, .serverCertificateNotYetValid,
            .serverCertificateHasUnknownRoot,
        ].contains(code)
    }
}

/// Lets a request go to the right server only.
private final class Guard: NSObject, URLSessionTaskDelegate {
    private let check: any ServerCheck

    init(check: any ServerCheck) { self.check = check }

    /// Comes before the request is sent. If the server is accepted, the system still makes its own decision.
    /// The check may wait for the network. This form runs on the session's own queue, and an `async` one would hold up a
    /// thread that Swift's tasks share.
    func urlSession(
        _ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        let space = challenge.protectionSpace
        if space.authenticationMethod == NSURLAuthenticationMethodServerTrust {
            guard let trust = space.serverTrust, check.accepts(trust) else { return completionHandler(.cancelAuthenticationChallenge, nil) }
        }
        completionHandler(.performDefaultHandling, nil)
    }

    func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest
    ) async -> URLRequest? { nil }
}
