import Foundation
import SignetDomain

/// Sends requests to the server. It keeps no cookies and no copies of answers, and it never follows the server to
/// another address, because a code or a token would go there too.
package struct HTTPS: Sendable {
    package typealias Send = @Sendable (URLRequest) async throws -> (Data, URLResponse)

    /// One session for the whole app, because a session with a delegate lives until the app ends.
    package static let shared = HTTPS()

    private let session: URLSession

    package init(settings: URLSessionConfiguration = .ephemeral) {
        settings.httpCookieStorage = nil
        settings.urlCache = nil
        settings.urlCredentialStorage = nil
        settings.timeoutIntervalForRequest = 15
        settings.timeoutIntervalForResource = 30
        session = URLSession(configuration: settings, delegate: StayHere(), delegateQueue: nil)
    }

    package func send(_ request: URLRequest) async throws -> (Data, URLResponse) {
        try await session.data(for: request)
    }

    /// Sends a request and gives the body of the answer, if the server agreed.
    static func body(of request: URLRequest, send: Send) async throws(SignInError) -> Data {
        let (status, body) = try await answer(to: request, send: send)
        guard status == 200 else { throw .refusedByServer }
        return body
    }

    static func answer(to request: URLRequest, send: Send) async throws(SignInError) -> (status: Int?, body: Data) {
        do {
            let (body, response) = try await send(request)
            return ((response as? HTTPURLResponse)?.statusCode, body)
        } catch {
            throw Task.isCancelled ? .cancelled : .serverNotReached
        }
    }
}

private final class StayHere: NSObject, URLSessionTaskDelegate {
    func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest
    ) async -> URLRequest? { nil }
}
