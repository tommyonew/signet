import Foundation

/// Sends requests to the server.
package struct HTTPS: Sendable {
    package typealias Send = @Sendable (URLRequest) async throws -> (Data, URLResponse)

    private let session: URLSession

    package init(settings: URLSessionConfiguration = .ephemeral) {
        session = URLSession(configuration: settings)
    }

    package func send(_ request: URLRequest) async throws -> (Data, URLResponse) {
        try await session.data(for: request)
    }
}
