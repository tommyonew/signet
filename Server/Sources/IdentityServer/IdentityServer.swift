import Foundation

/// The rules of the test server, without any network.
public actor IdentityServer {
    public init(settings: Settings = Settings(), now: @escaping @Sendable () -> Date = { Date() }) {}

    public func respond(to request: HTTPRequest) -> HTTPResponse {
        HTTPResponse(status: 501)
    }
}
