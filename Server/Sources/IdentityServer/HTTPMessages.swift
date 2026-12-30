import Foundation

public struct HTTPRequest: Sendable, Equatable {
    public var method: String
    public var path: String
    public var query: String
    public var body: Data
    /// The only two headers that the server cares about.
    public var authorization: String?
    public var device: String?

    public init(
        method: String, path: String, query: String = "", body: Data = Data(), authorization: String? = nil, device: String? = nil
    ) {
        self.method = method
        self.path = path
        self.query = query
        self.body = body
        self.authorization = authorization
        self.device = device
    }
}

public struct HTTPResponse: Sendable, Equatable {
    public var status: Int
    public var headers: [String: String]
    public var body: Data

    public init(status: Int, headers: [String: String] = [:], body: Data = Data()) {
        self.status = status
        self.headers = headers
        self.body = body
    }
}
