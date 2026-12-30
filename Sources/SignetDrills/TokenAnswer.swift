import Foundation
import SignetData

/// An attacker between the app and the server, who can change what the server says about tokens.
enum TokenAnswer {
    struct Unreadable: Error {}

    /// Lets every request through, and puts something else in the place of the token answer.
    static func changed(by change: @escaping @Sendable (Data) async throws -> Data) -> HTTPS.Send {
        { request in
            let (body, response) = try await HTTPS.shared.send(request)
            guard request.url?.path() == "/token" else { return (body, response) }
            return (try await change(body), response)
        }
    }

    /// The fields of a JSON object, changed and written again.
    static func edit(_ json: Data, _ change: (inout [String: Any]) throws -> Void) throws -> Data {
        guard var fields = try JSONSerialization.jsonObject(with: json) as? [String: Any] else { throw Unreadable() }
        try change(&fields)
        return try JSONSerialization.data(withJSONObject: fields)
    }
}
