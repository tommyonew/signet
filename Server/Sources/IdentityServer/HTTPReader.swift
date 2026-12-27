import Foundation

/// Collects the bytes of one request.
package struct HTTPReader {
    package enum Progress: Equatable {
        case needsMore
        case done(HTTPRequest)
        case refused(Int)
    }

    package init() {}

    package mutating func add(_ bytes: Data) -> Progress { .needsMore }
}
