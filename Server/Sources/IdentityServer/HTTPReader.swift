import Foundation

/// Collects the bytes of one request. It reads the small part of HTTP/1.1 that the app
/// and the sign-in page use, and refuses everything else.
package struct HTTPReader {
    package enum Progress: Equatable {
        case needsMore
        case done(HTTPRequest)
        case refused(Int)
    }

    private static let headLimit = 16_384
    private static let bodyLimit = 65_536
    private static let headEnd = Data("\r\n\r\n".utf8)

    private var bytes = Data()

    package init() {}

    package mutating func add(_ more: Data) -> Progress {
        bytes.append(more)
        guard let end = bytes.range(of: Self.headEnd) else {
            return bytes.count > Self.headLimit ? .refused(431) : .needsMore
        }
        guard end.lowerBound - bytes.startIndex <= Self.headLimit else { return .refused(431) }
        guard let head = String(data: bytes[..<end.lowerBound], encoding: .utf8) else { return .refused(400) }
        return read(head: head, body: Data(bytes[end.upperBound...]))
    }

    private func read(head: String, body: Data) -> Progress {
        var lines = head.components(separatedBy: "\r\n")
        let words = lines.removeFirst().split(separator: " ", omittingEmptySubsequences: false)
        guard words.count == 3, !words[0].isEmpty, words[1].hasPrefix("/"), words[2].hasPrefix("HTTP/") else {
            return .refused(400)
        }
        guard words[2] == "HTTP/1.1" else { return .refused(505) }

        var length: String?, authorization: String?, device: String?
        var isChunked = false
        var hosts = 0
        for line in lines {
            // Two servers that read a doubtful line differently can be played against each other, so none is accepted.
            guard let colon = line.firstIndex(of: ":"), colon != line.startIndex,
                  !line[..<colon].contains(where: \.isWhitespace),
                  !line.unicodeScalars.contains(where: { $0.value < 32 && $0 != "\t" })
            else { return .refused(400) }
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            switch line[..<colon].lowercased() {
            case "content-length":
                guard length == nil else { return .refused(400) }
                length = value
            case "authorization":
                guard authorization == nil else { return .refused(400) }
                authorization = value
            case "signet-device":
                guard device == nil else { return .refused(400) }
                device = value
            case "host":
                hosts += 1
            case "transfer-encoding":
                isChunked = true
            default:
                break
            }
        }
        guard !isChunked else { return .refused(501) }

        let expected: Int
        if let length {
            guard !length.isEmpty, length.utf8.allSatisfy({ (UInt8(ascii: "0")...UInt8(ascii: "9")).contains($0) }) else {
                return .refused(400)
            }
            guard let number = Int(length), number <= Self.bodyLimit else { return .refused(413) }
            expected = number
        } else {
            guard words[0] != "POST" else { return .refused(411) }
            expected = 0
        }
        guard hosts == 1 else { return .refused(400) }
        guard body.count >= expected else { return .needsMore }
        guard body.count == expected else { return .refused(400) }

        let target = words[1].split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        return .done(HTTPRequest(
            method: String(words[0]), path: String(target[0]),
            query: target.count == 2 ? String(target[1]) : "", body: body, authorization: authorization, device: device))
    }
}
