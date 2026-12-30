import Foundation

/// Reads JSON only if it is one object, written as RFC 8259 asks, in UTF-8, and without two equal names.
///
/// Foundation's decoder forgives a comma too many and other encodings, and of two equal names it takes the first
/// one. Another reader may take the last one, and then the two would see different things in the same signed token.
package enum StrictJSON {
    package static func read<Value: Decodable>(_ type: Value.Type, from json: Data) -> Value? {
        var form = Form(bytes: Array(json))
        guard form.isOneObject(), String(data: json, encoding: .utf8) != nil else { return nil }
        // The decoder's own error could quote the text, so it goes no further.
        return try? JSONDecoder().decode(type, from: json)
    }

    /// Walks through the text once. Each step moves past what it is named for, or says that something else is there.
    private struct Form {
        /// How deep objects and lists may nest. A long row of brackets would otherwise use up the stack.
        private static let deepest = 16

        let bytes: [UInt8]
        private var at = 0

        init(bytes: [UInt8]) { self.bytes = bytes }

        mutating func isOneObject() -> Bool {
            skipSpace()
            guard object(depth: 1) else { return false }
            skipSpace()
            return at == bytes.count
        }

        private var next: UInt8? { at < bytes.count ? bytes[at] : nil }

        private mutating func take(_ character: Unicode.Scalar) -> Bool {
            guard next == UInt8(ascii: character) else { return false }
            at += 1
            return true
        }

        private mutating func takeWord(_ word: StaticString) -> Bool {
            let isHere = word.withUTF8Buffer { bytes[at...].starts(with: $0) }
            if isHere { at += word.utf8CodeUnitCount }
            return isHere
        }

        private mutating func skipSpace() {
            while let next, [0x20, 0x09, 0x0A, 0x0D].contains(next) { at += 1 }
        }

        private mutating func value(depth: Int) -> Bool {
            switch next {
            case UInt8(ascii: "{"): object(depth: depth + 1)
            case UInt8(ascii: "["): list(depth: depth + 1)
            case UInt8(ascii: "\""): string()
            case UInt8(ascii: "t"): takeWord("true")
            case UInt8(ascii: "f"): takeWord("false")
            case UInt8(ascii: "n"): takeWord("null")
            default: number()
            }
        }

        private mutating func object(depth: Int) -> Bool {
            var names = Set<String>()
            return items(from: "{", to: "}", depth: depth) { form in
                let start = form.at
                // A name can be written in several ways, such as `alg` and `\u0061lg`, so it is read before it is compared.
                guard form.string(), let name = try? JSONDecoder().decode(String.self, from: Data(form.bytes[start..<form.at])),
                      names.insert(name).inserted else { return false }
                form.skipSpace()
                guard form.take(":") else { return false }
                form.skipSpace()
                return form.value(depth: depth)
            }
        }

        private mutating func list(depth: Int) -> Bool {
            items(from: "[", to: "]", depth: depth) { $0.value(depth: depth) }
        }

        /// Items with a comma between two of them, and none after the last.
        private mutating func items(
            from start: Unicode.Scalar, to end: Unicode.Scalar, depth: Int, item: (inout Form) -> Bool
        ) -> Bool {
            guard depth <= Self.deepest, take(start) else { return false }
            skipSpace()
            if take(end) { return true }
            while true {
                guard item(&self) else { return false }
                skipSpace()
                if take(end) { return true }
                guard take(",") else { return false }
                skipSpace()
            }
        }

        private mutating func string() -> Bool {
            guard take("\"") else { return false }
            while let byte = next, byte >= 0x20 {
                at += 1
                switch byte {
                case UInt8(ascii: "\""): return true
                case UInt8(ascii: "\\"): guard escape() else { return false }
                default: break
                }
            }
            return false
        }

        private mutating func escape() -> Bool {
            guard let kind = next else { return false }
            at += 1
            guard kind == UInt8(ascii: "u") else { return "\"\\/bfnrt".utf8.contains(kind) }
            for _ in 0..<4 {
                guard let next, "0123456789abcdefABCDEF".utf8.contains(next) else { return false }
                at += 1
            }
            return true
        }

        private mutating func number() -> Bool {
            _ = take("-")
            guard take("0") || digits() else { return false }
            if take("."), !digits() { return false }
            if take("e") || take("E") {
                _ = take("+") || take("-")
                return digits()
            }
            return true
        }

        private mutating func digits() -> Bool {
            let start = at
            while let next, (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(next) { at += 1 }
            return at > start
        }
    }
}
