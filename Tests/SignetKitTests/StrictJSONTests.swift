import Foundation
import SignetDomain
import Testing

@Suite("Strict JSON")
struct StrictJSONTests {
    private struct Anything: Decodable {}

    private func isTaken(_ text: String) -> Bool {
        StrictJSON.read(Anything.self, from: Data(text.utf8)) != nil
    }

    @Test("takes every form of value that RFC 8259 knows", arguments: [
        "{}", " { } ", "\t{\r\n}\n", #"{"a":1,"b":2}"#, #"{ "a" : [ 1 , 2 ] , "b" : [ ] }"#, #"{"a":{"b":{"a":1}},"b":{"a":1}}"#,
        #"{"a":[0,-0,10,-1.5,1e3,1E+3,2.5e-3,true,false,null]}"#, #"{"a":"\"\\\/\b\f\n\r\t\u00e9\ud83d\ude00 é 😀"}"#,
        #"{"":1}"#, #"{"a":1,"A":2}"#,
    ])
    func right(text: String) {
        #expect(isTaken(text))
    }

    @Test("refuses everything else", arguments: [
        "", " ", "[]", "1", "null", #""a""#, "{", "}", "{}{}", "{}x", "x{}", "{,}", #"{"a"}"#, #"{"a":}"#, #"{"a":1,}"#, #"{"a":1 "b":2}"#,
        #"{a:1}"#, #"{'a':1}"#, #"{1:1}"#, #"{"a":[1,]}"#, #"{"a":[,1]}"#, #"{"a":[1 2]}"#, #"{"a":[1}"#, #"{"a":[1]]}"#,
        #"{"a":01}"#, #"{"a":+1}"#, #"{"a":.5}"#, #"{"a":1.}"#, #"{"a":1e}"#, #"{"a":-}"#, #"{"a":0x1}"#, #"{"a":NaN}"#, #"{"a":Infinity}"#,
        #"{"a":tru}"#, #"{"a":True}"#, #"{"a":nullx}"#, #"{"a":"\x"}"#, #"{"a":"\u12"}"#, #"{"a":"\u12g4"}"#, #"{"a":"b}"#, "{\"a\":\"\n\"}", "{\"a\":\"\u{0}\"}",
        #"{"a":1/**/}"#, "{\"a\":1}\u{0}", "\u{A0}{}",
        #"{"a":1,"a":1}"#, #"{"a":1,"b":2,"a":3}"#, #"{"a":1,"\u0061":2}"#, #"{"a":{"b":1,"b":1}}"#, #"{"a":[{"b":1,"b":1}]}"#,
    ])
    func wrong(text: String) {
        #expect(!isTaken(text))
    }

    @Test("refuses text that isn’t UTF-8")
    func otherEncoding() {
        let text = Data(#"{"a":""#.utf8) + [0xFF] + Data(#""}"#.utf8)
        let isTaken = StrictJSON.read(Anything.self, from: text) != nil
        #expect(!isTaken)
    }

    /// Without a limit, a long row of brackets from outside would end the app.
    @Test("refuses a text that nests without end")
    func depth() {
        let deep = 100_000
        #expect(!isTaken(#"{"a":"# + String(repeating: "[", count: deep) + String(repeating: "]", count: deep) + "}"))
        #expect(!isTaken(String(repeating: #"{"a":"#, count: deep) + "1" + String(repeating: "}", count: deep)))
        #expect(isTaken(#"{"a":[[[[[[1]]]]]]}"#))
    }
}
