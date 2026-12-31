/// One or more attacks of the same kind. Each is made twice in the same way: on the library as it ships, and on a
/// version with the defence off. The second one is the control. If it doesn't succeed, the first one proves nothing.
struct Drill: Sendable {
    enum Version: Sendable {
        case real, weakened
    }

    enum Outcome: Sendable, Equatable {
        /// The defence stopped the attack, in the way it is meant to.
        case refused
        /// The attacker got what they wanted.
        case succeeded
        /// The attack never took place, or something else stopped it. That proves nothing.
        case unclear(String)
    }

    struct Attack: Sendable {
        let name: String
        /// What stops the attack, for the report.
        let defence: String
        let make: @MainActor @Sendable (Version) async -> Outcome
    }

    let id: String
    let title: String
    /// What is different in the weakened version, for the report.
    let weakness: String
    let attacks: [Attack]
}

/// What a drill showed.
struct Report: Sendable {
    struct Result: Sendable {
        let attack: Drill.Attack
        let real: Drill.Outcome
        let control: Drill.Outcome

        var hasPassed: Bool { real == .refused && control == .succeeded }
    }

    let drill: Drill
    let results: [Result]

    var hasPassed: Bool { !results.isEmpty && results.allSatisfy(\.hasPassed) }

    /// What the results mean, for somebody who doesn't know the drill.
    var verdict: String {
        if hasPassed { return "Passed. Every attack was refused, and every control succeeded." }
        return results.contains { $0.real == .succeeded }
            ? "Not refused. The library let an attack through."
            : "Proves nothing. An attack didn’t take place, or its control didn’t succeed."
    }

    var lines: [String] {
        ["\(drill.id)  \(drill.title)"] + results.flatMap { result in
            [
                "    \(result.attack.name): \(Self.text(result.real, refused: "refused, \(result.attack.defence)", succeeded: "NOT REFUSED"))",
                "        control, \(drill.weakness): \(Self.text(result.control, refused: "REFUSED, so this drill proves nothing", succeeded: "the attack succeeds"))",
            ]
        }
    }

    private static func text(_ outcome: Drill.Outcome, refused: String, succeeded: String) -> String {
        switch outcome {
        case .refused: refused
        case .succeeded: succeeded
        case .unclear(let reason): "UNCLEAR: \(reason)"
        }
    }
}

extension Drill {
    /// Every drill, in the order of the list in the README. In D7 a debugger comes and stays, so it is the last one.
    static let all: [Drill] = [.otherCertificate, .forgedToken, .oldAnswer, .stolenToken, .newFace, .changedPhone, .debugger]

    func run() async -> Report {
        var results: [Report.Result] = []
        for attack in attacks {
            await results.append(Report.Result(attack: attack, real: attack.make(.real), control: attack.make(.weakened)))
        }
        return Report(drill: self, results: results)
    }
}
