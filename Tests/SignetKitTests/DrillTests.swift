import Testing
@testable import SignetDrills

/// `make drill` and the list in the app believe what a report says, so these are the rules for that.
struct DrillTests {
    private static let outcomes: [Drill.Outcome] = [.refused, .succeeded, .unclear("made up")]

    private static func report(_ results: [(real: Drill.Outcome, control: Drill.Outcome)]) -> Report {
        let attack = Drill.Attack(name: "made up", defence: "nothing") { _ in .unclear("never made") }
        let drill = Drill(id: "D0", title: "Made up", weakness: "without a defence", attacks: [attack])
        return Report(drill: drill, results: results.map { Report.Result(attack: attack, real: $0.real, control: $0.control) })
    }

    @Test("believe an attack only if it was refused and its control succeeded", arguments: outcomes, outcomes)
    func believe(real: Drill.Outcome, control: Drill.Outcome) {
        let good = real == .refused && control == .succeeded

        #expect(Self.report([(real, control)]).results[0].hasPassed == good)
        #expect(Self.report([(real, control)]).hasPassed == good)
        // One good attack doesn't make up for another one.
        #expect(Self.report([(.refused, .succeeded), (real, control)]).hasPassed == good)
    }

    @Test("a drill without an attack proves nothing")
    func noAttack() {
        #expect(!Self.report([]).hasPassed)
        #expect(Self.report([]).verdict.hasPrefix("Proves nothing."))
    }

    @Test("say what a report means")
    func verdicts() {
        #expect(Self.report([(.refused, .succeeded)]).verdict == "Passed. Every attack was refused, and every control succeeded.")
        #expect(Self.report([(.refused, .succeeded), (.succeeded, .succeeded)]).verdict.hasPrefix("Not refused."))
        // In D4 and D6 the server is the defence, so it may not be the library that failed.
        #expect(Self.report([(.succeeded, .succeeded)]).verdict == "Not refused. An attack got through.")
        #expect(Self.report([(.refused, .refused)]).verdict.hasPrefix("Proves nothing."))
        #expect(Self.report([(.unclear("made up"), .succeeded)]).verdict.hasPrefix("Proves nothing."))
        #expect(Self.report([(.refused, .unclear("made up"))]).verdict.hasPrefix("Proves nothing."))
    }

    @Test("make every attack on the library and on the weakened version")
    func bothVersions() async {
        let seen = Seen()
        let attack = Drill.Attack(name: "made up", defence: "nothing") { version in
            await seen.add(version)
            return version == .real ? .refused : .succeeded
        }

        let report = await Drill(id: "D0", title: "Made up", weakness: "without a defence", attacks: [attack, attack]).run()

        #expect(await seen.versions == [.real, .weakened, .real, .weakened])
        #expect(report.results.count == 2 && report.hasPassed)
    }

    @Test("know all the drills that run in the app, and each has an attack")
    func all() {
        #expect(Drill.all.map(\.id) == (1...7).map { "D\($0)" })
        #expect(Drill.all.allSatisfy { !$0.attacks.isEmpty })
    }
}

private actor Seen {
    private(set) var versions: [Drill.Version] = []
    func add(_ version: Drill.Version) { versions.append(version) }
}
