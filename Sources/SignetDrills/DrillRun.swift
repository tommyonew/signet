import Foundation

/// Runs every drill when the app is started with `--run-drills`, writes the report and ends the app. On a real iPhone,
/// `--save-for-faces` and `--open-after-new-face` are the two halves of D5, and `--watch-for-debugger` is D7.
/// `make drill` reads the lines that start with `RESULT`, one for each attack.
public enum DrillRun {
    @MainActor
    public static func startIfAsked() {
        if CommandLine.arguments.contains("--save-for-faces") { return end(after: { await NewFaceOnPhone.save() }) }
        if CommandLine.arguments.contains("--open-after-new-face") { return end(after: { await NewFaceOnPhone.attack() }) }
        if CommandLine.arguments.contains("--watch-for-debugger") { return end(after: { await SignsOnPhone.watch() }) }
        guard CommandLine.arguments.contains("--run-drills") else { return }
        end {
            var allPassed = true
            for drill in Drill.all {
                let report = await drill.run()
                print(report.lines.joined(separator: "\n"))
                for result in report.results {
                    print("RESULT \(drill.id) \(result.attack.name): \(result.hasPassed ? "passed" : "failed")")
                    allPassed = allPassed && result.hasPassed
                }
            }
            return allPassed
        }
    }

    @MainActor
    private static func end(after run: @escaping @MainActor () async -> Bool) {
        Task {
            // The phone asks for a face only when the app is on the screen.
            try? await Task.sleep(for: .seconds(2))
            let hasPassed = await run()
            print("RESULT \(hasPassed ? "passed" : "failed")")
            exit(hasPassed ? 0 : 1)
        }
    }
}
