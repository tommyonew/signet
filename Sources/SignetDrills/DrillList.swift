#if canImport(UIKit)
import SwiftUI
import UIKit

/// The list of the eight drills, in the drill build only. A tap makes the attacks of one drill and shows what happened.
/// The attacks need both test servers, which `make drill-server` starts on the Mac.
public struct DrillList: UIViewControllerRepresentable {
    public init() {}

    public func makeUIViewController(context: Context) -> UINavigationController {
        UINavigationController(rootViewController: DrillListController())
    }

    public func updateUIViewController(_ controller: UINavigationController, context: Context) {}
}

final class DrillListController: UITableViewController {
    private struct Row {
        enum State {
            case ready(Drill), waiting(Drill), running(Drill), done(Drill, Report)
            /// This drill can't run in the app. The text is the command that runs it.
            case onlyFromTheMac(String)
        }

        let id: String
        let title: String
        var state: State

        /// Nil if this drill can't run in the app.
        var drill: Drill? {
            switch state {
            case .ready(let drill), .waiting(let drill), .running(let drill), .done(let drill, _): drill
            case .onlyFromTheMac: nil
            }
        }
    }

    /// `make drill` attaches the debugger for D7, and D8 searches the app's file.
    private var rows = Drill.all.map { drill in
        Row(id: drill.id, title: drill.title, state: drill.id == "D7" ? .onlyFromTheMac("make drill") : .ready(drill))
    } + [Row(id: "D8", title: "Searches the finished app for the names of the device checks", state: .onlyFromTheMac("make audit"))]

    private var isRunning = false {
        didSet { navigationItem.rightBarButtonItem?.isEnabled = !isRunning }
    }

    init() { super.init(style: .insetGrouped) }

    @available(*, unavailable)
    required init?(coder: NSCoder) { nil }

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "Drills"
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "drill")
        let runAll = UIAction(title: "Run all") { [weak self] _ in
            guard let self else { return }
            run(rows.indices.filter { self.rows[$0].drill != nil })
        }
        navigationItem.rightBarButtonItem = UIBarButtonItem(primaryAction: runAll)
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int { rows.count }

    override func tableView(_ tableView: UITableView, cellForRowAt place: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "drill", for: place), row = rows[place.row]
        var content = UIListContentConfiguration.subtitleCell()
        content.text = "\(row.id)  \(row.title)"
        content.secondaryText = Self.text(for: row.state)
        content.secondaryTextProperties.color = .secondaryLabel
        content.textToSecondaryTextVerticalPadding = 4
        content.image = UIImage(systemName: Self.symbol(for: row.state))
        cell.contentConfiguration = content
        cell.accessibilityIdentifier = row.id
        cell.selectionStyle = row.drill == nil ? .none : .default
        return cell
    }

    override func tableView(_ tableView: UITableView, willSelectRowAt place: IndexPath) -> IndexPath? {
        isRunning || rows[place.row].drill == nil ? nil : place
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt place: IndexPath) {
        tableView.deselectRow(at: place, animated: true)
        run([place.row])
    }

    /// Runs one drill after another, because they share the test servers.
    private func run(_ numbers: [Int]) {
        guard !isRunning else { return }
        isRunning = true
        let drills = numbers.compactMap { number in rows[number].drill.map { (number: number, drill: $0) } }
        for (number, drill) in drills { change(number, to: .waiting(drill)) }
        Task {
            for (number, drill) in drills {
                change(number, to: .running(drill))
                let report = await drill.run()
                change(number, to: .done(drill, report))
                UIAccessibility.post(notification: .announcement, argument: "\(drill.id): \(report.verdict)")
            }
            isRunning = false
        }
    }

    private func change(_ number: Int, to state: Row.State) {
        rows[number].state = state
        tableView.reconfigureRows(at: [IndexPath(row: number, section: 0)])
    }

    private static func text(for state: Row.State) -> String {
        switch state {
        case .ready: "Tap to run"
        case .waiting: "Waiting"
        case .running: "Running"
        case .done(_, let report):
            // An empty line before each attack, and its control right below it.
            report.lines.dropFirst().reduce(report.verdict) { text, line in
                text + (line.hasPrefix("        ") ? "\n" : "\n\n") + line.trimmingCharacters(in: .whitespaces)
            }
        case .onlyFromTheMac(let command): "Runs only from the Mac: \(command)"
        }
    }

    private static func symbol(for state: Row.State) -> String {
        switch state {
        case .ready, .waiting: "shield"
        case .running: "hourglass"
        case .done(_, let report): report.hasPassed ? "checkmark.shield.fill" : "xmark.shield.fill"
        case .onlyFromTheMac: "desktopcomputer"
        }
    }
}
#endif
