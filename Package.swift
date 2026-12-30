// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SignetKit",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "SignetKit", targets: ["SignetKit"]),
        // The attacks, and the weakened versions they need as controls. Only the drill build of the demo app links it.
        .library(name: "SignetDrills", targets: ["SignetDrills"]),
    ],
    targets: [
        .target(name: "SignetDomain"),
        .target(name: "SignetData", dependencies: ["SignetDomain"]),
        .target(name: "SignetKit", dependencies: ["SignetDomain", "SignetData"]),
        .target(name: "SignetDrills", dependencies: ["SignetKit", "SignetDomain", "SignetData"]),
        .testTarget(name: "SignetKitTests", dependencies: ["SignetKit", "SignetDomain", "SignetData", "SignetDrills"]),
    ],
    swiftLanguageModes: [.v6]
)
