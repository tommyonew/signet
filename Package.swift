// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SignetKit",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "SignetKit", targets: ["SignetKit"]),
    ],
    targets: [
        .target(name: "SignetDomain"),
        .target(name: "SignetData", dependencies: ["SignetDomain"]),
        .target(name: "SignetKit", dependencies: ["SignetDomain", "SignetData"]),
        .testTarget(name: "SignetKitTests", dependencies: ["SignetKit", "SignetDomain", "SignetData"]),
    ],
    swiftLanguageModes: [.v6]
)
