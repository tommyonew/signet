// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Server",
    platforms: [.macOS(.v15)],
    targets: [
        .target(name: "IdentityServer"),
        .executableTarget(name: "signet-server", dependencies: ["IdentityServer"]),
        .testTarget(name: "IdentityServerTests", dependencies: ["IdentityServer"]),
    ],
    swiftLanguageModes: [.v6]
)
