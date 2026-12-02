// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "GuardCore", platforms: [.macOS(.v13)],
    products: [.library(name: "GuardCore", targets: ["GuardCore"])],
    targets: [
        .target(name: "GuardCore", resources: [.copy("Resources/guard-policy.js")],
                linkerSettings: [.linkedFramework("JavaScriptCore"), .linkedFramework("Security")]),
        .testTarget(name: "GuardCoreTests", dependencies: ["GuardCore"], path: "Tests/GuardCoreTests")
    ])
