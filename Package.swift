// swift-tools-version: 6.1
import PackageDescription

let package = Package(
    name: "mavlessok",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(
            name: "MavlessokCore",
            targets: ["MavlessokCore"]
        )
    ],
    targets: [
        .target(
            name: "MavlessokCore",
            resources: [
                .process("Resources")
            ]
        ),
        .testTarget(
            name: "MavlessokCoreTests",
            dependencies: ["MavlessokCore"]
        )
    ]
)
