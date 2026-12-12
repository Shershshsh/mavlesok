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
        ),
        .library(
            name: "MavlessokHelperKit",
            targets: ["MavlessokHelperKit"]
        ),
        .executable(
            name: "MavlessokHelper",
            targets: ["MavlessokHelper"]
        )
    ],
    targets: [
        .target(
            name: "MavlessokCore",
            resources: [
                .process("Resources")
            ]
        ),
        .target(
            name: "MavlessokHelperKit",
            dependencies: ["MavlessokCore"]
        ),
        .executableTarget(
            name: "MavlessokHelper",
            dependencies: ["MavlessokHelperKit", "MavlessokCore"]
        ),
        .testTarget(
            name: "MavlessokCoreTests",
            dependencies: ["MavlessokCore"]
        ),
        .testTarget(
            name: "MavlessokHelperTests",
            dependencies: ["MavlessokHelperKit", "MavlessokCore"]
        )
    ]
)
