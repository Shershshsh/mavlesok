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
        .library(
            name: "MavlessokAppKit",
            targets: ["MavlessokAppKit"]
        ),
        .executable(
            name: "MavlessokHelper",
            targets: ["MavlessokHelper"]
        ),
        .executable(
            name: "MavlessokApp",
            targets: ["MavlessokApp"]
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
        .target(
            name: "MavlessokAppKit",
            dependencies: ["MavlessokCore"]
        ),
        .executableTarget(
            name: "MavlessokHelper",
            dependencies: ["MavlessokHelperKit", "MavlessokCore"]
        ),
        .executableTarget(
            name: "MavlessokApp",
            dependencies: ["MavlessokAppKit", "MavlessokCore"]
        ),
        .testTarget(
            name: "MavlessokCoreTests",
            dependencies: ["MavlessokCore"]
        ),
        .testTarget(
            name: "MavlessokHelperTests",
            dependencies: ["MavlessokHelperKit", "MavlessokCore"]
        ),
        .testTarget(
            name: "MavlessokAppTests",
            dependencies: ["MavlessokAppKit", "MavlessokCore", "MavlessokHelperKit"]
        )
    ]
)
