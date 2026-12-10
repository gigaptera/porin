// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SharedKit",
    platforms: [
        .macOS(.v15),
        .iOS(.v18),
    ],
    products: [
        .library(
            name: "PorinCrypto",
            targets: ["PorinCrypto"]
        ),
        .library(
            name: "SharedKit",
            targets: ["SharedKit"]
        ),
    ],
    targets: [
        .target(
            name: "PorinCrypto",
            dependencies: []
        ),
        .target(
            name: "SharedKit",
            dependencies: ["PorinCrypto"]
        ),
        .testTarget(
            name: "SharedKitTests",
            dependencies: ["PorinCrypto", "SharedKit"]
        ),
    ]
)
