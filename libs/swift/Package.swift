// swift-tools-version:6.2
import PackageDescription

let package = Package(
    name: "jwt-compat",
    platforms: [.macOS("26.0")],
    dependencies: [
        .package(url: "https://github.com/vapor/jwt-kit.git", from: "5.0.0"),
    ],
    targets: [
        .executableTarget(
            name: "jwt-compat",
            dependencies: [.product(name: "JWTKit", package: "jwt-kit")],
            path: "Sources",
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
    ]
)
