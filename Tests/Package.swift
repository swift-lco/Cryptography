// swift-tools-version: 6.2

import PackageDescription

let package = Package(
    name: "CryptographyTests",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .executable(name: "t_cryptography", targets: ["CryptographyTests"]),
    ],
    dependencies: [
        .package(url: "https://github.com/swift-tooling/TestFlows.git", branch: "master"),
        .package(url: "https://github.com/swift-lco/Certificates.git", branch: "master"),
        .package(url: "https://github.com/swift-lco/IO.git", branch: "master"),
        .package(url: "https://github.com/swift-lco/Processes.git", branch: "master"),
        .package(url: "https://github.com/swift-lco/Readers.git", branch: "master"),
        .package(url: "https://github.com/swift-lco/Writers.git", branch: "master"),
        .package(url: "https://github.com/apple/swift-certificates.git", from: "1.9.0"),
        .package(path: ".."),
    ],
    targets: [
        .executableTarget(
            name: "CryptographyTests",
            dependencies: [
                .product(name: "Cryptography", package: "Cryptography"),
                .product(name: "TestFlows", package: "TestFlows"),
                .product(name: "Certificates", package: "Certificates"),
                .product(name: "IO", package: "IO"),
                .product(name: "Processes", package: "Processes"),
                .product(name: "Readers", package: "Readers"),
                .product(name: "Writers", package: "Writers"),
                .product(name: "X509", package: "swift-certificates"),
            ]
        ),
    ]
)
