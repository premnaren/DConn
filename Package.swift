// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "DConn",
    defaultLocalization: "en",
    platforms: [
        .iOS(.v18),
        .macOS(.v15)
    ],
    products: [
        .library(
            name: "DConnCore",
            targets: [
                "DConnIdentity",
                "DConnSecurity",
                "DConnPrivacy",
                "DConnNetworking",
                "DConnMessaging"
            ]
        ),
        .library(
            name: "DConnIdentity",
            targets: ["DConnIdentity"]
        ),
        .library(
            name: "DConnSecurity",
            targets: ["DConnSecurity"]
        ),
        .library(
            name: "DConnPrivacy",
            targets: ["DConnPrivacy"]
        ),
        .library(
            name: "DConnNetworking",
            targets: ["DConnNetworking"]
        ),
        .library(
            name: "DConnMessaging",
            targets: ["DConnMessaging"]
        ),
        .library(
            name: "DConnApple",
            targets: ["DConnApple"]
        ),
        .library(
            name: "DConnUI",
            targets: ["DConnUI"]
        ),
        .executable(
            name: "DConnApp",
            targets: ["DConnApp"]
        )
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", from: "3.10.0")
    ],
    targets: [
        // Layer 2: Dynamic & Long-Term Identity (zero BLE/UI/Keychain dependencies)
        .target(
            name: "DConnIdentity",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.windows, .linux]))
            ],
            path: "DConn/Identity"
        ),
        // Layer 4: Cryptographic Session & Key Management boundaries
        .target(
            name: "DConnSecurity",
            dependencies: [
                "DConnIdentity",
                .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.windows, .linux]))
            ],
            path: "DConn/Security"
        ),
        // Layer 3: Privacy Policies & Metadata Protection boundaries
        .target(
            name: "DConnPrivacy",
            dependencies: ["DConnIdentity"],
            path: "DConn/Privacy"
        ),
        // Layer 5 & 6: Mesh Networking & BLE Hardware Integration boundaries
        .target(
            name: "DConnNetworking",
            dependencies: [
                "DConnIdentity",
                "DConnPrivacy",
                "DConnSecurity"
            ],
            path: "DConn/Networking"
        ),
        // Messaging Coordinator & Mode Boundaries (Public Mesh / Private P2P)
        .target(
            name: "DConnMessaging",
            dependencies: [
                "DConnIdentity",
                "DConnPrivacy",
                "DConnSecurity",
                "DConnNetworking"
            ],
            path: "DConn/Messaging"
        ),
        // Layer 1 (Presentation): SwiftUI Views — isolated from BLE/Networking internals
        .target(
            name: "DConnUI",
            dependencies: [
                "DConnIdentity",
                "DConnPrivacy",
                "DConnMessaging"
            ],
            path: "DConn/UI"
        ),
        // Apple Platform Adapters: Keychain (`Security`), future CoreBluetooth & iOS lifecycle (`DConnApple`)
        .target(
            name: "DConnApple",
            dependencies: [
                "DConnIdentity",
                "DConnSecurity",
                "DConnPrivacy",
                "DConnNetworking",
                "DConnMessaging"
            ],
            path: "DConn/Apple"
        ),
        // Layer 1 (Application Entry): App Shell & Wiring
        .executableTarget(
            name: "DConnApp",
            dependencies: [
                "DConnIdentity",
                "DConnSecurity",
                "DConnPrivacy",
                "DConnNetworking",
                "DConnMessaging",
                .target(name: "DConnApple", condition: .when(platforms: [.iOS, .macOS])),
                .target(name: "DConnUI", condition: .when(platforms: [.iOS, .macOS]))
            ],
            path: "DConn/App",
            exclude: [
                "Supporting"
            ]
        ),
        // Shared Test-Only Helpers (never linked by production products or DConnApp)
        .target(
            name: "DConnTestSupport",
            dependencies: ["DConnIdentity"],
            path: "Tests/DConnTestSupport"
        ),
        // Isolated Unit Tests for Dynamic Identity Layer
        .testTarget(
            name: "DConnIdentityTests",
            dependencies: [
                "DConnIdentity",
                "DConnTestSupport",
                .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.windows, .linux]))
            ],
            path: "Tests/DConnIdentityTests"
        ),
        .testTarget(
            name: "DConnPrivacyTests",
            dependencies: [
                "DConnPrivacy",
                "DConnIdentity",
                .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.windows, .linux]))
            ],
            path: "Tests/DConnPrivacyTests"
        ),
        .testTarget(
            name: "DConnNetworkingTests",
            dependencies: [
                "DConnNetworking",
                "DConnPrivacy",
                "DConnSecurity",
                "DConnIdentity",
                .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.windows, .linux]))
            ],
            path: "Tests/DConnNetworkingTests"
        ),
        .testTarget(
            name: "DConnSecurityTests",
            dependencies: [
                "DConnSecurity",
                "DConnIdentity",
                "DConnTestSupport",
                .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.windows, .linux]))
            ],
            path: "Tests/DConnSecurityTests"
        ),
        .testTarget(
            name: "DConnMessagingTests",
            dependencies: [
                "DConnMessaging",
                "DConnNetworking",
                "DConnPrivacy",
                "DConnSecurity",
                "DConnIdentity",
                "DConnTestSupport"
            ],
            path: "Tests/DConnMessagingTests"
        )
    ],
    swiftLanguageModes: [.v6]
)
