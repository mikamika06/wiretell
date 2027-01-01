// swift-tools-version:5.10
import PackageDescription

let package = Package(
    name: "Wiretell",
    platforms: [.macOS("14.4")],
    products: [
        .executable(name: "Wiretell", targets: ["Wiretell"])
    ],
    targets: [
        .executableTarget(
            name: "Wiretell",
            path: "Sources/Wiretell",
            linkerSettings: [.linkedLibrary("sqlite3")]
        )
    ]
)
