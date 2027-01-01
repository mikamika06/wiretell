import AppKit

let launchArguments = Arguments(CommandLine.arguments)

if launchArguments.shotDir != nil {
    MainActor.assumeIsolated {
        Shot.run(launchArguments)
    }
} else {
    MainActor.assumeIsolated {
        Store.shared = Store(path: launchArguments.dbPath ?? Arguments.defaultDB())
    }
    let delegate = MainActor.assumeIsolated { AppDelegate() }
    let app = NSApplication.shared
    app.delegate = delegate
    app.run()
}
