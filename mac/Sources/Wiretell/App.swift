import AppKit
import SwiftUI

struct Arguments {
    var shotDir: String?
    var dbPath: String?
    var flowId: Int64?
    var appearances: [String] = ["light", "dark"]

    init(_ argv: [String]) {
        var i = 1
        func next() -> String? {
            i += 1
            return i < argv.count ? argv[i] : nil
        }
        while i < argv.count {
            switch argv[i] {
            case "--shot": shotDir = next().map(Arguments.expand)
            case "--db": dbPath = next().map(Arguments.expand)
            case "--flow": flowId = next().flatMap { Int64($0) }
            case "--appearance":
                if let a = next()?.lowercased(), a == "light" || a == "dark" { appearances = [a] }
            default: break
            }
            i += 1
        }
    }

    static func expand(_ p: String) -> String {
        let s = (p as NSString).expandingTildeInPath
        if s.hasPrefix("/") { return s }
        return FileManager.default.currentDirectoryPath + "/" + s
    }

    static func defaultDB() -> String {
        for key in ["WIRETELL_HOME", "TATTLE_HOME"] {
            if let home = ProcessInfo.processInfo.environment[key], !home.isEmpty {
                return expand(home) + "/flows.db"
            }
        }
        return NSHomeDirectory() + "/.wiretell/flows.db"
    }
}

enum MenuBarIcon {
    static func image(alert: Bool) -> NSImage {
        let config = NSImage.SymbolConfiguration(pointSize: 14, weight: .medium)
        guard let base = NSImage(systemSymbolName: "eye", accessibilityDescription: "Wiretell")?.withSymbolConfiguration(config) else {
            return NSImage()
        }
        if !alert {
            base.isTemplate = true
            return base
        }
        let tinted = base.withSymbolConfiguration(NSImage.SymbolConfiguration(paletteColors: [.labelColor])) ?? base
        let size = NSSize(width: ceil(base.size.width) + 3, height: ceil(base.size.height) + 2)
        let img = NSImage(size: size, flipped: false) { rect in
            tinted.draw(in: NSRect(x: 0, y: 0, width: base.size.width, height: base.size.height))
            let d: CGFloat = 6.5
            let dot = NSRect(x: rect.maxX - d, y: rect.maxY - d, width: d, height: d)
            NSColor.systemRed.setFill()
            NSBezierPath(ovalIn: dot).fill()
            return true
        }
        img.isTemplate = false
        img.accessibilityDescription = "Wiretell: a secret was sent"
        return img
    }
}

struct MenuBarLabel: View {
    let alert: Bool

    var body: some View {
        Image(nsImage: MenuBarIcon.image(alert: alert))
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        if Bundle.main.object(forInfoDictionaryKey: "LSUIElement") == nil {
            NSApp.setActivationPolicy(.accessory)
        }
        MainActor.assumeIsolated {
            Store.shared.start()
        }
    }
}

struct WiretellApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @State private var store: Store = Store.shared

    var body: some Scene {
        MenuBarExtra {
            PanelView()
                .environment(store)
        } label: {
            MenuBarLabel(alert: store.alert)
        }
        .menuBarExtraStyle(.window)
    }
}

final class OffscreenWindow: NSWindow {
    override func constrainFrameRect(_ frameRect: NSRect, to screen: NSScreen?) -> NSRect { frameRect }
    override var canBecomeKey: Bool { false }
    override var canBecomeMain: Bool { false }
    override var isKeyWindow: Bool { true }
    override var isMainWindow: Bool { true }
}

@MainActor final class MainWindowController: NSObject, NSWindowDelegate {
    static var current: MainWindowController?

    let window: NSWindow
    let model: MainModel

    init(store: Store, offscreen: Bool = false, size: NSSize = NSSize(width: 1280, height: 800)) {
        model = MainModel(store: store)
        let host = NSHostingController(rootView: MainView(model: model).environment(store))
        host.sceneBridgingOptions = [.toolbars, .title]
        let style: NSWindow.StyleMask = [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView]
        let rect = NSRect(origin: .zero, size: size)
        if offscreen {
            window = OffscreenWindow(contentRect: rect, styleMask: style, backing: .buffered, defer: false)
        } else {
            window = NSWindow(contentRect: rect, styleMask: style, backing: .buffered, defer: false)
        }
        window.contentViewController = host
        window.title = "Wiretell"
        window.toolbarStyle = .unified
        window.tabbingMode = .disallowed
        window.isReleasedWhenClosed = false
        window.minSize = NSSize(width: 960, height: 540)
        window.setContentSize(size)
        super.init()
        window.delegate = self
        if !offscreen {
            window.setFrameAutosaveName("WiretellMainWindow")
            if !window.setFrameUsingName("WiretellMainWindow") { window.center() }
        }
    }

    static func show(focus: FocusRequest?) {
        guard let store = Store.shared else { return }
        let c = current ?? MainWindowController(store: store)
        current = c
        if let focus { store.focus(focus) }
        NSApp.setActivationPolicy(.regular)
        c.window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func windowWillClose(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        DispatchQueue.main.async {
            MainActor.assumeIsolated {
                guard MainWindowController.current === self else { return }
                MainWindowController.current = nil
                self.window.setFrameAutosaveName("")
                self.window.contentViewController = nil
                if let reader = Store.shared?.reader {
                    reader.queue.async { reader.releaseMemory() }
                }
            }
        }
    }
}
