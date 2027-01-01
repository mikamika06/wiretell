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

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        MainActor.assumeIsolated {
            if Bundle.main.object(forInfoDictionaryKey: "LSUIElement") == nil {
                NSApp.setActivationPolicy(.accessory)
            }
            NSApp.mainMenu = MainMenu.make()
            StatusController.shared = StatusController(store: Store.shared)
            Store.shared.start()
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        MainActor.assumeIsolated {
            if MainWindowController.current?.window.isVisible != true {
                StatusController.shared?.open()
            }
        }
        return false
    }
}

@MainActor enum Background {
    static let on = ProcessInfo.processInfo.environment["WIRETELL_BACKGROUND"] == "1"

    static func activate() {
        if !on { NSApp.activate(ignoringOtherApps: true) }
    }
}

@MainActor enum MainMenu {
    static func make() -> NSMenu {
        let main = NSMenu()
        func sub(_ title: String, _ items: [NSMenuItem]) {
            let holder = NSMenuItem(title: title, action: nil, keyEquivalent: "")
            let menu = NSMenu(title: title)
            items.forEach(menu.addItem)
            holder.submenu = menu
            main.addItem(holder)
        }
        func item(_ title: String, _ action: Selector?, _ key: String, _ mods: NSEvent.ModifierFlags = .command) -> NSMenuItem {
            let i = NSMenuItem(title: title, action: action, keyEquivalent: key)
            i.keyEquivalentModifierMask = mods
            return i
        }
        sub("Wiretell", [
            item("Hide Wiretell", #selector(NSApplication.hide(_:)), "h"),
            .separator(),
            item("Quit Wiretell", #selector(NSApplication.terminate(_:)), "q"),
        ])
        sub("Edit", [
            item("Undo", Selector(("undo:")), "z"),
            item("Redo", Selector(("redo:")), "z", [.command, .shift]),
            .separator(),
            item("Cut", #selector(NSText.cut(_:)), "x"),
            item("Copy", #selector(NSText.copy(_:)), "c"),
            item("Paste", #selector(NSText.paste(_:)), "v"),
            item("Select All", #selector(NSText.selectAll(_:)), "a"),
            .separator(),
            item("Find", #selector(NSResponder.performTextFinderAction(_:)), "f"),
        ])
        sub("Window", [
            item("Close", #selector(NSWindow.performClose(_:)), "w"),
            item("Minimize", #selector(NSWindow.performMiniaturize(_:)), "m"),
        ])
        return main
    }
}

final class StatusPanel: NSPanel {
    var onCancel: (() -> Void)?
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }
    override func cancelOperation(_ sender: Any?) { onCancel?() }
}

@MainActor final class StatusController: NSObject, NSWindowDelegate {
    static var shared: StatusController?

    let store: Store
    let item: NSStatusItem
    private var panel: StatusPanel?
    private var monitors: [Any] = []
    private var shownAlert: Bool?

    init(store: Store) {
        self.store = store
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        super.init()
        if let b = item.button {
            b.target = self
            b.action = #selector(toggle)
            b.sendAction(on: [.leftMouseDown, .rightMouseDown])
        }
        trackAlert()
    }

    private func trackAlert() {
        let alert = withObservationTracking { store.alert } onChange: { [weak self] in
            DispatchQueue.main.async {
                MainActor.assumeIsolated { self?.trackAlert() }
            }
        }
        guard alert != shownAlert else { return }
        shownAlert = alert
        let img = MenuBarIcon.image(alert: alert)
        item.button?.image = img
        item.button?.setAccessibilityLabel(img.accessibilityDescription ?? "Wiretell")
    }

    var isOpen: Bool { panel != nil }
    var panelView: NSView? { panel?.contentView }

    @objc func toggle() {
        if panel != nil { close() } else { open() }
    }

    func open() {
        guard panel == nil, let button = item.button, let bw = button.window else { return }
        let size = NSSize(width: 380, height: 520)
        let p = StatusPanel(contentRect: NSRect(origin: .zero, size: size),
                            styleMask: [.nonactivatingPanel, .borderless, .fullSizeContentView],
                            backing: .buffered, defer: false)
        p.isFloatingPanel = !Background.on
        p.level = Background.on ? .normal : .popUpMenu
        p.isOpaque = false
        p.backgroundColor = .clear
        p.hasShadow = true
        p.isReleasedWhenClosed = false
        p.hidesOnDeactivate = false
        p.collectionBehavior = Background.on ? [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]
            : [.transient, .moveToActiveSpace, .ignoresCycle, .fullScreenAuxiliary]
        p.title = "Wiretell"
        p.setAccessibilityTitle("Wiretell")
        p.onCancel = { [weak self] in self?.close() }
        p.delegate = self
        let effect = NSVisualEffectView(frame: NSRect(origin: .zero, size: size))
        effect.material = .popover
        effect.blendingMode = .behindWindow
        effect.state = .active
        effect.wantsLayer = true
        effect.layer?.cornerRadius = 12
        effect.layer?.cornerCurve = .continuous
        effect.layer?.masksToBounds = true
        let host = NSHostingView(rootView: PanelView().environment(store))
        host.frame = effect.bounds
        host.autoresizingMask = [.width, .height]
        effect.addSubview(host)
        p.contentView = effect
        let anchor = bw.convertToScreen(button.convert(button.bounds, to: nil))
        let screen = bw.screen ?? NSScreen.main
        var x = anchor.midX - size.width / 2
        var top = anchor.minY - 5
        if let s = screen {
            let vf = s.visibleFrame
            let hidden = !s.frame.intersects(anchor) || s.auxiliaryTopLeftArea.map { l in
                s.auxiliaryTopRightArea.map { r in anchor.maxX > l.maxX && anchor.minX < r.minX } ?? false
            } ?? false
            if hidden {
                x = vf.maxX - size.width - 8
                top = vf.maxY - 5
            }
            x = min(max(x, vf.minX + 6), vf.maxX - size.width - 6)
        }
        p.setFrameTopLeftPoint(NSPoint(x: x.rounded(), y: top))
        panel = p
        button.highlight(true)
        if Background.on {
            p.orderBack(nil)
        } else {
            p.makeKeyAndOrderFront(nil)
        }
        guard !Background.on else { return }
        let mask: NSEvent.EventTypeMask = [.leftMouseDown, .rightMouseDown, .otherMouseDown]
        if let m = NSEvent.addGlobalMonitorForEvents(matching: mask, handler: { [weak self] _ in
            MainActor.assumeIsolated { self?.close() }
        }) { monitors.append(m) }
        if let m = NSEvent.addLocalMonitorForEvents(matching: mask, handler: { [weak self] e in
            let w = e.window
            MainActor.assumeIsolated {
                guard let self, self.panel != nil, let w else { return }
                if w is StatusPanel || w === self.item.button?.window || w.level >= .popUpMenu { return }
                self.close()
            }
            return e
        }) { monitors.append(m) }
    }

    func close() {
        monitors.forEach(NSEvent.removeMonitor)
        monitors = []
        item.button?.highlight(false)
        guard let p = panel else { return }
        panel = nil
        store.confirmingUndo = false
        store.choosingWatch = false
        p.delegate = nil
        p.orderOut(nil)
        DispatchQueue.main.async {
            MainActor.assumeIsolated {
                p.contentView = nil
                if let reader = Store.shared?.reader {
                    reader.queue.async { reader.releaseMemory() }
                }
            }
        }
    }

    func windowDidResignKey(_ notification: Notification) {
        guard let p = panel, notification.object as? NSWindow === p else { return }
        DispatchQueue.main.async {
            MainActor.assumeIsolated {
                guard let p = self.panel, !p.isKeyWindow else { return }
                if NSApp.modalWindow != nil || NSApp.windows.contains(where: { $0 is NSPanel && $0 !== p && $0.isVisible && $0.level >= .popUpMenu }) { return }
                self.close()
            }
        }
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
        StatusController.shared?.close()
        NSApp.setActivationPolicy(.regular)
        if Background.on {
            c.window.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
            c.window.orderBack(nil)
        } else {
            c.window.makeKeyAndOrderFront(nil)
        }
        Background.activate()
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
