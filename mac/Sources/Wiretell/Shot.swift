import AppKit
import SwiftUI

@MainActor enum Shot {
    static var keep: [AnyObject] = []

    static func run(_ args: Arguments) {
        UserDefaults.standard.setVolatileDomain(["AppleShowScrollBars": "WhenScrolling"], forName: UserDefaults.argumentDomain)
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
        guard let dir = args.shotDir else { return }
        let dbPath = args.dbPath ?? Arguments.defaultDB()
        guard FileManager.default.fileExists(atPath: dbPath) else {
            FileHandle.standardError.write("wiretell: no database at \(dbPath)\n".data(using: .utf8)!)
            exit(1)
        }
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)

        let probe = Reader(path: dbPath)
        let (maxTs, showcase, scanTs): (Double?, Int64?, Double?) = probe.queue.sync {
            _ = probe.check()
            return (probe.maxTimestamp(), probe.showcaseFlow(), probe.latestScanTime())
        }
        let firstRun = maxTs == nil
        let store = Store(path: dbPath, fixedNow: (maxTs ?? scanTs ?? Date().timeIntervalSince1970) + 120, persistent: false)
        Store.shared = store
        store.loadNow()
        let flowId = args.flowId ?? showcase
        let flowRow: FlowRow? = flowId.flatMap { id in probe.queue.sync { probe.detail(id: id)?.row } }
        let flowApp = flowRow?.appId
        let position: Int = flowRow.map { r in
            probe.queue.sync { Int(probe.scalar("SELECT count(*) FROM flows WHERE session_id = ? AND ts < ?", [r.sessionId, r.ts]) ?? 0) }
        } ?? 0

        Task { @MainActor in
            for name in args.appearances {
                let appearance = NSAppearance(named: name == "dark" ? .darkAqua : .aqua)!
                if firstRun {
                    await panel(store: store, appearance: appearance, drill: nil, to: "\(dir)/wiretell-firstrun-\(name).png")
                    continue
                }
                await panel(store: store, appearance: appearance, drill: nil, to: "\(dir)/wiretell-panel-\(name).png")
                if let flowApp {
                    await panel(store: store, appearance: appearance, drill: flowApp, to: "\(dir)/wiretell-panel-app-\(name).png")
                }
                await mainWindow(store: store, appearance: appearance, flow: flowRow, chronological: position < 22,
                                 to: "\(dir)/wiretell-window-\(name).png")
                menuBarStrip(appearance: appearance, to: "\(dir)/wiretell-menubar-\(name).png")
            }
            exit(0)
        }
        app.run()
    }

    static func sleep(_ s: Double) async {
        try? await Task.sleep(nanoseconds: UInt64(s * 1_000_000_000))
    }

    static func panel(store: Store, appearance: NSAppearance, drill: String?, to path: String) async {
        let size = NSSize(width: 380, height: 520)
        let rect = NSRect(origin: .zero, size: size)
        let w = OffscreenWindow(contentRect: rect, styleMask: [.borderless], backing: .buffered, defer: false)
        w.isOpaque = false
        w.backgroundColor = .clear
        w.hasShadow = true
        w.appearance = appearance
        let base = NSView(frame: rect)
        base.wantsLayer = true
        base.layer?.cornerRadius = 12
        base.layer?.cornerCurve = .continuous
        base.layer?.masksToBounds = true
        base.layer?.backgroundColor = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            ? NSColor(white: 0.17, alpha: 1).cgColor : NSColor(white: 0.965, alpha: 1).cgColor
        base.layer?.borderWidth = 0.5
        base.layer?.borderColor = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            ? NSColor(white: 1, alpha: 0.18).cgColor : NSColor(white: 0, alpha: 0.12).cgColor
        let host = NSHostingView(rootView: PanelView(initialDrill: drill, initialFilter: drill != nil ? .findings : .all, interactive: false).environment(store))
        host.frame = rect
        host.autoresizingMask = [.width, .height]
        base.addSubview(host)
        w.contentView = base
        w.setFrameOrigin(NSPoint(x: -30000, y: -30000))
        w.orderBack(nil)
        keep.append(w)
        await sleep(drill == nil ? 0.8 : 1.4)
        capture(w, to: path)
        w.orderOut(nil)
    }


    static func mainWindow(store: Store, appearance: NSAppearance, flow: FlowRow?, chronological: Bool, to path: String) async {
        let flowId = flow?.id
        let c = MainWindowController(store: store, offscreen: true, size: NSSize(width: 1440, height: 860))
        c.window.appearance = appearance
        c.window.setFrameOrigin(NSPoint(x: -30000, y: -30000))
        if let flow {
            if chronological {
                c.model.sortOrder = [KeyPathComparator(\FlowRow.ts, order: .forward)]
                store.focus(FocusRequest(scope: .session(flow.sessionId), flowId: flow.id))
            } else {
                c.model.onlyFindings = true
                store.focus(FocusRequest(scope: .app(flow.appId), flowId: flow.id))
            }
        }
        c.window.orderBack(nil)
        keep.append(c)
        var waited = 0.0
        while waited < 8 {
            await sleep(0.2)
            waited += 0.2
            if c.model.loaded && (flowId == nil || c.model.detail.rendered != nil) { break }
        }
        await sleep(1.0)
        capture(c.window, to: path)
        c.window.orderOut(nil)
    }

    static func withShadow(_ img: CGImage, scale: CGFloat) -> CGImage? {
        let pad = Int(36 * scale)
        let w = img.width + pad * 2
        let h = img.height + pad * 2
        guard let cs = CGColorSpace(name: CGColorSpace.sRGB),
              let ctx = CGContext(data: nil, width: w, height: h, bitsPerComponent: 8, bytesPerRow: 0, space: cs,
                                  bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else { return nil }
        let rect = CGRect(x: pad, y: pad, width: img.width, height: img.height)
        ctx.setShadow(offset: CGSize(width: 0, height: -10 * scale), blur: 28 * scale, color: CGColor(gray: 0, alpha: 0.32))
        ctx.draw(img, in: rect)
        ctx.setShadow(offset: .zero, blur: 0, color: nil)
        return ctx.makeImage()
    }

    static func menuBarStrip(appearance: NSAppearance, to path: String) {
        let size = NSSize(width: 120, height: 24)
        let scale: CGFloat = 2
        guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(size.width * scale), pixelsHigh: Int(size.height * scale),
                                         bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                         colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0) else { return }
        rep.size = size
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
        appearance.performAsCurrentDrawingAppearance {
            let dark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            (dark ? NSColor(white: 0.16, alpha: 1) : NSColor(white: 0.93, alpha: 1)).setFill()
            NSRect(origin: .zero, size: size).fill()
            for (i, alert) in [false, true].enumerated() {
                let img = MenuBarIcon.image(alert: alert)
                let x = 24 + CGFloat(i) * 48
                let r = NSRect(x: x, y: (size.height - img.size.height) / 2, width: img.size.width, height: img.size.height)
                if img.isTemplate {
                    let tinted = img.withSymbolConfiguration(NSImage.SymbolConfiguration(paletteColors: [.labelColor])) ?? img
                    tinted.draw(in: r)
                } else {
                    img.draw(in: r)
                }
            }
        }
        NSGraphicsContext.restoreGraphicsState()
        try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: path))
    }

    static func capture(_ w: NSWindow, to path: String) {
        typealias CreateImage = @convention(c) (CGRect, UInt32, UInt32, UInt32) -> Unmanaged<CGImage>?
        let url = URL(fileURLWithPath: path)
        if let handle = dlopen(nil, RTLD_NOW), let sym = dlsym(handle, "CGWindowListCreateImage") {
            let create = unsafeBitCast(sym, to: CreateImage.self)
            let includingWindow: UInt32 = 1 << 3
            let ignoreFraming: UInt32 = 1 << 0
            let bestResolution: UInt32 = 1 << 3
            if let img = create(.null, includingWindow, UInt32(w.windowNumber), ignoreFraming | bestResolution)?.takeRetainedValue(),
               img.width > 10, let framed = withShadow(img, scale: CGFloat(img.width) / w.frame.width) {
                let rep = NSBitmapImageRep(cgImage: framed)
                if (try? rep.representation(using: .png, properties: [:])?.write(to: url)) != nil {
                    print("wrote \(path) \(framed.width)x\(framed.height)")
                    return
                }
            }
        }
        guard let view = w.contentView?.superview ?? w.contentView else { return }
        let bounds = view.bounds
        guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(bounds.width * 2), pixelsHigh: Int(bounds.height * 2),
                                         bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                         colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0) else { return }
        rep.size = bounds.size
        view.cacheDisplay(in: bounds, to: rep)
        try? rep.representation(using: .png, properties: [:])?.write(to: url)
        print("wrote \(path) (cacheDisplay)")
    }
}
