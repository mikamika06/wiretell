import AppKit
import SwiftUI

struct PanelView: View {
    @Environment(Store.self) private var store
    @State private var drill: String?
    var initialDrill: String?
    var initialFilter = PanelFilter.all
    var interactive = true

    var body: some View {
        VStack(spacing: 0) {
            Group {
                if let id = drill ?? initialDrill, let app = store.snapshot.apps.first(where: { $0.appId == id }) ?? store.snapshot.allApps.first(where: { $0.appId == id }) {
                    PanelAppFlows(app: app, filter: initialFilter, back: { drill = nil })
                } else {
                    PanelOverview(open: { drill = $0 })
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
            if let msg = store.message {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Image(systemName: store.messageIsError ? "exclamationmark.circle" : "checkmark.circle")
                        .foregroundStyle(store.messageIsError ? Color.orange : Color.secondary)
                    Text(msg)
                        .foregroundStyle(.secondary)
                        .lineLimit(3)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                }
                .font(.system(size: 11))
                .padding(.horizontal, 16)
                .padding(.vertical, 6)
            }
            Divider().padding(.horizontal, 12)
            PanelFooter()
                .padding(.horizontal, 6)
                .padding(.vertical, 6)
        }
        .frame(width: 380, height: 520)
        .background(WindowKeyObserver { if interactive { store.markSeen() } })
        .onAppear { if interactive { store.markSeen() } }
    }
}

struct PanelOverview: View {
    @Environment(Store.self) private var store
    let open: (String) -> Void

    private var answer: AttributedString {
        let s = store.snapshot
        guard s.answerYes else {
            var a = AttributedString("No")
            a.font = .system(size: 13, weight: .semibold)
            a += AttributedString(s.periodRequests > 0 ? ": only requests you asked for" : ": nothing was sent")
            return a
        }
        var why: [String] = []
        if s.answerRequests > 0 {
            why.append("\(Fmt.plural(s.answerRequests, "request")) (\(Fmt.size(s.answerBytes))) to \(Fmt.plural(s.answerHosts, "host"))")
        }
        if s.answerSecrets > 0 { why.append(Fmt.plural(s.answerSecrets, "secret")) }
        if s.answerTls > 0 && s.answerRequests == 0 {
            why.append("\(Fmt.plural(s.answerTls, "connection")) it would not let Wiretell read")
        }
        var a = AttributedString("Yes")
        a.font = .system(size: 13, weight: .semibold)
        a += AttributedString(": " + why.joined(separator: " \u{00B7} "))
        a.foregroundColor = .red
        return a
    }

    private var subline: String {
        let s = store.snapshot
        var parts = [s.periodLabel, Fmt.plural(s.apps.count, "app")]
        let live = s.apps.filter { store.isRunning($0) }.count
        if live > 0 { parts.append("watching \(live)") }
        return parts.joined(separator: " \u{00B7} ")
    }

    private var hasData: Bool {
        store.status == .ready && !store.snapshot.apps.isEmpty
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 3) {
                Text("Did your AI apps send anything you didn\u{2019}t ask for?")
                    .font(.system(size: 13, weight: .semibold))
                    .fixedSize(horizontal: false, vertical: true)
                if hasData {
                    Text(answer)
                        .font(.system(size: 13))
                    Text(subline)
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 16)
            .padding(.top, 14)
            .padding(.bottom, 10)

            switch store.status {
            case .missing:
                PanelEmpty(title: "No captures yet",
                           text: "Watch an app below, or run \u{201C}wiretell run claude\u{201D} in Terminal. Requests show up here as they leave the Mac.")
            case .failed(let msg):
                PanelEmpty(title: "Cannot read the capture store", text: "\(Fmt.path(store.path) ?? store.path): \(msg)")
            case .loading:
                Spacer()
            case .ready:
                if store.snapshot.apps.isEmpty {
                    PanelEmpty(title: "Nothing captured yet",
                               text: "Watch an app below, or run \u{201C}wiretell run claude\u{201D} in Terminal.")
                } else {
                    Divider().padding(.horizontal, 12)
                    ScrollView {
                        VStack(alignment: .leading, spacing: 2) {
                            ForEach(store.snapshot.apps) { app in
                                PanelAppRow(app: app, running: store.isRunning(app)) { open(app.appId) }
                            }
                            if store.snapshot.scanCount > 0 {
                                Text("Already Left This Mac")
                                    .font(.system(size: 11, weight: .semibold))
                                    .foregroundStyle(.secondary)
                                    .padding(.horizontal, 10)
                                    .padding(.top, 8)
                                Text("\(Fmt.plural(store.snapshot.scanCount, "item")) found in local caches by \u{201C}wiretell scan\u{201D}")
                                    .font(.system(size: 11))
                                    .foregroundStyle(.red)
                                    .padding(.horizontal, 10)
                            }
                        }
                        .padding(.horizontal, 6)
                        .padding(.vertical, 6)
                    }
                    .scrollBounceBehavior(.basedOnSize)
                }
            }
        }
    }
}

struct PanelEmpty: View {
    let title: String
    let text: String

    var body: some View {
        VStack(spacing: 6) {
            Spacer()
            Text(title)
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(.secondary)
            Text(text)
                .font(.system(size: 11))
                .foregroundStyle(.tertiary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 280)
            Spacer()
        }
        .frame(maxWidth: .infinity)
    }
}

struct HoverRow<Content: View>: View {
    let action: () -> Void
    @ViewBuilder let content: () -> Content
    @State private var hover = false

    var body: some View {
        Button(action: action) {
            content()
                .contentShape(Rectangle())
                .background(
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .fill(hover ? Color.primary.opacity(0.07) : Color.clear)
                )
        }
        .buttonStyle(.plain)
        .onHover { hover = $0 }
    }
}

struct PanelAppRow: View {
    let app: AppSummary
    let running: Bool
    let action: () -> Void

    var body: some View {
        HoverRow(action: action) {
            HStack(alignment: .center, spacing: 10) {
                AppIconView(appId: app.appId, size: 30)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 5) {
                        Text(app.name)
                            .font(.system(size: 13, weight: .medium))
                            .lineLimit(1)
                        if running {
                            Circle().fill(Color.green).frame(width: 6, height: 6).help("Running through Wiretell")
                        }
                        Spacer(minLength: 6)
                        Text("\(Fmt.plural(app.shownRequests, "request")) \u{00B7} \(Fmt.size(app.bodyBytes))")
                            .font(.system(size: 11))
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    Text(Notable.asked(app))
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Text(Notable.notAsked(app))
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
                Image(systemName: "chevron.right")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(.tertiary)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
        }
    }
}

struct PanelAppFlows: View {
    @Environment(Store.self) private var store
    let app: AppSummary
    let back: () -> Void
    @State private var rows: [FlowRow] = []
    @State private var backHover = false
    @State private var filter: PanelFilter

    init(app: AppSummary, filter: PanelFilter = .all, back: @escaping () -> Void) {
        self.app = app
        self.back = back
        _filter = State(initialValue: filter)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                Button(action: back) {
                    Image(systemName: "chevron.left")
                        .font(.system(size: 12, weight: .semibold))
                        .frame(width: 24, height: 24)
                        .contentShape(Rectangle())
                        .background(RoundedRectangle(cornerRadius: 6).fill(backHover ? Color.primary.opacity(0.08) : Color.clear))
                }
                .buttonStyle(.plain)
                .onHover { backHover = $0 }
                .help("Back")
                AppIconView(appId: app.appId, size: 24)
                VStack(alignment: .leading, spacing: 1) {
                    Text(app.name).font(.system(size: 13, weight: .semibold))
                    Text("\(Fmt.plural(app.shownRequests, "request")) \u{00B7} \(Fmt.size(app.bodyBytes)) sent")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Open in Window") {
                    MainWindowController.show(focus: FocusRequest(scope: .app(app.appId), flowId: nil))
                }
                .controlSize(.small)
            }
            .padding(.leading, 10)
            .padding(.trailing, 14)
            .padding(.top, 10)
            VStack(alignment: .leading, spacing: 2) {
                Text(Notable.asked(app))
                Text(Notable.notAsked(app))
            }
            .font(.system(size: 11))
            .foregroundStyle(.secondary)
            .lineLimit(1)
            .padding(.horizontal, 16)
            .padding(.top, 6)
            Picker("Show", selection: $filter) {
                Text("All").tag(PanelFilter.all)
                Text("Not Asked").tag(PanelFilter.notAsked)
                Text("Findings").tag(PanelFilter.findings)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .controlSize(.small)
            .fixedSize()
            .padding(.horizontal, 16)
            .padding(.top, 8)
            .padding(.bottom, 8)
            Divider().padding(.horizontal, 12)
            ScrollView {
                LazyVStack(spacing: 0) {
                    ForEach(rows) { r in
                        HoverRow(action: {
                            MainWindowController.show(focus: FocusRequest(scope: .app(app.appId), flowId: r.id))
                        }) {
                            PanelFlowRow(row: r, now: store.now)
                        }
                    }
                }
                .padding(.horizontal, 6)
                .padding(.vertical, 4)
            }
            .scrollBounceBehavior(.basedOnSize)
        }
        .onAppear(perform: load)
        .onChange(of: store.revision) { load() }
        .onChange(of: app.appId) { load() }
        .onChange(of: filter) { load() }
    }

    private func load() {
        FlowLoader.load(store, scope: .app(app.appId), onlyFindings: filter == .findings,
                        onlyNotAsked: filter == .notAsked, limit: 300) { rows = $0 }
    }
}

enum PanelFilter: Hashable {
    case all
    case notAsked
    case findings
}

struct PanelFlowRow: View {
    let row: FlowRow
    let now: Double

    var body: some View {
        HStack(spacing: 8) {
            IntentDot(intent: row.intent)
            Text(Fmt.listTime(row.ts, now: now))
                .font(.system(size: 11))
                .monospacedDigit()
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .frame(width: 70, alignment: .leading)
            VStack(alignment: .leading, spacing: 1) {
                Text(row.host)
                    .font(.system(size: 12))
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text(row.summaryText.isEmpty ? row.eventText : "\(row.eventText) \u{00B7} \(row.summaryText)")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 6)
            VStack(alignment: .trailing, spacing: 1) {
                Text(row.isTLSFailure ? "refused" : row.isPassthrough ? "not read" : Fmt.size(row.reqWire))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
                FindingBadge(secrets: row.secretCount, files: row.fileCount, notAsked: row.intent == .notAsked)
            }
            .font(.system(size: 11))
        }
        .padding(.horizontal, 10)
        .frame(height: 36)
    }
}

struct MenuRow: View {
    let title: String
    var shortcut: String?
    var chevron = false
    let action: () -> Void

    var body: some View {
        HoverRow(action: action) {
            HStack {
                Text(title)
                Spacer()
                if chevron {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.secondary)
                } else if let shortcut {
                    Text(shortcut).foregroundStyle(.tertiary)
                }
            }
            .font(.system(size: 13))
            .padding(.horizontal, 10)
            .frame(height: 24)
        }
    }
}

struct PanelFooter: View {
    @Environment(Store.self) private var store

    var body: some View {
        VStack(spacing: 0) {
            MenuRow(title: "Watch an App", chevron: true) { WatchMenu.pop(store: store) }
            MenuRow(title: "Open Wiretell Window") { MainWindowController.show(focus: nil) }
            MenuRow(title: "Undo All Changes\u{2026}") { store.undoAll() }
            MenuRow(title: "Quit Wiretell", shortcut: "\u{2318}Q") { NSApp.terminate(nil) }
                .keyboardShortcut("q")
        }
    }
}

@MainActor enum WatchMenu {
    final class Target: NSObject {
        var handlers: [() -> Void] = []
        @objc func fire(_ sender: NSMenuItem) {
            guard sender.tag >= 0 && sender.tag < handlers.count else { return }
            handlers[sender.tag]()
        }
    }

    private static var target: Target?

    static func pop(store: Store) {
        let menu = NSMenu()
        menu.autoenablesItems = false
        let t = Target()
        for (i, w) in WatchTarget.allCases.enumerated() {
            let item = NSMenuItem(title: w.rawValue, action: #selector(Target.fire(_:)), keyEquivalent: "")
            item.tag = i
            item.target = t
            let icon = AppIcon.image(for: w.appId).copy() as? NSImage
            icon?.size = NSSize(width: 16, height: 16)
            item.image = icon
            item.isEnabled = w.installed
            if !w.installed { item.toolTip = "Not installed" }
            t.handlers.append { store.watch(w) }
            menu.addItem(item)
        }
        target = t
        menu.popUp(positioning: nil, at: NSEvent.mouseLocation, in: nil)
    }
}

struct WindowKeyObserver: NSViewRepresentable {
    let onKey: () -> Void

    func makeNSView(context: Context) -> KeyView {
        let v = KeyView()
        v.onKey = onKey
        return v
    }

    func updateNSView(_ nsView: KeyView, context: Context) {
        nsView.onKey = onKey
    }

    final class KeyView: NSView {
        var onKey: (() -> Void)?
        private var token: NSObjectProtocol?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if let token { NotificationCenter.default.removeObserver(token) }
            token = nil
            guard let w = window else { return }
            token = NotificationCenter.default.addObserver(forName: NSWindow.didBecomeKeyNotification, object: w, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.onKey?() }
            }
        }
    }
}
