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
                if store.confirmingUndo {
                    PanelUndoConfirm()
                } else if store.choosingWatch {
                    PanelWatchPicker()
                } else if let id = drill ?? initialDrill, let app = store.snapshot.apps.first(where: { $0.appId == id }) ?? store.snapshot.allApps.first(where: { $0.appId == id }) {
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

    private var snap: Snapshot { store.snapshot }

    private var firstRun: Bool {
        store.status == .missing || (store.status == .ready && !snap.hasCaptures && snap.scan == nil)
    }

    private var answer: AttributedString {
        let s = snap
        func lead(_ word: String) -> AttributedString {
            var a = AttributedString(word)
            a.font = .system(size: 13, weight: .semibold)
            return a
        }
        if s.answerYes {
            var why: [String] = []
            if s.answerRequests > 0 {
                why.append("\(Fmt.plural(s.answerRequests, "request")) (\(Fmt.size(s.answerBytes))) to \(Fmt.plural(s.answerHosts, "host"))")
            }
            if s.answerSecrets > 0 {
                why.append(Fmt.plural(s.answerSecrets, "secret") + (s.answerSecretsOnlyModel ? " inside the model request" : ""))
            }
            if s.answerCalled > 0 {
                why.append("the cloud ran \(Fmt.plural(s.answerCalled, "tool")) on this Mac")
            }
            if s.answerTls > 0 && s.answerRequests == 0 {
                why.append("\(Fmt.plural(s.answerTls, "connection")) it would not let Wiretell read")
            }
            var a = lead("Yes")
            a += AttributedString(": " + why.joined(separator: " \u{00B7} "))
            a.foregroundColor = .red
            return a
        }
        if let scan = s.scan, scan.yes {
            var a = lead("Yes")
            var text = ": \(scan.sentApps) of \(ScanResult.order.count) apps sent things you didn\u{2019}t ask for"
            if scan.keyLike > 0 { text += " \u{00B7} " + Fmt.plural(Int(scan.keyLike), "key\u{2011}like string") }
            a += AttributedString(text)
            a.foregroundColor = .red
            return a
        }
        if s.liveCantTell {
            var a = lead("Can\u{2019}t tell")
            a += AttributedString(": Wiretell saw \(Fmt.plural(s.passHosts, "host")) but could not read them (run \u{201C}wiretell trust\u{201D})")
            return a
        }
        if s.hasCaptures {
            var a = lead("No")
            a += AttributedString(s.periodRequests > 0 ? ": only requests you asked for" : ": nothing was sent")
            return a
        }
        if s.scan != nil {
            var a = lead("No")
            a += AttributedString(": nothing you didn\u{2019}t ask for was found in \(ScanResult.order.count) apps")
            return a
        }
        return lead("No, nothing found")
    }

    private var fromScan: Bool {
        let s = snap
        guard let scan = s.scan else { return false }
        return !s.hasCaptures || (!s.answerYes && scan.yes)
    }

    private var canDoList: [CanDo] {
        fromScan ? (snap.scan?.canDo ?? []) : snap.canDo
    }

    private var subline: String {
        let s = snap
        if !s.hasCaptures, let scan = s.scan {
            return "Scanned \(Fmt.dayTime(scan.startedAt, now: store.now).lowercasedFirst) \u{00B7} no app watched yet"
        }
        var parts = [s.periodLabel, Fmt.plural(s.apps.count, "app")]
        let live = s.apps.filter { store.isRunning($0) }.count
        if live > 0 { parts.append("watching \(live)") }
        return parts.joined(separator: " \u{00B7} ")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 3) {
                Text("Did your AI apps send anything you didn\u{2019}t ask for?")
                    .font(.system(size: 13, weight: .semibold))
                    .fixedSize(horizontal: false, vertical: true)
                if store.status == .ready && !firstRun {
                    Text(answer)
                        .font(.system(size: 13))
                        .fixedSize(horizontal: false, vertical: true)
                    if let line = CanDo.line(canDoList, limit: 3), let full = CanDo.line(canDoList) {
                        Text(line)
                            .font(.system(size: 12))
                            .foregroundStyle(Palette.amber)
                            .lineLimit(4)
                            .truncationMode(.tail)
                            .fixedSize(horizontal: false, vertical: true)
                            .help(full)
                    }
                    Text(subline)
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 16)
            .padding(.top, 14)
            .padding(.bottom, 10)

            if firstRun {
                PanelFirstRun()
            } else {
                switch store.status {
                case .failed(let msg):
                    PanelEmpty(title: "Cannot read the capture store", text: "\(Fmt.path(store.path) ?? store.path): \(msg)")
                case .loading, .missing:
                    Spacer()
                case .ready:
                    Divider().padding(.horizontal, 12)
                    ScrollView {
                        VStack(alignment: .leading, spacing: 2) {
                            if !snap.hasCaptures, let scan = snap.scan {
                                ScanSection(scan: scan)
                            }
                            ForEach(snap.apps) { app in
                                PanelAppRow(app: app, running: store.isRunning(app)) { open(app.appId) }
                            }
                            if snap.hasCaptures, let scan = snap.scan {
                                Divider().padding(.horizontal, 6).padding(.vertical, 6)
                                ScanSection(scan: scan)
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

struct PanelWatchPicker: View {
    @Environment(Store.self) private var store
    @State private var backHover = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                Button { store.choosingWatch = false } label: {
                    Image(systemName: "chevron.left")
                        .font(.system(size: 12, weight: .semibold))
                        .frame(width: 24, height: 24)
                        .contentShape(Rectangle())
                        .background(RoundedRectangle(cornerRadius: 6).fill(backHover ? Color.primary.opacity(0.08) : Color.clear))
                }
                .buttonStyle(.plain)
                .onHover { backHover = $0 }
                .help("Back")
                .accessibilityLabel("Back")
                Text("Watch an App").font(.system(size: 13, weight: .semibold))
                Spacer()
            }
            .padding(.leading, 10)
            .padding(.top, 10)
            .padding(.bottom, 6)
            Text("Opens the app through Wiretell, so its requests are recorded from the first one. Quit the app first if it is running.")
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 16)
                .padding(.bottom, 8)
            VStack(spacing: 0) {
                ForEach(WatchTarget.allCases) { w in
                    let installed = w.installed
                    HoverRow {
                        store.choosingWatch = false
                        store.watch(w)
                    } content: {
                        HStack(spacing: 8) {
                            AppIconView(appId: w.appId, size: 20)
                            Text(w.rawValue).font(.system(size: 13))
                            Spacer()
                            if !installed {
                                Text("Not installed")
                                    .font(.system(size: 11))
                                    .foregroundStyle(.tertiary)
                            }
                        }
                        .padding(.horizontal, 10)
                        .frame(height: 30)
                    }
                    .disabled(!installed)
                    .opacity(installed ? 1 : 0.5)
                    .accessibilityLabel(installed ? w.rawValue : "\(w.rawValue), not installed")
                }
            }
            .padding(.horizontal, 6)
            Spacer(minLength: 0)
        }
    }
}

struct PanelUndoConfirm: View {
    @Environment(Store.self) private var store
    @State private var purge = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Undo all changes Wiretell made?")
                .font(.system(size: 13, weight: .semibold))
            Text("This stops Wiretell\u{2019}s proxies, restores the proxy settings and removes the trusted certificate and the CA files Wiretell created.")
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Toggle(isOn: $purge) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Also delete captured data (flows.db)")
                        .font(.system(size: 12))
                    Text(purge ? "Deletes \(Fmt.path(store.path) ?? store.path) and everything Wiretell recorded." : "Captured flows stay on disk.")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .toggleStyle(.checkbox)
            HStack(spacing: 8) {
                Spacer()
                Button("Cancel") { store.confirmingUndo = false }
                    .keyboardShortcut(.cancelAction)
                Button("Undo Changes", role: .destructive) { store.undoAll(purge: purge) }
                    .keyboardShortcut(.defaultAction)
            }
            .controlSize(.regular)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 16)
        .padding(.top, 16)
    }
}

struct PanelFirstRun: View {
    @Environment(Store.self) private var store

    var body: some View {
        VStack(spacing: 14) {
            Spacer()
            Text("Wiretell can read your AI apps\u{2019} local caches and logs to show what they already sent; nothing leaves this Mac.")
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 290)
                .fixedSize(horizontal: false, vertical: true)
            Button {
                store.scan()
            } label: {
                if store.scanning {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.small)
                        Text("Scanning\u{2026}")
                    }
                } else {
                    Text("Scan This Mac")
                }
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(store.scanning)
            Spacer()
        }
        .frame(maxWidth: .infinity)
    }
}

struct ScanSection: View {
    @Environment(Store.self) private var store
    let scan: ScanResult

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text("Already Left This Mac")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(.secondary)
                Spacer(minLength: 4)
                if store.snapshot.hasCaptures {
                    Text("scanned " + Fmt.dayTime(scan.startedAt, now: store.now).lowercasedFirst)
                        .font(.system(size: 11))
                        .foregroundStyle(.tertiary)
                        .lineLimit(1)
                }
                Button(store.scanning ? "Scanning\u{2026}" : "Scan Again") { store.scan() }
                    .controlSize(.small)
                    .disabled(store.scanning)
            }
            ForEach(scan.groups) { g in
                HStack(alignment: .top, spacing: 10) {
                    AppIconView(appId: g.appId, size: 22)
                        .padding(.top, 1)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(g.app)
                            .font(.system(size: 12, weight: .medium))
                        ForEach(g.found) { item in
                            ScanItemRow(item: item)
                        }
                        if !g.clean.isEmpty {
                            Text("checked, nothing found: " + g.cleanLine)
                                .font(.system(size: 11))
                                .foregroundStyle(.tertiary)
                                .lineLimit(2)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    Spacer(minLength: 0)
                }
                .accessibilityElement(children: .combine)
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
    }
}

struct ScanItemRow: View {
    let item: ScanItem

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Group {
                if item.red {
                    Circle().fill(Color.red)
                } else if item.amber {
                    Circle().fill(Palette.amber)
                } else {
                    Circle().strokeBorder(Color.secondary.opacity(0.6), lineWidth: 1)
                }
            }
            .frame(width: 6, height: 6)
            .alignmentGuide(.firstTextBaseline) { d in d[.bottom] - 0.5 }
            VStack(alignment: .leading, spacing: 1) {
                Text(item.head)
                    .font(.system(size: 11))
                    .foregroundStyle(item.red ? Color.red : item.amber ? Palette.amber : Color.secondary)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
                if let meta = item.meta {
                    Text(meta)
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
                if let d = item.detail, !d.isEmpty {
                    Text(d)
                        .font(.system(size: 11))
                        .foregroundStyle(.tertiary)
                        .lineLimit(2)
                        .truncationMode(.tail)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .help(item.tooltip)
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
                    if app.cantTell {
                        Text("Can\u{2019}t tell: Wiretell saw \(Fmt.plural(app.passHosts.count, "host")) but could not read them")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                        Text("run \u{201C}wiretell trust\u{201D} so it can read them")
                            .font(.system(size: 11))
                            .foregroundStyle(.tertiary)
                            .lineLimit(1)
                    } else {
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
                    if let line = Notable.ran(app) {
                        Text(line)
                            .font(.system(size: 11))
                            .foregroundStyle(Color.red)
                            .lineLimit(1)
                            .truncationMode(.tail)
                            .help(line)
                    }
                    if let line = Notable.canDo(app) {
                        Text(line)
                            .font(.system(size: 11))
                            .foregroundStyle(Palette.amber)
                            .lineLimit(2)
                            .fixedSize(horizontal: false, vertical: true)
                            .help(app.canDoDetail ?? line)
                    }
                    if let line = Notable.signin(app) {
                        Text(line)
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                            .help(line)
                    }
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
                if app.cantTell {
                    Text("Can\u{2019}t tell: Wiretell saw \(Fmt.plural(app.passHosts.count, "host")) but could not read them (run \u{201C}wiretell trust\u{201D})")
                        .lineLimit(2)
                } else {
                    Text(Notable.asked(app))
                    Text(Notable.notAsked(app))
                }
                if let line = Notable.ran(app) {
                    Text(line)
                        .foregroundStyle(Color.red)
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let line = Notable.canDo(app) {
                    Text(line)
                        .foregroundStyle(Palette.amber)
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                    if let d = app.canDoDetail {
                        Text(d)
                            .foregroundStyle(.tertiary)
                            .lineLimit(2)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                if let line = Notable.signin(app) {
                    Text(line)
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let line = Notable.neutral(app) {
                    Text(line)
                }
                if !app.passHosts.isEmpty {
                    Text("not read, passed through untouched: " + Notable.hostList(app.passHosts))
                }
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
                Text(row.isTLSFailure ? "refused" : row.isPassthrough ? "not read" : Fmt.size(row.sent))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
                FindingBadge(secrets: row.secretCount, files: row.fileCount, ran: row.ranTool, access: row.accessCount, notAsked: row.intent == .notAsked)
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
            MenuRow(title: "Watch an App", chevron: true) {
                store.confirmingUndo = false
                store.choosingWatch.toggle()
            }
            MenuRow(title: "Open Wiretell Window") { MainWindowController.show(focus: nil) }
            MenuRow(title: "Undo All Changes\u{2026}") {
                store.choosingWatch = false
                store.confirmingUndo = true
            }
            MenuRow(title: "Quit Wiretell", shortcut: "\u{2318}Q") { NSApp.terminate(nil) }
                .keyboardShortcut("q")
        }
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
