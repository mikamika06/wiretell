import AppKit
import SwiftUI

struct MainView: View {
    @Bindable var model: MainModel
    @Environment(Store.self) private var store
    @State private var columns: NavigationSplitViewVisibility = .all

    var body: some View {
        NavigationSplitView(columnVisibility: $columns) {
            SidebarView(model: model)
                .navigationSplitViewColumnWidth(min: 190, ideal: 220, max: 320)
        } content: {
            FlowTableView(model: model)
                .navigationSplitViewColumnWidth(min: 420, ideal: 610, max: 1000)
        } detail: {
            DetailView(model: model.detail)
        }
        .navigationTitle(model.title)
        .navigationSubtitle(model.subtitle)
        .searchable(text: $model.search, placement: .toolbar, prompt: "Filter")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Toggle(isOn: $model.onlyNotAsked) {
                    Label("Only Not Asked For", systemImage: model.onlyNotAsked ? "hand.raised.fill" : "hand.raised")
                }
                .help("Show only requests you did not ask for: telemetry, flags, third-party hosts")
            }
            ToolbarItem(placement: .primaryAction) {
                Toggle(isOn: $model.onlyFindings) {
                    Label("Only With Findings", systemImage: model.onlyFindings ? "exclamationmark.triangle.fill" : "exclamationmark.triangle")
                }
                .help("Show only requests with findings")
            }
        }
        .onChange(of: store.revision) {
            model.reload()
            model.detail.refreshIfPending()
        }
        .onChange(of: store.focusToken) { takeFocus() }
        .onAppear {
            takeFocus()
            model.reload()
        }
    }

    private func takeFocus() {
        guard let f = store.focusRequest else { return }
        store.focusRequest = nil
        model.apply(f)
    }
}

struct SidebarView: View {
    @Bindable var model: MainModel
    @Environment(Store.self) private var store

    var body: some View {
        List(selection: $model.scope) {
            Label("All Apps", systemImage: "tray.full")
                .badge(store.snapshot.allApps.reduce(0) { $0 + $1.requests })
                .tag(Scope.all)
            if !store.snapshot.allApps.isEmpty {
                Section("Apps") {
                    ForEach(store.snapshot.allApps) { app in
                        Label {
                            HStack(spacing: 6) {
                                Text(app.name).lineLimit(1)
                                if app.maxSeverity >= 3 {
                                    SeverityDot(severity: 3, size: 6)
                                }
                            }
                        } icon: {
                            AppIconView(appId: app.appId, size: 18)
                        }
                        .badge(app.requests)
                        .tag(Scope.app(app.appId))
                    }
                }
            }
            if !store.snapshot.sessions.isEmpty {
                Section("Sessions") {
                    ForEach(store.snapshot.sessions) { s in
                        SessionRow(session: s, running: store.isRunning(s), now: store.now)
                            .tag(Scope.session(s.id))
                    }
                }
            }
        }
        .listStyle(.sidebar)
    }
}

struct SessionRow: View {
    let session: SessionInfo
    let running: Bool
    let now: Double

    private var detail: String {
        var parts = [Fmt.dayTime(session.startedAt, now: now)]
        if let p = Fmt.path(session.project) {
            parts.append(p)
        } else if session.mode == "run", let c = session.command, !c.isEmpty {
            parts.append(c)
        }
        return parts.joined(separator: " \u{00B7} ")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 1) {
            HStack(spacing: 5) {
                Text(session.app).lineLimit(1)
                if running {
                    Circle().fill(Color.green).frame(width: 6, height: 6).help("Running")
                }
                Spacer(minLength: 4)
                if session.maxSeverity >= 3 {
                    SeverityDot(severity: 3, size: 6)
                }
            }
            Text(detail)
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
        }
        .padding(.vertical, 1)
    }
}

struct FlowTableView: View {
    @Bindable var model: MainModel

    var body: some View {
        ScrollViewReader { proxy in
            table
                .onChange(of: model.revealToken) {
                    if let id = model.selection { proxy.scrollTo(id, anchor: UnitPoint(x: 0, y: 0.4)) }
                }
        }
    }

    private var table: some View {
        Table(model.visible, selection: $model.selection, sortOrder: $model.sortOrder) {
            TableColumn("", value: \.intentRank) { r in
                IntentDot(intent: r.intent)
                    .frame(maxWidth: .infinity)
                    .help(Intent.describe(kind: r.kind, vendor: r.vendor, method: r.method))
            }
            .width(14)
            TableColumn("Time", value: \.ts) { r in
                Text(Fmt.listTime(r.ts, now: model.store.now)).monospacedDigit().foregroundStyle(.secondary)
            }
            .width(min: 64, ideal: 80, max: 120)
            if model.showsAppColumn {
                TableColumn("App", value: \.appName) { r in
                    Text(r.appName).lineLimit(1)
                }
                .width(min: 50, ideal: 64, max: 160)
            }
            TableColumn("Host", value: \.host) { r in
                Text(r.host).lineLimit(1).truncationMode(.middle)
                    .foregroundStyle(r.isOpaque ? .secondary : .primary)
            }
            .width(min: 80, ideal: 112)
            TableColumn("Sent", value: \.sent) { r in
                Text(r.isOpaque ? "\u{2014}" : Fmt.size(r.sent))
                    .monospacedDigit()
                    .foregroundStyle(r.isOpaque ? .secondary : .primary)
                    .frame(maxWidth: .infinity, alignment: .trailing)
            }
            .width(min: 48, ideal: 56, max: 96)
            TableColumn("Findings", value: \.findingRank) { r in
                FindingBadge(secrets: r.secretCount, files: r.fileCount, ran: r.ranTool, access: r.accessCount, notAsked: r.intent == .notAsked, compact: true)
            }
            .width(min: 52, ideal: 60, max: 140)
            TableColumn("Event", value: \.eventText) { r in
                HStack(spacing: 5) {
                    Text(r.method == "WS" ? "ws \(r.eventText)" : r.eventText)
                    Text(r.summaryText).foregroundStyle(.secondary)
                }
                .lineLimit(1)
            }
            .width(min: 90, ideal: 160)
        }
        .contextMenu(forSelectionType: FlowRow.ID.self) { ids in
            if let id = ids.first, let row = model.visible.first(where: { $0.id == id }) {
                Button("Copy URL") { copy("\(row.method == "WS" ? "wss" : "https")://\(row.host)\(row.path)") }
                Button("Copy Host") { copy(row.host) }
            }
        }
        .overlay {
            if model.loaded && model.visible.isEmpty {
                ContentUnavailableView(
                    model.search.isEmpty ? "No Requests" : "No Matches",
                    systemImage: model.search.isEmpty ? "tray" : "magnifyingglass",
                    description: Text(model.search.isEmpty
                        ? (model.onlyFindings ? "Nothing with findings here." : "Requests show up here as the app sends them.")
                        : "Nothing matches \u{201C}\(model.search)\u{201D}."))
            }
        }
    }

    private func copy(_ s: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(s, forType: .string)
    }
}
