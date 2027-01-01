import AppKit
import Foundation
import Observation

@MainActor @Observable final class MainModel {
    let store: Store
    let detail: DetailModel

    var scope: Scope? = .all {
        didSet { if oldValue != scope { reload() } }
    }
    var search = "" {
        didSet { if oldValue != search { applyFilter() } }
    }
    var onlyFindings = false {
        didSet { if oldValue != onlyFindings { reload() } }
    }
    var onlyNotAsked = false {
        didSet { if oldValue != onlyNotAsked { reload() } }
    }
    var sortOrder: [KeyPathComparator<FlowRow>] = [KeyPathComparator(\FlowRow.ts, order: .reverse)] {
        didSet { applyFilter() }
    }
    var selection: FlowRow.ID? {
        didSet { if oldValue != selection { detail.load(selection) } }
    }
    private(set) var rows: [FlowRow] = []
    private(set) var visible: [FlowRow] = []
    private(set) var loaded = false
    private(set) var revealToken = 0
    @ObservationIgnored private var revealPending = false

    @ObservationIgnored private var loadToken = 0
    @ObservationIgnored var onLoad: (() -> Void)?

    init(store: Store) {
        self.store = store
        self.detail = DetailModel(store: store)
    }

    func reload() {
        guard let scope else {
            rows = []
            applyFilter()
            return
        }
        loadToken += 1
        let token = loadToken
        FlowLoader.load(store, scope: scope, onlyFindings: onlyFindings, onlyNotAsked: onlyNotAsked, limit: 20000) { [weak self] rows in
            guard let self, token == self.loadToken else { return }
            self.rows = rows
            self.loaded = true
            self.applyFilter()
            if self.revealPending {
                self.revealPending = false
                self.revealToken += 1
            }
            self.onLoad?()
        }
    }

    func applyFilter() {
        var r = rows
        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        if !q.isEmpty {
            r = r.filter {
                $0.host.lowercased().contains(q) || $0.path.lowercased().contains(q)
                    || $0.eventText.lowercased().contains(q) || $0.summaryText.lowercased().contains(q)
                    || $0.appName.lowercased().contains(q) || $0.kind.lowercased().contains(q)
            }
        }
        r.sort(using: sortOrder)
        visible = r
        if let sel = selection, loaded, !r.contains(where: { $0.id == sel }) {
            selection = nil
        }
    }

    func apply(_ focus: FocusRequest) {
        if let id = focus.flowId {
            selection = id
            revealPending = true
        }
        if scope != focus.scope {
            scope = focus.scope
        } else if focus.flowId != nil {
            revealPending = false
            revealToken += 1
        }
    }

    var showsAppColumn: Bool {
        if case .all = scope { return true }
        return scope == nil
    }

    var title: String {
        switch scope {
        case .none, .all: return "All Apps"
        case .app(let id): return store.snapshot.allApps.first { $0.appId == id }?.name ?? id
        case .session(let id):
            guard let s = store.snapshot.sessions.first(where: { $0.id == id }) else { return "Session" }
            return s.app
        }
    }

    var subtitle: String {
        let bytes = visible.filter { !$0.isOpaque }.reduce(Int64(0)) { $0 + $1.sent }
        let unasked = visible.filter { $0.intent == .notAsked }.count
        var parts = [Fmt.plural(visible.count, "request"), Fmt.size(bytes) + " sent"]
        if unasked > 0 && !onlyNotAsked { parts.append("\(unasked) not asked for") }
        if case .session(let id) = scope, let s = store.snapshot.sessions.first(where: { $0.id == id }) {
            parts.insert("session \(Fmt.dayTime(s.startedAt, now: store.now))", at: 0)
        }
        return parts.joined(separator: " \u{00B7} ")
    }
}

@MainActor @Observable final class DetailModel {
    let store: Store
    private(set) var detail: FlowDetail?
    private(set) var rendered: RenderedText?
    private(set) var focusRange: NSRange?
    private(set) var focusToken = 0
    var tab: DetailTab = .sent {
        didSet { if oldValue != tab { render() } }
    }
    var reveal = false {
        didSet { if oldValue != reveal { render() } }
    }
    var full = false {
        didSet { if oldValue != full { render() } }
    }

    @ObservationIgnored private var loadToken = 0
    @ObservationIgnored private var renderToken = 0
    @ObservationIgnored private var pendingFocus: Finding?
    @ObservationIgnored private var quiet = false
    @ObservationIgnored var onRender: (() -> Void)?

    init(store: Store) {
        self.store = store
    }

    func load(_ id: Int64?) {
        loadToken += 1
        let token = loadToken
        guard let id else {
            detail = nil
            rendered = nil
            return
        }
        FlowLoader.detail(store, id: id) { [weak self] d in
            guard let self, token == self.loadToken else { return }
            self.quiet = true
            self.full = false
            self.reveal = false
            self.quiet = false
            self.detail = d
            self.render()
        }
    }

    func refreshIfPending() {
        guard let d = detail, d.row.durationMs == nil || (d.resBody == nil && d.row.status != nil) else { return }
        let id = d.row.id
        let token = loadToken
        FlowLoader.detail(store, id: id) { [weak self] fresh in
            guard let self, token == self.loadToken, let fresh else { return }
            let changed = fresh.row.durationMs != d.row.durationMs || fresh.resBodyLength != d.resBodyLength
                || fresh.row.status != d.row.status
            guard changed else { return }
            self.detail = fresh
            if self.tab == .response { self.render() }
        }
    }

    func render() {
        guard !quiet else { return }
        guard let d = detail else {
            rendered = nil
            return
        }
        renderToken += 1
        let token = renderToken
        let tab = self.tab
        let reveal = self.reveal
        let full = self.full
        DispatchQueue.global(qos: .userInitiated).async {
            let r = TextRender.render(d, tab: tab, reveal: reveal, full: full)
            DispatchQueue.main.async {
                MainActor.assumeIsolated { [weak self] in
                    guard let self, token == self.renderToken else { return }
                    self.rendered = r
                    if let f = self.pendingFocus {
                        self.pendingFocus = nil
                        self.focus(f)
                    }
                    self.onRender?()
                }
            }
        }
    }

    func focus(_ f: Finding) {
        if tab != .sent {
            pendingFocus = f
            tab = .sent
            return
        }
        guard let r = rendered else {
            pendingFocus = f
            return
        }
        if let range = r.ranges[f.id], range.length > 0 {
            focusRange = range
            focusToken += 1
        } else if r.truncated, let s = f.start, s >= r.shownBytes {
            pendingFocus = f
            full = true
        }
    }
}
