import AppKit
import Foundation
import Observation

enum DBStatus: Equatable {
    case loading
    case missing
    case ready
    case failed(String)
}

@MainActor @Observable final class Store {
    let path: String
    let fixedNow: Double?
    let persistent: Bool
    @ObservationIgnored let reader: Reader

    var snapshot = Snapshot()
    var status: DBStatus = .loading
    var revision = 0
    var message: String?
    var messageIsError = false
    var focusRequest: FocusRequest?
    var focusToken = 0
    var scanning = false

    @ObservationIgnored private var timer: Timer?
    @ObservationIgnored private var inFlight = false
    @ObservationIgnored private var lastFull: Double = 0
    @ObservationIgnored private var messageClear: DispatchWorkItem?
    @ObservationIgnored private(set) var lastSeen: Int64

    static var shared: Store!
    static let trace = ProcessInfo.processInfo.environment["WIRETELL_TRACE"] != nil

    init(path: String, fixedNow: Double? = nil, persistent: Bool = true) {
        self.path = path
        self.fixedNow = fixedNow
        self.persistent = persistent
        reader = Reader(path: path)
        lastSeen = persistent ? Int64(UserDefaults.standard.integer(forKey: Store.seenKey(path))) : 0
    }

    private static func seenKey(_ path: String) -> String {
        "lastSeenFlowId:" + path
    }

    var now: Double { fixedNow ?? Date().timeIntervalSince1970 }

    var alert: Bool { snapshot.alertCount > 0 }

    func start() {
        guard timer == nil else { return }
        tick()
        let t = Timer(timeInterval: 1.0, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.tick() }
        }
        t.tolerance = 0.3
        RunLoop.main.add(t, forMode: .common)
        timer = t
    }

    func tick() {
        guard !inFlight else { return }
        inFlight = true
        let reader = self.reader
        let now = self.now
        let seen = lastSeen
        let forceFull = now - lastFull > 30
        reader.queue.async {
            let state = reader.check()
            var snap: Snapshot?
            if state == .changed || (forceFull && state == .unchanged) {
                snap = reader.snapshot(now: now, lastSeen: seen)
            }
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    self.apply(state: state, snapshot: snap, at: now)
                }
            }
        }
    }

    func loadNow() {
        let state = reader.queue.sync { reader.check() }
        let snap = reader.queue.sync { reader.snapshot(now: now, lastSeen: lastSeen) }
        apply(state: state, snapshot: snap, at: now)
    }

    private func apply(state: ReaderState, snapshot snap: Snapshot?, at time: Double) {
        inFlight = false
        switch state {
        case .missing:
            if status != .missing {
                status = .missing
                snapshot = Snapshot()
                revision += 1
            }
        case .failed(let msg):
            if status != .failed(msg) { status = .failed(msg) }
        case .changed, .unchanged:
            if status != .ready { status = .ready }
            if let snap {
                lastFull = time
                if snap.maxFlowId < lastSeen { setSeen(0) }
                snapshot = snap
                revision += 1
                if Store.trace {
                    let windows = NSApp.windows.filter { $0.isVisible }.map { "\(type(of: $0))" }.joined(separator: ",")
                    FileHandle.standardError.write(Data("wiretell: revision \(revision) flows \(snap.maxFlowId) alert \(snap.alertCount) apps \(snap.apps.count) visible [\(windows)]\n".utf8))
                }
            }
        }
    }

    func markSeen() {
        guard snapshot.maxFlowId > 0 else { return }
        setSeen(snapshot.maxFlowId)
        if snapshot.alertCount != 0 { snapshot.alertCount = 0 }
    }

    private func setSeen(_ id: Int64) {
        lastSeen = id
        if persistent { UserDefaults.standard.set(Int(id), forKey: Store.seenKey(path)) }
    }

    func isRunning(_ app: AppSummary) -> Bool {
        if fixedNow != nil { return !app.livePids.isEmpty }
        return app.livePids.contains { Store.alive($0) }
    }

    func isRunning(_ s: SessionInfo) -> Bool {
        guard s.endedAt == nil else { return false }
        if fixedNow != nil { return true }
        guard let pid = s.pid else { return false }
        return Store.alive(pid)
    }

    nonisolated static func alive(_ pid: Int32) -> Bool {
        guard pid > 0 else { return false }
        return kill(pid, 0) == 0 || errno == EPERM
    }

    func focus(_ request: FocusRequest) {
        focusRequest = request
        focusToken += 1
    }

    func show(_ text: String, error: Bool) {
        message = text
        messageIsError = error
        messageClear?.cancel()
        let item = DispatchWorkItem { [weak self] in
            MainActor.assumeIsolated {
                self?.message = nil
            }
        }
        messageClear = item
        DispatchQueue.main.asyncAfter(deadline: .now() + (error ? 12 : 6), execute: item)
    }

    func watch(_ target: WatchTarget) {
        show("Starting \(target.rawValue) through Wiretell\u{2026}", error: false)
        CLI.run(["open", target.rawValue], environment: cliEnvironment) { outcome in
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    if outcome.ok {
                        Store.shared?.show(outcome.message.isEmpty ? "\(target.rawValue) is running through Wiretell." : outcome.message, error: false)
                    } else {
                        Store.shared?.show(outcome.message.isEmpty ? "Could not start \(target.rawValue)." : outcome.message, error: true)
                    }
                }
            }
        }
    }

    var cliEnvironment: [String: String] {
        let url = URL(fileURLWithPath: path)
        guard url.lastPathComponent == "flows.db" else { return [:] }
        return ["WIRETELL_HOME": url.deletingLastPathComponent().path]
    }

    func scan() {
        guard !scanning else { return }
        scanning = true
        show("Reading local caches and logs\u{2026}", error: false)
        CLI.run(["scan"], environment: cliEnvironment) { outcome in
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    guard let store = Store.shared else { return }
                    store.scanning = false
                    if outcome.ok {
                        store.show("Scan finished. Wiretell only read files on this Mac.", error: false)
                    } else {
                        store.show(outcome.message.isEmpty ? "The scan failed." : outcome.message, error: true)
                    }
                    store.loadNow()
                }
            }
        }
    }

    func undoAll() {
        let alert = NSAlert()
        alert.messageText = "Undo all changes Wiretell made?"
        alert.informativeText = "This removes the proxy settings, the trusted certificate and the CA files Wiretell created. Captured flows stay on disk."
        alert.addButton(withTitle: "Undo Changes")
        alert.addButton(withTitle: "Cancel")
        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        show("Undoing changes\u{2026}", error: false)
        CLI.run(["undo"], environment: cliEnvironment) { outcome in
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    Store.shared?.show(outcome.ok ? (outcome.message.isEmpty ? "All changes were undone." : outcome.message)
                                                  : (outcome.message.isEmpty ? "Undo failed." : outcome.message),
                                       error: !outcome.ok)
                }
            }
        }
    }
}

final class FlowLoader: @unchecked Sendable {
    static func load(_ store: Store, scope: Scope, onlyFindings: Bool, onlyNotAsked: Bool = false, limit: Int,
                     done: @escaping @MainActor ([FlowRow]) -> Void) {
        let reader = store.reader
        reader.queue.async {
            let rows = reader.flows(scope: scope, onlyFindings: onlyFindings, onlyNotAsked: onlyNotAsked, limit: limit)
            DispatchQueue.main.async {
                MainActor.assumeIsolated { done(rows) }
            }
        }
    }

    static func detail(_ store: Store, id: Int64, done: @escaping @MainActor (FlowDetail?) -> Void) {
        let reader = store.reader
        reader.queue.async {
            let d = reader.detail(id: id)
            DispatchQueue.main.async {
                MainActor.assumeIsolated { done(d) }
            }
        }
    }
}
