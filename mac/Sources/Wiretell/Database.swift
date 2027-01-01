import Foundation
import SQLite3

final class Statement {
    let handle: OpaquePointer

    init?(_ db: OpaquePointer, _ sql: String) {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            sqlite3_finalize(stmt)
            return nil
        }
        handle = stmt
    }

    deinit {
        sqlite3_finalize(handle)
    }

    func bind(_ values: [Any?]) {
        for (i, value) in values.enumerated() {
            let idx = Int32(i + 1)
            switch value {
            case let v as Int: sqlite3_bind_int64(handle, idx, Int64(v))
            case let v as Int64: sqlite3_bind_int64(handle, idx, v)
            case let v as Double: sqlite3_bind_double(handle, idx, v)
            case let v as String: sqlite3_bind_text(handle, idx, v, -1, unsafeBitCast(-1, to: sqlite3_destructor_type.self))
            default: sqlite3_bind_null(handle, idx)
            }
        }
    }

    func step() -> Bool {
        sqlite3_step(handle) == SQLITE_ROW
    }

    func isNull(_ i: Int32) -> Bool {
        sqlite3_column_type(handle, i) == SQLITE_NULL
    }

    func int(_ i: Int32) -> Int64 {
        sqlite3_column_int64(handle, i)
    }

    func optInt(_ i: Int32) -> Int64? {
        isNull(i) ? nil : sqlite3_column_int64(handle, i)
    }

    func double(_ i: Int32) -> Double {
        sqlite3_column_double(handle, i)
    }

    func optDouble(_ i: Int32) -> Double? {
        isNull(i) ? nil : sqlite3_column_double(handle, i)
    }

    func text(_ i: Int32) -> String? {
        guard let ptr = sqlite3_column_text(handle, i) else { return nil }
        let count = Int(sqlite3_column_bytes(handle, i))
        return String(decoding: UnsafeBufferPointer(start: ptr, count: count), as: UTF8.self)
    }

    func string(_ i: Int32) -> String {
        text(i) ?? ""
    }

    func data(_ i: Int32) -> Data? {
        if isNull(i) { return nil }
        let count = Int(sqlite3_column_bytes(handle, i))
        guard count > 0, let ptr = sqlite3_column_blob(handle, i) else { return Data() }
        return Data(bytes: ptr, count: count)
    }
}

enum ReaderState: Equatable {
    case missing
    case unchanged
    case changed
    case failed(String)
}

final class Reader: @unchecked Sendable {
    let path: String
    let queue = DispatchQueue(label: "dev.wiretell.reader", qos: .userInitiated)
    private var db: OpaquePointer?
    private var fileID: (UInt64, UInt64)?
    private var dataVersion: Int64 = -1

    init(path: String) {
        self.path = path
    }

    deinit {
        if let db { sqlite3_close_v2(db) }
    }

    private var immutable = false
    private var stamp: (Int64, Int64)?

    private func currentFileID() -> (UInt64, UInt64)? {
        var st = stat()
        guard stat(path, &st) == 0 else { return nil }
        return (UInt64(st.st_dev), UInt64(st.st_ino))
    }

    private func currentStamp() -> (Int64, Int64)? {
        var st = stat()
        guard stat(path, &st) == 0 else { return nil }
        return (Int64(st.st_size), Int64(st.st_mtimespec.tv_sec) * 1_000_000_000 + Int64(st.st_mtimespec.tv_nsec))
    }

    private var walPresent: Bool {
        FileManager.default.fileExists(atPath: path + "-wal")
    }

    private func close() {
        if let db { sqlite3_close_v2(db) }
        db = nil
        fileID = nil
        dataVersion = -1
        immutable = false
        stamp = nil
    }

    private func connect(_ target: String, flags: Int32) -> String? {
        var handle: OpaquePointer?
        let rc = sqlite3_open_v2(target, &handle, flags, nil)
        guard rc == SQLITE_OK, let handle else {
            let msg = handle.map { String(cString: sqlite3_errmsg($0)) } ?? "cannot open"
            sqlite3_close_v2(handle)
            return msg
        }
        sqlite3_busy_timeout(handle, 3000)
        sqlite3_exec(handle, "PRAGMA cache_size = -512", nil, nil, nil)
        var st: OpaquePointer?
        let probe = sqlite3_prepare_v2(handle, "SELECT count(*) FROM sqlite_master", -1, &st, nil)
        let ok = probe == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW
        sqlite3_finalize(st)
        guard ok else {
            let msg = String(cString: sqlite3_errmsg(handle))
            sqlite3_close_v2(handle)
            return msg
        }
        db = handle
        return nil
    }

    private func open() -> String? {
        close()
        guard let id = currentFileID() else { return nil }
        let base = SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX
        if let err = connect(path, flags: base) {
            guard !walPresent else { return err }
            let encoded = path.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? path
            if connect("file:\(encoded)?immutable=1", flags: base | SQLITE_OPEN_URI) != nil { return err }
            immutable = true
            stamp = currentStamp()
        }
        fileID = id
        return nil
    }

    func check() -> ReaderState {
        let id = currentFileID()
        if id == nil {
            close()
            return .missing
        }
        var reopen = db == nil || fileID?.0 != id?.0 || fileID?.1 != id?.1
        if immutable && !reopen {
            let now = currentStamp()
            reopen = walPresent || now?.0 != stamp?.0 || now?.1 != stamp?.1
        }
        if reopen {
            if let err = open() { return .failed(err) }
            guard hasSchema() else {
                close()
                return .failed("not a Wiretell database")
            }
        }
        let version = scalar("PRAGMA data_version") ?? 0
        if version != dataVersion {
            dataVersion = version
            return .changed
        }
        return .unchanged
    }

    private func hasSchema() -> Bool {
        (scalar("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('flows', 'sessions', 'findings')") ?? 0) == 3
    }

    func scalar(_ sql: String, _ args: [Any?] = []) -> Int64? {
        guard let db, let st = Statement(db, sql) else { return nil }
        st.bind(args)
        guard st.step() else { return nil }
        return st.optInt(0)
    }

    func rows(_ sql: String, _ args: [Any?] = [], _ body: (Statement) -> Void) {
        guard let db, let st = Statement(db, sql) else { return }
        st.bind(args)
        while st.step() { body(st) }
    }

    func snapshot(now: Double, lastSeen: Int64) -> Snapshot {
        var snap = Snapshot()
        let hourAgo = now - 3600
        rows("SELECT count(*), coalesce(sum(\(Reader.sent("flows"))), 0), count(DISTINCT app_id) FROM flows WHERE ts >= ?", [hourAgo]) { st in
            snap.hourRequests = Int(st.int(0))
            snap.hourBytes = st.int(1)
            snap.hourApps = Int(st.int(2))
        }
        snap.maxFlowId = scalar("SELECT coalesce(max(id), 0) FROM flows") ?? 0
        let seen = lastSeen > snap.maxFlowId ? 0 : lastSeen
        snap.alertCount = Int(scalar("SELECT count(*) FROM flows WHERE id > ? AND max_severity >= 3", [seen]) ?? 0)

        var since = now - 86400
        var recent = loadApps(since: since)
        if recent.isEmpty {
            since = 0
            recent = loadApps(since: 0)
            snap.periodLabel = "All Captures"
        } else {
            snap.periodLabel = "Last 24 Hours"
        }
        snap.apps = recent
        for a in recent {
            snap.periodRequests += a.shownRequests
            snap.answerRequests += a.otherRequests
            snap.answerBytes += a.otherBytes
            snap.answerTls += a.tlsCount
            if a.sentUnasked { snap.answerApps += 1 }
        }
        snap.answerHosts = Set(recent.flatMap(\.redHosts)).count
        snap.answerCalled = Set(recent.flatMap(\.called)).count
        if snap.answerCalled == 0 { snap.answerCalled = recent.map(\.deviceRuns).reduce(0, +) }
        snap.canDo = recent.compactMap { a in a.canDo(inList: true).map { CanDo(app: a.name, what: $0) } }
        snap.passHosts = Set(recent.flatMap(\.passHosts)).count
        snap.answerSecrets = Int(scalar("""
            SELECT count(DISTINCT fi.label) FROM findings fi JOIN flows fl ON fl.id = fi.flow_id
            WHERE fl.ts >= ? AND fi.kind = 'secret'
            """, [since]) ?? 0)
        snap.answerSecretsOnlyModel = snap.answerSecrets > 0 && (scalar("""
            SELECT count(*) FROM findings fi JOIN flows fl ON fl.id = fi.flow_id
            WHERE fl.ts >= ? AND fi.kind = 'secret' AND \(Intent.sql("fl")) <> 0
            """, [since]) ?? 0) == 0
        snap.allApps = loadApps(since: 0, detailed: false)
        snap.sessions = loadSessions()
        snap.scan = loadScan()
        releaseMemory()
        return snap
    }

    func releaseMemory() {
        if let db { sqlite3_db_release_memory(db) }
        malloc_zone_pressure_relief(nil, 0)
    }

    static func sent(_ t: String) -> String {
        "(coalesce(length(\(t).req_body), 0) + CASE WHEN instr(\(t).path, '?') > 0 THEN length(\(t).path) - instr(\(t).path, '?') ELSE 0 END)"
    }

    private func loadApps(since: Double, detailed: Bool = true) -> [AppSummary] {
        var apps: [AppSummary] = []
        var index: [String: Int] = [:]
        rows("""
            WITH f AS MATERIALIZED (
                SELECT app_id, ts, kind, max_severity, \(Reader.sent("flows")) AS sent FROM flows WHERE ts >= ?)
            SELECT f.app_id,
                   (SELECT s.app FROM sessions s WHERE s.app_id = f.app_id ORDER BY s.id DESC LIMIT 1),
                   count(*), coalesce(sum(f.sent), 0), max(f.ts),
                   sum(f.kind = 'model'), sum(f.kind = 'telemetry'), max(f.max_severity), sum(f.kind = 'device')
            FROM f GROUP BY f.app_id ORDER BY max(f.ts) DESC
            """, [since]) { st in
            var a = AppSummary(appId: st.string(0))
            a.name = st.text(1) ?? a.appId
            a.requests = Int(st.int(2))
            a.bytesSent = st.int(3)
            a.lastSeen = st.double(4)
            a.modelRequests = Int(st.int(5))
            a.telemetry = Int(st.int(6))
            a.maxSeverity = Int(st.int(7))
            a.deviceRuns = Int(st.int(8))
            index[a.appId] = apps.count
            apps.append(a)
        }
        guard !apps.isEmpty, detailed else { return apps }
        var red: [String: [String: Int]] = [:]
        var neutralHosts: [String: [String: Int]] = [:]
        var passHosts: [String: Set<String>] = [:]
        var redHosts: [String: Set<String>] = [:]
        rows("""
            WITH f AS MATERIALIZED (
                SELECT app_id, kind, vendor, host, \(Reader.sent("flows")) AS sent FROM flows WHERE ts >= ?)
            SELECT f.app_id, f.kind, f.vendor, f.host, count(*), coalesce(sum(f.sent), 0)
            FROM f GROUP BY f.app_id, f.kind, f.vendor, f.host
            """, [since]) { st in
            let appId = st.string(0)
            guard let i = index[appId] else { return }
            let kind = st.string(1)
            let vendor = st.string(2)
            let host = st.string(3)
            let n = Int(st.int(4))
            let b = st.int(5)
            if kind != "tls_fail" && kind != "passthrough" {
                apps[i].shownRequests += n
                apps[i].bodyBytes += b
            }
            switch Intent.of(kind: kind) {
            case .asked:
                apps[i].askedRequests += n
                apps[i].askedBytes += b
            case .neutral:
                if kind == "passthrough" {
                    passHosts[appId, default: []].insert(host)
                } else {
                    apps[i].neutralRequests += n
                    apps[i].neutralBytes += b
                    neutralHosts[appId, default: [:]][host, default: 0] += n
                }
            case .notAsked:
                redHosts[appId, default: []].insert(host)
                if kind == "tls_fail" {
                    apps[i].tlsCount += n
                } else {
                    apps[i].otherRequests += n
                    apps[i].otherBytes += b
                    red[appId, default: [:]][Intent.term(kind: kind, vendor: vendor), default: 0] += n
                }
            }
        }
        func ranked(_ d: [String: Int]) -> [String] {
            d.sorted { $0.value != $1.value ? $0.value > $1.value : $0.key < $1.key }.map(\.key)
        }
        for (appId, d) in red { if let i = index[appId] { apps[i].otherTerms = ranked(d) } }
        for (appId, d) in neutralHosts { if let i = index[appId] { apps[i].neutralHosts = ranked(d) } }
        for (appId, h) in passHosts { if let i = index[appId] { apps[i].passHosts = h.sorted() } }
        for (appId, h) in redHosts { if let i = index[appId] { apps[i].redHosts = h.sorted() } }
        rows("""
            SELECT fl.app_id, \(Intent.sql("fl")) = 0 AS asked, fi.kind,
                   count(DISTINCT CASE WHEN fi.kind IN ('file', 'diff') THEN coalesce(fi.file_path, fi.label) ELSE fi.label END),
                   min(fi.label), group_concat(DISTINCT fi.label)
            FROM findings fi JOIN flows fl ON fl.id = fi.flow_id
            WHERE fl.ts >= ? GROUP BY fl.app_id, asked, fi.kind
            """, [since]) { st in
            guard let i = index[st.string(0)] else { return }
            let asked = st.int(1) != 0
            let count = Int(st.int(3))
            let label = count == 1 ? st.text(4) : nil
            let labels = (st.text(5) ?? "").split(separator: ",").map(String.init)
            switch (st.string(2), asked) {
            case ("secret", true): apps[i].askedSecrets = count; apps[i].askedSecretLabel = label
            case ("secret", false): apps[i].otherSecrets = count; apps[i].otherSecretLabel = label
            case ("identifier", true): apps[i].askedIds = labels
            case ("identifier", false): apps[i].otherIds = labels
            case ("file", true), ("diff", true): apps[i].askedFiles += count
            case ("file", false), ("diff", false): apps[i].otherFiles += count
            default: break
            }
        }
        rows("""
            SELECT fl.app_id, fi.rule, fi.label, max(coalesce(fi.detail, '')), fi.kind
            FROM findings fi JOIN flows fl ON fl.id = fi.flow_id
            WHERE fl.ts >= ? AND fi.kind IN ('access', 'capability') GROUP BY fl.app_id, fi.kind, fi.rule, fi.label ORDER BY min(fi.id)
            """, [since]) { st in
            guard let i = index[st.string(0)] else { return }
            let label = st.string(2)
            let offer = Offer(label: label, detail: st.string(3))
            let offered = st.string(1) == "device-tools-offered" || label.hasPrefix("offers ")
            if st.string(4) == "capability" && !offered {
                apps[i].called.append(label)
            } else if offered {
                apps[i].offers.append(offer)
            } else {
                apps[i].access.append(offer)
            }
        }
        rows("""
            SELECT fl.app_id, fi.detail FROM findings fi JOIN flows fl ON fl.id = fi.flow_id
            WHERE fl.ts >= ? AND fi.kind = 'signin' AND fi.detail IS NOT NULL
            GROUP BY fl.app_id, fi.detail ORDER BY min(fi.id)
            """, [since]) { st in
            guard let i = index[st.string(0)] else { return }
            apps[i].signins.append(st.string(1))
        }
        rows("""
            SELECT fl.app_id, fi.kind,
                   count(DISTINCT CASE WHEN fi.kind IN ('file', 'diff') THEN coalesce(fi.file_path, fi.label) ELSE fi.label END),
                   min(fi.label)
            FROM findings fi JOIN flows fl ON fl.id = fi.flow_id
            WHERE fl.ts >= ? GROUP BY fl.app_id, fi.kind
            """, [since]) { st in
            guard let i = index[st.string(0)] else { return }
            let count = Int(st.int(2))
            let label = count == 1 ? st.text(3) : nil
            switch st.string(1) {
            case "secret": apps[i].secrets = count; apps[i].secretLabel = label
            case "file": apps[i].files = count
            case "diff": apps[i].diffs = count
            case "identifier": apps[i].identifiers = count; apps[i].identifierLabel = label
            default: break
            }
        }
        rows("SELECT app_id, project FROM sessions WHERE project IS NOT NULL AND (ended_at IS NULL OR ended_at >= ?) ORDER BY started_at", [since]) { st in
            if let i = index[st.string(0)] { apps[i].project = st.text(1) }
        }
        rows("SELECT app_id, pid FROM sessions WHERE ended_at IS NULL") { st in
            guard let i = index[st.string(0)] else { return }
            if let pid = st.optInt(1) { apps[i].livePids.append(Int32(truncatingIfNeeded: pid)) } else { apps[i].livePids.append(0) }
        }
        return apps
    }

    func latestScanTime() -> Double? {
        guard (scalar("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'scans'") ?? 0) > 0 else { return nil }
        var t: Double?
        rows("SELECT max(coalesce(ended_at, started_at)) FROM scans") { st in t = st.optDouble(0) }
        return t
    }

    private func loadScan() -> ScanResult? {
        guard (scalar("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('scans', 'scan_items')") ?? 0) == 2 else { return nil }
        var head: (Int64, Double, Double?)?
        rows("SELECT id, started_at, ended_at FROM scans ORDER BY started_at DESC, id DESC LIMIT 1") { st in
            head = (st.int(0), st.double(1), st.optDouble(2))
        }
        guard let head else { return nil }
        var items: [ScanItem] = []
        var columns: Set<String> = []
        rows("SELECT name FROM pragma_table_info('scan_items')") { st in columns.insert(st.string(0)) }
        let tone = columns.contains("tone") ? "tone" : "NULL"
        let canDo = columns.contains("can_do") ? "can_do" : "NULL"
        rows("""
            SELECT id, app_id, app, asked, kind, title, detail, count, first_seen, last_seen, receiver, severity, found, evidence,
                   \(tone), \(canDo)
            FROM scan_items WHERE scan_id = ? ORDER BY id
            """, [head.0]) { st in
            items.append(ScanItem(
                id: st.int(0), appId: st.string(1), app: st.string(2), asked: st.int(3) != 0, kind: st.string(4),
                title: st.string(5), detail: st.text(6), count: st.optInt(7), firstSeen: st.optDouble(8),
                lastSeen: st.optDouble(9), receiver: st.text(10), severity: Int(st.int(11)), found: st.int(12) != 0,
                evidence: st.text(13), tone: st.text(14), canDoText: st.text(15)))
        }
        return ScanResult(id: head.0, startedAt: head.1, endedAt: head.2, items: items)
    }

    private func loadSessions() -> [SessionInfo] {
        var out: [SessionInfo] = []
        rows("""
            SELECT s.id, s.app_id, s.app, s.mode, s.command, s.project, s.pid, s.started_at, s.ended_at,
                   (SELECT count(*) FROM flows f WHERE f.session_id = s.id),
                   (SELECT coalesce(sum(\(Reader.sent("f"))), 0) FROM flows f WHERE f.session_id = s.id AND f.kind NOT IN ('tls_fail', 'passthrough')),
                   (SELECT coalesce(max(f.max_severity), 0) FROM flows f WHERE f.session_id = s.id)
            FROM sessions s ORDER BY s.started_at DESC LIMIT 200
            """) { st in
            out.append(SessionInfo(
                id: st.int(0), appId: st.string(1), app: st.string(2), mode: st.string(3),
                command: st.text(4), project: st.text(5), pid: st.optInt(6).map { Int32(truncatingIfNeeded: $0) },
                startedAt: st.double(7), endedAt: st.optDouble(8),
                flowCount: Int(st.int(9)), bytesSent: st.int(10), maxSeverity: Int(st.int(11))))
        }
        return out
    }

    static let flowColumns = """
        f.id, f.session_id, f.ts, f.duration_ms, f.app_id,
        coalesce((SELECT s.app FROM sessions s WHERE s.id = f.session_id), f.app_id),
        f.vendor, f.kind, f.event, f.summary, f.method, f.host, f.path, f.status, f.error,
        coalesce(f.req_wire_bytes, 0), coalesce(f.res_wire_bytes, 0), f.finding_count, f.max_severity,
        CASE WHEN f.finding_count > 0 THEN (SELECT count(*) FROM findings x WHERE x.flow_id = f.id AND x.kind = 'secret') ELSE 0 END,
        CASE WHEN f.finding_count > 0 THEN (SELECT count(DISTINCT coalesce(x.file_path, x.label)) FROM findings x WHERE x.flow_id = f.id AND x.kind IN ('file', 'diff')) ELSE 0 END,
        \(Reader.sent("f")),
        CASE WHEN f.finding_count > 0 THEN (SELECT count(*) FROM findings x WHERE x.flow_id = f.id AND x.kind = 'capability' AND x.rule <> 'device-tools-offered') ELSE 0 END,
        CASE WHEN f.finding_count > 0 THEN (SELECT count(*) FROM findings x WHERE x.flow_id = f.id AND (x.kind = 'access' OR x.rule = 'device-tools-offered')) ELSE 0 END
        """

    private func flowRow(_ st: Statement) -> FlowRow {
        FlowRow(
            id: st.int(0), sessionId: st.int(1), ts: st.double(2), durationMs: st.optDouble(3),
            appId: st.string(4), appName: st.string(5), vendor: st.string(6), kind: st.string(7),
            event: st.text(8), summary: st.text(9), method: st.string(10), host: st.string(11),
            path: st.string(12), status: st.optInt(13).map(Int.init), error: st.text(14),
            reqWire: st.int(15), resWire: st.int(16), findingCount: Int(st.int(17)), maxSeverity: Int(st.int(18)),
            secretCount: Int(st.int(19)), fileCount: Int(st.int(20)), sent: st.int(21), capabilityCount: Int(st.int(22)),
            accessCount: Int(st.int(23)))
    }

    func flows(scope: Scope, onlyFindings: Bool, onlyNotAsked: Bool = false, limit: Int) -> [FlowRow] {
        var clauses: [String] = []
        var args: [Any?] = []
        switch scope {
        case .all: break
        case .app(let id): clauses.append("f.app_id = ?"); args.append(id)
        case .session(let id): clauses.append("f.session_id = ?"); args.append(id)
        }
        if onlyFindings { clauses.append("f.finding_count > 0") }
        if onlyNotAsked { clauses.append("\(Intent.sql("f")) <> 0") }
        let whereSQL = clauses.isEmpty ? "" : "WHERE " + clauses.joined(separator: " AND ")
        args.append(limit)
        var out: [FlowRow] = []
        rows("SELECT \(Reader.flowColumns) FROM flows f \(whereSQL) ORDER BY f.id DESC LIMIT ?", args) { st in
            out.append(flowRow(st))
        }
        return out
    }

    func detail(id: Int64) -> FlowDetail? {
        var result: FlowDetail?
        rows("""
            SELECT \(Reader.flowColumns), f.scheme, f.port, f.http_version, f.req_headers, f.req_content_type,
                   f.req_encoding, f.req_body, f.req_body_truncated, f.res_headers, f.res_content_type,
                   substr(f.res_body, 1, 65536), length(f.res_body), f.view, length(f.req_body)
            FROM flows f WHERE f.id = ?
            """, [id]) { st in
            let row = flowRow(st)
            result = FlowDetail(
                row: row, scheme: st.string(24), port: st.optInt(25).map(Int.init), httpVersion: st.text(26),
                reqHeaders: Headers.parse(st.text(27)), reqContentType: st.text(28), reqEncoding: st.text(29),
                reqBody: st.data(30), reqTruncated: st.int(31) != 0, resHeaders: Headers.parse(st.text(32)),
                resContentType: st.text(33), resBody: st.data(34), resBodyLength: Int(st.optInt(35) ?? 0),
                view: st.text(36) ?? "", reqBodyLength: Int(st.optInt(37) ?? 0), findings: [])
        }
        guard var detail = result else { return nil }
        rows("SELECT id, kind, severity, rule, label, detail, file_path, start, end FROM findings WHERE flow_id = ? ORDER BY severity DESC, coalesce(start, 0)", [id]) { st in
            let rule = st.string(3)
            detail.findings.append(Finding(
                id: st.int(0), kind: rule == "device-tools-offered" ? "access" : st.string(1), severity: Int(st.int(2)), rule: st.string(3),
                label: st.string(4), detail: st.text(5), filePath: st.text(6),
                start: st.optInt(7).map(Int.init), end: st.optInt(8).map(Int.init)))
        }
        return detail
    }

    func showcaseFlow() -> Int64? {
        scalar("""
            SELECT f.id FROM flows f JOIN findings x ON x.flow_id = f.id
            GROUP BY f.id HAVING sum(x.kind = 'secret') > 0 AND sum(x.kind IN ('file', 'diff')) > 0
            ORDER BY (length(f.view) < 200000) DESC, count(x.id) DESC, f.id DESC LIMIT 1
            """) ?? scalar("SELECT id FROM flows ORDER BY max_severity DESC, finding_count DESC, id DESC LIMIT 1")
    }

    func maxTimestamp() -> Double? {
        var v: Double?
        rows("SELECT max(ts) FROM flows") { st in v = st.optDouble(0) }
        return v
    }
}

enum Headers {
    static func parse(_ json: String?) -> [(String, String)] {
        guard let json, let data = json.data(using: .utf8),
              let arr = try? JSONSerialization.jsonObject(with: data) as? [Any] else { return [] }
        return arr.compactMap { item in
            guard let pair = item as? [Any], pair.count >= 2 else { return nil }
            return ("\(pair[0])", "\(pair[1])")
        }
    }
}
