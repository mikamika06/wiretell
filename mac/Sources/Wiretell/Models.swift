import Foundation

enum Scope: Hashable {
    case all
    case app(String)
    case session(Int64)
}

struct Offer: Hashable {
    let label: String
    let detail: String
}

struct CanDo: Hashable {
    let app: String
    let what: String

    static func line(_ list: [CanDo], limit: Int = .max) -> String? {
        guard !list.isEmpty else { return nil }
        var names = list.prefix(limit).map { "\($0.app) (\($0.what))" }
        if list.count > limit { names.append("+\(list.count - limit) more") }
        return "\(Fmt.plural(list.count, "app")) can do more than you asked: " + names.joined(separator: ", ")
    }
}

struct AppSummary: Identifiable, Hashable {
    var id: String { appId }
    let appId: String
    var name = ""
    var requests = 0
    var bytesSent: Int64 = 0
    var lastSeen: Double = 0
    var modelRequests = 0
    var telemetry = 0
    var maxSeverity = 0
    var secrets = 0
    var secretLabel: String?
    var files = 0
    var diffs = 0
    var identifiers = 0
    var identifierLabel: String?
    var project: String?
    var livePids: [Int32] = []
    var shownRequests = 0
    var bodyBytes: Int64 = 0
    var askedRequests = 0
    var askedBytes: Int64 = 0
    var otherRequests = 0
    var otherBytes: Int64 = 0
    var neutralRequests = 0
    var neutralBytes: Int64 = 0
    var neutralHosts: [String] = []
    var passHosts: [String] = []
    var redHosts: [String] = []
    var tlsCount = 0
    var askedFiles = 0
    var askedSecrets = 0
    var askedSecretLabel: String?
    var askedIds: [String] = []
    var otherFiles = 0
    var otherSecrets = 0
    var otherSecretLabel: String?
    var otherIds: [String] = []
    var otherTerms: [String] = []
    var neutralTerms: [String] = []
    var offers: [Offer] = []
    var access: [Offer] = []
    var called: [String] = []
    var deviceRuns = 0
    var signins: [String] = []

    init(appId: String) {
        self.appId = appId
    }

    var hasFindings: Bool { secrets + files + diffs + identifiers > 0 }
    var hasAccess: Bool { !offers.isEmpty || !access.isEmpty }
    var ranTools: Bool { !called.isEmpty || deviceRuns > 0 }
    var sentUnasked: Bool { otherRequests > 0 || secrets > 0 || tlsCount > 0 || ranTools }

    func canDo(inList: Bool = false) -> String? {
        var parts: [String] = []
        if let o = topOffer {
            if ranTools { parts.append(o.label) } else { parts.append(o.label + (inList ? ", none called" : " (none called)")) }
        }
        for a in access where !parts.contains(a.label) { parts.append(a.label) }
        return parts.isEmpty ? nil : parts.joined(separator: " \u{00B7} ")
    }

    var canDoDetail: String? {
        let d = ([topOffer?.detail] + access.map(\.detail)).compactMap { $0 }.filter { !$0.isEmpty }
        return d.isEmpty ? nil : d.joined(separator: "\n")
    }
    var cantTell: Bool { shownRequests == 0 && !passHosts.isEmpty && !sentUnasked }

    var topOffer: Offer? {
        offers.max { Self.leadingNumber($0.label) < Self.leadingNumber($1.label) }
    }

    static func leadingNumber(_ s: String) -> Int {
        s.split(separator: " ").lazy.compactMap { Int($0) }.first ?? 0
    }
}

struct SessionInfo: Identifiable, Hashable {
    let id: Int64
    let appId: String
    let app: String
    let mode: String
    let command: String?
    let project: String?
    let pid: Int32?
    let startedAt: Double
    let endedAt: Double?
    let flowCount: Int
    let bytesSent: Int64
    let maxSeverity: Int
}

struct Snapshot {
    var hourRequests = 0
    var hourBytes: Int64 = 0
    var hourApps = 0
    var maxFlowId: Int64 = 0
    var alertCount = 0
    var periodLabel = "Last 24 Hours"
    var answerApps = 0
    var answerRequests = 0
    var answerBytes: Int64 = 0
    var answerHosts = 0
    var answerSecrets = 0
    var answerTls = 0
    var answerSecretsOnlyModel = false
    var answerCalled = 0
    var canDo: [CanDo] = []
    var passHosts = 0
    var scan: ScanResult?
    var hasCaptures: Bool { !allApps.isEmpty }
    var liveCantTell: Bool { !answerYes && periodRequests == 0 && passHosts > 0 }
    var answerYes: Bool { answerRequests > 0 || answerSecrets > 0 || answerTls > 0 || answerCalled > 0 }
    var periodRequests = 0
    var apps: [AppSummary] = []
    var allApps: [AppSummary] = []
    var sessions: [SessionInfo] = []
}

struct FlowRow: Identifiable, Hashable {
    let id: Int64
    let sessionId: Int64
    let ts: Double
    let durationMs: Double?
    let appId: String
    let appName: String
    let vendor: String
    let kind: String
    let event: String?
    let summary: String?
    let method: String
    let host: String
    let path: String
    let status: Int?
    let error: String?
    let reqWire: Int64
    let resWire: Int64
    let findingCount: Int
    let maxSeverity: Int
    let secretCount: Int
    let fileCount: Int
    let sent: Int64
    let capabilityCount: Int
    let accessCount: Int

    var intent: Intent { Intent.of(kind: kind) }
    var isPassthrough: Bool { kind == "passthrough" }
    var isOpaque: Bool { isTLSFailure || isPassthrough }
    var intentRank: Int { intent.rawValue }
    var ranTool: Bool { capabilityCount > 0 || kind == "device" }
    var findingRank: Int { secretCount * 100000 + (ranTool ? 10000 : 0) + accessCount * 1000 + fileCount }
    var eventText: String { event ?? kind }
    var summaryText: String { summary ?? "" }
    var isTLSFailure: Bool { kind == "tls_fail" }
    var statusValue: Int { status ?? -1 }
}

struct Finding: Identifiable, Hashable {
    let id: Int64
    let kind: String
    let severity: Int
    let rule: String
    let label: String
    let detail: String?
    let filePath: String?
    let start: Int?
    let end: Int?

    var kindTitle: String {
        switch kind {
        case "secret": return "Secret"
        case "file": return "File"
        case "diff": return "Diff"
        case "identifier": return "Identifier"
        case "signin": return "Sign-in"
        case "capability": return "Tool run"
        case "access": return "Access"
        default: return kind.capitalized
        }
    }
}

struct FlowDetail {
    let row: FlowRow
    let scheme: String
    let port: Int?
    let httpVersion: String?
    let reqHeaders: [(String, String)]
    let reqContentType: String?
    let reqEncoding: String?
    let reqBody: Data?
    let reqTruncated: Bool
    let resHeaders: [(String, String)]
    let resContentType: String?
    let resBody: Data?
    let resBodyLength: Int
    let view: String
    let reqBodyLength: Int
    var findings: [Finding]

    var hasSecrets: Bool { findings.contains { TextRender.masks($0.kind) } }
}

struct FocusRequest: Equatable {
    let scope: Scope
    let flowId: Int64?
}

struct ScanItem: Identifiable, Hashable {
    let id: Int64
    let appId: String
    let app: String
    let asked: Bool
    let kind: String
    let title: String
    let detail: String?
    let count: Int64?
    let firstSeen: Double?
    let lastSeen: Double?
    let receiver: String?
    let severity: Int
    let found: Bool
    let evidence: String?
    var tone: String?
    var canDoText: String?

    static let amberKinds: Set<String> = ["access", "setting", "flag"]

    var shade: String {
        if let t = tone, ["red", "amber", "grey", "clean"].contains(t) { return t }
        if !found { return "clean" }
        if kind == "info" || severity == 0 || (asked && kind != "secret") { return "grey" }
        return Self.amberKinds.contains(kind) ? "amber" : "red"
    }
    var red: Bool { shade == "red" }
    var amber: Bool { shade == "amber" }
    var counts: Bool { red }

    var canDo: String {
        if let c = canDoText, !c.isEmpty { return c }
        if kind == "access", let n = detail.flatMap(Self.toolCount) { return "offers \(n) tools on this Mac to the cloud" }
        let google = "Signed in with access to your Google "
        if title.hasPrefix(google) { return title.dropFirst(google.count) + " scopes" }
        for (key, text) in Self.canDoTexts where title.localizedCaseInsensitiveContains(key) { return text }
        return title.lowercasedFirst
    }

    static let canDoTexts: [(String, String)] = [
        ("remote-control", "remote-control device"), ("remote control", "remote-control device"),
        ("code-diff upload switch", "diff upload switch cached on"), ("device check", "device check traces"),
        ("usage statistics", "usage statistics on by default"), ("analytics", "analytics on by default"),
        ("clearcut", "usage logging to Google"), ("privacy mode", "privacy mode off"),
    ]

    static func toolCount(_ s: String) -> Int? {
        guard let r = s.range(of: #"(\d[\d,]*) tools"#, options: .regularExpression) else { return nil }
        return Int(s[r].prefix { $0 != " " }.filter(\.isNumber))
    }

    var head: String {
        guard let c = count, c > 1 else { return title }
        let n = Fmt.number(c)
        return title.contains(n) ? title : title + " \u{00B7} " + n
    }

    var meta: String? {
        var parts: [String] = []
        let range = Fmt.dayRange(firstSeen, lastSeen, short: true)
        if !range.isEmpty { parts.append(range) }
        if let r = receiver, !r.isEmpty { parts.append("to " + r) }
        return parts.isEmpty ? nil : parts.joined(separator: " \u{00B7} ")
    }

    var tooltip: String {
        var lines = [title]
        let range = Fmt.dayRange(firstSeen, lastSeen)
        if !range.isEmpty { lines.append(range) }
        if let r = receiver, !r.isEmpty { lines.append("to " + r) }
        if let d = detail, !d.isEmpty { lines.append(d) }
        if let e = evidence { lines.append("read from " + e) }
        return lines.joined(separator: "\n")
    }
}

struct ScanGroup: Identifiable {
    var id: String { appId }
    let appId: String
    let app: String
    let found: [ScanItem]
    let clean: [ScanItem]
    var red: Bool { found.contains(where: \.red) }
    var amber: Bool { found.contains(where: \.amber) }
    var counts: Bool { found.contains(where: \.counts) }

    var cleanLine: String {
        clean.map { i in i.detail.map { "\(i.title) (\($0))" } ?? i.title }.joined(separator: "; ")
    }
}

struct ScanResult: Hashable {
    let id: Int64
    let startedAt: Double
    let endedAt: Double?
    let items: [ScanItem]

    static let order = ["claude-desktop", "chatgpt", "chatgpt-classic", "gemini-desktop", "claude-code", "codex", "gemini-cli", "opencode", "cursor"]

    var yes: Bool { items.contains(where: \.counts) }
    var sentApps: Int { Set(items.filter(\.counts).map(\.appId)).count }
    var keyLike: Int64 { items.filter { $0.found && $0.kind == "secret" }.compactMap(\.count).reduce(0, +) }

    var canDo: [CanDo] {
        var ids: [String] = []
        for i in items where i.amber && !ids.contains(i.appId) { ids.append(i.appId) }
        ids.sort { (Self.order.firstIndex(of: $0) ?? 99) < (Self.order.firstIndex(of: $1) ?? 99) }
        return ids.map { id in
            let mine = items.filter { $0.appId == id && $0.amber }
            var what: [String] = []
            for i in mine where !what.contains(i.canDo) { what.append(i.canDo) }
            let app = mine.first?.app ?? id
            return CanDo(app: app.hasSuffix(" (Codex)") ? String(app.dropLast(8)) : app, what: what.joined(separator: " \u{00B7} "))
        }
    }

    var groups: [ScanGroup] {
        var ids: [String] = []
        for i in items where !ids.contains(i.appId) { ids.append(i.appId) }
        let groups = ids.map { id -> ScanGroup in
            let mine = items.filter { $0.appId == id }
            let rank = ["red": 0, "amber": 1]
            let found = mine.filter(\.found).sorted {
                let a = rank[$0.shade] ?? 2
                let b = rank[$1.shade] ?? 2
                if a != b { return a < b }
                return $0.severity > $1.severity
            }
            return ScanGroup(appId: id, app: mine.first?.app ?? id, found: found, clean: mine.filter { !$0.found })
        }
        return groups.sorted {
            if $0.red != $1.red { return $0.red }
            if $0.amber != $1.amber { return $0.amber }
            return (Self.order.firstIndex(of: $0.appId) ?? 99) < (Self.order.firstIndex(of: $1.appId) ?? 99)
        }
    }
}
