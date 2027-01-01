import Foundation

enum Scope: Hashable {
    case all
    case app(String)
    case session(Int64)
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

    init(appId: String) {
        self.appId = appId
    }

    var hasFindings: Bool { secrets + files + diffs + identifiers > 0 }
    var sentUnasked: Bool { otherRequests > 0 || secrets > 0 || tlsCount > 0 }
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
    var answerYes: Bool { answerRequests > 0 || answerSecrets > 0 || answerTls > 0 }
    var periodRequests = 0
    var scanCount = 0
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

    var intent: Intent { Intent.of(kind: kind) }
    var isPassthrough: Bool { kind == "passthrough" }
    var isOpaque: Bool { isTLSFailure || isPassthrough }
    var intentRank: Int { intent.rawValue }
    var findingRank: Int { secretCount * 10000 + fileCount }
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

    var hasSecrets: Bool { findings.contains { $0.kind == "secret" } }
}

struct FocusRequest: Equatable {
    let scope: Scope
    let flowId: Int64?
}
