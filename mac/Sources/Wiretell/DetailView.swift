import AppKit
import SwiftUI

struct DetailView: View {
    @Bindable var model: DetailModel
    @Environment(Store.self) private var store

    var body: some View {
        if let d = model.detail {
            VStack(alignment: .leading, spacing: 0) {
                DetailHeader(detail: d, store: store)
                    .padding(.horizontal, 16)
                    .padding(.top, 12)
                    .padding(.bottom, 12)
                if !d.findings.isEmpty {
                    Divider()
                    FindingsList(findings: d.findings, notAsked: d.row.intent == .notAsked) { model.focus($0) }
                }
                Divider()
                HStack(spacing: 12) {
                    Picker("Content", selection: $model.tab) {
                        ForEach(DetailTab.allCases) { Text($0.rawValue).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .fixedSize()
                    Spacer(minLength: 0)
                    if d.hasSecrets {
                        Toggle("Reveal Secrets", isOn: $model.reveal)
                            .toggleStyle(.checkbox)
                    }
                }
                .controlSize(.small)
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                Divider()
                ZStack {
                    HighlightTextView(rendered: model.rendered, focus: model.focusRange, focusToken: model.focusToken)
                    if let p = model.rendered?.placeholder {
                        Text(p)
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .padding(24)
                    }
                }
                if let r = model.rendered, r.truncated, model.tab != .response {
                    Divider()
                    HStack {
                        Text("Showing \(Fmt.size(r.shownBytes)) of \(Fmt.size(r.totalBytes))")
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("Show All") { model.full = true }
                    }
                    .font(.system(size: 11))
                    .controlSize(.small)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                }
            }
        } else {
            ContentUnavailableView("No Request Selected", systemImage: "arrow.up.right.square",
                                   description: Text("Select a request to see what the app sent."))
        }
    }
}

enum HTTPStatus {
    static let names: [Int: String] = [
        100: "Continue", 101: "Switching Protocols", 200: "OK", 201: "Created", 202: "Accepted", 204: "No Content",
        206: "Partial Content", 301: "Moved Permanently", 302: "Found", 304: "Not Modified", 307: "Temporary Redirect",
        308: "Permanent Redirect", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
        405: "Method Not Allowed", 408: "Request Timeout", 409: "Conflict", 413: "Payload Too Large",
        422: "Unprocessable Content", 429: "Too Many Requests", 499: "Client Closed Request",
        500: "Internal Server Error", 502: "Bad Gateway", 503: "Service Unavailable", 504: "Gateway Timeout",
    ]

    static func text(_ code: Int) -> String {
        names[code].map { "\(code) \($0)" } ?? "\(code)"
    }
}

struct DetailHeader: View {
    let detail: FlowDetail
    let store: Store

    private var row: FlowRow { detail.row }

    private var session: SessionInfo? {
        store.snapshot.sessions.first { $0.id == row.sessionId }
    }

    private var statusText: String {
        if row.isTLSFailure { return "Certificate refused" }
        if row.isPassthrough { return "Passed through" }
        if row.method == "WS" { return "WebSocket message" }
        if let s = row.status { return HTTPStatus.text(s) }
        if row.error != nil { return "Failed" }
        return "Waiting"
    }

    private var statusColor: Color {
        if let s = row.status, s >= 400 { return .orange }
        if row.status == nil && row.error != nil { return .orange }
        return .secondary
    }

    private var canDoLine: String? {
        var labels: [String] = []
        for f in detail.findings where f.kind == "access" && !labels.contains(f.label) { labels.append(f.label) }
        return labels.isEmpty ? nil : "more than you asked: " + labels.joined(separator: " \u{00B7} ")
    }

    private var appLine: String {
        var parts = [row.appName]
        if let s = session {
            if let p = Fmt.path(s.project) { parts.append(p) }
            parts.append("session from \(Fmt.dayTime(s.startedAt, now: store.now))")
        }
        return parts.joined(separator: " \u{00B7} ")
    }

    private var sentLine: String {
        if row.isOpaque { return "nothing decrypted" }
        var s = Fmt.size(row.sent)
        if row.reqWire > 0 && Fmt.size(row.reqWire) != Fmt.size(row.sent) {
            s += " \u{00B7} \(Fmt.size(row.reqWire)) on the wire"
            if let e = detail.reqEncoding, !e.isEmpty { s += " (\(e))" }
        }
        if let ct = detail.reqContentType?.split(separator: ";").first { s += " \u{00B7} " + ct }
        return s
    }

    private var receivedLine: String {
        var s = Fmt.size(row.resWire)
        if let ct = detail.resContentType?.split(separator: ";").first { s += " \u{00B7} " + ct }
        return s
    }

    private var timeLine: String {
        var s = Fmt.fullTime(row.ts, now: store.now)
        if let d = Fmt.duration(row.durationMs) { s += " \u{00B7} " + d }
        return s
    }

    private var decodedLine: String {
        var parts = [row.vendor, row.kind]
        if let e = row.event, !e.isEmpty { parts.append(e) }
        return parts.joined(separator: " \u{00B7} ")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(alignment: .firstTextBaseline, spacing: 7) {
                    Text(row.method)
                        .font(.system(size: 12, weight: .semibold, design: .monospaced))
                        .foregroundStyle(.secondary)
                    Text(row.host)
                        .font(.system(size: 15, weight: .semibold))
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                    Spacer(minLength: 8)
                    Text(statusText)
                        .font(.system(size: 11))
                        .foregroundStyle(statusColor)
                        .lineLimit(1)
                }
                if !row.path.isEmpty {
                    Text(row.path)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                }
            }
            Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 3) {
                if let cap = detail.findings.first(where: { $0.kind == "capability" }) {
                    fact("Asked for", "No: " + cap.label, color: .red)
                } else {
                    fact("Asked for", Intent.describe(kind: row.kind, vendor: row.vendor, method: row.method),
                         color: row.intent == .notAsked ? .red : .primary)
                }
                if let can = canDoLine {
                    fact("Can do", can, color: Palette.amber)
                }
                fact("App", appLine)
                fact("Time", timeLine)
                fact("Sent", sentLine)
                if !row.isOpaque && row.method != "WS" { fact("Received", receivedLine) }
                fact("Decoded", decodedLine)
                if let e = row.error, !e.isEmpty { fact("Error", e) }
            }
            .font(.system(size: 11))
        }
    }

    @ViewBuilder
    private func fact(_ label: String, _ value: String, color: Color = .primary) -> some View {
        GridRow {
            Text(label)
                .foregroundStyle(.secondary)
                .gridColumnAlignment(.trailing)
            Text(value)
                .foregroundStyle(color)
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
        }
    }
}

struct FindingsList: View {
    let findings: [Finding]
    var notAsked = false
    let select: (Finding) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(Fmt.plural(findings.count, "Finding"))
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 16)
                .padding(.top, 8)
                .padding(.bottom, 3)
            ScrollView {
                VStack(spacing: 0) {
                    ForEach(findings) { f in
                        FindingRow(finding: f, notAsked: notAsked) { select(f) }
                    }
                }
                .padding(.horizontal, 6)
            }
            .scrollBounceBehavior(.basedOnSize)
            .frame(height: min(CGFloat(findings.count) * 22, 132))
            .padding(.bottom, 6)
        }
    }
}

struct FindingRow: View {
    let finding: Finding
    var notAsked = false
    let action: () -> Void
    @State private var hover = false

    var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                RoundedRectangle(cornerRadius: 2, style: .continuous)
                    .fill(Palette.finding(finding.kind, notAsked: notAsked))
                    .frame(width: 8, height: 8)
                Text(finding.kindTitle)
                    .foregroundStyle(.secondary)
                    .frame(width: 60, alignment: .leading)
                Text(finding.label)
                    .foregroundStyle(finding.kind == "signin" ? Color.secondary
                                     : finding.kind == "access" ? Palette.amber
                                     : finding.kind == "secret" || finding.kind == "capability" || notAsked ? Color.red : Color.primary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .layoutPriority(1)
                Spacer(minLength: 8)
                Text(finding.detail ?? "")
                    .font(.system(size: 11, design: finding.kind == "secret" ? .monospaced : .default))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            .font(.system(size: 11))
            .padding(.horizontal, 10)
            .frame(height: 22)
            .contentShape(Rectangle())
            .background(
                RoundedRectangle(cornerRadius: 5, style: .continuous)
                    .fill(hover ? Color.primary.opacity(0.06) : Color.clear)
            )
        }
        .buttonStyle(.plain)
        .onHover { hover = $0 }
        .help(finding.filePath ?? finding.rule)
    }
}
