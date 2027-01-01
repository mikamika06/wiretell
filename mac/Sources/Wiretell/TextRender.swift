import AppKit

final class RenderedText: @unchecked Sendable {
    let id = UUID()
    let text: NSAttributedString
    let shownBytes: Int
    let totalBytes: Int
    let ranges: [Int64: NSRange]
    let initialFocus: NSRange?
    let placeholder: String?

    init(text: NSAttributedString, shownBytes: Int, totalBytes: Int, ranges: [Int64: NSRange] = [:],
         initialFocus: NSRange? = nil, placeholder: String? = nil) {
        self.text = text
        self.shownBytes = shownBytes
        self.totalBytes = totalBytes
        self.ranges = ranges
        self.initialFocus = initialFocus
        self.placeholder = placeholder
    }

    var truncated: Bool { shownBytes < totalBytes }

    static func empty(_ message: String) -> RenderedText {
        RenderedText(text: NSAttributedString(), shownBytes: 0, totalBytes: 0, placeholder: message)
    }
}

enum DetailTab: String, CaseIterable, Identifiable {
    case sent = "Sent (decoded)"
    case raw = "Raw Request"
    case response = "Response"

    var id: String { rawValue }
}

enum TextRender {
    static let cap = 512 * 1024
    static let responseCap = 64 * 1024

    static var font: NSFont { NSFont.monospacedSystemFont(ofSize: 11, weight: .regular) }
    static var boldFont: NSFont { NSFont.monospacedSystemFont(ofSize: 11, weight: .semibold) }

    static var baseAttributes: [NSAttributedString.Key: Any] {
        let para = NSMutableParagraphStyle()
        para.lineSpacing = 1.5
        return [.font: font, .foregroundColor: NSColor.textColor, .paragraphStyle: para]
    }

    static func render(_ d: FlowDetail, tab: DetailTab, reveal: Bool, full: Bool) -> RenderedText {
        switch tab {
        case .sent: return sent(d, reveal: reveal, full: full)
        case .raw: return raw(d, reveal: reveal, full: full)
        case .response: return response(d, reveal: reveal)
        }
    }

    static func masks(_ kind: String) -> Bool {
        kind == "secret" || kind == "signin"
    }

    static func fullyMasked(_ rule: String) -> Bool {
        rule.contains("password") || rule.contains("basic-auth")
    }

    static func mask(_ secret: String, rule: String) -> String {
        if fullyMasked(rule) { return "\u{2022}\u{2022}\u{2022}" }
        let core = SecretMask.mask(secret)
        return core.isEmpty ? "****" : core
    }

    static func secretValues(_ d: FlowDetail) -> [(value: String, rule: String, kind: String)] {
        let bytes = Array(d.view.utf8)
        var out: [(value: String, rule: String, kind: String)] = []
        for f in d.findings where masks(f.kind) {
            guard let s = f.start, let e = f.end, s >= 0, e <= bytes.count, s < e else { continue }
            let v = String(decoding: bytes[s..<e], as: UTF8.self)
            if let i = out.firstIndex(where: { $0.value == v }) {
                if fullyMasked(f.rule) { out[i].rule = f.rule }
                if f.kind == "secret" { out[i].kind = "secret" }
            } else if !v.isEmpty {
                out.append((v, f.rule, f.kind))
            }
        }
        return out.sorted { $0.value.count > $1.value.count }
    }

    static func sent(_ d: FlowDetail, reveal: Bool, full: Bool) -> RenderedText {
        if d.row.isTLSFailure {
            return .empty("The app refused Wiretell\u{2019}s certificate, so only the host name is known.")
        }
        if d.row.isPassthrough {
            return .empty("Not an AI vendor\u{2019}s domain, so Wiretell passed this connection through without reading it. Only the host name is known.")
        }
        let bytes = Array(d.view.utf8)
        let total = bytes.count
        if total == 0 { return .empty("This request has no body.") }

        func boundary(_ b: Int) -> Int {
            var i = min(max(b, 0), total)
            while i > 0 && i < total && (bytes[i] & 0xC0) == 0x80 { i -= 1 }
            return i
        }

        var cap = full ? total : boundary(min(total, Self.cap))
        if cap < total {
            var j = cap - 1
            let floor = max(0, cap - 16384)
            while j > floor && bytes[j] != 0x0A { j -= 1 }
            if j > floor { cap = j + 1 }
        }

        struct Span { let finding: Finding; let start: Int; let end: Int }
        var spans: [Span] = []
        for f in d.findings {
            guard let s = f.start, let e = f.end, e > s else { continue }
            let a = min(boundary(s), cap)
            let b = min(boundary(e), cap)
            spans.append(Span(finding: f, start: a, end: b))
        }

        var masked: [Range<Int>] = []
        var maskRule: [Int: String] = [:]
        if !reveal {
            let secretSpans = spans.filter { masks($0.finding.kind) && $0.end > $0.start }.sorted { $0.start < $1.start }
            for s in secretSpans {
                if let last = masked.last, s.start < last.upperBound {
                    masked[masked.count - 1] = last.lowerBound..<max(last.upperBound, s.end)
                    if fullyMasked(s.finding.rule) { maskRule[last.lowerBound] = s.finding.rule }
                } else {
                    masked.append(s.start..<s.end)
                    maskRule[s.start] = s.finding.rule
                }
            }
        }

        var points = Set<Int>([0, cap])
        for s in spans { points.insert(s.start); points.insert(s.end) }
        let sorted = points.sorted().filter { p in !masked.contains { $0.lowerBound < p && p < $0.upperBound } }

        let out = NSMutableAttributedString()
        let attrs = baseAttributes
        var pos: [Int: Int] = [:]
        var utf16 = 0
        for (i, p) in sorted.enumerated() {
            pos[p] = utf16
            guard i + 1 < sorted.count else { break }
            let next = sorted[i + 1]
            var chunk = String(decoding: bytes[p..<next], as: UTF8.self)
            if masked.contains(where: { $0.lowerBound == p && $0.upperBound == next }) {
                chunk = mask(chunk, rule: maskRule[p] ?? "")
            }
            out.append(NSAttributedString(string: chunk, attributes: attrs))
            utf16 += (chunk as NSString).length
        }

        func mapped(_ b: Int) -> Int {
            if let v = pos[b] { return v }
            if let m = masked.first(where: { $0.lowerBound < b && b < $0.upperBound }), let v = pos[m.upperBound] { return v }
            return utf16
        }

        var ranges: [Int64: NSRange] = [:]
        let order: [String: Int] = ["capability": -1, "access": -1, "identifier": 0, "file": 1, "diff": 1, "signin": 2, "secret": 3]
        for s in spans.sorted(by: { (order[$0.finding.kind] ?? 0) < (order[$1.finding.kind] ?? 0) }) {
            let a = mapped(s.start)
            let b = mapped(s.end)
            let r = NSRange(location: a, length: max(0, b - a))
            ranges[s.finding.id] = r
            guard r.length > 0 else { continue }
            out.addAttribute(.backgroundColor, value: Palette.findingBackground(s.finding.kind, notAsked: d.row.intent == .notAsked), range: r)
            if s.finding.kind == "secret" {
                out.addAttribute(.foregroundColor, value: NSColor.systemRed, range: r)
                out.addAttribute(.font, value: boldFont, range: r)
            } else if s.finding.kind == "signin" {
                out.addAttribute(.foregroundColor, value: NSColor.secondaryLabelColor, range: r)
            }
        }

        let focusFinding = spans.filter { $0.end > $0.start }.sorted {
            if $0.finding.severity != $1.finding.severity { return $0.finding.severity > $1.finding.severity }
            return $0.start < $1.start
        }.first
        let focus = focusFinding.flatMap { ranges[$0.finding.id] }
        return RenderedText(text: out, shownBytes: cap, totalBytes: total, ranges: ranges, initialFocus: focus)
    }

    static func headerBlock(_ first: String, _ headers: [(String, String)]) -> NSMutableAttributedString {
        let out = NSMutableAttributedString()
        var bold = baseAttributes
        bold[.font] = boldFont
        out.append(NSAttributedString(string: first + "\n", attributes: bold))
        var name = baseAttributes
        name[.foregroundColor] = NSColor.secondaryLabelColor
        for (k, v) in headers {
            out.append(NSAttributedString(string: k + ": ", attributes: name))
            out.append(NSAttributedString(string: v + "\n", attributes: baseAttributes))
        }
        out.append(NSAttributedString(string: "\n", attributes: baseAttributes))
        return out
    }

    static func bodyText(_ data: Data?, contentType: String?, limit: Int?) -> (String, Bool) {
        guard let data, !data.isEmpty else { return ("", false) }
        let ct = (contentType ?? "").lowercased()
        let first = data.first(where: { $0 != 0x20 && $0 != 0x0A && $0 != 0x0D && $0 != 0x09 })
        let looksJSON = ct.contains("json") && !ct.contains("protobuf") || first == UInt8(ascii: "{") || first == UInt8(ascii: "[")
        if looksJSON && data.count <= 4 * 1024 * 1024,
           let obj = try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed]),
           let pretty = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes, .fragmentsAllowed]),
           let s = String(data: pretty, encoding: .utf8) {
            return clip(s, limit)
        }
        if let s = String(data: data, encoding: .utf8), isMostlyText(data) {
            return clip(s, limit)
        }
        return (hexDump(data.prefix(64 * 1024)) + (data.count > 64 * 1024 ? "\u{2026}\n" : ""), data.count > 64 * 1024)
    }

    static func clip(_ s: String, _ limit: Int?) -> (String, Bool) {
        guard let limit, s.utf8.count > limit else { return (s, false) }
        let bytes = Array(s.utf8.prefix(limit))
        var end = bytes.count
        while end > 0 && (bytes[end - 1] & 0xC0) == 0x80 { end -= 1 }
        if end > 0 && bytes[end - 1] >= 0xC0 { end -= 1 }
        return (String(decoding: bytes[0..<end], as: UTF8.self), true)
    }

    static func isMostlyText(_ data: Data) -> Bool {
        let sample = data.prefix(4096)
        var bad = 0
        for b in sample where b < 0x09 || (b > 0x0D && b < 0x20) { bad += 1 }
        return bad * 20 < max(sample.count, 1)
    }

    static func hexDump(_ data: Data) -> String {
        var lines: [String] = []
        let bytes = [UInt8](data)
        var i = 0
        while i < bytes.count {
            let row = bytes[i..<min(i + 16, bytes.count)]
            let hex = row.map { String(format: "%02x", $0) }.joined(separator: " ")
            let ascii = String(row.map { (0x20...0x7E).contains($0) ? Character(UnicodeScalar($0)) : "." })
            lines.append(String(format: "%08x  ", i) + hex.padding(toLength: 48, withPad: " ", startingAt: 0) + "  " + ascii)
            i += 16
        }
        return lines.joined(separator: "\n") + "\n"
    }

    static func highlightSecrets(in out: NSMutableAttributedString, secrets: [(value: String, rule: String, kind: String)], reveal: Bool, from start: Int) {
        guard !secrets.isEmpty else { return }
        for (secret, rule, kind) in secrets {
            let attrs: [NSAttributedString.Key: Any] = kind == "signin"
                ? [.backgroundColor: Palette.findingBackground("signin"), .foregroundColor: NSColor.secondaryLabelColor, .font: font]
                : [.backgroundColor: Palette.findingBackground("secret"), .foregroundColor: NSColor.systemRed, .font: boldFont]
            let replacement = reveal ? secret : mask(secret, rule: rule)
            var search = NSRange(location: start, length: out.length - start)
            while true {
                let r = (out.string as NSString).range(of: secret, options: [.literal], range: search)
                if r.location == NSNotFound { break }
                out.replaceCharacters(in: r, with: replacement)
                let nr = NSRange(location: r.location, length: (replacement as NSString).length)
                out.addAttributes(attrs, range: nr)
                let next = NSMaxRange(nr)
                search = NSRange(location: next, length: out.length - next)
            }
        }
    }

    static func raw(_ d: FlowDetail, reveal: Bool, full: Bool) -> RenderedText {
        let row = d.row
        if row.isOpaque {
            let out = headerBlock("CONNECT \(row.host):\(d.port ?? 443)", [])
            let note = row.isTLSFailure ? (row.error ?? "TLS handshake refused") : (row.summary ?? "passed through unread")
            out.append(NSAttributedString(string: note + "\n", attributes: baseAttributes))
            return RenderedText(text: out, shownBytes: 0, totalBytes: 0)
        }
        let out = headerBlock("\(row.method) \(row.path) \(d.httpVersion ?? "")", d.reqHeaders)
        let headerLength = out.length
        let (body, clipped) = bodyText(d.reqBody, contentType: d.reqContentType, limit: full ? nil : cap)
        if body.isEmpty {
            var dim = baseAttributes
            dim[.foregroundColor] = NSColor.tertiaryLabelColor
            out.append(NSAttributedString(string: "(no body)\n", attributes: dim))
        } else {
            out.append(NSAttributedString(string: body, attributes: baseAttributes))
        }
        if d.reqTruncated {
            var dim = baseAttributes
            dim[.foregroundColor] = NSColor.secondaryLabelColor
            out.append(NSAttributedString(string: "\n\u{2026} the body was larger than 16 MiB; Wiretell kept the first 16 MiB\n", attributes: dim))
        }
        highlightSecrets(in: out, secrets: secretValues(d), reveal: reveal, from: headerLength)
        let total = max(d.reqBodyLength, body.utf8.count)
        return RenderedText(text: out, shownBytes: clipped ? cap : total, totalBytes: total)
    }

    static func response(_ d: FlowDetail, reveal: Bool) -> RenderedText {
        let row = d.row
        if row.isPassthrough { return .empty("Passed through unread, so the response is not known.") }
        if let err = row.error, row.status == nil {
            let out = headerBlock(row.isTLSFailure ? "No response" : "Request failed", [])
            out.append(NSAttributedString(string: err + "\n", attributes: baseAttributes))
            return RenderedText(text: out, shownBytes: 0, totalBytes: 0)
        }
        let out = headerBlock("\(d.httpVersion ?? "HTTP") \(row.status.map(String.init) ?? "")", d.resHeaders)
        let headerLength = out.length
        let (body, _) = bodyText(d.resBody, contentType: d.resContentType, limit: nil)
        if body.isEmpty {
            var dim = baseAttributes
            dim[.foregroundColor] = NSColor.tertiaryLabelColor
            out.append(NSAttributedString(string: "(no body)\n", attributes: dim))
        } else {
            out.append(NSAttributedString(string: body, attributes: baseAttributes))
        }
        if d.resBodyLength > responseCap {
            var dim = baseAttributes
            dim[.foregroundColor] = NSColor.secondaryLabelColor
            out.append(NSAttributedString(string: "\n\u{2026} showing the first 64 KB of \(Fmt.size(d.resBodyLength))\n", attributes: dim))
        }
        highlightSecrets(in: out, secrets: secretValues(d), reveal: reveal, from: headerLength)
        return RenderedText(text: out, shownBytes: 0, totalBytes: 0)
    }
}
