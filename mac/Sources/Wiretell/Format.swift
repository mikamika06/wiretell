import AppKit
import SwiftUI

enum Fmt {
    static func size(_ n: Int64) -> String {
        let v = Double(n)
        if n < 1000 { return "\(n) B" }
        if v < 10_000 { return String(format: "%.1f KB", v / 1000) }
        if v < 1_000_000 { return String(format: "%.0f KB", v / 1000) }
        if v < 10_000_000 { return String(format: "%.1f MB", v / 1_000_000) }
        if v < 1_000_000_000 { return String(format: "%.0f MB", v / 1_000_000) }
        return String(format: "%.1f GB", v / 1_000_000_000)
    }

    static func size(_ n: Int) -> String { size(Int64(n)) }

    private static let clock: DateFormatter = {
        let f = DateFormatter()
        f.setLocalizedDateFormatFromTemplate("jjmmss")
        return f
    }()

    private static let shortClock: DateFormatter = {
        let f = DateFormatter()
        f.setLocalizedDateFormatFromTemplate("jjmm")
        return f
    }()

    private static let numericDay: DateFormatter = {
        let f = DateFormatter()
        f.setLocalizedDateFormatFromTemplate("dM")
        return f
    }()

    private static let day: DateFormatter = {
        let f = DateFormatter()
        f.setLocalizedDateFormatFromTemplate("MMMd")
        return f
    }()

    static func time(_ ts: Double) -> String {
        clock.string(from: Date(timeIntervalSince1970: ts))
    }

    static func listTime(_ ts: Double, now: Double) -> String {
        let date = Date(timeIntervalSince1970: ts)
        if Calendar.current.isDate(date, inSameDayAs: Date(timeIntervalSince1970: now)) {
            return clock.string(from: date)
        }
        return numericDay.string(from: date) + " " + shortClock.string(from: date)
    }

    static func dayTime(_ ts: Double, now: Double) -> String {
        let date = Date(timeIntervalSince1970: ts)
        let cal = Calendar.current
        let ref = Date(timeIntervalSince1970: now)
        if cal.isDate(date, inSameDayAs: ref) { return shortClock.string(from: date) }
        if let y = cal.date(byAdding: .day, value: -1, to: ref), cal.isDate(date, inSameDayAs: y) {
            return "Yesterday " + shortClock.string(from: date)
        }
        return day.string(from: date) + " " + shortClock.string(from: date)
    }

    static func fullTime(_ ts: Double, now: Double) -> String {
        let date = Date(timeIntervalSince1970: ts)
        let cal = Calendar.current
        let ref = Date(timeIntervalSince1970: now)
        if cal.isDate(date, inSameDayAs: ref) { return "Today " + clock.string(from: date) }
        return day.string(from: date) + " " + clock.string(from: date)
    }

    static func duration(_ ms: Double?) -> String? {
        guard let ms else { return nil }
        if ms < 1000 { return String(format: "%.0f ms", ms) }
        return String(format: "%.1f s", ms / 1000)
    }

    static func path(_ p: String?) -> String? {
        guard let p, !p.isEmpty else { return nil }
        let home = NSHomeDirectory()
        if p == home { return "~" }
        if p.hasPrefix(home + "/") { return "~" + p.dropFirst(home.count) }
        for root in ["/Users/", "/home/"] where p.hasPrefix(root) {
            let rest = p.dropFirst(root.count)
            if let slash = rest.firstIndex(of: "/") { return "~" + rest[slash...] }
            return "~"
        }
        return p
    }

    static func plural(_ n: Int, _ one: String, _ many: String? = nil) -> String {
        "\(n) " + (n == 1 ? one : (many ?? one + "s"))
    }

    static func ago(_ ts: Double, now: Double) -> String {
        let d = max(0, now - ts)
        if d < 60 { return "just now" }
        if d < 3600 { return "\(Int(d / 60)) min ago" }
        if d < 86400 { return "\(Int(d / 3600)) h ago" }
        return "\(Int(d / 86400)) d ago"
    }
}

enum Palette {
    static func severity(_ s: Int) -> Color? {
        switch s {
        case 3...: return .red
        case 2: return .orange
        case 1: return Color.secondary.opacity(0.45)
        default: return nil
        }
    }

    static func finding(_ kind: String, notAsked: Bool = false) -> Color {
        if notAsked { return .red }
        switch kind {
        case "secret": return .red
        case "file", "diff": return .orange
        case "identifier": return .purple
        default: return .secondary
        }
    }

    static func findingBackground(_ kind: String, notAsked: Bool = false) -> NSColor {
        if notAsked && kind != "secret" { return NSColor.systemRed.withAlphaComponent(0.12) }
        switch kind {
        case "secret": return NSColor.systemRed.withAlphaComponent(0.24)
        case "file", "diff": return NSColor(name: nil) { appearance in
            appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
                ? NSColor.systemOrange.withAlphaComponent(0.20)
                : NSColor.systemYellow.withAlphaComponent(0.30)
        }
        case "identifier": return NSColor.systemPurple.withAlphaComponent(0.13)
        default: return NSColor.selectedTextBackgroundColor
        }
    }
}

struct SeverityDot: View {
    let severity: Int
    var tlsFailure = false
    var size: CGFloat = 7

    var body: some View {
        if tlsFailure {
            Circle().strokeBorder(Color.secondary, lineWidth: 1).frame(width: size, height: size)
        } else if let c = Palette.severity(severity) {
            Circle().fill(c).frame(width: severity <= 1 ? size - 2 : size, height: severity <= 1 ? size - 2 : size)
                .frame(width: size, height: size)
        } else {
            Color.clear.frame(width: size, height: size)
        }
    }
}

enum Notable {
    static func join(_ parts: [AttributedString]) -> AttributedString {
        var out = AttributedString()
        for (i, p) in parts.enumerated() {
            if i > 0 { out += AttributedString(" \u{00B7} ") }
            out += p
        }
        return out
    }

    static func secretText(_ n: Int, _ label: String?) -> AttributedString {
        var s = AttributedString(n == 1 ? "1 " + (label ?? "secret") : "\(n) secrets")
        s.foregroundColor = .red
        return s
    }

    static func red(_ text: String) -> AttributedString {
        var s = AttributedString(text)
        s.foregroundColor = .red
        return s
    }

    static func ids(_ labels: [String]) -> String {
        labels.prefix(2).map { l in
            let s = l.lowercasedFirst
            return s.hasPrefix("your ") ? s : "your " + s
        }.joined(separator: ", ")
    }

    static func asked(_ app: AppSummary) -> AttributedString {
        var parts: [AttributedString] = []
        parts.append(AttributedString(app.askedRequests > 0 ? Fmt.plural(app.askedRequests, "request") : "nothing"))
        if app.askedSecrets > 0 { parts.append(secretText(app.askedSecrets, app.askedSecretLabel)) }
        if app.askedFiles > 0 {
            var s = Fmt.plural(app.askedFiles, "file")
            if let p = Fmt.path(app.project) { s += " from " + p }
            parts.append(AttributedString(s))
        }
        if !app.askedIds.isEmpty { parts.append(AttributedString(ids(app.askedIds))) }
        var out = AttributedString("asked for: ")
        out += join(parts)
        return out
    }

    static func notAsked(_ app: AppSummary) -> AttributedString {
        var parts: [AttributedString] = []
        if app.otherRequests > 0 { parts.append(red(Fmt.plural(app.otherRequests, "request"))) }
        if app.tlsCount > 0 {
            parts.append(red(app.otherRequests > 0 ? "\(app.tlsCount) unreadable"
                             : "\(app.tlsCount) refused " + (app.tlsCount == 1 ? "connection" : "connections")))
        }
        if parts.isEmpty {
            parts.append(AttributedString(app.neutralRequests > 0 ? Fmt.plural(app.neutralRequests, "expected request") : "nothing"))
        }
        if app.otherSecrets > 0 { parts.append(secretText(app.otherSecrets, app.otherSecretLabel)) }
        if app.otherFiles > 0 { parts.append(red(Fmt.plural(app.otherFiles, "file"))) }
        if !app.otherIds.isEmpty { parts.append(red(ids(app.otherIds))) }
        var terms: [AttributedString] = app.otherTerms.prefix(3).map { red($0) }
        if terms.count < 3 { terms += app.neutralTerms.prefix(3 - terms.count).map { AttributedString($0) } }
        if !terms.isEmpty {
            var t = AttributedString()
            for (i, x) in terms.enumerated() {
                if i > 0 { t += app.otherTerms.isEmpty ? AttributedString(", ") : red(", ") }
                t += x
            }
            parts.append(t)
        }
        let anyRed = app.otherRequests > 0 || app.tlsCount > 0 || app.otherSecrets > 0 || app.otherFiles > 0 || !app.otherIds.isEmpty
        var out = anyRed ? red("not asked for: ") : AttributedString("not asked for: ")
        var body = join(parts)
        if anyRed {
            for run in body.runs where body[run.range].foregroundColor == nil && String(body[run.range].characters) == " \u{00B7} " {
                body[run.range].foregroundColor = .red
            }
        }
        out += body
        return out
    }
}

extension String {
    var lowercasedFirst: String {
        guard let f = first else { return self }
        let word = prefix { $0 != " " }
        if word == "Mac" || word.filter(\.isUppercase).count > 1 { return self }
        return f.lowercased() + dropFirst()
    }
}
