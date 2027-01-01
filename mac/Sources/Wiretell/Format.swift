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

    static func number(_ n: Int64) -> String {
        let f = NumberFormatter()
        f.numberStyle = .decimal
        f.groupingSeparator = ","
        f.usesGroupingSeparator = true
        return f.string(from: NSNumber(value: n)) ?? String(n)
    }

    static func dayRange(_ first: Double?, _ last: Double?, short: Bool = false) -> String {
        let fmt = DateFormatter()
        fmt.locale = Locale(identifier: "en_GB")
        func f(_ d: Date, year: Bool) -> String {
            fmt.dateFormat = year && !short ? "d MMM yyyy" : "d MMM"
            return fmt.string(from: d)
        }
        guard let a0 = first ?? last else { return "" }
        let b0 = last ?? first ?? a0
        let a = Date(timeIntervalSince1970: min(a0, b0))
        let b = Date(timeIntervalSince1970: max(a0, b0))
        let cal = Calendar.current
        if cal.isDate(a, inSameDayAs: b) { return f(b, year: true) }
        if short && cal.component(.month, from: a) == cal.component(.month, from: b) && cal.component(.year, from: a) == cal.component(.year, from: b) {
            fmt.dateFormat = "d"
            return fmt.string(from: a) + "\u{2013}" + f(b, year: false)
        }
        if cal.component(.year, from: a) == cal.component(.year, from: b) { return f(a, year: false) + " \u{2013} " + f(b, year: true) }
        return f(a, year: true) + " \u{2013} " + f(b, year: true)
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
    static let amber = Color(nsColor: .systemOrange)

    static func severity(_ s: Int) -> Color? {
        switch s {
        case 3...: return .red
        case 2: return .orange
        case 1: return Color.secondary.opacity(0.45)
        default: return nil
        }
    }

    static func finding(_ kind: String, notAsked: Bool = false) -> Color {
        if kind == "signin" { return Color.secondary.opacity(0.7) }
        if kind == "access" { return amber }
        if notAsked || kind == "secret" || kind == "capability" { return .red }
        return Color.secondary.opacity(kind == "identifier" ? 0.45 : 0.7)
    }

    static func findingBackground(_ kind: String, notAsked: Bool = false) -> NSColor {
        if kind == "secret" { return NSColor.systemRed.withAlphaComponent(0.24) }
        if kind == "capability" { return NSColor.systemRed.withAlphaComponent(0.12) }
        if kind == "access" { return NSColor.systemOrange.withAlphaComponent(0.14) }
        if notAsked && kind != "signin" { return NSColor.systemRed.withAlphaComponent(kind == "identifier" ? 0.14 : 0.16) }
        return NSColor(name: nil) { appearance in
            let dark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            let base = dark ? NSColor.white : NSColor.black
            return base.withAlphaComponent(kind == "identifier" ? (dark ? 0.08 : 0.05) : (dark ? 0.13 : 0.08))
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
        if app.otherSecrets > 0 { parts.append(secretText(app.otherSecrets, app.otherSecretLabel)) }
        if app.otherFiles > 0 { parts.append(red(Fmt.plural(app.otherFiles, "file"))) }
        if !app.otherIds.isEmpty { parts.append(red(ids(app.otherIds))) }
        if !app.otherTerms.isEmpty { parts.append(red(app.otherTerms.prefix(3).joined(separator: ", "))) }
        guard !parts.isEmpty else { return AttributedString("not asked for: nothing") }
        var body = AttributedString()
        for (i, p) in parts.enumerated() {
            if i > 0 { body += red(" \u{00B7} ") }
            body += p
        }
        return red("not asked for: ") + body
    }

    static func canDo(_ app: AppSummary) -> String? {
        app.canDo().map { "can do more than you asked: " + $0 }
    }

    static func ran(_ app: AppSummary) -> String? {
        guard app.ranTools else { return nil }
        let tools = app.called.map { $0.hasPrefix("the cloud called ") ? String($0.dropFirst(17)) : $0 }
        guard !tools.isEmpty else { return "the cloud ran " + Fmt.plural(app.deviceRuns, "tool") + " on this Mac" }
        return "the cloud ran " + Fmt.plural(tools.count, "tool") + " on this Mac: "
            + tools.prefix(3).joined(separator: ", ") + (tools.count > 3 ? ", +\(tools.count - 3)" : "")
    }

    static func signin(_ app: AppSummary) -> String? {
        guard !app.signins.isEmpty else { return nil }
        return "signs in to its own service: " + app.signins.prefix(3).joined(separator: ", ")
    }

    static func hostList(_ hosts: [String], limit: Int = 4) -> String {
        var s = hosts.prefix(limit).joined(separator: ", ")
        if hosts.count > limit { s += ", +\(hosts.count - limit)" }
        return s
    }

    static func neutral(_ app: AppSummary) -> String? {
        guard app.neutralRequests > 0 else { return nil }
        return "app settings, flags and updates: \(Fmt.plural(app.neutralRequests, "request")) \u{00B7} \(Fmt.size(app.neutralBytes)) \u{00B7} " + hostList(app.neutralHosts)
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
