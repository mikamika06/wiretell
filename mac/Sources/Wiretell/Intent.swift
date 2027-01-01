import SwiftUI

enum Intent: Int {
    case asked = 0
    case neutral = 1
    case notAsked = 2

    static let askedKinds: Set<String> = ["model", "mcp", "files", "auth"]
    static let neutralKinds: Set<String> = ["config", "update", "passthrough", "app"]
    static let firstParty: Set<String> = ["anthropic", "openai", "google", "opencode"]

    static func of(kind: String) -> Intent {
        if askedKinds.contains(kind) { return .asked }
        if neutralKinds.contains(kind) { return .neutral }
        return .notAsked
    }

    static func sql(_ t: String) -> String {
        "(CASE WHEN \(t).kind IN ('model', 'mcp', 'files', 'auth') THEN 0 WHEN \(t).kind IN ('config', 'update', 'passthrough', 'app') THEN 1 ELSE 2 END)"
    }

    var color: Color {
        switch self {
        case .asked: return Color.secondary.opacity(0.55)
        case .neutral: return Color.secondary.opacity(0.3)
        case .notAsked: return .red
        }
    }

    static func vendorName(_ v: String) -> String {
        switch v {
        case "anthropic": return "Anthropic"
        case "openai": return "OpenAI"
        case "google": return "Google"
        case "opencode": return "OpenCode"
        case "github": return "GitHub"
        case "datadog": return "Datadog"
        case "sentry": return "Sentry"
        case "statsig": return "Statsig"
        case "segment": return "Segment"
        case "sift": return "Sift"
        case "other", "": return "other hosts"
        default: return v.prefix(1).uppercased() + v.dropFirst()
        }
    }

    static func term(kind: String, vendor: String) -> String {
        let thirdParty = !firstParty.contains(vendor)
        switch kind {
        case "telemetry": return thirdParty ? vendorName(vendor) : "telemetry"
        case "config": return "flags"
        case "app": return "app traffic"
        case "tls_fail": return "refused certificate"
        case "update": return "updates"
        case "passthrough": return "unread hosts"
        case "device": return "tools the cloud ran"
        default: return thirdParty ? vendorName(vendor) : "other calls"
        }
    }

    static func describe(kind: String, vendor: String, method: String) -> String {
        let thirdParty = !firstParty.contains(vendor)
        switch kind {
        case "model": return method == "WS" ? "Yes: model request (WebSocket)" : "Yes: model request"
        case "mcp": return "Yes: your connector"
        case "files": return "Yes: file upload"
        case "auth": return "Yes: sign-in"
        case "update": return "Expected: update check"
        case "passthrough": return "Expected: not an AI vendor\u{2019}s domain, passed through unread"
        case "telemetry": return "No: telemetry" + (thirdParty ? " to \(vendorName(vendor))" : "")
        case "config": return "Expected: app settings and feature flags" + (thirdParty ? " from \(vendorName(vendor))" : "")
        case "app": return "Expected: the app\u{2019}s own traffic"
        case "tls_fail": return "No: refused Wiretell\u{2019}s certificate, content not visible"
        case "device": return "No: the cloud ran a tool on this Mac"
        default: return "No: " + (thirdParty ? "call to \(vendorName(vendor))" : "other call")
        }
    }
}

struct IntentDot: View {
    let intent: Intent
    var size: CGFloat = 7

    var body: some View {
        switch intent {
        case .neutral:
            Circle().strokeBorder(Color.secondary.opacity(0.5), lineWidth: 1).frame(width: size, height: size)
        default:
            Circle().fill(intent.color).frame(width: size, height: size)
        }
    }
}

struct FindingBadge: View {
    let secrets: Int
    let files: Int
    var ran = false
    var access = 0
    var notAsked = false
    var compact = false

    private var fileColor: Color { notAsked ? .red : .secondary }
    private var tools: Bool { ran || access > 0 }
    private var toolsColor: Color { ran ? .red : Palette.amber }
    private var toolsHelp: String { ran ? "the cloud used a tool on this Mac" : "offers tools on this Mac to the cloud, none called here" }

    var body: some View {
        if compact {
            Group {
                if secrets > 0 {
                    Text(Fmt.plural(secrets, "secret")).foregroundStyle(Color.red)
                } else if tools {
                    Text("Mac tools").foregroundStyle(toolsColor)
                } else if files > 0 {
                    Text(Fmt.plural(files, "file")).foregroundStyle(fileColor)
                }
            }
            .lineLimit(1)
            .help([secrets > 0 ? Fmt.plural(secrets, "secret") : nil, tools ? toolsHelp : nil,
                   files > 0 ? Fmt.plural(files, "file") : nil].compactMap { $0 }.joined(separator: ", "))
        } else {
            HStack(spacing: 6) {
                if secrets > 0 {
                    Text(Fmt.plural(secrets, "secret")).foregroundStyle(Color.red)
                }
                if tools {
                    Text("Mac tools").foregroundStyle(toolsColor).help(toolsHelp)
                }
                if files > 0 {
                    Text(Fmt.plural(files, "file")).foregroundStyle(fileColor)
                }
            }
            .lineLimit(1)
        }
    }
}
