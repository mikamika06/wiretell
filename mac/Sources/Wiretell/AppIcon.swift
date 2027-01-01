import AppKit
import SwiftUI
import UniformTypeIdentifiers

enum AppIcon {
    static let bundleIds: [String: [String]] = [
        "chatgpt": ["com.openai.codex", "com.openai.chat"],
        "chatgpt-classic": ["com.openai.chat"],
        "claude-desktop": ["com.anthropic.claudefordesktop"],
        "gemini-desktop": ["com.google.GeminiMacOS"],
        "cursor": ["com.todesktop.230313mzl4w4u92"],
    ]

    @MainActor private static var cache: [String: NSImage] = [:]

    @MainActor static func image(for appId: String) -> NSImage {
        if let img = cache[appId] { return img }
        var img: NSImage?
        for bid in bundleIds[appId] ?? [] {
            if let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bid) {
                img = NSWorkspace.shared.icon(forFile: url.path)
                break
            }
        }
        let result = img ?? NSWorkspace.shared.icon(for: .unixExecutable)
        cache[appId] = result
        return result
    }
}

struct AppIconView: View {
    let appId: String
    var size: CGFloat = 28

    var body: some View {
        Image(nsImage: AppIcon.image(for: appId))
            .resizable()
            .interpolation(.high)
            .frame(width: size, height: size)
    }
}

enum WatchTarget: String, CaseIterable, Identifiable {
    case chatgpt = "ChatGPT"
    case chatgptClassic = "ChatGPT Classic"
    case claude = "Claude"
    case gemini = "Gemini"

    var id: String { rawValue }

    var appId: String {
        switch self {
        case .chatgpt: return "chatgpt"
        case .chatgptClassic: return "chatgpt-classic"
        case .claude: return "claude-desktop"
        case .gemini: return "gemini-desktop"
        }
    }

    var installed: Bool {
        let ids: [String]
        switch self {
        case .chatgpt: ids = ["com.openai.codex"]
        case .chatgptClassic: ids = ["com.openai.chat"]
        default: ids = AppIcon.bundleIds[appId] ?? []
        }
        return ids.contains { NSWorkspace.shared.urlForApplication(withBundleIdentifier: $0) != nil }
    }
}
