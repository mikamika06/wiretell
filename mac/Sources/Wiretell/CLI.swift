import Foundation

enum CLI {
    static func locate() -> URL? {
        let fm = FileManager.default
        var candidates: [String] = []
        for key in ["WIRETELL_CLI", "TATTLE_CLI"] {
            if let env = ProcessInfo.processInfo.environment[key], !env.isEmpty { candidates.append(env) }
        }
        candidates.append(Bundle.main.bundleURL.appendingPathComponent("Contents/Resources/bin/wiretell").path)
        candidates += ["/opt/homebrew/bin/wiretell", "/usr/local/bin/wiretell", NSHomeDirectory() + "/.cargo/bin/wiretell"]
        for c in candidates where fm.isExecutableFile(atPath: c) {
            return URL(fileURLWithPath: c)
        }
        return nil
    }

    struct Outcome {
        let ok: Bool
        let message: String
    }

    static func run(_ args: [String], environment: [String: String] = [:], completion: @escaping @Sendable (Outcome) -> Void) {
        guard let exe = locate() else {
            completion(Outcome(ok: false, message: "The wiretell command was not found. Install it or set WIRETELL_CLI."))
            return
        }
        let p = Process()
        p.executableURL = exe
        p.arguments = args
        var env = ProcessInfo.processInfo.environment
        for (k, v) in environment { env[k] = v }
        p.environment = env
        let out = Pipe()
        let err = Pipe()
        p.standardOutput = out
        p.standardError = err
        p.standardInput = FileHandle.nullDevice
        p.terminationHandler = { proc in
            let o = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            let e = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            let text = (proc.terminationStatus == 0 ? o : (e.isEmpty ? o : e))
                .split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }.last ?? ""
            completion(Outcome(ok: proc.terminationStatus == 0, message: text))
        }
        do {
            try p.run()
        } catch {
            completion(Outcome(ok: false, message: error.localizedDescription))
        }
    }
}
