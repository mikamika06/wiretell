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
        let box = Captured()
        for (pipe, isOut) in [(out, true), (err, false)] {
            pipe.fileHandleForReading.readabilityHandler = { h in
                let data = h.availableData
                if data.isEmpty {
                    h.readabilityHandler = nil
                } else {
                    box.append(data, out: isOut)
                }
            }
        }
        p.terminationHandler = { proc in
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 0.2) {
                out.fileHandleForReading.readabilityHandler = nil
                err.fileHandleForReading.readabilityHandler = nil
                let o = String(decoding: box.out, as: UTF8.self)
                let e = String(decoding: box.err, as: UTF8.self)
                let ok = proc.terminationStatus == 0
                let text = (ok ? o : (e.isEmpty ? o : e))
                    .split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }.last ?? ""
                completion(Outcome(ok: ok, message: text))
            }
        }
        do {
            try p.run()
        } catch {
            out.fileHandleForReading.readabilityHandler = nil
            err.fileHandleForReading.readabilityHandler = nil
            completion(Outcome(ok: false, message: error.localizedDescription))
        }
    }
}

final class Captured: @unchecked Sendable {
    private let lock = NSLock()
    private var o = Data()
    private var e = Data()

    func append(_ data: Data, out: Bool) {
        lock.lock()
        if out { o.append(data) } else { e.append(data) }
        lock.unlock()
    }

    var out: Data { lock.lock(); defer { lock.unlock() }; return o }
    var err: Data { lock.lock(); defer { lock.unlock() }; return e }
}
