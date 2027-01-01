import Foundation

enum SecretMask {
    static let prefixes: [String] = [
        "https://hooks.slack.com/services/", "https://hooks.slack.com/workflows/", "https://hooks.slack.com/triggers/",
        "https://discord.com/api/webhooks/", "https://discordapp.com/api/webhooks/",
        "sk-ant-api03-", "sk-ant-admin01-", "sk-ant-oat01-", "sk-ant-ort01-", "sk-svcacct-", "sk-admin-", "sk-proj-",
        "sk-or-v1-", "sk-ant-", "github_pat_", "pypi-AgEIcHlwaS5vcmc", "AGE-SECRET-KEY-1", "sb_secret_", "lsv2_pt_",
        "lsv2_sk_", "lin_api_", "api_org_", "sk_live_", "sk_test_", "rk_live_", "rk_test_", "pk_live_", "pk_test_",
        "dop_v1_", "doo_v1_", "dor_v1_", "sq0atp-", "sq0csp-", "sntrys_", "sntryu_", "GOCSPX-", "glpat-", "glrt-",
        "gldt-", "shpat_", "shpca_", "shppa_", "shpss_", "whsec_", "xoxb-", "xoxp-", "xoxa-", "xoxo-", "xoxs-", "xoxr-",
        "xoxe-", "xapp-", "ATATT3", "HRKU-", "NRAK-", "PMAK-", "figd_", "glsa_", "hvs.", "hvb.", "ghp_", "gho_", "ghu_",
        "ghs_", "ghr_", "npm_", "gsk_", "xai-", "pplx-", "ntn_", "sbp_", "pul-", "glc_", "dapi", "ya29.", "1//0", "AKIA",
        "ASIA", "AIza", "eyJ", "hf_", "r8_", "SG.", "sk-",
    ]

    static let ellipsis = "\u{2026}"

    static func tail<S: StringProtocol>(_ body: S) -> String {
        let n = body.count
        let k = n >= 12 ? 4 : (n >= 8 ? 2 : 0)
        return String(body.suffix(k))
    }

    static func mask(_ input: String) -> String {
        let s = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.isEmpty { return "" }
        if s.hasPrefix("-----BEGIN") {
            let afterTen = s.index(s.startIndex, offsetBy: 10)
            let headerEnd: String.Index
            if let r = s.range(of: "-----", range: afterTen..<s.endIndex) {
                headerEnd = r.upperBound
            } else {
                headerEnd = s.index(s.startIndex, offsetBy: min(s.count, 40))
            }
            let rest = s[headerEnd...]
            let bodyEnd = rest.range(of: "-----END")?.lowerBound ?? rest.endIndex
            let b64 = rest[..<bodyEnd].filter { ($0.isASCII && ($0.isLetter || $0.isNumber)) || $0 == "+" || $0 == "/" }
            return String(s[..<headerEnd]) + ellipsis + String(b64.suffix(4))
        }
        for scheme in ["Bearer ", "bearer ", "Basic ", "basic ", "Token ", "token "] where s.hasPrefix(scheme) {
            return scheme + mask(String(s.dropFirst(scheme.count)))
        }
        if let p = prefixes.filter({ s.hasPrefix($0) }).max(by: { $0.count < $1.count }) {
            return p + ellipsis + tail(s.dropFirst(p.count))
        }
        if let r = s.range(of: "://") {
            let after = s[r.upperBound...]
            if let j = after.firstIndex(of: "/") {
                let cut = s.index(after: j)
                return String(s[..<cut]) + ellipsis + tail(s[cut...])
            }
        }
        if let i = s.firstIndex(of: ":") {
            let head = s[..<i]
            if (8...10).contains(head.utf8.count) && head.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }) {
                return String(head) + ":" + ellipsis + tail(s[s.index(after: i)...])
            }
        }
        let chars = Array(s)
        let n = chars.count
        if n >= 20, let i = chars.firstIndex(where: { $0 == "_" || $0 == "-" }), (2...8).contains(i),
           chars[..<i].allSatisfy({ $0.isASCII && $0.isLowercase }) {
            return String(chars[...i]) + ellipsis + String(chars[(n - 4)...])
        }
        if n >= 16 { return String(chars[..<2]) + ellipsis + String(chars[(n - 4)...]) }
        if n >= 10 { return String(chars[..<1]) + ellipsis + String(chars[(n - 2)...]) }
        return "****"
    }
}
