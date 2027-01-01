use super::util::{self, plural};
use super::{Ctx, Item};
use std::path::Path;

const APP: &str = "cursor";
const IDS: &[&str] = &["telemetry.machineId", "telemetry.macMachineId", "telemetry.devDeviceId", "telemetry.sqmId"];

pub fn scan(ctx: &Ctx) -> Vec<Item> {
    let base = ctx.p("Library/Application Support/Cursor");
    if !base.is_dir() {
        return vec![Item::new(APP, "identifier", "not installed").detail(format!("checked {}", ctx.tilde(&base)))];
    }
    let installed = Path::new("/Applications/Cursor.app").is_dir() || ctx.p("Applications/Cursor.app").is_dir();
    let storage = base.join("User/globalStorage/storage.json");
    let state = base.join("User/globalStorage/state.vscdb");
    let sv: serde_json::Value = std::fs::read_to_string(&storage).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(serde_json::Value::Null);
    let ids = IDS.iter().filter(|k| sv.get(**k).and_then(|x| x.as_str()).is_some_and(|s| !s.is_empty())).count() as u64;
    let mut privacy: Option<String> = None;
    let mut logged_in = false;
    let mut first = None;
    let mut last = None;
    if let Some(conn) = util::open_copy(ctx, &state) {
        let get = |k: &str| -> Option<String> { conn.query_row("SELECT value FROM ItemTable WHERE key = ?1", [k], |r| r.get::<_, String>(0)).ok() };
        privacy = get("cursorai/donotchange/newPrivacyMode2")
            .and_then(|v| serde_json::from_str::<serde_json::Value>(&v).ok())
            .and_then(|v| v.get("privacyMode").and_then(|x| x.as_str()).map(|s| s.to_string()))
            .or_else(|| get("cursorai/donotchange/privacyMode").map(|v| if v == "true" { "PRIVACY_MODE_ON".to_string() } else { "PRIVACY_MODE_OFF".to_string() }));
        logged_in = get("cursorAuth/cachedEmail").is_some_and(|v| !v.is_empty());
        first = get("telemetry.firstSessionDate").and_then(|s| util::http_date(&s));
        last = get("telemetry.lastSessionDate").and_then(|s| util::http_date(&s));
    }
    let left = if installed { String::new() } else { "app removed, data left from its last use; ".to_string() };
    let mut out = Vec::new();
    if ids > 0 {
        out.push(
            Item::new(APP, "info", format!("{} that Cursor is documented to attach to its requests", plural(ids, "machine id", "machine ids")))
                .found(1)
                .count(ids)
                .seen(first, last)
                .detail(format!("{left}telemetry machineId, macMachineId, devDeviceId; no local record of its requests, so this is documentation, not proof"))
                .to("Cursor (api2.cursor.sh)")
                .from(ctx.tilde(&storage)),
        );
    } else {
        out.push(Item::new(APP, "identifier", "Machine ids").detail(format!("{left}none stored")).from(ctx.tilde(&storage)));
    }
    let mode = privacy.unwrap_or_default();
    let words = match mode.as_str() {
        "PRIVACY_MODE_NO_STORAGE" => "no storage",
        "PRIVACY_MODE_NO_TRAINING" | "PRIVACY_MODE_ON" => "no training",
        "PRIVACY_MODE_USAGE_DATA_TRAINING_ALLOWED" => "usage data may be used for training",
        "PRIVACY_MODE_USAGE_CODEBASE_TRAINING_ALLOWED" | "PRIVACY_MODE_OFF" => "off: code may be stored and used for training",
        "" => "unknown",
        _ => "set",
    };
    let risky = mode.contains("TRAINING_ALLOWED") || mode == "PRIVACY_MODE_OFF";
    let mut it = Item::new(APP, "setting", format!("Privacy mode: {words}")).detail(format!("{}{}", left, if logged_in { "signed in" } else { "not signed in" })).from(ctx.tilde(&state));
    if risky {
        it = it.found(1).to("Cursor").can("privacy mode off");
    }
    out.push(it);
    out
}
