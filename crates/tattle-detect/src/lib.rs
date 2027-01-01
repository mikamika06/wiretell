mod diffs;
mod files;
mod ident;
mod norm;
mod secrets;

use std::path::PathBuf;

pub use diffs::scan_diffs;
pub use files::FileIndex;
pub use ident::{MachineFacts, scan_identifiers};
pub use secrets::{mask_secret, prefixed_rule, scan_secrets};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    Secret,
    File,
    Diff,
    Identifier,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Secret => "secret",
            Kind::File => "file",
            Kind::Diff => "diff",
            Kind::Identifier => "identifier",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub kind: Kind,
    pub severity: u8,
    pub rule: String,
    pub label: String,
    pub detail: String,
    pub file_path: Option<PathBuf>,
    pub start: Option<usize>,
    pub end: Option<usize>,
}

pub fn scan_all(text: &str, project: Option<&FileIndex>, facts: &MachineFacts) -> Vec<Finding> {
    let mut out = scan_secrets(text);
    if let Some(index) = project {
        out.extend(index.match_text(text));
    }
    out.extend(scan_diffs(text, project));
    out.extend(scan_identifiers(text, facts));
    out.sort_by(|a, b| {
        a.start
            .unwrap_or(usize::MAX)
            .cmp(&b.start.unwrap_or(usize::MAX))
            .then(a.kind.cmp(&b.kind))
            .then(b.end.cmp(&a.end))
    });
    out
}
