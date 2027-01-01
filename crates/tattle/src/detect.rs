use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use wiretell_detect::{FileIndex, MachineFacts};

#[derive(Debug, Clone)]
pub struct Finding {
    pub kind: String,
    pub severity: u8,
    pub rule: String,
    pub label: String,
    pub detail: String,
    pub file_path: Option<String>,
    pub start: Option<usize>,
    pub end: Option<usize>,
}

pub struct Detector {
    project: Option<PathBuf>,
    index: OnceLock<Option<FileIndex>>,
    facts: OnceLock<MachineFacts>,
}

impl Detector {
    pub fn new(project: Option<&Path>) -> Detector {
        Detector { project: project.map(|p| p.to_path_buf()), index: OnceLock::new(), facts: OnceLock::new() }
    }

    pub fn warm(&self) {
        self.facts();
        self.index();
    }

    fn facts(&self) -> &MachineFacts {
        self.facts.get_or_init(MachineFacts::collect)
    }

    fn index(&self) -> Option<&FileIndex> {
        self.index.get_or_init(|| self.project.as_deref().map(FileIndex::build)).as_ref()
    }

    pub fn scan(&self, text: &str) -> Vec<Finding> {
        let mut found = wiretell_detect::scan_all(text, self.index(), self.facts());
        let mut extra = Vec::new();
        for f in found.iter().filter(|f| f.kind == wiretell_detect::Kind::Secret) {
            let (Some(s), Some(e)) = (f.start, f.end) else { continue };
            if e <= s || e > text.len() || !text.is_char_boundary(s) || !text.is_char_boundary(e) {
                continue;
            }
            let needle = &text[s..e];
            if needle.len() < 8 {
                continue;
            }
            for (pos, _) in text.match_indices(needle) {
                if pos != s && !found.iter().any(|g| g.kind == wiretell_detect::Kind::Secret && g.start == Some(pos)) {
                    let mut g = f.clone();
                    g.start = Some(pos);
                    g.end = Some(pos + needle.len());
                    extra.push(g);
                }
            }
        }
        found.extend(extra);
        found.sort_by_key(|f| f.start.unwrap_or(usize::MAX));
        found
            .into_iter()
            .map(|f| Finding {
                kind: f.kind.as_str().to_string(),
                severity: f.severity,
                rule: f.rule,
                label: f.label,
                detail: f.detail,
                file_path: f.file_path.map(|p| p.display().to_string()),
                start: f.start,
                end: f.end,
            })
            .collect()
    }
}
