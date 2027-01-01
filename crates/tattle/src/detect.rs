use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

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
    index: Arc<OnceLock<Option<()>>>,
}

impl Detector {
    pub fn new(project: Option<&Path>) -> Detector {
        Detector { project: project.map(|p| p.to_path_buf()), index: Arc::new(OnceLock::new()) }
    }

    pub fn warm(&self) {
        let _ = self.index.get_or_init(|| None);
    }

    pub fn project(&self) -> Option<&Path> {
        self.project.as_deref()
    }

    pub fn scan(&self, _text: &str) -> Vec<Finding> {
        Vec::new()
    }
}
