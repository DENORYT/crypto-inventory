use crate::rules;
use crate::Finding;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Default)]
pub struct ScanResult {
    pub findings: Vec<Finding>,
    pub files_scanned: usize,
    pub incomplete: bool,
}

pub fn scan_content(path: &Path, content: &str) -> Vec<Finding> {
    rules::scan_content(path, content)
}

pub fn scan_path(root: &Path, max_file_size: u64) -> io::Result<ScanResult> {
    let root = root.canonicalize()?;
    let mut result = ScanResult::default();

    let entries = WalkDir::new(&root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            !entry.file_type().is_dir()
                || !should_skip_directory(entry.file_name().to_string_lossy().as_ref())
        });

    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => {
                result.incomplete = true;
                continue;
            }
        };

        if entry.file_type().is_dir() {
            continue;
        }

        if !entry.file_type().is_file() {
            continue;
        }

        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(_) => {
                result.incomplete = true;
                continue;
            }
        };
        if metadata.len() > max_file_size {
            result.incomplete = true;
            continue;
        }

        let bytes = match fs::read(entry.path()) {
            Ok(bytes) => bytes,
            Err(_) => {
                result.incomplete = true;
                continue;
            }
        };
        if is_binary(&bytes) {
            continue;
        }

        let content = String::from_utf8_lossy(&bytes);
        let relative = relative_path(&root, entry.path());
        result.findings.extend(scan_content(&relative, &content));
        result.files_scanned += 1;
    }

    result.findings.sort_by(crate::model::finding_order);
    Ok(result)
}

fn relative_path(root: &Path, path: &Path) -> PathBuf {
    let relative = path.strip_prefix(root).unwrap_or(path);
    if relative.as_os_str().is_empty() {
        path.file_name()
            .map(PathBuf::from)
            .unwrap_or_else(|| path.to_path_buf())
    } else {
        relative.to_path_buf()
    }
}

fn should_skip_directory(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "target"
            | "node_modules"
            | "vendor"
            | "dist"
            | "build"
            | ".venv"
            | "venv"
            | "__pycache__"
    )
}

fn is_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(8192).any(|byte| *byte == 0)
}
