pub mod agent;
pub mod deps;
pub mod install;
pub mod secrets;

use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Folders that hold build output or downloaded code, not the repo's own work.
const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "vendor",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
];

/// Largest file read, so a huge data file cannot stall a check.
const MAX_FILE: u64 = 1_000_000;

/// A text file in the repo with its path relative to the root.
pub struct TextFile {
    pub rel: String,
    pub path: PathBuf,
    pub text: String,
}

/// Files git tracks under root, or None if root is not a git checkout.
/// Untracked files (local logs, build output) are not what others download.
fn git_files(root: &Path) -> Option<Vec<PathBuf>> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["ls-files", "-z"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(
        out.stdout
            .split(|b| *b == 0)
            .filter(|p| !p.is_empty())
            .map(|p| root.join(String::from_utf8_lossy(p).as_ref()))
            .collect(),
    )
}

fn read_text(root: &Path, path: &Path) -> Option<TextFile> {
    if std::fs::metadata(path).ok()?.len() > MAX_FILE {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    if bytes.contains(&0) {
        return None; // binary
    }
    let text = String::from_utf8(bytes).ok()?;
    let rel = path
        .strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    Some(TextFile {
        rel,
        path: path.to_path_buf(),
        text,
    })
}

/// All readable text files under root: the files git tracks if root is a
/// git checkout, otherwise everything outside build and dependency folders.
pub fn text_files(root: &Path) -> Vec<TextFile> {
    if let Some(paths) = git_files(root) {
        let skip = |p: &Path| {
            p.strip_prefix(root)
                .unwrap_or(p)
                .components()
                .any(|c| SKIP_DIRS.contains(&c.as_os_str().to_string_lossy().as_ref()))
        };
        let mut out: Vec<TextFile> = paths
            .iter()
            .filter(|p| !skip(p))
            .filter_map(|p| read_text(root, p))
            .collect();
        out.sort_by(|a, b| a.rel.cmp(&b.rel));
        return out;
    }
    let mut out = Vec::new();
    let walker = WalkDir::new(root).into_iter().filter_entry(|e| {
        !(e.file_type().is_dir()
            && e.depth() > 0
            && SKIP_DIRS.contains(&e.file_name().to_string_lossy().as_ref()))
    });
    for e in walker.filter_map(Result::ok) {
        if e.file_type().is_file() {
            out.extend(read_text(root, e.path()));
        }
    }
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    out
}

/// Whether a match sits in test code: a test file or folder, or after
/// `#[cfg(test)]` in a Rust file. Tests often hold attack samples on purpose.
pub fn in_test_code(f: &TextFile, offset: usize) -> bool {
    let r = f.rel.to_lowercase();
    let name = r.rsplit('/').next().unwrap_or(&r);
    let test_dir = [
        "tests/",
        "test/",
        "__tests__/",
        "spec/",
        "fixtures/",
        "testdata/",
    ]
    .iter()
    .any(|d| r.starts_with(d) || r.contains(&format!("/{d}")));
    let test_file = name.ends_with("_test.go")
        || name.starts_with("test_")
        || name.contains(".test.")
        || name.contains(".spec.")
        || name.ends_with("_test.py");
    let rust_tests =
        r.ends_with(".rs") && f.text[..offset.min(f.text.len())].contains("#[cfg(test)]");
    test_dir || test_file || rust_tests
}

/// Whether the line at offset is a line comment (`//`, `#`, `--`), which
/// tools do not pass to a model. Python docstrings are strings, not comments.
pub fn in_comment(text: &str, offset: usize) -> bool {
    let start = text[..offset].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let line = text[start..].trim_start();
    (line.starts_with("//") || line.starts_with("--") || line.starts_with('#'))
        && !line.starts_with("#!")
        || line.starts_with("/*")
        || line.starts_with("* ")
}

/// Keeps one finding per check, file, line and title.
pub fn dedupe(mut f: Vec<crate::finding::Finding>) -> Vec<crate::finding::Finding> {
    let mut seen = std::collections::HashSet::new();
    f.retain(|x| seen.insert((x.check, x.file.clone(), x.line, x.title.clone())));
    f
}

/// Lowers a finding found in test code or a comment to Info, and says why.
pub fn soften(
    f: &TextFile,
    offset: usize,
    mut finding: crate::finding::Finding,
) -> crate::finding::Finding {
    let why = if in_test_code(f, offset) {
        Some("in test code")
    } else if in_comment(&f.text, offset) {
        Some("in a code comment")
    } else {
        None
    };
    if let Some(why) = why {
        finding.severity = crate::finding::Severity::Info;
        finding.title = format!("{} ({why})", finding.title);
    }
    finding
}

/// 1-based line number of a byte offset.
pub fn line_of(text: &str, offset: usize) -> usize {
    text[..offset.min(text.len())].matches('\n').count() + 1
}

/// The line containing a byte offset, trimmed and shortened.
pub fn line_text(text: &str, offset: usize) -> String {
    let start = text[..offset].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let end = text[offset..]
        .find('\n')
        .map(|i| offset + i)
        .unwrap_or(text.len());
    shorten(text[start..end].trim(), 160)
}

pub fn shorten(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    s.chars().take(max).collect::<String>() + "…"
}
