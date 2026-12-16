//! repovet: checks a code repository before you use it
//! and gives a verdict, with proof for every alert.

pub mod checks;
pub mod finding;
pub mod report;

use finding::Verdict;
use report::Report;
use std::path::Path;

pub struct Options {
    /// Skip the online dependency lookup.
    pub offline: bool,
}

/// Runs every check on a folder.
pub fn scan(root: &Path, target: &str, commit: Option<String>, opts: &Options) -> Report {
    let files = checks::text_files(root);
    let mut findings = Vec::new();
    findings.extend(checks::secrets::check(&files));
    findings.extend(checks::install::check(&files));
    findings.extend(checks::agent::check(&files));

    let deps = checks::deps::parse(&files);
    let mut skipped = Vec::new();
    if opts.offline {
        skipped.push(format!(
            "dependency lookup ({} pinned dependencies): --offline",
            deps.len()
        ));
    } else if !deps.is_empty() {
        match checks::deps::check(&deps) {
            Ok(f) => findings.extend(f),
            Err(e) => skipped.push(format!("dependency lookup: could not reach osv.dev ({e})")),
        }
    }
    let mut findings = checks::dedupe(findings);
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.file.cmp(&b.file))
            .then(a.line.cmp(&b.line))
    });
    Report {
        target: target.to_string(),
        commit,
        verdict: Verdict::from_findings(&findings),
        files_scanned: files.len(),
        dependencies: deps.len(),
        findings,
        skipped,
    }
}
