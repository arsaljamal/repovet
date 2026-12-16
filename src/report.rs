//! The report: verdict first, then every finding with its proof, then what
//! was and was not checked, so nobody mistakes "nothing found" for "safe".

use crate::finding::{Finding, Severity, Verdict};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct Report {
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    pub verdict: Verdict,
    pub files_scanned: usize,
    pub dependencies: usize,
    pub findings: Vec<Finding>,
    /// Checks that could not run this time, with the reason.
    pub skipped: Vec<String>,
}

/// What this version cannot see; printed on every report.
pub const NOT_CHECKED: &[&str] = &[
    "whether the code does what its README says",
    "dependencies without a lockfile (only pinned versions are looked up)",
    "risky code such as shell commands built from user input (planned for v0.2)",
    "who owns the repo, its age and its star history (planned for v0.2)",
];

impl Report {
    pub fn markdown(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!("# repovet: {}\n\n", self.target));
        if let Some(c) = &self.commit {
            s.push_str(&format!("Commit `{}`  \n", &c[..c.len().min(12)]));
        }
        s.push_str(&format!("**Verdict: {}**\n\n", self.verdict.label()));
        let count = |sev| self.findings.iter().filter(|f| f.severity == sev).count();
        s.push_str(&format!(
            "{} high · {} medium · {} files scanned · {} pinned dependencies found\n",
            count(Severity::High),
            count(Severity::Medium),
            self.files_scanned,
            self.dependencies
        ));
        for (sev, heading) in [
            (Severity::High, "High"),
            (Severity::Medium, "Medium"),
            (Severity::Info, "Info"),
        ] {
            let group: Vec<&Finding> = self.findings.iter().filter(|f| f.severity == sev).collect();
            if group.is_empty() {
                continue;
            }
            s.push_str(&format!("\n## {heading}\n"));
            for f in group {
                s.push_str(&format!(
                    "- **{}**  \n  Proof: `{}:{}` · `{}`",
                    f.title,
                    f.file,
                    f.line,
                    f.evidence.replace('`', "'")
                ));
                if let Some(l) = &f.link {
                    s.push_str(&format!(" · [advisory]({l})"));
                }
                s.push('\n');
            }
        }
        if self.findings.is_empty() {
            s.push_str("\nNo findings from the checks below.\n");
        }
        s.push_str("\n## Checked\n");
        if self
            .skipped
            .iter()
            .all(|r| !r.starts_with("dependency lookup"))
        {
            s.push_str("- known vulnerabilities in pinned dependencies (osv.dev)\n");
        }
        s.push_str("- leaked secrets\n- code that runs on install\n- text that tries to steer an AI agent, and invisible characters\n");
        if !self.skipped.is_empty() {
            s.push_str("\n## Did not run this time\n");
            for r in &self.skipped {
                s.push_str(&format!("- {r}\n"));
            }
        }
        s.push_str("\n## Not checked (so \"no findings\" does not mean safe)\n");
        for n in NOT_CHECKED {
            s.push_str(&format!("- {n}\n"));
        }
        s
    }
}
