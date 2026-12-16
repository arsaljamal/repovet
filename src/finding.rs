//! Findings and the verdict. Every finding carries its proof: where it was
//! found and the exact text, so a reader can check it instead of trusting it.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub check: &'static str,
    pub severity: Severity,
    pub title: String,
    /// File and line, relative to the repo root.
    pub file: String,
    pub line: usize,
    /// The text that triggered the finding (secrets are redacted).
    pub evidence: String,
    /// A link to read more, such as an OSV advisory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Use,
    UseWithCare,
    Avoid,
}

impl Verdict {
    pub fn from_findings(f: &[Finding]) -> Self {
        match f.iter().map(|f| f.severity).max() {
            Some(Severity::High) => Verdict::Avoid,
            Some(Severity::Medium) => Verdict::UseWithCare,
            _ => Verdict::Use,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Verdict::Use => "✅ Use",
            Verdict::UseWithCare => "⚠️ Use with care",
            Verdict::Avoid => "❌ Avoid until fixed",
        }
    }
}
