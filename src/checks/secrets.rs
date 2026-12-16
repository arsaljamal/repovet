//! Leaked secrets: API keys, tokens and private keys committed to the repo.
//! The evidence shows only the first characters, never the whole secret.

use super::{TextFile, in_test_code, line_of};
use crate::finding::{Finding, Severity};
use regex::Regex;
use std::sync::LazyLock;

static PATTERNS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    [
        ("AWS access key", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
        (
            "GitHub token",
            r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b",
        ),
        ("Anthropic API key", r"\bsk-ant-[A-Za-z0-9_\-]{30,}"),
        ("OpenAI API key", r"\bsk-(proj-)?[A-Za-z0-9_\-]{40,}"),
        ("Slack token", r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"),
        ("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
        ("Stripe live key", r"\b(sk|rk)_live_[0-9a-zA-Z]{24,}\b"),
        (
            "Private key",
            r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY( BLOCK)?-----",
        ),
    ]
    .into_iter()
    .map(|(n, p)| (n, Regex::new(p).expect("valid secret pattern")))
    .collect()
});

/// Files that commonly hold fake example keys.
fn looks_like_example(rel: &str) -> bool {
    let r = rel.to_lowercase();
    r.contains("example")
        || r.contains("sample")
        || r.contains("test")
        || r.contains("fixture")
        || r.ends_with(".md")
}

pub fn check(files: &[TextFile]) -> Vec<Finding> {
    let mut out = Vec::new();
    for f in files {
        for (name, re) in PATTERNS.iter() {
            for m in re.find_iter(&f.text) {
                let shown: String = m.as_str().chars().take(8).collect();
                let example = looks_like_example(&f.rel) || in_test_code(f, m.start());
                out.push(Finding {
                    check: "secrets",
                    severity: if example {
                        Severity::Medium
                    } else {
                        Severity::High
                    },
                    title: if example {
                        format!("{name} in an example or test file (may be fake; check it)")
                    } else {
                        format!("{name} committed to the repo")
                    },
                    file: f.rel.clone(),
                    line: line_of(&f.text, m.start()),
                    evidence: format!("{shown}… (redacted)"),
                    link: None,
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn file(rel: &str, text: &str) -> TextFile {
        TextFile {
            rel: rel.into(),
            path: PathBuf::from(rel),
            text: text.into(),
        }
    }

    #[test]
    fn finds_and_redacts() {
        let key = format!("AKIA{}", "ABCDEFGHIJKLMNOP");
        let f = check(&[file("src/config.py", &format!("x = 1\nKEY = \"{key}\"\n"))]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].line, 2);
        assert_eq!(f[0].severity, Severity::High);
        assert!(!f[0].evidence.contains(&key), "secret must be redacted");
    }

    #[test]
    fn example_files_are_medium() {
        let f = check(&[file(
            "docs/example.env",
            &format!("-----BEGIN {}-----\n", "PRIVATE KEY"),
        )]);
        assert_eq!(f[0].severity, Severity::Medium);
    }

    #[test]
    fn clean_file_has_nothing() {
        assert!(check(&[file("main.rs", "fn main() { println!(\"sk-short\"); }")]).is_empty());
    }
}
