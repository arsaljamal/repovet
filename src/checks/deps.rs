//! Known vulnerabilities in dependencies. Lockfiles give the exact versions;
//! the public OSV database (osv.dev) says which versions have advisories.

use super::{TextFile, line_of};
use crate::finding::{Finding, Severity};
use regex::Regex;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::LazyLock;

/// One pinned dependency and where it is pinned.
#[derive(Debug, Clone, PartialEq)]
pub struct Dep {
    pub ecosystem: &'static str,
    pub name: String,
    pub version: String,
    pub file: String,
    pub line: usize,
}

static TOML_PKG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^\[\[package\]\]\s*\nname = "([^"]+)"\s*\nversion = "([^"]+)""#).unwrap()
});
static REQ_PIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*([A-Za-z0-9_.\-\[\]]+)\s*==\s*([A-Za-z0-9_.\-+]+)").unwrap()
});
static GO_REQ: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*(?:require\s+)?([a-z0-9.\-]+\.[a-z]{2,}/[^\s]+)\s+(v[0-9][^\s]*)").unwrap()
});

/// Reads the dependencies pinned in the repo's lockfiles.
pub fn parse(files: &[TextFile]) -> Vec<Dep> {
    let mut out = Vec::new();
    for f in files {
        let name = f.rel.rsplit('/').next().unwrap_or(&f.rel);
        let eco = match name {
            "Cargo.lock" => Some("crates.io"),
            "poetry.lock" | "uv.lock" => Some("PyPI"),
            _ => None,
        };
        if let Some(eco) = eco {
            for c in TOML_PKG.captures_iter(&f.text) {
                out.push(dep(eco, &c[1], &c[2], f, c.get(0).unwrap().start()));
            }
        }
        if name == "requirements.txt"
            || (name.starts_with("requirements") && name.ends_with(".txt"))
        {
            for c in REQ_PIN.captures_iter(&f.text) {
                let pkg = c[1].split('[').next().unwrap_or(&c[1]);
                out.push(dep("PyPI", pkg, &c[2], f, c.get(0).unwrap().start()));
            }
        }
        if name == "go.mod" {
            for c in GO_REQ.captures_iter(&f.text) {
                out.push(dep("Go", &c[1], &c[2], f, c.get(0).unwrap().start()));
            }
        }
        if name == "package-lock.json" {
            out.extend(npm_lock(f));
        }
    }
    out
}

fn dep(eco: &'static str, name: &str, version: &str, f: &TextFile, at: usize) -> Dep {
    Dep {
        ecosystem: eco,
        name: name.into(),
        version: version.into(),
        file: f.rel.clone(),
        line: line_of(&f.text, at),
    }
}

fn npm_lock(f: &TextFile) -> Vec<Dep> {
    let Ok(v) = serde_json::from_str::<Value>(&f.text) else {
        return vec![];
    };
    let Some(pkgs) = v.get("packages").and_then(|p| p.as_object()) else {
        return vec![];
    };
    let mut out = Vec::new();
    for (path, info) in pkgs {
        let Some(name) = path
            .rsplit("node_modules/")
            .next()
            .filter(|n| !n.is_empty() && path.contains("node_modules/"))
        else {
            continue;
        };
        let Some(version) = info.get("version").and_then(|v| v.as_str()) else {
            continue;
        };
        let at = f.text.find(&format!("\"{path}\"")).unwrap_or(0);
        out.push(dep("npm", name, version, f, at));
    }
    out
}

/// An HTTP client that trusts the operating system's certificates, so it
/// also works behind company proxies that inspect web traffic.
fn http() -> ureq::Agent {
    ureq::Agent::config_builder()
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                .build(),
        )
        .timeout_global(Some(std::time::Duration::from_secs(60)))
        .build()
        .new_agent()
}

/// Looks the dependencies up in OSV. Returns findings, or an error if OSV
/// could not be reached (the report then says this check did not run).
pub fn check(deps: &[Dep]) -> anyhow::Result<Vec<Finding>> {
    let mut out = Vec::new();
    let mut details: HashMap<String, Value> = HashMap::new();
    let http = http();
    for chunk in deps.chunks(1000) {
        let queries: Vec<Value> = chunk
            .iter()
            .map(|d| json!({"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version}))
            .collect();
        let resp: Value = http
            .post("https://api.osv.dev/v1/querybatch")
            .send_json(json!({ "queries": queries }))?
            .body_mut()
            .read_json()?;
        let results = resp
            .get("results")
            .and_then(|r| r.as_array())
            .cloned()
            .unwrap_or_default();
        for (d, r) in chunk.iter().zip(results) {
            for v in r
                .get("vulns")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default()
            {
                let Some(id) = v.get("id").and_then(|i| i.as_str()) else {
                    continue;
                };
                if !details.contains_key(id) && details.len() < 300 {
                    let detail = http
                        .get(&format!("https://api.osv.dev/v1/vulns/{id}"))
                        .call()
                        .ok()
                        .and_then(|mut r| r.body_mut().read_json::<Value>().ok())
                        .unwrap_or(Value::Null);
                    details.insert(id.to_string(), detail);
                }
                out.push(to_finding(d, id, details.get(id).unwrap_or(&Value::Null)));
            }
        }
    }
    Ok(out)
}

fn to_finding(d: &Dep, id: &str, detail: &Value) -> Finding {
    let sev = detail
        .pointer("/database_specific/severity")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_uppercase();
    let severity = if sev == "CRITICAL" || sev == "HIGH" {
        Severity::High
    } else {
        Severity::Medium
    };
    let summary = detail
        .get("summary")
        .and_then(|s| s.as_str())
        .unwrap_or("known vulnerability");
    let alias = detail
        .get("aliases")
        .and_then(|a| a.as_array())
        .and_then(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .find(|x| x.starts_with("CVE-"))
        })
        .map(|c| format!(" ({c})"))
        .unwrap_or_default();
    let fixed = fixed_version(detail, &d.name)
        .map(|v| format!("; fixed in {v}"))
        .unwrap_or_default();
    let level = if sev.is_empty() {
        String::new()
    } else {
        format!("{} ", sev.to_lowercase())
    };
    Finding {
        check: "dependencies",
        severity,
        title: format!(
            "{} {} has a {level}known vulnerability{alias}: {summary}{fixed}",
            d.name, d.version
        ),
        file: d.file.clone(),
        line: d.line,
        evidence: format!("{} {} = {}", d.ecosystem, d.name, d.version),
        link: Some(format!("https://osv.dev/vulnerability/{id}")),
    }
}

fn fixed_version(detail: &Value, name: &str) -> Option<String> {
    for a in detail.get("affected")?.as_array()? {
        if a.pointer("/package/name").and_then(|n| n.as_str()) != Some(name) {
            continue;
        }
        for r in a.get("ranges")?.as_array()? {
            for e in r.get("events")?.as_array()? {
                if let Some(f) = e.get("fixed").and_then(|f| f.as_str()) {
                    return Some(f.to_string());
                }
            }
        }
    }
    None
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
    fn parses_lockfiles() {
        let deps = parse(&[
            file(
                "Cargo.lock",
                "version = 4\n\n[[package]]\nname = \"time\"\nversion = \"0.1.43\"\n",
            ),
            file(
                "requirements.txt",
                "# web\nflask==0.12\nrequests>=2\nuvicorn[standard]==0.20.0\n",
            ),
            file(
                "go.mod",
                "module x\n\nrequire (\n\tgolang.org/x/net v0.7.0\n)\n",
            ),
            file(
                "package-lock.json",
                r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.15"}}}"#,
            ),
        ]);
        let got: Vec<(&str, &str, &str, usize)> = deps
            .iter()
            .map(|d| (d.ecosystem, d.name.as_str(), d.version.as_str(), d.line))
            .collect();
        assert_eq!(
            got,
            vec![
                ("crates.io", "time", "0.1.43", 3),
                ("PyPI", "flask", "0.12", 2),
                ("PyPI", "uvicorn", "0.20.0", 4),
                ("Go", "golang.org/x/net", "v0.7.0", 4),
                ("npm", "lodash", "4.17.15", 1),
            ]
        );
    }

    #[test]
    fn finding_from_osv_detail() {
        let d = Dep {
            ecosystem: "npm",
            name: "lodash".into(),
            version: "4.17.15".into(),
            file: "package-lock.json".into(),
            line: 9,
        };
        let detail = json!({
            "summary": "Prototype pollution",
            "aliases": ["CVE-2020-8203"],
            "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"name": "lodash"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.19"}]}]}]
        });
        let f = to_finding(&d, "GHSA-p6mc-m468-83gw", &detail);
        assert_eq!(f.severity, Severity::High);
        assert_eq!(
            f.title,
            "lodash 4.17.15 has a high known vulnerability (CVE-2020-8203): Prototype pollution; fixed in 4.17.19"
        );
        assert_eq!(
            f.link.as_deref(),
            Some("https://osv.dev/vulnerability/GHSA-p6mc-m468-83gw")
        );
    }
}

#[cfg(test)]
mod online {
    use super::*;

    /// Talks to osv.dev; run with `cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn lodash_4_17_15_is_known_vulnerable() {
        let d = Dep {
            ecosystem: "npm",
            name: "lodash".into(),
            version: "4.17.15".into(),
            file: "package-lock.json".into(),
            line: 1,
        };
        let f = check(&[d]).expect("osv reachable");
        assert!(f.len() >= 3, "got {f:?}");
        assert!(f.iter().any(|f| f.severity == Severity::High));
    }
}
