use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// Check a code repository before you use it.
#[derive(Parser)]
#[command(name = "repovet", version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Check a GitHub repo (URL or owner/name) or a local folder.
    Check {
        target: String,
        /// Print JSON instead of markdown.
        #[arg(long)]
        json: bool,
        /// Do not look dependencies up online.
        #[arg(long)]
        offline: bool,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("repovet: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode> {
    let Cmd::Check {
        target,
        json,
        offline,
    } = Cli::parse().cmd;
    let opts = repovet::Options { offline };

    let local = PathBuf::from(&target);
    let (report, _tmp) = if local.is_dir() {
        (
            repovet::scan(&local, &target, git_head(&local), &opts),
            None,
        )
    } else {
        let url = github_url(&target)?;
        let tmp = tempfile::tempdir()?;
        eprintln!("cloning {url} …");
        let ok = Command::new("git")
            .args(["clone", "--quiet", "--depth", "1", &url])
            .arg(tmp.path())
            .env("GIT_TERMINAL_PROMPT", "0")
            .status()
            .context("running git")?
            .success();
        if !ok {
            bail!("could not clone {url} (does it exist and is it public?)");
        }
        (
            repovet::scan(tmp.path(), &url, git_head(tmp.path()), &opts),
            Some(tmp),
        )
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", report.markdown());
    }
    // Exit code for scripts and CI: 0 use, 1 use with care, 3 avoid.
    Ok(ExitCode::from(match report.verdict {
        repovet::finding::Verdict::Use => 0,
        repovet::finding::Verdict::UseWithCare => 1,
        repovet::finding::Verdict::Avoid => 3,
    }))
}

/// Accepts https://github.com/owner/name(.git), github.com/owner/name or owner/name.
fn github_url(target: &str) -> Result<String> {
    let t = target.trim_end_matches('/').trim_end_matches(".git");
    let path = t
        .strip_prefix("https://")
        .unwrap_or(t)
        .strip_prefix("github.com/")
        .unwrap_or(t);
    let parts: Vec<&str> = path.split('/').collect();
    let valid = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    };
    if parts.len() == 2 && parts.iter().all(|p| valid(p)) && !target.starts_with('.') {
        return Ok(format!("https://github.com/{}/{}", parts[0], parts[1]));
    }
    bail!(
        "{target:?} is not a folder or a GitHub repo (use owner/name or https://github.com/owner/name)"
    )
}

fn git_head(dir: &Path) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::github_url;

    #[test]
    fn github_targets() {
        for t in [
            "owner/repo",
            "github.com/owner/repo",
            "https://github.com/owner/repo.git",
            "https://github.com/owner/repo/",
        ] {
            assert_eq!(github_url(t).unwrap(), "https://github.com/owner/repo");
        }
        assert!(github_url("not a repo").is_err());
        assert!(github_url("https://evil.example/owner/repo").is_err());
    }
}
