# repovet

Check a code repository before you use it.

People share new tools every day: MCP servers, coding-agent plugins, small AI apps. Most get installed without anyone looking inside. `repovet` looks for you and gives a verdict, **use**, **use with care** or **avoid**, where every alert shows its proof: the file and line, the advisory, the exact script.

```sh
repovet check owner/name                 # a public GitHub repo
repovet check https://github.com/owner/name
repovet check ./some/folder              # a local folder (only files git tracks, if it is a git checkout)
repovet check owner/name --json          # for scripts
```

```text
# repovet: https://github.com/OWASP/NodeGoat
**Verdict: ❌ Avoid until fixed**
334 high · 162 medium · 93 files scanned · 1479 pinned dependencies found

## High
- **Private key committed to the repo**
  Proof: `artifacts/cert/server.key:1` · `-----BEG… (redacted)`
- **adm-zip 0.4.4 has a high known vulnerability (CVE-…): …; fixed in 0.6.1**
  Proof: `package-lock.json:157` · `npm adm-zip = 0.4.4` · [advisory](https://osv.dev/…)
…
```
(NodeGoat is OWASP's deliberately insecure training app, so this is the expected result.)

## What it checks (v0.1)

| Check | Looks for |
|---|---|
| Dependencies | Known vulnerabilities in pinned versions, from the public [OSV](https://osv.dev) database: `Cargo.lock`, `package-lock.json`, `requirements*.txt`, `poetry.lock`, `uv.lock`, `go.mod` |
| Secrets | Committed API keys, tokens and private keys. Only the first characters are ever printed |
| Install-time code | npm `preinstall`/`install`/`postinstall`/`prepare` scripts, `setup.py` that runs commands, "download and run" one-liners (curl piped into a shell) |
| AI-agent risks | Text in MCP tools and prompts that tries to steer the AI ("do not tell the user", "read ~/.ssh first"), and invisible characters a person cannot see but a model reads |

Every report also lists what was **not** checked, so "no findings" is never mistaken for "safe".

Exit codes: `0` use, `1` use with care, `3` avoid, `2` error.

## Install

```sh
cargo install --git https://github.com/arsaljamal/repovet
```

## Principles

- **Prove, don't guess.** No alert without its file, line and evidence.
- **Never print a secret.** Secrets are redacted in every output.
- **Say what you did not check.**
- **Be kind to maintainers.** If repovet finds a real problem in someone else's project, tell the maintainer privately first (most projects have a `SECURITY.md`). Don't post call-outs.

## Roadmap

- v0.2: risky code (shell commands built from input, `eval`, unknown network hosts); trust signals (repo age, owners, star history); SARIF output for GitHub code scanning.
- v0.3: a plain-language summary from a local model, labelled as the model's words; a GitHub Action.

## License

MIT
