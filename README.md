# agentaudit (v0.1)

Read-only audit of how AI coding agents are set up on your own machine or repo.
`agentaudit scan [PATH] [--json]` reads config files, prints findings with
`file:line`, severity and a one-line fix. Exit code 1 if any HIGH finding, 2 on usage error.
std-only Rust, zero runtime dependencies (`tempfile` is a dev-dependency for tests only). It never executes anything and never opens a network connection.

## Install

```bash
cargo install --locked --git https://github.com/abdelrahmanwesamgad/agentaudit
```

Needs [Rust](https://rustup.rs). Runs on macOS and Linux.

Without Rust, download the release binary (macOS, or Linux on x86_64) and check it against its published checksum:

```bash
t=$(uname -m | sed s/arm64/aarch64/)-$([ "$(uname)" = Darwin ] && echo apple-darwin || echo unknown-linux-musl)
curl -fsSL --remote-name-all https://github.com/abdelrahmanwesamgad/agentaudit/releases/latest/download/agentaudit-$t.tar.gz{,.sha256}
shasum -a 256 -c agentaudit-$t.tar.gz.sha256 && tar -xzf agentaudit-$t.tar.gz && ./agentaudit --version
```

## Scan every pull request (GitHub Actions)

```yaml
# .github/workflows/agentaudit.yml
name: agentaudit
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: abdelrahmanwesamgad/agentaudit@003a8cf9703c61a10566afc35e94d4a3c1c35000 # v0.1.9
```

The job fails on any HIGH finding. It downloads the release binary and checks it against the checksum published with it, or builds from source where there is none. Linux and macOS runners.

## What it checks

| Area | Examples |
|---|---|
| Secrets in agent/env files | known key prefixes, JWTs, private keys, secret-named assignments, high-entropy strings. Prints kind and length only, never the value. |
| Claude Code `.claude/settings*.json` (and any JSON with `allow` / `allowedTools` / `hooks`) | `Bash(*)`, curl-pipe-sh, `rm -rf`, force push, sudo, `bash -c`, reads of `~/.ssh` / `.aws` / `.env`, `defaultMode: bypassPermissions`, `skipDangerousModePermissionPrompt`, `enableAllProjectMcpServers`, hooks running shell (HIGH when the hook, or a script in the repo it runs, downloads code and runs it, or sends credentials), hooks posting to a remote address, `statusLine` / `apiKeyHelper` style commands that download and run code, `ANTHROPIC_BASE_URL` pointing at another server, `additionalDirectories` of `/` or `~` |
| `.claude/commands`, `skills`, `agents` (`*.md`) | commands that run while the file loads and download code or send secrets, `permissionMode: bypassPermissions`, known key formats |
| Codex `config.toml` | `sandbox_mode = "danger-full-access"`, settings that download and run code |
| MCP configs (`.mcp.json`, `mcp.json`, `claude_desktop_config.json`, `.claude.json`, `.cursor/*`, `.vscode/mcp.json`) | unpinned `npx`/`bunx`/`uvx`/`pnpm dlx`/`pipx run` packages, remote http servers without an auth header, plain `http://` to a remote host, servers that download and run code at start, filesystem roots of `/`, `~`, `$HOME`, `/Users/x` (also as a docker mount), literal secrets in `env`/`headers`/URL query |
| `.vscode/tasks.json`, `*.code-workspace`, `devcontainer.json` | tasks that start when the folder is opened (HIGH when they download and run code, MEDIUM when their terminal is hidden, else LOW), an `initializeCommand` that downloads and runs code on your own machine |
| Any hook, MCP server, auto-run task or `initializeCommand` | a font, image or media file run as a program (`node fonts/x.woff2`), a local script that downloads and runs code |
| Instruction files (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `copilot-instructions.md`, `.cursorrules`, `.cursor/rules`, ...) | text you cannot see but a model reads: invisible Unicode, direction-changing characters |
| `.gitignore` (only when the scan root has `.git` or `.gitignore`) | `.env*` present but not ignored, `.claude/settings.local.json`, `.aider*` history not ignored |

HIGH means fix it now. A remote MCP server without an auth header is LOW (most sign in with OAuth). An `.env*` file missing from `.gitignore` is HIGH only when a secret is seen in it. Secret-named values in `.env.example`-style templates are MEDIUM; known key formats are HIGH anywhere.

Files are picked by name: `.env*`, `.mcp.json`, `mcp.json`, `claude_desktop_config.json`, `.claude.json`,
`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `copilot-instructions.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.aider*`, `.vscode/tasks.json`, `*.code-workspace`, `devcontainer.json`, plus the top-level files of `.claude/` (+ markdown in `commands/`, `skills/`, `agents/`), `.cursor/` (+ `rules/`),
`.codex/`, `.gemini/`, `.windsurf/`, `.continue/`, `.roo/`, `.cline/`.

## Threat model

You, on your own box: a coding agent (or a prompt-injected page it reads) can act with whatever
your config allows. Loose allow rules, unpinned MCP packages, over-broad filesystem roots and
secrets lying in files the agent can read turn a bad prompt into code execution or key theft.
A cloned repo can also ship its own `.claude/settings.json`, hooks and `.mcp.json`, so run it on repos you did not write.

## What it does NOT check (honest limits)

- Not a vulnerability scanner: it does not look inside MCP packages or know which versions are malicious. "Pinned" only means a version is written down.
- Heuristics. False positives (high-entropy path-like tokens) and false negatives (secrets in unusual shapes, obfuscated commands, rules phrased in a way the string matching misses) both happen. Absence of findings is not a clean bill of health.
- Permission rules are matched as strings, not evaluated the way the agent evaluates them. `deny` and `ask` lists are not used to cancel an `allow`, so a risky allow that a deny covers is still reported.
- JSON may contain comments and trailing commas. A file that still cannot be parsed gives a MEDIUM "not parsed" finding and skips structural checks (the secret scan still runs). Codex `config.toml` is checked line by line, not parsed. Aider yml gets the secret scan only.
- Sandboxing, network egress, OS-level permissions, enterprise managed settings, environment variables of the running shell, shell history and agent transcripts are out of scope.
- `.gitignore` matching is simple (`*`, leading `/`, trailing `/`); negation lines and `**` are ignored. It does not ask git.
- Inside agent directories only top-level files, `rules/`, and the markdown in `.claude/commands`, `skills` and `agents` are read (no transcripts, plugin caches). Scripts that a skill runs are not opened. Dev container commands that run inside the container (`postCreateCommand` and others) are not checked. Symlinks (including a symlinked `.gitignore`) and files over 2 MB are never read. JSON agent config or an agent directory skipped for that reason, and any file that cannot be read, gets a MEDIUM `not-checked` finding; other skipped files are not mentioned. Invalid UTF-8 is read lossily.
- Scanned files are treated as hostile: the `.gitignore` matcher is linear-time per pattern (at most 10,000 patterns), `\uXXXX` escapes are decoded, the last duplicate JSON key wins (as in `JSON.parse`), and control characters in printed findings are replaced with `?`. Not tested on Windows.
- A literal secret in an ignored `.env` is reported LOW, not zero: any agent running there can read it.
- Rule names and severities are my judgment, not a standard. Not independently validated against other tools.

## Build and test

    cargo build --release
    cargo test --release
    ./target/release/agentaudit scan tests/fixtures/demo   # exit 1, fake secrets only
    ./target/release/agentaudit scan tests/fixtures/clean  # exit 0

All secrets in `tests/fixtures` are fake (`sk-fake-DEMO-...`). License: MIT.
