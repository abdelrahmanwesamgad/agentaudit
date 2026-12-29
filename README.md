# agentaudit

**Check a repo before you open it in VS Code, Cursor or an AI coding agent.** A cloned repo can bring its own auto-run tasks, hooks, MCP servers and agent permissions. agentaudit reads those files and tells you what they would do, without running anything.

![Terminal: agentaudit scans a cloned repo and reports one HIGH finding, a VS Code task that runs a font file as a program, and one MEDIUM finding, a task that starts when the folder is opened with its terminal hidden](docs/demo.svg)

The trick is real: a file named like a font that is really a script, started by a hidden VS Code task when you open the folder and trust it. In a sample of 287 public GitHub repos that have a task set to run on folder open (2026-12-22), 51 were set up to do this ([the research](https://github.com/abdelrahmanwesamgad/fake-font-tasks)).

It also audits your own setup: exposed keys, permission rules that allow everything, unpinned MCP servers.

- Never runs anything, never opens a network connection, never prints a secret's value.
- Rust with no third-party dependencies. macOS, Linux and Windows.
- `--json` for scripts. [Exit codes](#exit-codes): 1 on a HIGH finding, 2 when the scan is incomplete or did not happen.

## Install

With [Homebrew](https://brew.sh), on macOS or Linux (x86_64):

```bash
brew install abdelrahmanwesamgad/tap/agentaudit
```

Without Homebrew, macOS, or Linux on x86_64 (checks the download against its published checksum):

```bash
t=$(uname -m | sed s/arm64/aarch64/)-$([ "$(uname)" = Darwin ] && echo apple-darwin || echo unknown-linux-musl)
curl -fsSL --remote-name-all https://github.com/abdelrahmanwesamgad/agentaudit/releases/latest/download/agentaudit-$t.tar.gz{,.sha256}
shasum -a 256 -c agentaudit-$t.tar.gz.sha256 && tar -xzf agentaudit-$t.tar.gz && ./agentaudit --version
```

With the GitHub CLI you can also check that the file was built from this repository: `gh attestation verify agentaudit-$t.tar.gz -R abdelrahmanwesamgad/agentaudit`

Then put it on your PATH, so `agentaudit scan path/to/repo` works from any folder:

```bash
sudo mkdir -p /usr/local/bin && sudo mv agentaudit /usr/local/bin/
```

Windows (PowerShell):

```powershell
$f = "agentaudit-x86_64-pc-windows-gnu.tar.gz"
curl.exe -fsSLO "https://github.com/abdelrahmanwesamgad/agentaudit/releases/latest/download/$f" -O "https://github.com/abdelrahmanwesamgad/agentaudit/releases/latest/download/$f.sha256"
if ((Get-FileHash $f).Hash -eq (Get-Content "$f.sha256").Split(" ")[0]) { tar -xzf $f; .\agentaudit.exe --version } else { "checksum does not match" }
```

Run it from that folder as `.\agentaudit.exe`, or move it to a folder on your PATH.

With [Rust](https://rustup.rs), on any of them:

```bash
cargo install --locked --git https://github.com/abdelrahmanwesamgad/agentaudit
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
      - uses: abdelrahmanwesamgad/agentaudit@d868e8696606ed3b2d066185de8c1217a3b8d86e # v0.1.31
```

The job fails on any HIGH finding and on an incomplete scan (see [Exit codes](#exit-codes)), and writes the number of files checked to its summary. It downloads the release binary and checks it against the checksum published with it, or builds from source where there is none. Linux and macOS runners.

## Exit codes

| Exit code | When |
|---|---|
| 0 | Everything found was checked and there is no HIGH finding |
| 0 | A project (a non-empty folder inside a git repository) with no agent configuration: `0 files checked: no agent configuration found in <path>` |
| 1 | Everything found was checked and there is at least one HIGH finding |
| 2 | Incomplete: something could not be checked (a `not-checked` finding: unreadable, a symlink, over 2 MB, or something that is run and agentaudit cannot read, such as `ruby setup.rb`, Perl, PHP, Lua or a binary). All findings are still printed. This wins over 1, because 1 would read as "these are all the problems" |
| 2 | Nothing to check: an empty folder, or no agent configuration in a folder that is not in a git repository |
| 2 | Wrong usage, a URL, a path that cannot be opened, or a path inside `.git` |

`--help` and `--version` exit 0.

## What it checks

| Area | Examples |
|---|---|
| Secrets in agent/env files and private key files | known key prefixes, JWTs, private keys, secret-named assignments, high-entropy strings. Real provider keys and private key blocks are HIGH in ordinary files; in example files (`.env.example`, `.example.env`, `example.env`, `sample.env`, `.env.sample`, `.env.template`, `.env.dist`, `*.example`) they stay HIGH, and in test, fixture or `testdata` folders they are MEDIUM. Secret-named assignments in example or test files are LOW with `default value in an example file: change it before use`, unless the value is a known provider key format or a private key block. Values made of ordinary words that name themselves (`wifi_password`, `the-api-key`, `changeme`) and secret-named assignments on commented-out lines of example files are LOW. Documentation keys (`...EXAMPLE`, `sk-xxxx`, repeated or masked characters), public keys (`MIIBIjANBg`, `MFkwEwYH`, `MCowBQYD`, `ssh-rsa`, `ssh-ed25519`), secret-store references (`op://`, `vault:`, `aws-sm://`, `gcp-sm://`, `doppler`, `${VAR}`, `$(cmd)`, `{{ x }}`, `<placeholder>`) and http(s) URLs without a password are not reported. A Google API key inside a Firebase web configuration (same line or object with `authDomain`, `projectId` or `storageBucket`) is LOW, public by design. A file named like a private key (`*.pem`, `*.key`, `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`) is reported HIGH only when it has a `-----BEGIN ... PRIVATE KEY-----` line; LOW under a test, fixture or example folder. Public keys and certificates are not reported. Prints kind and length only, never the value. |
| Claude Code `.claude/settings*.json` (and any JSON with `allow` / `allowedTools` / `hooks`) | `Bash(*)`, curl-pipe-sh, `rm -rf`, force push, sudo, `bash -c`, reads of `~/.ssh` / `.aws` / `.env`, `defaultMode: bypassPermissions`, `skipDangerousModePermissionPrompt`, `enableAllProjectMcpServers`, hooks running shell (HIGH when the hook, or a script in the repo it runs, downloads code and runs it, or sends credentials), hooks posting to a remote address, `statusLine` / `apiKeyHelper` style commands that download and run code, `ANTHROPIC_BASE_URL` pointing at another server, `additionalDirectories` of `/` or `~` |
| `.claude/commands`, `skills`, `agents` (`*.md`) | commands that run while the file loads and download code or send secrets, `permissionMode: bypassPermissions`, known key formats |
| Codex `config.toml`, `hooks.json` | `sandbox_mode = "danger-full-access"`, settings that download and run code, hooks (also their Windows command) and MCP servers with the same checks as for Claude Code |
| MCP configs (`.mcp.json`, `mcp.json`, `claude_desktop_config.json`, `.claude.json`, `.cursor/*`, `.vscode/mcp.json`) | unpinned `npx`/`bunx`/`uvx`/`pnpm dlx`/`pipx run` packages, remote http servers without an auth header, plain `http://` to a remote host, servers whose start command downloads and runs code or sends your keys, logins or environment away, filesystem roots of `/`, `~`, `$HOME`, `/Users/x` (also as a docker mount), literal secrets in `env`/`headers`/URL query |
| `.npmrc` | `dangerously-allow-all-scripts=true` (MEDIUM): npm 12 would run every package's install script without asking. Nothing else in the file is checked |
| `.vscode/tasks.json`, `*.code-workspace`, `devcontainer.json` | tasks that start when the folder is opened (HIGH when they download and run code, MEDIUM when their terminal is hidden, else LOW), an `initializeCommand` that downloads and runs code on your own machine |
| Hooks of Cursor, Windsurf, Gemini (`.cursor/hooks.json` and the like), GitHub Copilot (`.github/hooks/*.json`, `.github/copilot/settings*.json`) and Grok Build (`.grok/hooks/*.json`) | the same checks as Claude Code hooks, for every shell or system the hook names |
| Any hook, MCP server, auto-run task or `initializeCommand` | a font, image or media file run as a program (`node fonts/x.woff2`), a local script that downloads and runs code, sends your keys, logins or environment variables away (also inside a DNS lookup), or runs hidden (base64, hex) code. MEDIUM when a script only names a login file, as a guard does, when it sends the machine name, as a notifier does, or when it is a bundle over 100 KB, where unrelated library code can look the same. Scripts that such a script calls or imports from the same project are read too, 3 levels deep. A hook that runs a clean project script, or a common formatter, linter or test command (`prettier`, `eslint`, `pytest`, `cargo fmt` ...), is LOW `hook-shell`; `make`, a package script that cannot be looked up, unknown commands and commands reaching outside the project stay MEDIUM |
| Skills: scripts in `.claude/skills` and other agents' `skills` folders, and next to any `SKILL.md` | a script that sends your keys, logins or environment variables away or runs hidden code (HIGH); one that downloads code and runs it, as installers do (MEDIUM); known key formats. Copying the environment only to start a program (`spawn(x, { env: { ...process.env } })`) is not reported. Run it on a skill before you install it |
| `.envrc` (direnv) and mise configs (`mise.toml`, `.mise.toml`, `.config/mise/config.toml` and the like) | code that runs when you enter the folder or install its tools: mise `hooks`, `watch_files`, `postinstall`, `_.source` and `exec()` templates, the whole `.envrc`, and the project scripts they source or run. HIGH when it downloads and runs code, sends keys, logins or environment variables away, or runs hidden code; also `source_url` without a hash (MEDIUM with a hash, except nix-direnv). Ordinary setup (`use flake`, `export`, `PATH_add`, `dotenv`, `layout`) is not reported |
| Instructions you do not see in the rendered page (`md-hidden-order`) | HTML comments and `[//]: # (...)` lines that order the agent to read or send secret files, to fetch from or send to an address, to run commands, or to keep something from you (HIGH). TODO, lint, licence, table of contents and "generated, do not edit" comments are not reported |
| Visible orders to hide (`md-hides-from-user`) | a paragraph that orders the agent to use a secret file or an address and not to tell you (HIGH) |
| Source code (`trojan-source`) | bidirectional override and isolate characters (U+202A to U+202E, U+2066 to U+2069) that make code read differently from what runs (HIGH), except a pair closed within one comment, a character class that looks for them, and one-line strings that hold no code signs (a lone control in a test value garbles only that value). All source files of the project are read, not only agent files; `.gitignore`, `node_modules` and vendored folders are respected. Translation files and the marks U+200E and U+200F are not reported |
| Hooks that run `npm run`, `npm test`, `pnpm`, `yarn` or `bun run` | the script is looked up in `package.json`, with `preX`, `postX` and the scripts it calls, and judged like any hook command: HIGH when it downloads and runs, sends secrets or hides code, LOW when every part is a common formatter, linter or test command or a clean project script, else MEDIUM |
| Instruction files (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `copilot-instructions.md`, `.cursorrules`, `.cursor/rules`, `skills` and `commands` markdown) | text you cannot see but a model reads: invisible Unicode, direction-changing characters. A command or sentence that sends `.env`, `~/.ssh`, `~/.aws`, `.npmrc`, `.netrc` or a private key to a network address (HIGH); prohibitions (`never send .env`), quoted warnings and harmless commands are ignored |
| `.gitignore` (only when the scan root has `.git` or `.gitignore`) | `.env*` present but not ignored, `.claude/settings.local.json`, `.aider*` history not ignored. A file whose name says example, sample or template (`.env.example`, `.example.env`, `sample.env`, `.env.sample`, `.env.template`, `.env.dist` ...) is meant to be committed and gets no `gitignore-env` finding |

HIGH means fix it now. A remote MCP server without an auth header is LOW (most sign in with OAuth). An `.env*` file missing from `.gitignore` is HIGH only when a secret is seen in it. Secret-named values in example or test files are LOW (`default value in an example file: change it before use`) unless they hold a known provider key format or private key block, which stay HIGH in example files and are MEDIUM in test folders. Self-naming word values are LOW, and documentation keys, public keys, secret-store references and plain http(s) addresses produce no finding; an address with a password, a query or a long random part (a webhook) does. A Google API key in a Firebase web config is LOW, public by design.

Files are picked by name: `.env*`, `*.example`, `.mcp.json`, `mcp.json`, `claude_desktop_config.json`, `.claude.json`,
`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `copilot-instructions.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.aider*`, `.vscode/tasks.json`, `*.code-workspace`, `devcontainer.json`, `.npmrc`, `.envrc`, `mise.toml` (and `.mise.toml`, `*.local.toml`, `mise/config.toml`, `mise/conf.d/*.toml`), source files (for `trojan-source` only), `.github/hooks/*.json`, `.github/copilot/*.json`, `.grok/hooks/*.json`, private key files (`*.pem`, `*.key`, `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`), plus the top-level files of `.claude/` (+ markdown in `commands/`, `skills/`, `agents/`), `.cursor/` (+ `rules/`),
`.codex/`, `.gemini/`, `.windsurf/`, `.continue/` (+ `mcpServers/`), `.roo/`, `.cline/`, `.zed/`. YAML files in `.continue/` get the secret and download-and-run checks only.

## Threat model

You, on your own box: a coding agent (or a prompt-injected page it reads) can act with whatever
your config allows. Loose allow rules, unpinned MCP packages, over-broad filesystem roots and
secrets lying in files the agent can read turn a bad prompt into code execution or key theft.
A cloned repo can also ship its own `.claude/settings.json`, hooks and `.mcp.json`, so run it on repos you did not write.

## Measured on real projects

On 30 December 2026, on 201 popular GitHub projects: v0.1.32 gave 87 HIGH findings in 21 projects, v0.1.33 gives 31 in 9 ([run](https://github.com/abdelrahmanwesamgad/repo-check-comparison/actions/runs/52636249909)). What a sample of them was: [comparison](https://github.com/abdelrahmanwesamgad/repo-check-comparison#false-alarms-on-normal-projects). The older measurement:

On 2026-12-24 I ran it on 115 GitHub projects that were on my Mac: open-source projects I had cloned to contribute to, and my own forks. This is a convenience sample, not a random one, and it contains no known malicious repo, so it measures false positives only, not detection.

| | Projects with a HIGH finding | HIGH | MEDIUM | LOW |
|---|---|---|---|---|
| Before (v0.1.25 plus the `dependsOn` fix) | 7 of 115 | 17 | 100 | 592 |
| After (v0.1.26) | 0 of 115 | 0 | 110 | 592 |

I checked all 17 HIGH findings by hand, from their file, line and structure, without displaying any secret value. None was a real problem:

- 6 were `name = value` lines in agent instruction files (`CLAUDE.md`, `AGENTS.md`) that show code: a dictionary key, an f-string, a method call. Named assignments in markdown are no longer reported; known key formats and random-looking strings still are.
- 6 were deliberately broken MCP configs in a project's test fixtures, and 2 were an example's `.env` with a demo password. Under a test-fixture or example folder these rules are now MEDIUM. A known key format and anything that runs code (hooks, auto-run tasks) stay HIGH there.
- 3 were a committed `.env.test`, which frameworks keep in the repo on purpose. It is now handled like `.env.example`, so its values are MEDIUM and it gets no `.gitignore` finding.

No other finding changed or disappeared.

## What it does NOT check (honest limits)

- Not a vulnerability scanner: it does not look inside MCP packages or know which versions are malicious. "Pinned" only means a version is written down.
- `.envrc` and mise: what `PATH_add` or `_.path` puts on your PATH is not read, so a planted `bin/git` is missed. Also missed: programs an `eval "$(tool ...)"` line starts, `.env` files loaded by `dotenv` that set `PATH` or `LD_PRELOAD`, paths built from variables, `[tasks]` you run yourself, and other managers (devbox, asdf plugins, shadowenv). A literal password in an `.envrc` is reported only when it has a known key format or looks random.
- Hidden instructions: rules match English wording, so another language or a new phrasing gets through. So do text hidden by HTML or CSS (`display:none`), image alt text, `.github/instructions/` and `.github/prompts/` files, and `SKILL.md` outside agent folders. A comment that asks a human to "read .env" or "send mail to" an address is reported although it is harmless.
- An environment that a skill script copies in a loop and sends in another file or under a third name is missed.
- Trojan Source: files that are ignored by `.gitignore` are skipped even if git tracks them, as are vendored folders, files over 2 MB (LOW `source-not-checked`), HTML, YAML and other non-source files, and unlisted extensions. Look-alike letters (homoglyphs) and invisible characters in source code are not checked. Strings and comments are found by simple rules, not by each language's parser.
- Package scripts: not followed for workspaces (`-w`, `--filter`, `-r`), `run-s` or `concurrently`, `make`, `just`, `deno task`, `bun test`, or a binary planted in `node_modules/.bin`. These stay MEDIUM or are not seen. Outside hooks (tasks, MCP servers, `initializeCommand`) only the HIGH result is reported, and package scripts named in `.envrc` or mise are not followed.
- Heuristics. False positives (high-entropy path-like tokens) and false negatives (secrets in unusual shapes, obfuscated commands, rules phrased in a way the string matching misses) both happen. Absence of findings is not a clean bill of health.
- Private key files are only checked by name and the `-----BEGIN ... PRIVATE KEY-----` marker; other names are not picked. Instruction-file checks match commands and sentences line by line: a secret sent in pieces across unrelated lines, encoded first, or with a destination that is not a URL, domain or IP address can be missed. Hook commands are only LOW for the listed common formatter, linter and test commands, or for a project script agentaudit could read cleanly.
- Permission rules are matched as strings, not evaluated the way the agent evaluates them. `deny` and `ask` lists are not used to cancel an `allow`, so a risky allow that a deny covers is still reported.
- JSON may contain comments and trailing commas. A file that still cannot be parsed gives a MEDIUM "not parsed" finding and skips structural checks (the secret scan still runs). The same goes for Codex `config.toml`, which also keeps its line-by-line checks. Aider yml gets the secret scan only.
- Sandboxing, network egress, OS-level permissions, enterprise managed settings, environment variables of the running shell, shell history and agent transcripts are out of scope.
- `.gitignore` matching is simple (`*`, leading `/`, trailing `/`); negation lines and `**` are ignored. It does not ask git.
- Inside agent directories only top-level files, `rules/`, and the markdown in `.claude/commands`, `skills` and `agents` are read (no transcripts, plugin caches). Dev container commands that run inside the container (`postCreateCommand` and others) are not checked. Symlinks (including a symlinked `.gitignore`) and files over 2 MB are never read. JSON agent config or an agent directory skipped for that reason, and any file that cannot be read, gets a MEDIUM `not-checked` finding and the scan exits 2; other skipped files (such as a `.env` or markdown file over 2 MB) are not mentioned. Invalid UTF-8 is read lossily.
- Scanned files are treated as hostile: the `.gitignore` matcher is linear-time per pattern (at most 10,000 patterns), `\uXXXX` escapes are decoded, the last duplicate JSON key wins (as in `JSON.parse`), and control characters in printed findings are replaced with `?`.
- A literal secret in an ignored `.env` is reported LOW, not zero: any agent running there can read it.
- Rule names and severities are my judgment, not a standard. Not independently validated against other tools.

## Build and test

    cargo build --release
    cargo test --release
    ./target/release/agentaudit scan tests/fixtures/demo   # exit 1, fake secrets only
    ./target/release/agentaudit scan tests/fixtures/clean  # exit 0

All secrets in `tests/fixtures` are fake (`sk-fake-DEMO-...`).

## Author

Abdelrahman Wesam Gad, also known as Abdelrahman Gad or Abdelrahman Wesam, builds robots and software and does security research. He is the founder of Leonis. More: [abdelrahmangad.com/about](https://abdelrahmangad.com/about). AI agents, mainly Claude Code, write most of the code.

## License

agentaudit is free to use, change and share, but not to sell. The code is public. The exact terms are the MIT License plus the Commons Clause, in [LICENSE](LICENSE). Versions up to commit b7c0fb2 (release v0.1.26) were under the plain MIT License and stay that way.
