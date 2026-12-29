# v0.1.33

## What changed

- `.envrc` (direnv) and mise configs, which run when you enter the folder, are read. Downloading and running code, sending secrets and hidden code are HIGH (`env-remote-exec`, `env-sends-secrets`). Ordinary setup stays quiet.
- HTML comments in instruction files that order the agent to read or send secrets, use an address, run commands or keep something from you are HIGH (`md-hidden-order`). So is a visible order that uses a secret file or an address and says to hide it (`md-hides-from-user`). `SKILL.md` in the skills of other agents is now read.
- Bidirectional control characters that reorder source code ("Trojan Source") are HIGH (`trojan-source`); MEDIUM in test folders and in build output with very long lines.
- Hooks that run a `package.json` script are judged by the script itself: HIGH, LOW or MEDIUM.
- `secret` rules report fewer HIGH findings. Documentation keys (`AKIA...EXAMPLE`, `sk-xxxx`, repeated or masked values), public keys, secret-store references (`op://`, `vault:`, `aws-sm://`, `gcp-sm://`, `doppler`, `${VAR}`, `$(cmd)`, `{{ x }}`, `<placeholder>`) and http(s) addresses without a password are not reported.
- Values made of ordinary self-naming words (`wifi_password`, `the-api-key`, `changeme`) and secret-named assignments on commented-out lines of example files are LOW.
- Secret-named assignments in example files (`.env.example`, `.example.env`, `example.env`, `sample.env`, `.env.sample`, `.env.template`, `.env.dist`, `*.example`) and test, fixture, `__tests__` or `testdata` paths are LOW with `default value in an example file: change it before use`. Values in a known provider format (`sk-ant-`, `sk-proj-`, `ghp_`, `github_pat_`, `AKIA`, `xoxb-`, `AIza` outside Firebase configs, `glpat-`, `npm_`, private key blocks) stay HIGH in example files and are MEDIUM in test folders.
- Google API keys (`AIza...`) inside a Firebase web configuration (same line or object with `authDomain`, `projectId` or `storageBucket`) are LOW and described as public by design.
- A pattern that looks for private keys (`-----BEGIN (?:RSA )?PRIVATE KEY-----`) is no longer taken for one, and keys that say `REPLACE_ME`, `placeholder`, `example`, `dummy` or `changeme` are placeholders.
- `gitignore-env` has no finding for env files whose name says example, sample or template (`.env.example`, `.example.env`, `sample.env`, `.env.sample`, `.env.template`, `.env.dist` and the like).
- `skill-script` does not report copying the environment only to start a program (`spawn(x, { env: { ...process.env } })`, `subprocess.run(x, env=os.environ.copy())`, a loop that copies it into another object). An environment that is copied and then sent is found, also in Python and as form data.

- On [201 popular GitHub projects](https://github.com/abdelrahmanwesamgad/repo-check-comparison/actions/runs/52636249909): 87 HIGH findings in 21 projects before, 31 in 9 after.

## This can change your CI

- Source files are now read too. A project that keeps direction-changing characters in code on purpose, such as test data for a compiler or linter, now fails.
- A hook such as `npm run lint` that was MEDIUM can become LOW or HIGH.
- HIGH secret findings in example files, test fixtures, documentation and ordinary self-naming values are now LOW or absent. Known provider keys in test folders are MEDIUM and remain HIGH in example files.

# v0.1.32

## What changed

- Private key files in the project (`*.pem`, `*.key`, `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`) with a `-----BEGIN ... PRIVATE KEY-----` line are reported HIGH under the existing `secret` rule, LOW under test, fixture, testdata or example folders. Public keys and certificates stay quiet.
- Instruction files (`CLAUDE.md`, `AGENTS.md`, rules, skills ...) that tell the agent to send `.env`, `~/.ssh`, `~/.aws`, `.npmrc`, `.netrc` or a private key to a network address are HIGH (`md-sends-secrets`). Prohibitions, quoted warnings and harmless commands stay quiet.
- Hooks that run a clean project script, or a common formatter, linter or test command, are LOW `hook-shell` instead of MEDIUM. `npm run`, `yarn`, `make`, unknown commands and commands reaching outside the project stay MEDIUM; HIGH rules are unchanged.

The first two were found by the [comparison](https://github.com/abdelrahmanwesamgad/repo-check-comparison), where v0.1.31 missed them; the third was a false alarm there.

## This can change your CI

On 201 popular projects, v0.1.32 reports 17 private keys in 6 projects that v0.1.31 did not read, and 34 of 53 hook warnings became LOW.

# v0.1.30

## This can change your CI

A skill whose scripts are Ruby, Perl, PHP, Lua or a program file now exits 2 (incomplete) where 0.1.29 exited 0.

| Case | v0.1.29 | v0.1.30 |
|---|---|---|
| A `.rb` file in a skill, command or agent folder | text patterns run on it, counted as checked, 0 | `not-checked`, 2 |
| A `.pl`, `.php`, `.lua`, `.vbs`, `.wsf`, `.exe`, `.jar` or `.node` file in a skill, command or agent folder | not listed, 0 | `not-checked`, 2 |

## What changed

- 0.1.29 already marked Ruby run from a hook as `not-checked`. In a skill folder, a Ruby script only got the text patterns and was counted as checked, and the other types were skipped, so the scan looked clean. They are now listed as `not-checked`.

# v0.1.29

## This can change your CI

Projects whose agent scripts run something agentaudit cannot read (Ruby, Perl, PHP, Lua, a binary) now exit 2 (incomplete) where 0.1.28 exited 0.

| Case | v0.1.28 | v0.1.29 |
|---|---|---|
| A hook, MCP server, auto-run task, `initializeCommand` or skill script runs Ruby, Perl, PHP, Lua or a binary in the project | 0, or 1 with a HIGH finding | 2 |

This includes common setups such as an MCP server started with `php artisan`. All findings are still printed.

## What changed

- agentaudit now uses the rules of postscan 0.1.24. What it cannot read is listed as `not-checked` instead of looking clean.
- Obfuscated JavaScript string escapes in scripts are now read (from postscan).

# v0.1.28

## Exit codes changed: this can change your CI

A scan can now fail where v0.1.27 passed. The full table is in the README and in `agentaudit --help`.

| Case | v0.1.27 | v0.1.28 |
|---|---|---|
| Something could not be checked (unreadable, symlinked or over 2 MB config or script) | 0, or 1 with a HIGH finding | 2 |
| Empty folder, or no agent configuration outside a git repository | 0 | 2 |
| A path that cannot be opened, or a path inside `.git` | 0 | 2 |

A git repository with no agent configuration still exits 0, and now says `0 files checked`.
The GitHub Action writes the number of files checked to its job summary.

## Fixed: false clean result

`scan` run inside `.claude`, `.vscode` or another agent folder, or pointed at one, reported no findings and read nothing. It now reads the folder.

## Smaller fixes

- A pasted repository URL now says to clone it first.
- `--help`, `-h`, `help`, `--version`, `-V` and `version` work and exit 0.
- Unknown commands and options are named in the error.
- An unreadable `rules` or skill folder, or a script a hook runs, is reported instead of skipped silently.
- A symlinked or oversized Codex `config.toml` is reported instead of skipped silently.
- The file count no longer includes items that could not be read.
