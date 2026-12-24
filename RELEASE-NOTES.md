# v0.1.28 (draft)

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
