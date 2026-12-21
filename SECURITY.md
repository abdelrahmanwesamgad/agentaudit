# Security policy

## Reporting a vulnerability

Report privately through GitHub: this repository's Security tab, "Report a vulnerability" (private vulnerability reporting). Please do not open a public issue for an exploitable bug. Include the file you scanned (fake data only), the command and your OS.

This is maintained by one person. I aim to reply within about 7 days. I make no promise about fix timelines.

## Supported versions

Only the latest commit on `main` / the latest release (0.1.x). There are no backports.

## Scope

agentaudit is meant to be pointed at directories you do not trust (a freshly cloned repo), so the scanned files are hostile input. In scope: it executing, connecting to or writing anything; following symlinks out of the scanned tree; hangs, unbounded memory or exponential time on crafted files (including `.gitignore`); panics on malformed input; terminal escape injection through printed findings; a crafted config that hides a finding the tool claims to detect (parser differences with real JSON parsers, encoding tricks).

Out of scope (documented limits, see the README): heuristics missing a secret in an unusual shape, obfuscated commands that string matching cannot see, `deny`/`ask` rules not being evaluated, TOML/YAML structural checks, files over 2 MB and symlinks being skipped, Windows.

## What this is not

No third-party audit has been done and there are no CVEs. Findings from the maintainer's own review are in the commit history (`security:` commits); that is a self-review, not an audit.
