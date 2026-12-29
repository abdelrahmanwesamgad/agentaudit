# What can go wrong when an AI coding agent opens a stranger's project

For users of Claude Code, Cursor, Codex and VS Code. Written with AI help (mainly Claude Code) for Abdelrahman Gad, December 2026. **Not audited by anyone else.**

Our tools: [agentaudit](https://github.com/abdelrahmanwesamgad/agentaudit) checks project files, [postscan](https://github.com/abdelrahmanwesamgad/postscan) checks npm packages, [scrubrun](https://github.com/abdelrahmanwesamgad/scrubrun) tries to keep stored keys out of the chat, and [font rules](https://github.com/abdelrahmanwesamgad/fake-font-tasks) flag disguised scripts.

## 1. What is at risk

Your keys, your computer and what you send out. The attacker controls something you bring in: a repository, a package, a web page or a tool server.

## 2. How it happens

1. **Clone.** A normal `git clone` leaves out the author's Git hooks. A copied folder may not. Git has had clone bugs ([CVE-2024-32002](https://github.com/git/git/security/advisories/GHSA-8h77-4q3w-gfgv)).
2. **Open and trust.** The project's tasks, hooks and tool servers may then run as you. A file named like a font can hold a script.
3. **Install.** Any package, even an indirect dependency, can bring an install script. npm 11 and older run it right away. [npm 12](https://docs.npmjs.com/cli/v12/commands/npm-approve-scripts/) does not ask. It skips dependency scripts unless the project's `package.json` approves them in `allowScripts`. A stranger's project can approve its own packages. The project's own install scripts (`preinstall`, `install`, `postinstall`, `prepare`) are not blocked at all. A project `.npmrc` can switch the protection off, and can also send keys from your environment variables to a server it names.
4. **Read.** Files, web pages, issues, and the descriptions and answers of MCP tools are untrusted text. They can hold instructions, sometimes invisible, that the agent may follow.
5. **Act.** The agent runs as you. It can reach keys outside the project: `~/.ssh`, `~/.aws`, `gh` and browser logins. It can send data through allowed channels: `git push`, a pull request or the model itself. It can leave something behind in user-level settings, shell startup files or agent memory. **Nothing of ours stops that.** A disposable machine without real keys limits what can be reached, and deleting it removes what was left behind. What you put into it can still leave. A separate user on the same computer is weaker: it shares the machine and lasts.

## 3. Coverage

| Danger | Other protection | Our check | What stays open |
|---|---|---|---|
| Git clone bug | Git updates | Nothing of ours | Unfixed bugs |
| Task that starts on folder open | [Workspace Trust](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust). VS Code has automatic tasks [off by default since 1.109](https://code.visualstudio.com/updates/v1_109), but asks | agentaudit | "Allow and Run" allows them in every trusted folder |
| Script disguised as a font | Workspace Trust, for tasks | agentaudit, postscan and font rules catch some | Font rules check five font extensions, miss scripts behind real font bytes and skip `.code-workspace` tasks |
| Risky hooks, tool servers, permissions | Trust or approval prompts | agentaudit | Obfuscated commands, unusual phrasing |
| Install script | npm 12 blocking, for dependencies only. `--ignore-scripts` for all | postscan, for dependencies; it also reports an unblocking `.npmrc` | The project's own scripts and `allowScripts`, an `.npmrc` that leaks keys, obfuscated or unread code |
| Harmful code run by build or test | Separate environment | No full check | Most project code |
| Vulnerable or malicious package | `npm audit`, for known advisories | Nothing of ours | Unlisted packages |
| Hidden characters in instruction files | None we rely on | agentaudit (your project), postscan (`node_modules`) | Other files and tricks |
| Visible injected instructions | Approvals and sandboxes ([Claude Code](https://code.claude.com/docs/en/security), [Codex](https://learn.chatgpt.com/docs/agent-approvals-security)) | postscan matches a few phrases in package instruction files | Rewording, other languages, your files, web pages |
| Poisoned tool description | Trusted servers only | Nothing of ours | The agent may obey |
| Harmful command | Approval prompts, sandboxes | agentaudit flags risky allow rules | Approved commands |
| Key lying in a file | Keep real keys elsewhere | agentaudit checks agent and env files | Other files, unusual key shapes |
| Key printed into the chat | None we rely on | scrubrun | See below |
| Data sent out | Sandbox network limits | agentaudit and postscan flag some scripts | Allowed channels |
| Bad code committed or published | Required review on protected branches | Nothing of ours | What review misses |

Approval prompts help, but they are no wall.

**scrubrun** only lowers the chance that a stored key is printed into the chat. It hooks into Claude Code and Codex; Codex needs you to trust the hook. Output from failed commands in Claude Code, and partial output from running commands in Codex, can get through. So can typed text and `@file` attachments in Claude Code. A key in another form, such as base64, can too. If scrubrun is missing, the original output shows. Its README gives no hook for Cursor or VS Code.

## 4. Limits

None of our tools is a sandbox or has a list of malicious packages. Hostile code running as you can read what you can, including scrubrun's vault and key. **No findings does not mean safe.**

**Limits of testing:**

- In a [public comparison](https://github.com/abdelrahmanwesamgad/repo-check-comparison), on the second set of cases, which nobody had tuned for, agentaudit v0.1.31 found 2 of 6 and postscan v0.1.26 found 2 of 6.
- agentaudit's measurement on real projects covers false positives, not detection.
- postscan's run on real package trees had no malicious package to find.
- The font rules were not run on the 48 disguised files that their README describes.
- scrubrun is untested on Windows.

## 5. What to do

1. **Isolate** the agent, as in step 5 above.
2. **Scan before you open.** Run `agentaudit scan path/to/repo`. Exit code 2 is not a pass: something was not checked.
3. **Hold back trust.** Stay in Restricted Mode until you have looked. In VS Code, set `task.allowAutomaticTasks` to `off`. [Cursor's documentation](https://cursor.com/docs/agent/security) says workspace trust is disabled by default. Switch it on in the settings.
4. **Install without scripts.** First read `scripts` and `allowScripts` in `package.json`, and `.npmrc`: npm uses that file even with `--ignore-scripts`. Then, best in an environment without real keys, run `npm install --ignore-scripts` and `postscan scan`. A clean scan is no permission to run scripts. If they must run, use a separate environment without real keys.
5. **Give the agent no long-lived key.** If unavoidable, use a short-lived one with few rights.
6. **Review changes** before you commit or push.
7. **If something suspicious ran, assume the machine is compromised.** From a clean machine, change your passwords and keys and end open sessions. Rebuild the affected machine.
