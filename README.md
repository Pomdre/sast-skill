# SAST skill: scan, fix, retest

An agent skill that runs a full static application security testing (SAST) cycle on a codebase from inside your coding assistant:

1. **Scan** with 19 vulnerability checks.
2. **Prioritize** the findings by severity, exploitability and reachability.
3. **Fix** them with minimal changes, backing up every file first.
4. **Retest** to confirm each fix, with one more fix round if anything remains.
5. **Log** everything in one dated file per day.

It works in Claude Code and opencode. No third-party scanners are needed; the model reads the code.

## What it checks

| Check | Vulnerability class |
|---|---|
| `sqli` | SQL injection |
| `xss` | Cross-site scripting |
| `rce` | Command injection, eval, unsafe deserialization |
| `ssrf` | Server-side request forgery |
| `idor` | Insecure direct object reference |
| `missingauth` | Missing authentication, broken function-level authorization |
| `pathtraversal` | Path and directory traversal |
| `fileupload` | Insecure file upload |
| `xxe` | XML external entities |
| `ssti` | Server-side template injection |
| `jwt` | Insecure JWT handling |
| `graphql` | GraphQL injection |
| `businesslogic` | Price manipulation, workflow bypass, race conditions |
| `hardcodedsecrets` | API keys, tokens and passwords in public code |
| `csrf` | Cross-site request forgery on state-changing routes |
| `openredirect` | Redirects to attacker-controlled URLs, including OAuth `redirect_uri` |
| `massassignment` | Request bodies that can set `role`, `is_admin`, owner or balance fields |
| `nosqli` | NoSQL injection: MongoDB operators, `$where`, Redis/Elasticsearch query building |
| `cryptoconfig` | Weak password hashing, insecure randomness, weak encryption, disabled TLS verification, permissive CORS, debug mode, cookie flags |

## Install

### Windows (PowerShell)

```powershell
git clone https://github.com/Pomdre/sast-skill.git
cd sast-skill
.\install.ps1
```

### macOS / Linux

```sh
git clone https://github.com/Pomdre/sast-skill.git
cd sast-skill
./install.sh
```

The installer copies `skills/sast` to `~/.claude/skills/sast`. Both Claude Code and opencode load skills from there. If opencode is installed, it also adds the two opencode agents to `~/.config/opencode/agents/`, leaving any you already have untouched (pass `-Force` / `--force` to replace them).

Restart your assistant after installing.

## Use

In any project:

```
/sast
```

or ask for a vulnerability scan. Options can be combined:

| Option | Effect |
|---|---|
| `scan-only` | Stop after the prioritized list; change no code. |
| `sqli xss ...` | Run only the named checks. |
| a folder path | Scan that folder instead of the current one. |
| `economy` / `thorough` | Model profile (Claude Code only, see below). |

The fixes are left as uncommitted changes for you to review. The skill never commits, pushes or installs packages.

## Models

**Claude Code** picks a model per task from a table in `skills/sast/SKILL.md`:

| Task | balanced (default) | economy | thorough |
|---|---|---|---|
| Architecture analysis | Sonnet | Sonnet | session model |
| Detection checks | Sonnet | Haiku | session model |
| Report | Haiku | Haiku | Sonnet |
| Fixing | Sonnet | Sonnet | session model |
| Retest | Sonnet | Sonnet | session model |

Prioritizing, reviewing every fix and writing the log stay with the session model. Critical findings are fixed by the session model.

**opencode** sets models per agent, so you choose them:

- `sast-scan` does the architecture mapping, the checks, the fixes and the retests.
- `sast-report` writes the final report; a small model is enough.

With no `model:` line they use your session's model. To pin one, uncomment the `model:` line in `~/.config/opencode/agents/sast-scan.md` or `sast-report.md` and restart opencode.

## Output

Everything is written to a `sast/` folder in the scanned project:

```
sast/
  architecture.md, <check>-results.md, final-report.md   latest state
  logs/YYYY-MM-DD.md                                     one log per date; later runs append
  runs/YYYY-MM-DD/scan-1/, scan-2/, ...                  snapshot of each scan pass
  runs/YYYY-MM-DD/backup/<path>                          originals of files the fixes changed
```

The log holds the prioritized findings, each fix with the files changed and test results, the retest outcome, a found / fixed / open summary, items that need a human (including secrets to rotate), and recurring patterns.

The reports describe how to exploit your code. Add `sast/` to the scanned project's `.gitignore` unless you mean to publish them.

## Cost and limits

- Each subagent reads its full instruction file plus your code. A test on a 50-line app used about 70,000 tokens per subagent; a full 19-check run starts at least 21 subagents before fixing and retesting, so expect over a million tokens.
- Your source code is sent to whichever model provider runs the agents.
- Like any SAST tool it can miss issues and report false ones. Review every fix.

## Repository layout

```
skills/sast/SKILL.md          orchestrator: scan, prioritize, fix, retest, log
skills/sast/checks/*.md       instructions for each check and the report
opencode/agents/*.md          opencode subagents (no model pinned)
install.ps1, install.sh       installers
```

## Credits

The check instructions in `skills/sast/checks/` come from [utkusen/sast-skills](https://github.com/utkusen/sast-skills) (MIT licence, commit `3a5bf8f`), with small additions to the report check for hardcoded secrets. The `csrf`, `openredirect`, `massassignment`, `nosqli` and `cryptoconfig` checks are new in this repository and follow the same format. The orchestrator, fix and retest loop, dated logging, model profiles and opencode agents are new in this repository.

## License

MIT. See [LICENSE](LICENSE).
