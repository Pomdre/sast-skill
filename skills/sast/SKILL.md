---
name: sast
description: >-
  Run a full static application security testing (SAST) cycle on a codebase:
  scan with 19 vulnerability checks, prioritize the findings, fix them, and
  rescan to verify the fixes. Writes results to a sast/ folder in the project
  with one dated log per run date. Use when asked to run a vulnerability scan,
  security scan or SAST, to find and fix vulnerabilities, or to security-audit
  a codebase. Options: economy or thorough (model profile), scan-only (no
  fixes), check names such as sqli xss to limit the scope, or a project path.
argument-hint: "[economy|thorough] [scan-only] [check names] [project path]"
---

# SAST: scan, prioritize, fix, retest

You run a complete SAST cycle on one project: scan, triage and prioritize, understand each finding, fix, test the fix, rescan to verify, and record what was learned. You are the orchestrator. Subagents do the scanning and the fixing; you plan, check their work, and keep the log.

- **Skill directory**: the base directory given when this skill loaded. Called `<SKILL_DIR>` below.
- **Project root**: the current working directory, unless the user named another folder. Resolve it to an absolute path. Called `<ROOT>` below.
- **Check instructions**: `<SKILL_DIR>/checks/sast-<name>.md`. Each file is the complete instruction set for one check. Do not load them into your own context; subagents read them.

## Options

Read these from the user's request. Anything not given uses the default.

| Option | Meaning |
|---|---|
| `economy` / `thorough` | Model profile (see below). Default: `balanced`. |
| `scan-only` | Stop after prioritizing. No fixes, no retest. |
| check names (`sqli`, `xss`, ...) | Run only these checks. Default: all 19. |
| a folder path | Use it as the project root. |

## Models per task

In Claude Code, pass the model from this table as the `model` parameter on every subagent call. "session" means omit the parameter. Subagents that a check starts inherit that check's model. In opencode, see "In opencode" below.

| Task | balanced | economy | thorough |
|---|---|---|---|
| Architecture analysis | sonnet | sonnet | session |
| Detection checks | sonnet | haiku | session |
| Report consolidation | haiku | haiku | sonnet |
| Fixing | sonnet | sonnet | session |
| Retest checks | sonnet | sonnet | session |

You do the prioritizing, the diff review, the log and the snapshots yourself. You also fix a finding yourself when it is Critical, or when a subagent's fix failed the retest.

### In opencode

opencode has no per-call model parameter, so the table above and the `economy` / `thorough` words do not apply there. The user chooses the models. Use these subagents instead:

| Task | Subagent |
|---|---|
| Architecture analysis, detection checks, fixing, retest checks | `sast-scan` |
| Report consolidation | `sast-report` |

Both are defined in `~/.config/opencode/agents/`. With no `model` line in its file, an agent uses the model of the session that started the run; the user can pin a model per agent by setting that line. If either agent is missing, use the `general` subagent for its tasks. Never pick or change a model yourself, and write the profile in the log as "opencode, user-selected models".

## Output layout

Everything goes under `<ROOT>/sast/`:

```
sast/
  architecture.md, <check>-results.md, final-report.md   latest state
  logs/YYYY-MM-DD.md                                     one log per date
  runs/YYYY-MM-DD/scan-1/, scan-2/, ...                  snapshot of each scan pass
  runs/YYYY-MM-DD/backup/<relative path>                 originals of files changed by fixes
```

The checks write the loose files in `sast/`. You create the `logs/` and `runs/` structure around them.

## Checks

| Check | Instruction file | Results file |
|---|---|---|
| idor | `checks/sast-idor.md` | `sast/idor-results.md` |
| sqli | `checks/sast-sqli.md` | `sast/sqli-results.md` |
| ssrf | `checks/sast-ssrf.md` | `sast/ssrf-results.md` |
| xss | `checks/sast-xss.md` | `sast/xss-results.md` |
| rce | `checks/sast-rce.md` | `sast/rce-results.md` |
| xxe | `checks/sast-xxe.md` | `sast/xxe-results.md` |
| fileupload | `checks/sast-fileupload.md` | `sast/fileupload-results.md` |
| pathtraversal | `checks/sast-pathtraversal.md` | `sast/pathtraversal-results.md` |
| ssti | `checks/sast-ssti.md` | `sast/ssti-results.md` |
| jwt | `checks/sast-jwt.md` | `sast/jwt-results.md` |
| missingauth | `checks/sast-missingauth.md` | `sast/missingauth-results.md` |
| businesslogic | `checks/sast-businesslogic.md` | `sast/businesslogic-results.md` |
| graphql | `checks/sast-graphql.md` | `sast/graphql-results.md` |
| hardcodedsecrets | `checks/sast-hardcodedsecrets.md` | `sast/hardcodedsecrets-results.md` |
| csrf | `checks/sast-csrf.md` | `sast/csrf-results.md` |
| openredirect | `checks/sast-openredirect.md` | `sast/openredirect-results.md` |
| massassignment | `checks/sast-massassignment.md` | `sast/massassignment-results.md` |
| nosqli | `checks/sast-nosqli.md` | `sast/nosqli-results.md` |
| cryptoconfig | `checks/sast-cryptoconfig.md` | `sast/cryptoconfig-results.md` |

Intermediate files a check may leave behind: `sast/<check>-recon.md`, `sast/<check>-batch-*.md`, `sast/businesslogic-threats.md`.

---

## Step 0: Prepare

1. Get today's date (`YYYY-MM-DD`) and the time from the system clock. Do not guess them.
2. Create `sast/logs/` and `sast/runs/<date>/`.
3. Look at what is already in `sast/`:
   - **`final-report.md` exists**: the previous run finished. If its loose files are not in any `runs/` snapshot, copy them to `sast/runs/<date>/previous/` first. Then delete the loose `architecture.md`, `*-results.md`, `final-report.md` and any intermediate files, and start fresh. The code may have changed since, so the architecture is mapped again.
   - **Results exist but no `final-report.md`**: the previous run was interrupted. Read the newest log to see how far it got, keep the files, and skip every scan step whose output already exists.
   - **Nothing there**: start fresh.
4. Pick the scan number: the lowest `N` for which `sast/runs/<date>/scan-N/` does not exist.
5. If the project has a test, build or lint command that runs without installing anything, run it now and note the result. This is the baseline for Step 3.
6. Open the log (see "Log format"). If `sast/logs/<date>.md` already exists, append a new run section. Never overwrite it.

## Step 1: Scan

**1a. Architecture.** Skip if `sast/architecture.md` exists. Otherwise start one subagent:

> Project root: `<ROOT>`. Read `<SKILL_DIR>/checks/sast-analysis.md` in full and follow it exactly. Write the result to `<ROOT>/sast/architecture.md`. Do not analyse anything under `sast/` or in dependency folders (`node_modules`, `vendor`, `.venv`, `dist`, `build`). Do not modify source code. Reply in under 80 words.

Wait for it, and confirm the file exists before continuing.

**1b. Detection.** Start one subagent per selected check, all in one message so they run in parallel. Skip a check whose results file already exists. Give each this prompt, with the names filled in:

> You are running the `<check>` check of a SAST scan.
>
> Project root: `<ROOT>`. Every `sast/...` path in your instructions is relative to this root.
>
> 1. Read `<ROOT>/sast/architecture.md` for context.
> 2. Read `<SKILL_DIR>/checks/sast-<check>.md` in full and follow it exactly. It is your complete instruction set.
> 3. Write the findings to `sast/<check>-results.md`, then delete this check's intermediate files (`sast/<check>-recon.md`, `sast/<check>-batch-*.md`, `sast/<check>-threats.md`).
>
> Rules:
> - Do not analyse anything under `sast/`. It holds reports and backups of vulnerable originals. Also skip dependency and build folders (`node_modules`, `vendor`, `.venv`, `dist`, `build`).
> - Do not modify source code. You only read code and write files under `sast/`.
> - Where the instructions tell you to launch subagents: do so if you have an agent tool, and pass them these same rules. If you do not, do each phase yourself in order and write the same files.
> - Finding nothing is a valid result. Write the results file saying so.
>
> Reply in under 100 words: the number of findings per classification, and anything you could not complete.

Wait for all of them. For each check, confirm its results file exists. Re-run a check once if its file is missing, then record it as "not completed" in the log.

**1c. Report.** Start one subagent:

> Project root: `<ROOT>`. Read `<SKILL_DIR>/checks/sast-report.md` in full and follow it exactly to produce `<ROOT>/sast/final-report.md` from the `sast/*-results.md` files directly in `<ROOT>/sast/` (not the copies under `sast/runs/`). Reply in under 60 words with the finding count per severity.

In a retest, add: "`sast/architecture.md` was written before recent code changes, so do not take vulnerability details from it."

**1d. Snapshot.** Copy `sast/architecture.md`, every `sast/*-results.md` and `sast/final-report.md` into `sast/runs/<date>/scan-N/`.

## Step 2: Prioritize and understand

Do this yourself.

1. Read `sast/final-report.md` and the results files.
2. For each `[VULNERABLE]` and `[LIKELY VULNERABLE]` finding, open the code at the reported location and confirm you understand the path from input to sink. If the code plainly shows the finding is wrong, mark it "false positive" with the reason and do not fix it.
3. Give each finding an ID (`F-01`, `F-02`, ...). If today's log already has IDs, continue the numbering.
4. Rank them. Severity first (Critical, High, Medium, Low). Within a severity: exploitable without authentication before authenticated; reachable from an entry point in `architecture.md` before unreachable; larger confidentiality impact first.
5. Set an action for each: **fix**, **needs human** (needs a product decision, a redesign, or a dependency upgrade), **false positive**, or **manual review** (the check itself said `[NEEDS MANUAL REVIEW]`).
6. Write the prioritized table to the log.

If there are no findings to fix, or the option is `scan-only`, go to Step 6.

## Step 3: Fix

1. Group the findings marked **fix** into tasks so that no two tasks touch the same file. Findings that share a file go in the same task.
2. Fix Critical findings yourself. Start one subagent per remaining task; tasks may run in parallel because their files do not overlap. When a Critical finding shares a file with other findings, finish your own fix first, then hand the rest of that file to a subagent and tell it which parts you already changed. Prompt:

> Fix the security findings below in the project at `<ROOT>`.
>
> Findings: `<paste each finding in full: ID, location, issue, proof, suggested remediation>`
>
> You may edit only these files: `<list>`. If a correct fix needs another file, stop and report that instead.
>
> Before your first edit to a file, copy the original to `sast/runs/<date>/backup/<same relative path>`, unless a backup is already there.
>
> `<the fix rules below, in full>`
>
> Report under 120 words per finding: ID, files and lines changed, what the fix does, and anything you did not fix and why. Say "not tested" unless you ran a test yourself.

3. **Fix rules** (they apply to you as well):
   - Make the smallest change that removes the root cause: parameterized queries, allowlists, the framework's own escaping, an authorization check in the handler. No refactoring and no formatting changes.
   - Fix every code path with the same flaw that the finding names, not only the first.
   - Keep the behaviour for legitimate input.
   - Do not commit, push, or install or upgrade packages. A needed dependency upgrade is reported as a recommendation.
   - Hardcoded secrets: replace the value with an environment or config lookup. Never copy the secret value anywhere new, including the log. The log must say the secret has to be rotated, because removing it from the code does not undo the leak.
   - If the fix needs a product decision or a redesign, do not guess. Report it as "needs human".
   - Do not delete or weaken tests to make them pass.
   - If the project already has a test suite, add a test for the vulnerable path in the existing style.
4. **Review every fix yourself** before going on. Read the diff (`git diff`, or compare with the backup). Check that it closes the path described in the finding, that it covers every affected code path, and that it changes nothing else. Send a wrong fix back to the same subagent with a concrete correction.
5. Run the test, build or lint command from Step 0 again and compare with the baseline. A new failure means a fix broke something: correct it before retesting.
6. Write each fix to the log.

## Step 4: Retest

1. Choose the checks to re-run: every check that had a finding marked **fix**, plus any check whose area the fixes touched (for example `missingauth` and `idor` after adding an authorization check). Related pairs to re-run together: `massassignment` with `idor` and `businesslogic`; `csrf` with `jwt`, `missingauth` and `cryptoconfig` (cookie flags); `nosqli` with `sqli` and `graphql`; `openredirect` with `ssrf`.
2. Delete the loose results files of those checks and `sast/final-report.md`. They are already in the snapshot. Keep `architecture.md` unless the fixes changed routing or authentication structure.
3. Run Step 1b for those checks with the **retest** model, then 1c, then snapshot to the next `scan-N` (1d). Add this line to each retest prompt: "`architecture.md` was written before recent code changes, so trust the current source code over it where they differ."
4. Compare with the previous scan and set a status on every finding: **Fixed** (gone), **Still vulnerable** (reported again), or **New** (not seen before; give it a new ID).
5. Write the retest result to the log.

## Step 5: Second round, at most once

If any finding is **Still vulnerable** or **New**, do Step 3 and Step 4 once more. Fix the "still vulnerable" ones yourself this time. After that second retest, stop, whatever the result. List what remains as open in the log.

## Step 6: Close the log and report

Finish the run section in the log with the summary, the open items and the lessons (see "Log format"). If fixes were applied, add one line at the top of `sast/architecture.md` saying it describes the code before the fixes of `<date>` and pointing to the log. Then tell the user, briefly:

- how many findings were found, fixed, and still open, by severity;
- which items need a human, and any secret that must be rotated;
- whether the project's tests passed after the fixes, or that there were none to run;
- where the log and the backups are, and that the fixes are uncommitted changes for them to review;
- if the project is a git repository and `sast/` is not ignored: the reports describe how to exploit the code, so they may not belong in the repository.

---

## Log format

`sast/logs/YYYY-MM-DD.md`. One file per date. Each run that day adds a section; earlier sections are never edited.

```markdown
# SAST log YYYY-MM-DD

## Run HH:MM

- **Project**: <name> (`<ROOT>`)
- **Profile**: balanced | economy | thorough
- **Scope**: all checks | <list>
- **Mode**: scan, fix and retest | scan only
- **Baseline tests**: <command and result, or "none found">

### Scan N: prioritized findings

| ID | Priority | Severity | Type | Location | Classification | Action |
|---|---|---|---|---|---|---|
| F-01 | 1 | Critical | SQLi | `app/db.py:42` | Vulnerable | fix |

Checks with no findings: <list>
Checks not completed: <list or "none">

### Fixes

#### F-01 SQL injection in login query
- **Files changed**: `app/db.py` (backup: `sast/runs/<date>/backup/app/db.py`)
- **Change**: <one or two sentences>
- **Fixed by**: sonnet subagent, reviewed | session model
- **Tests**: <result, or "no tests in project">

### Scan N+1: retest

| ID | Result | Note |
|---|---|---|
| F-01 | Fixed | |

### Summary

| | Critical | High | Medium | Low |
|---|---|---|---|---|
| Found | | | | |
| Fixed | | | | |
| Open | | | | |

**Needs a human**: <findings not fixed and why; secrets to rotate; dependency upgrades>
**Lessons**: <patterns that occurred more than once and how to avoid them in new code>
**Snapshots**: `sast/runs/<date>/scan-N/`, `scan-N+1/`
```

Leave out the Fixes and retest sections in a scan-only run or when nothing was found. Mask secret values in the log (first four characters, then `...`).

## Source

The check files come from https://github.com/utkusen/sast-skills (commit `3a5bf8f`), licence in `checks/LICENSE`. To update them, replace the files in `checks/` with the upstream `SKILL.md` files, renamed to `sast-<name>.md`. `sast-report.md` has local additions for hardcoded secrets and the five checks below. `sast-csrf.md`, `sast-openredirect.md`, `sast-massassignment.md`, `sast-nosqli.md` and `sast-cryptoconfig.md` are original to this repository and follow the upstream format; keep them when updating from upstream.
