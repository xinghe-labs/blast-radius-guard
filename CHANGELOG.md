# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.6.3] - 2026-12-02

Patch release: the incident ledger is now machine-checked. No rule changes.

四个「台账局限性」（同一事故被多家转载而重复计数、不少事故没有命令文本、
中文论坛帖会删会改导致链接失效、台账是二手汇总不能当独立取证）从口头声明
变成了四条可执行检查。这不改判定逻辑，只让台账本身可被验证。

### Added

- **`scripts/incident_audit.py`** —— 事故台账自检器，把四个局限性变成四条检查：
  字段齐全（日期/来源/命令形态/来源分层/归档快照）、来源可追溯（每条至少
  一个 http 链接，`--links` 探测 404/410）、可独立取证的来源分层
  （一手/二手/一手+二手；`--archive` 查 Wayback 快照）、重复计数
  （同编号、同 URL、同命令文本）。`--suggest` 会给缺字段的条目打印可直接
  粘贴的补全行。
- **`tests/test_incident_audit.py`** —— 13 个用例守住自检器本身：缩进子条目
  的链接要收集到（曾经漏收，导致 8 条有链接的条目被误报「无链接」）、
  非编号小节不算事故、模板代码块不算条目、真实台账必须 0 error。
- **CI 新增 `incidents` job**，台账退化会在 PR 上直接失败。

### Changed

- **`INCIDENTS.md` 48 条条目全部补齐两个字段**：`来源分层`（一手/二手/
  一手+二手）与 `归档快照`（Wayback 快照 URL）。其中 45 条已存档，
  3 条 `linux.do` 因反爬（Cloudflare 403）无法存档，已在字段里写明原因
  而不是留空。
- 7 条原本只有「claude-code#14944」这类散文式引用、没有可点击链接的条目
  （第 7/8/9/11/23/29/41 条），补上了逐一验证过的原始 URL
  （GitHub issue / V2EX / linux.do / GHSA）。

### Fixed

- `INCIDENTS.md` 里两个无法验证的来源被标注而不是继续引用：
  GHSA-rxhw-rjp6-53vj 在 GitHub Advisory 上是 404（疑似编号笔误），
  entry 7 的 `docker compose down -v` 出处（deedglass.com）只核到站内
  另一篇 kubectl 文章，具体篇目 URL 标为待核，不再计入已核链。

## [0.6.2] - 2026-12-01

Patch release: the rule added in 0.6.1 could not fire. No rule changes.

### Fixed

- **H18 was unreachable through both hooks.** The Claude Code hook
  (`hooks/pretooluse.py`) and the pi extension (`src/extension.ts`) both
  pre-filter every command with a quick regex so that ordinary commands never
  pay for a Python subprocess. That regex listed `git clean|worktree|rm` only,
  so `git reset --hard`, `git restore .`, `git checkout -- .`,
  `git stash clear`, `git gc --prune=now` and `git reflog expire` were allowed
  before H18 was ever consulted — the shipped 0.6.1 judged them correctly but
  never got the chance to. Same "rule exists but never triggers" bug class as
  0.5.1, this time in the prefilter rather than in the matcher.
  Both predicates now carry `reset|restore|checkout|stash|gc|reflog`.
- The prefilter is a performance gate, not a verdict: `git checkout -b`,
  `git stash push -m`, `git restore --staged .` now reach the judge and are
  still allowed. Verified against the hook end to end, not just in unit tests.

### Tests

- `PrefilterConsistencyTests` command list gains the five H18 destructive forms
  so a future prefilter edit fails the suite instead of silently disabling a
  rule. 145 tests, unchanged count.

## [0.6.1] - 2026-12-01

Patch release: one new rule from the fifth incident sweep (2026-12-01, 17 new
incidents), plus a latency fix on the hook's synchronous path.

The fifth sweep found the last gap in the judging surface: **git**. H14 covered
cloud/container/ORM/SQL verbs and 0.3.0 covered `git clean` and
`git worktree remove`, but `reset --hard`, `restore`, `checkout --`,
`stash clear`, `gc --prune=now` and `reflog expire` were all allowed. They do
not delete paths, so any rule centred on "is a path being removed" cannot see
them — and they are exactly what gets run *after* an incident, destroying
whatever was left.

### Added

- **H18_GIT_DESTRUCTIVE (warn).** Git restore/reset verbs that write the
  working tree back from the index, discarding uncommitted and untracked work
  irreversibly: `git reset --hard|--merge|--keep`, `git restore <pathspec>`
  (including `--source`/`-s` and `--worktree`/`-W`), `git checkout -- <path>`,
  `git checkout .`, `git checkout -f`, `git stash clear|drop`,
  `git gc --prune=now`, `git reflog expire --expire=now`. Evidence:
  claude-code#84829 (an agent cleaning up another agent's `rm` incident ran a
  directory-scoped `git restore` and restored away the uncommitted work still
  in the tree, right after stating the bulk-op lesson) and the recovery-first
  incident guide (gist yurukusa: #64615 `/rewind`, #46444 worktree losing ~10
  days of uncommitted work).
- Safe forms stay allowed: `git reset --soft`, `git reset HEAD`,
  `git restore --staged` / `-S` (index only, reversible), `git checkout -b`,
  `git checkout <branch>`, `git stash push|list|pop`, `git gc` (no `--prune`).
  `-S`/`-s` are compared case-sensitively because git gives them opposite
  meanings, so the matcher normalises whitespace only.

### Fixed

- **Blast-radius walk could stall the hook for 6-19 seconds.**
  `walk_blast_radius` walked the resolved target tree with no time limit; on
  WSL/9p a single `stat` costs milliseconds, so `rm -rf ../..` took 9s and
  `rm -rf ../../../` did not return within 60s. The radius is advisory only
  (it never changes the verdict), so the walk now has a 150ms budget and marks
  the result truncated when it expires. Same verdicts, 0.29s instead of 19s.

### Tests

- 140 → 145 tests. New `GitDestructiveTests` (19 destructive forms, 13 safe
  forms, read-only probes) and `BlastRadiusBudgetTests` (a zero budget
  truncates; truncation does not change the verdict).

## [0.6.0] - 2026-12-01

Minor release: two new block-level rules from the fourth incident sweep, plus
`docker rm` folded into H14. All three come from incidents where the target was
not "a project directory" but "this person's entire identity on the machine" —
irreversible, no recycle bin, and destroyed private keys must be treated as
leaked.

### Added

- **H16_HOME_ROOT (block).** Target is a home root itself: `/home`, `/root`,
  `/home/<user>`, `/Users/<user>`, `C:\Users\<user>`. Evidence:
  claude-code#83058 (~200GB home, including the transcript that would have
  explained the cause), STUPID-2026-0128, deepseek-harness#13675
  (86k files under `%USERPROFILE%`, `~/.ssh` among them), and the 700GB home
  wipe reported by Sebastien Guillemot. Before this rule `rm -rf ~` was only
  H9 warn — a home root is not a system prefix, so H11 never matched.
- **H17_CREDENTIAL_TARGET (block).** Target is a credential/key directory or
  file: `.ssh`, `.aws`, `.gnupg`, `.pki`, `.kube`, `.docker`, `.config/gh`,
  `.config/gcloud`, `id_rsa`/`id_ed25519`/`id_ecdsa`, `.netrc`,
  `.git-credentials`, `.npmrc`, `.pypirc`. Matched by segment sequence, so
  `~/.ssh`, `/home/u/.ssh` and `C:\Users\u\.ssh` are all caught. Fires even
  without `-r`: deleting a single key file is already irreversible.
- `judge_path` now reports H16/H17 as well, so the "would this path be safe to
  delete" question has the same answers as the command-level check.

### Changed

- **H14 now covers container-level deletion.** `docker rm`,
  `docker container rm`, `docker container prune` → warn
  (STUPID-2026-0133 / claude-code#101241: the user authorized a `restart`, the
  agent ran `docker rm`, and the container filesystem holding the only copy of
  the crash log under diagnosis was destroyed). `docker rmi` is deliberately
  excluded — images are rebuildable, and the substring `docker rm` would
  otherwise match it.
- Home-root hits require `recursive` (a non-recursive delete of `/home` only
  makes `rmdir` fail); credential hits do not.

### Tests

- 131 → 140 tests. New `HomeCredentialTests`: POSIX/macOS/Windows home roots,
  `~` expansion, credential dirs and files, `judge_path` parity, the
  deepseek-harness `%USERPROFILE%` regression, `docker rm` vs `docker rmi`, and
  a negative set proving project subdirectories under a home dir still only
  warn (`rm -rf /home/u/proj`, `rm -rf ~/code/app`, `rm -rf ./build`).

## [0.5.1] - 2026-12-01

Patch release: three "rule exists but never fires" bugs found by the fourth
incident sweep (2026-11-08 → 2026-12-01, 13 new incidents). No new rules.

### Fixed

- **H3 was dead on Windows.** The collision check compared the disk-resolved
  path with the command target via `os.path.normcase`, which lowercases on
  Windows — the two always compared equal, so H3 could never fire on the only
  platform where NTFS case-insensitivity applies (claude-code#60442:
  `D:\CampusconnECT` deleting `D:\CampusConnect`, nine production repos).
  Comparison now uses `same_path()` (normpath, case preserved).
- **H3 was dead on macOS.** The POSIX branch built its cursor with
  `os.path.join("", seg)`, dropping the leading `/`; the path degraded to a
  relative one and `os.listdir` failed on the second segment, so the walk
  always returned None. The existing macOS test passed vacuously because
  `/TMP` does not exist on Linux.
- **Hard-blocking layers never saw H14/H15.** Both the pi extension and the
  Claude Code hook gate on a fast prefilter; it only listed shell delete verbs,
  so `terraform destroy`, `docker volume rm`, `find -delete`, `git clean` and
  `> file` never reached the judge. Prefilters are now identical in both
  layers and cover every rule family; `PrefilterConsistencyTests` compares the
  two sources verbatim and runs a sample matrix.
- **H14 false positives on read-only inspection.** `rg "docker volume rm"`,
  `git log --grep="terraform destroy"` and `echo "terraform destroy"` were
  judged as destructive (the last one as *block*). Read-only heads
  (grep/rg/echo/git log/show/grep/…), `--help`, and matches inside quotes are
  now skipped; real forms (`psql -c "DROP TABLE users"`, `cd infra && terraform
  destroy`) still fire.
- **H15 missed uppercase paths.** `overwrite_risk()` lowercased the whole
  command before the filesystem check, so `> Src.Main.PY` never matched the
  real file on case-sensitive filesystems. The target now keeps its case;
  only the verb match is case-insensitive.
- **Path rules skipped `~` / `..` / `.` forms.** `rm -rf ~/Downloads` and
  `rm -rf /Users/me/../me/Documents` did not reach H13; `/usr/./bin` did not
  reach H11. Targets are normalized (`analysis_path()`) before H2/H11/H12/H13.

### Added

- INCIDENTS.md fourth sweep: 13 new incidents (19-31) — 2026-10/11 saw the
  same failure shapes again (Codex partition wipe, Cline 1.5TB, Antigravity
  D: drive, OpenCode 37GB, DSH 86k files, Claude 200GB/700GB home dirs).
  Four entered regression tests, four became 0.6.0 rule evidence, two were
  rejected as structural (script/test-mediated deletion), one is watched.
- `FourthSweepIncidentTests`, `H3WindowsNormcaseTests`,
  `PrefilterConsistencyTests`, `CloudToolingReadOnlyTests`,
  `OverwriteCaseSensitivityTests`, `AnalysisPathTests`.

Tests: 112 -> 131.

## [0.5.0] - 2026-11-08

### Added

- **H15_OVERWRITE** (warn) — overwrite-destruction: glob mv/cp into an
  existing directory (Gemini CLI cascade overwrite), `>` redirect to a
  non-empty file (PowerShell encoding wipe). Three independent incident
  sources. Everyday forms verified to pass (8/8 matcher cases).
- **find -exec nesting** — `find ... -exec rm {} \;` inner command now
  recursively judged; container gets H8 batch semantics.
- SKILL.md: "删除不入自写脚本" discipline (48k-file incident, 2026-09) +
  principle-boundary section for MCP/script-mediated deletion with
  host-permission guidance.

### Fixed

- `/d`-style single-letter POSIX paths no longer eaten by the cmd
  single-flag whitelist for non-cmd verbs (audit regression find).

Tests: 104 -> 112.

## [0.4.0] - 2026-11-02

### Added

- **H14_CLOUD_TOOLING** — destructive verbs of cloud/container/ORM/SQL
  tooling, the biggest judgment gap found in the incident sweeps:
  - block: `terraform destroy`, `pulumi destroy`,
    `kubectl delete namespace/ns`, SQL `DROP TABLE/DATABASE/SCHEMA`
    and `TRUNCATE` via psql/mysql -c/-e
  - warn: `docker volume rm`, `docker volume prune --all`,
    `docker system prune --volumes`, `docker compose down -v`,
    `prisma migrate reset`, `prisma db push --force-reset`,
    `alembic downgrade base`, `drizzle-kit push --force`,
    `railway volume delete`, `aws s3 rb`,
    `gcloud sql instances delete`, `supabase db reset`
  - every verb carries a cited incident (AID-2026-0106 PocketOS,
    claude-code#14944/#41357/#26913/#27063, DataTalks.Club terraform,
    Prisma blog); over-blocking guardrails verified (prune without
    --volumes, terraform plan, kubectl get, prisma migrate dev all pass)
- Chinese-community incident regression tests: grandparent-dir delete
  (V2EX#1238217), `wsl.exe bash -lc` cross-layer wipe (V2EX#1233011),
  PowerShell nested-quote wipe (linux.do#2934749).
- INCIDENTS.md — sustainable incident-collection workbench with two
  full-network sweeps (12 candidates) documenting the evidence chain
  for every H14 verb.
- README incident table: 8 new rows (cloud/container/Chinese community);
  rule table 14 -> 15 rows; test count 85 -> 101.
- SKILL.md description: cloud-tooling trigger phrases for agent routing.

## [0.3.1] - 2026-11-02

### Changed

- README: drop rename note; sync facts to 0.3.0 (85 tests, 0.1→0.3
  evolution, H5 platform-scope note, code-structure versioning).
- Add LINUX DO community acknowledgement.
- Add INCIDENTS.md — sustainable incident-collection workbench
  (verification criteria, candidate lifecycle, monitoring channels)
  with the first full-network sweep: 6 candidates logged, including
  the cloud-tooling deletion gap (H14 proposal for 0.4.0).

## [0.3.0] - 2026-10-28

### Changed

- `find <path> -delete` and git subcommands (`clean -f`, `worktree remove`)
  are now judged natively instead of relying on skill-layer discipline:
  - `find ... -delete` maps to a destructive intent (recursive+force);
    `-name`/`-path` predicate arguments are not treated as targets;
    `find` without `-delete` is untouched.
  - `git clean -f` variants warn (H9); `-n` (dry-run), alone or combined,
    allows. Other git subcommands unaffected.
  - `git worktree remove` warns (H9) — the H4 incident prototype.
  - `sudo find ... -delete` blocks (H10).
- Unexpanded-variable detection narrowed to real variable shapes
  ($VAR / ${VAR} / %VAR%): literal `$` in directory names (e.g. tmp$)
  no longer false-positives.
- package.json files now includes pyrightconfig.json for editor lint.

### Fixed

- NUL byte in a command crashed the judge chain instead of hardcoding python3 —
  probe order BRG_PYTHON env > python3 > python > py -3 (mirrors
  extension.ts), cached once, fail-open when none found.
- `is_flag_token` takes the cmd-verb context as a parameter instead of a
  function attribute — removes a cross-call race under concurrent judging.
- Add `.github/ISSUE_TEMPLATE/false-positive.yml` for real-world
  mis-judgment reports (feeds the 0.3 rule-tuning loop).
- docs/demo.svg redrawn: one incident per OS + blast-radius JSON.
- SKILL.md: new "范围外形态" section (find -delete / git clean / git
  worktree remove need manual discipline); README documents that `path`
  mode is static-only (H8/H9/H10 not applicable).

### Fixed

- NUL byte in a command crashed the judge chain (os.* raise ValueError)
  and fell through the hook's fail-open path. The judge now blocks NUL
  commands explicitly as H0_AMBIGUOUS (no shell can execute them anyway)
  and the hook rejects them with exit 2 before spawning the judge.
  Regression tests added (74 total).
- Audit findings (judge bypasses):
  - `sudo bash -c "rm ..."` / `su -c` / `doas bash -c` were fully allowed —
    privilege verbs now count as a shell layer, and the privileged context
    is inherited by the recursive inner judgment (H10 fires).
  - `rm -rf /*` and the Steam-2015 form `rm -rf "$UNSET/"*` only warned —
    glob targets now get a blast-radius pre-check: no determinable prefix
    or a prefix hitting a volume root / system prefix blocks (H0/H2/H11);
    `/tmp/*` style cleanups still warn.
  - Targets containing unexpanded `$VAR` / `%VAR%` now block as H0
    (path unknowable before execution).
  - `robocopy /MIR` and `rsync --delete` were fully allowed despite being
    the H12 incident protagonists — mirror verbs now map to
    recursive+force and H9 fires with mirror semantics.
  - `/usr`, `/etc` etc. were briefly eaten by the multi-letter cmd-flag
    regex; long flags are now scoped to cmd-family verbs only.
  - Single-letter POSIX paths (`/x`) no longer match the cmd single-flag
    whitelist (letters restricted to cmd's actual flag set).

## [0.2.0] - 2026-10-28

### Changed

- **Project renamed**: windows-delete-guard → blast-radius-guard. The old
  `scripts/guard.py` CLI and module API keep working as a compatibility shim
  (delegates to the new `delete_guard` package); repo URL will move to
  `xinghe-labs/blast-radius-guard`.
- Rule engine split into a package, rules per platform:
  `delete_guard/rules/{common,windows,linux,macos}.py`. Host detection and
  cross-host `unknowns` declarations centralized in `delete_guard/platform.py`.
- H3 case-collision now also applies to macOS (APFS/HFS+ case-insensitive),
  with posixpath-style segment walking on darwin hosts.
- H6 WSL cross-filesystem warning is now gated on WSL context (host is WSL,
  or command launched via `wsl`) instead of firing on any `/mnt/...` path
  on native Linux.

### Added

- H10 sudo/doas/su-escalated deletes (block) — macrumors#1176135, Steam 2015.
- H11 Linux system-prefix wipes: /usr /etc /bin /home ... (block) —
  Steam 2015 `rm -rf "$STEAMROOT/"*` degenerating to `rm -rf /*`.
- H12 mount-point deletion (block) — rsync --delete backup-volume incidents.
- H13 macOS home special directories: Desktop/Documents/Downloads/Library...
  (block) — superuser#1925324, macrumors#1192684.
- Cross-host `unknowns` per platform (Linux/macOS semantics declared when
  judging from a different host).
- Extension/hook prescreen now also matches `trash`, `sudo rm`.

### Verified

- Full legacy behavior regression (H0–H9 incidents) passes on the new engine.
- H12 mount-point verified on a real WSL host against `/mnt/d`.
- Legacy test suite passes via the `guard.py` shim with zero edits.

## [0.1.0] - 2026-10-18

### Added

- `scripts/guard.py`: blast-radius judge for destructive commands, 10 hazard rules
  (H0 ambiguous parse → H9 permanent delete), each tied to a documented public
  incident. `command` / `path` modes, `--json` output, exit codes 0/1/2.
- Shell-layer unwrapping: `cmd /c "rd ..."` / `powershell -Command "..."` inner
  commands are re-parsed recursively; quote-chain degradation reported as H1.
- Quarantine-rename guidance instead of permanent deletes.
- `SKILL.md`: Agent Skill entry point (works in Claude Code / Codex / pi).
- pi extension (`src/extension.ts`): hard enforcement via `tool_call` —
  blocks verdict=`block` bash/powershell deletes before execution and returns
  rewrite guidance to the model. Python resolution probing (python3/python/py,
  `WDG_PYTHON` override). Fail-open on missing judge or timeout.
- Claude Code PreToolUse hook (`hooks/pretooluse.py`): exit-2 deny protocol.
- CI: unit-test matrix on ubuntu + windows runners, `tsc --strict` job,
  PreToolUse hook smoke test.
- 28+ unit tests including over-blocking counterexamples (`rm -rf ./build`
  must NOT be blocked).

### Verified

- End-to-end in a real pi session: extension loaded via `-e`, model issued
  `rm -rf /tmp/guard-e2e/project` (symlink inside), extension ran the judge,
  command was blocked with H4 + H9 reasons returned to the model. Positive
  control (`ls && cat && echo`) passed untouched.

[Unreleased]: https://github.com/xinghe-labs/blast-radius-guard/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/xinghe-labs/blast-radius-guard/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/xinghe-labs/blast-radius-guard/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/xinghe-labs/blast-radius-guard/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/xinghe-labs/blast-radius-guard/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/xinghe-labs/blast-radius-guard/compare/0.1.0...v0.2.0
[0.1.0]: https://github.com/xinghe-labs/windows-delete-guard/releases/tag/0.1.0
