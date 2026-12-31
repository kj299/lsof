# Porting Kit — rewrite C in Rust, safely, and get faster each time

> **Primary line:** [`kj299/c2rust-port`](https://github.com/kj299/c2rust-port),
> lifted from this directory at master `c703f2b` (2026-07-18). New kit work starts
> there; the v1.0 backlog staged here as issues #8–#19 lives there too.
>
> **This copy is vendored, not abandoned.** It is what the lsof-rs port's gates
> actually run, so it is refreshed *from* the primary line rather than left to rot.
> The two `LESSONS.md` logs are both append-only and **collide** above `#005` — the
> same number names a different lesson on each side — so a refresh is never a
> wholesale copy: each harness is brought over one at a time and every `LESSONS #N`
> inside it is re-cited to this log's numbering. `harnesses/lessons/check_imports.py`
> enforces that; a file carrying a `KIT-IMPORT:` header must account for every
> citation in it. Do not `cp -r` the other kit over this one. Above all, never
> copy the primary's `harnesses/differential/diff_run.py` over this one's: this
> runner reads a case's `cwd` and `with_stderr`, which lsof-rs's matrix sets on
> many cases, and the primary's does not take either, so those cases would
> weaken or stop loading.
>
> **This copy's `make check-kit` is bound to this repository.** Its control
> coverage reads lsof-rs's CI and differential, and its platform ledger reads
> lsof's dialects, so in another repository it fails at its first host-bound
> step. Start a new port from the primary line.
>
> The same collision arrives from *inside* one repository whenever two branches
> append to the log (LESSONS #048): the merge conflicts on `LESSONS.md`, and the
> renumber that follows is where citations go stale. Resolve that with
> `harnesses/lessons/resolve_collision.py` — run it during the conflicted merge,
> read its plan, then re-run it with `--apply` — rather than by hand (LESSONS #057).

A reusable set of playbooks, working harnesses, an architecture skeleton, and
session prompts for **safety-first C→Rust rewrites**. Distilled from a real port
(see [`RETROSPECTIVE-lsof.md`](RETROSPECTIVE-lsof.md)) and built to **compound**:
every port ends with a retrospective that patches the kit ([`LESSONS.md`](LESSONS.md)).

## Prime directive

The Rust must be **safer and more secure** than the C, not merely equivalent.
The C is a specification that *may itself be buggy* — don't re-implement a
vulnerability. Maximize safety controls.

## Start here

| You want to… | Read / run |
|---|---|
| Understand the whole process | [`PLAYBOOK.md`](PLAYBOOK.md) |
| Run a port well (tokens, efficiency, security, backlog) | [`OPERATING-GUIDE.md`](OPERATING-GUIDE.md) |
| Kick off a new port | paste [`PROMPTS/00-new-port-kickoff.md`](PROMPTS/00-new-port-kickoff.md) |
| Port one module | paste [`PROMPTS/10-module-port.md`](PROMPTS/10-module-port.md) |
| Add a backend for a second platform | paste [`PROMPTS/20-new-backend.md`](PROMPTS/20-new-backend.md) |
| Close a port & improve the kit | paste [`PROMPTS/90-retrospective.md`](PROMPTS/90-retrospective.md) |
| Lay out the workspace | copy [`skeleton/`](skeleton/); see [`ARCHITECTURE-TEMPLATE.md`](ARCHITECTURE-TEMPLATE.md) |
| Design the differential matrix | [`MATRIX-CHECKLIST.md`](MATRIX-CHECKLIST.md) |
| Promote a CI gate, cut a release, rename the port | [`CI-AND-RELEASE.md`](CI-AND-RELEASE.md) |
| The control ledger | [`SECURITY-CHECKLIST.md`](SECURITY-CHECKLIST.md) |
| Standing rules for any kit repo | [`CLAUDE.md`](CLAUDE.md) |

## Skills (invokable wrappers over the kit)

`skills/` holds Claude Code skills that operationalize the kit — each a thin wrapper
that reads the authoritative docs and runs the real harness commands (never a
divergent restatement). `skills/check_skills.py` (run by `make check-kit`) fails if
any skill references a kit path that no longer exists. It checks paths only:
`harnesses/doc-check/check_doc_flags.py` checks the flags the docs attribute to a
harness, and nothing yet checks a skill's categories, subcommands or ledger
formats against the harness it describes.

| Skill | Use it to |
|---|---|
| `porting-kit-kickoff` | start a new port: Phase 0 inventory + flaw scan + threat model, propose the order |
| `porting-kit-cflaw-scan` | hunt C vulnerabilities before porting and triage them into the ledger |
| `porting-kit-oracle` | establish the differential oracle + test-vector harness before translating |
| `porting-kit-module` | port one module through the six safety gates |
| `porting-kit-diff-fuzz` | fuzz the port against the C oracle on shared inputs and triage every divergence |
| `porting-kit-audit` | run the full safety-gate suite and report a gate-status table |
| `porting-kit-retrospective` | close a port and patch the kit (the compounding loop) |

**Install:** copy or symlink `porting-kit/skills/*` into the target repo's
`.claude/skills/` so Claude Code discovers them (they assume the kit lives at
repo-root `porting-kit/`; adjust the paths inside if you vendor it elsewhere).

## Harnesses (all runnable; `make check-kit` smoke-tests them all)

| Harness | Purpose | Gate |
|---|---|---|
| `harnesses/unsafe-audit/audit_unsafe.py` | every `unsafe {}` needs a `// SAFETY:` | **hard-fail CI** |
| `harnesses/unsafe-audit/check_forbid_unsafe.py` | the portable crates forbid `unsafe_code` on every target root, in a form rustc applies — not in a comment, not `deny`, not under `cfg_attr` | **hard-fail CI** |
| `harnesses/differential/diff_run.py` (+`normalize.py`) | diff Rust vs C oracle; triage divergences via a ledger; timeout = liveness backstop | CI |
| `harnesses/golden/golden.py` | capture/version/replay the oracle; flag oracle nondeterminism. *This copy compares stdout only and stores a hang as a golden (PLAYBOOK Phase 2); the primary's keeps exit codes* | CI |
| `harnesses/coverage/coverage_gate.py` | the matrix exercises the C's whole surface: every option letter and TYPE code the C can emit, less waivers that carry reasons and can be scoped to a platform. A value-taking option must also be given its value as the next word, which is a second path through a port's parser (LESSONS #071) | CI |
| `harnesses/fuzz/gen_fuzz_target.sh` | scaffold a cargo-fuzz target per module | CI smoke + nightly |
| `harnesses/sanitizers/run_sanitizers.sh` | Miri / ASan / TSan over the unsafe layer (rustc has no UB sanitizer: the `ubsan` mode runs Miri) | CI |
| `harnesses/supply-chain/run_supply_chain.sh` | `cargo audit` + `cargo deny` | CI |
| `harnesses/c-flaw-scan/scan_c_flaws.py` | find C vuln classes *before* porting | Phase 0 |
| `harnesses/progress/progress.py` | per-module status table incl. safety gates | tracking |
| `harnesses/ledgers/check_ledgers.py` | the ledgers the playbook mandates actually exist (progress, divergences, fuzz target, a sanitizer job, and a sanitizer step running `cargo … -p <unit>` for every unit `progress.json` tracks) | CI |
| `harnesses/platforms/check_platforms.py` | every platform the build system can select is built by some CI provider, or waived in `platforms.toml` with a reason | CI |
| `harnesses/diff-fuzz/diff_fuzz.py` | differential FUZZING: same mutated input to C and Rust, every divergence triaged — finds what the fixed matrix never covered. Stdin by default; `--argv-inventory` fuzzes the command line from the C's own option letters (LESSONS #084) | CI (short) + nightly (long) |
| `harnesses/port-mutation/mutate_port.py` | the port's own mutants, committed as data: each a plausible way to get one rule wrong, run against the port's gates; KILLED / SURVIVED / DOES-NOT-APPLY / NOBUILD / INFRA, files restored and checked, `--apply-only` to check every mutant still fits the code. A kill table that can be run again (LESSONS #083). A journal on disk, so a run killed outright is named by the next and undone by `--restore`; `--check-clean` proves no mutant is left in the tree, for every mutant that read CLEAN where it was written: one whose own edit re-forms its `old` reads AMBIGUOUS and must be re-anchored (LESSONS #086) | per change; `--apply-only` in this repo's CI |
| `harnesses/probe/probe.py` | probe-then-port: generate a module's test expectations from a fingerprinted oracle transcript, and re-verify it | Phase 4 |
| `harnesses/lessons/check_lesson_refs.py` | every `LESSONS #NN` citation resolves to an entry that exists | CI |
| `harnesses/threat-model/check_threat_model.py` | a port must not reach cutover with an unfilled threat model — missing file, leftover placeholder or deleted section all hard-fail | **hard-fail CI** |
| `harnesses/scaling/scale_check.py` | fits how time and peak memory grow with one input size; fails past the exponent declared (`RESOURCE-BOUNDS.md`) | CI, one run per size axis |
| `harnesses/perf/perf_gate.py` | Rust vs C median runtime over the same matrix; fails past a ratio threshold, reports spawn-dominated cases as UNMEASURABLE | CI |
| `harnesses/control-coverage/check_controls.py` | every control `CLAUDE.md` declares is actually invoked by the port's gates — or exempted in writing | **CI** |
| `harnesses/doc-check/check_doc_flags.py` | every `--flag` the operative docs attribute to a harness exists in its source — documented commands are code | CI |
| `harnesses/skeleton-check/check_skeleton.sh` | the shipped skeleton must pass the gates it configures (fmt/clippy/build/test); SKIPs without cargo | CI |
| `harnesses/gate-mutation/mutate_gates.py` | break each gate's verdict on purpose and require its self-test to go red; audits its own table for uncovered harnesses. Every decision in a verdict function is also forced both ways; one the self-test misses fails unless `unpinned.jsonl` names it with a reason, and that ledger only shrinks (LESSONS #069). A ledger line is called stale only when a second run, alone, repeats the kill; one that does not is reported as UNSTABLE, with the self-test's output (LESSONS #073) | **CI** |
| `harnesses/lessons/check_imports.py` | an IMPORTED entry's cross-references were re-cited to *this* log — a number from a sibling lineage resolves and still means another lesson | CI |
| `harnesses/doc-check/check_lessons_pinned.py` | the other direction: every file a lesson's `Section amended` names must cite that lesson back, so `check-kit` is the lessons' regression suite. An unrecognised `Section amended (…)` spelling fails rather than voiding the entry, and `--also-scan ..` reaches the host repo, because a vendored kit's lessons amend workflows that live outside it | CI |
| `harnesses/lessons/resolve_collision.py` | two branches appended to the log and took the same numbers: rebuild the merge from git, renumber the block that landed second, repoint its citations by *line provenance*, and refuse what only a human can decide (an ambiguous line, a split range, a displaced paragraph) | merge-time |
| `harnesses/ci/porting-ci.template.yml` | wires every control `CLAUDE.md` declares into GitHub Actions; `make check-kit` runs control-coverage over it, so a control added without wiring fails the kit | — |

The Gate column says where a port should run each harness. **Where each runs
in this repository** (checked 2026-10-04):

- **On real input, in lsof-rs's CI:** `audit_unsafe`, `check_forbid_unsafe`,
  `diff_run` with `normalize` (through `lsof-rs/differential/linux_diff.py`),
  `coverage_gate`, `check_ledgers`, `check_threat_model`, and `mutate_port`
  (`--apply-only`).
- **On real input, in `make check-kit`:** `check_lesson_refs`, `check_imports`,
  `check_lessons_pinned`, `check_controls`, `check_doc_flags`, `check_skills`,
  `check_platforms`, `mutate_gates`, `check_skeleton` and `check_forbid_unsafe`
  over the skeleton.
- **Exempted in writing:** `run_sanitizers` (lsof-rs runs miri and ASan itself,
  on a pinned nightly) and `run_supply_chain` (lsof-rs runs `cargo deny` against
  its own policy).
- **Self-test only:** `golden`; `perf_gate` (lsof-rs's matrix needs fixtures this
  runner cannot start, so the port gates cost with its own
  `differential/resource_gate.py`); `diff_fuzz` (its argv mode was run by hand
  once, LESSONS #084); `probe` and `progress` (`progress.json` is set by hand);
  `scan_c_flaws` (a Phase-0 inventory, run once, its triage committed at
  `lsof-rs/coverage/c-flaw-scan.json`); `gen_fuzz_target` (a scaffolder;
  cargo-fuzz itself runs in CI); `resolve_collision` (merge time).

```
make check-kit      # smoke-test every harness (python3 + bash only, no toolchain)
```

### Deliberately not vendored from the primary line

Named rather than silently skipped, so the absence is a decision on the record:

| Harness there | Why not here |
|---|---|
| `api-coverage`, `library-differential`, `cando` | All three answer "is every exported FUNCTION of a C library on the compared contract". This port's subject is a program: the contract is argv/stdin → stdout + exit code, which `differential/` already covers end to end. They become relevant the day this kit is used for a library. |
| `oracle-sanitize` | It sanitizes the C **driver a port writes** around a vendored library so the differential has something to execute — code the port authored, compiled without sanitizers, whose memory errors change no stdout. This port commits no C: its oracle is real `lsof`, built from this repo's own upstream sources by autotools, and its cases are fixture-driven through `linux_diff.py`, not an argv/stdin matrix the harness could drive. The one C harness it wrote, `Readlink()` compiled as its own oracle (LESSONS #077), was a measurement and was not committed; a port that commits such a driver should vendor this. |
| `skills/porting-kit-precondition` | A C→C refactor of the C's global state before translating it. lsof-rs reimplements a command-line tool against a live oracle built from this tree, so refactoring lsof's C would move the oracle itself. The skill wraps `C-to-Rust-Playbook-Best-of-Both.md` Step 0, which is here. |

## Related

- [`C-to-Rust-Playbook-Best-of-Both.md`](C-to-Rust-Playbook-Best-of-Both.md) — a
  standalone synthesis that merges this kit's executable layer with the
  TRACTOR-hardened (DARPA/MIT-LL, Feb 2026) four-step translation playbook.
  Written as portable feedback; useful when the port is a *translation*
  (transpile / LLM / FFI-coexistence) rather than a reimplementation.

## The compounding loop

Kick off → per-module loop (port → differential → fuzz → sanitize → unsafe-audit)
→ **retrospective that patches this kit**. The kit is the running sum of every
port it has survived; `LESSONS.md` is its memory.
