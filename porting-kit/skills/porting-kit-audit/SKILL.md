---
name: porting-kit-audit
description: Run the full safety-gate suite against a Rust port and report a gate-status table. Use before a merge or release, or whenever the user asks "is this port safe / secure / ready", to verify unsafe is contained + documented, no UB, no panic on input, clean supply chain, and no silent behavior drift.
---

# Porting Kit — safety-gate audit

Runs every control in `porting-kit/SECURITY-CHECKLIST.md` and reports pass/fail.
Nothing here is optional for a "safe" verdict; a module that compiles and matches the
oracle is at gate 2 of 6, not done.

## Procedure — run each gate, collect results
1. **Unsafe contained + documented** (toolchain-free hard gates — two of them, because
   they answer different questions):
   `python3 porting-kit/harnesses/unsafe-audit/check_forbid_unsafe.py crates/<core>` → the
   core crate forbids `unsafe_code` on every target root (lsof-rs: `lsof-core`,
   `lsof-cli`, `lsof-backend-linux`). Until LESSONS #065 this step was titled
   "contained" and ran only the documentation check below, which passes on `unsafe`
   in core as long as it carries a `// SAFETY:`.
   `python3 porting-kit/harnesses/unsafe-audit/audit_unsafe.py crates/`  → must be 0
   undocumented. (On a real backend this found 51/131 undocumented — exactly what a
   gate catches.) Plus `cargo clippy --all-targets -- -D warnings -D
   clippy::missing_safety_doc -D clippy::undocumented_unsafe_blocks`.
2. **No UB:** `bash porting-kit/harnesses/sanitizers/run_sanitizers.sh all .`
   (Miri + ASan; rustc has no UB sanitizer, so the `ubsan` mode runs Miri. TSan for
   threaded code — the class that hides the hang bugs.)
3. **No panic on input:** `cargo +nightly fuzz list` then a 60s smoke per target. Any crash blocks.
4. **Clean supply chain:** `bash porting-kit/harnesses/supply-chain/run_supply_chain.sh .`
   (`cargo audit` + `cargo deny`: no advisories, licenses allow-listed, crates.io-only.)
5. **No silent drift:** the differential shows MATCH or a ledgered divergence
   (`diff_run.py ... --ledger DIVERGENCES.md`), and the matrix covers the C's
   surface, once per platform:
   `python3 porting-kit/harnesses/coverage/coverage_gate.py --inventory <inv> --matrix <m> --platform <p>`.
6. **Ledgers, least privilege / no secrets / signed build / current threat model** —
   run the mechanical halves first:
   `python3 porting-kit/harnesses/ledgers/check_ledgers.py . --ci-dir .github/workflows`
   and `python3 porting-kit/harnesses/threat-model/check_threat_model.py THREAT-MODEL.md`
   (a hard fail); then walk the per-release section of `SECURITY-CHECKLIST.md`.
7. **Performance sanity** (synthesis; LESSONS #061, LESSONS #062): run
   `python3 porting-kit/harnesses/perf/perf_gate.py --oracle <c> --rust <rust> --matrix <m>`
   (`--warn` on a shared runner); it fails if a case is >1.3x the C median runtime — that's a specific bug (a copy, a missed release build,
   bounds checks in a hot loop), not "the cost of Rust". Two questions before any number
   is quoted, both of which this kit has answered wrongly in the field:
   - **What was the instrument validated against, at BOTH ends?** lsof-rs published
     "RSS identical, 5.4 MB both" from a meter validated only against a 200 MB
     allocation; it read 8.68 MB for `/bin/true` and was reporting the Python
     interpreter for every process. A large fixture cannot detect a floor.
   - **What does the measurement read with the fix reverted?** If the answer is "about
     the same", the ceiling is scenery: lsof-rs's `-i` regression is 0.13 MB on an idle
     host and 9.6 MB at 1000 processes, so the gate has to create the load it measures
     rather than measure the machine it happens to run on. PLAYBOOK Phase 5 already
     records the manual form of this (LESSONS #15's field checkpoint); a gate that
     manufactures the dimension gets it on every push.
   **Cost bounded:** each §2b row of `THREAT-MODEL.md` has a
   `python3 porting-kit/harnesses/scaling/scale_check.py` run in the gate, and it
   passes (LESSONS #093, `RESOURCE-BOUNDS.md`). A ratio at one size cannot see a
   quadratic.
8. **CI ran at all** (LESSONS #097): a merged commit with no check run has no
   verdict. List the commits since the last audit and the check runs on each.
   **CI hygiene** (LESSONS #5; LESSONS #035; LESSONS #049; LESSONS #054). Run the
   platform ledger — don't eyeball the providers:
   `python3 porting-kit/harnesses/platforms/check_platforms.py`. It discovers
   platforms from the tree and CI configs across **every** provider, and fails
   if one is neither built nor waived. Read its evidence column, not just its
   exit code: it prints the file and line that satisfied each platform, and a
   pattern matching a comment rather than a job step is exactly how this check
   was wrong on its own first run (LESSONS #054). And a config file is a claim:
   evidence that a provider builds a platform is a run of it, so check that
   each provider whose config the ledger reads has reported on a recent commit
   (check suites and commit statuses). In this repo upstream's `.cirrus.yml` and
   `.builds/` name FreeBSD, NetBSD and OpenBSD, and no provider runs them, so
   those three are waived (LESSONS #082).
   Then: confirm each language/subtree's CI is
   path-scoped so unrelated changes don't trigger heavyweight jobs or leave PRs
   misleadingly "unstable"; see `porting-kit/harnesses/ci/porting-ci.template.yml`.
   Then check the **other** direction, which a green board cannot show you: for
   each job, list what it actually *reads* and confirm every one of those paths
   wakes it. The differential job builds the C oracle, so the C sources belong in
   the Rust workflow's trigger; omit them and the oracle can move without the gate
   firing. An absent job looks exactly like a passing one.

## Report
Emit a gate-status table via `python3 porting-kit/harnesses/progress/progress.py show`
and call out any red gate with the exact command to reproduce it. Do not report "safe"
unless every applicable gate is green (or a divergence is ledgered with justification).

## Integrity
Gate commands must match the harnesses and SECURITY-CHECKLIST. Fix the reference on
drift; re-run `make -C porting-kit check-kit`.
