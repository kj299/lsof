---
name: porting-kit-oracle
description: Establish the differential oracle and test-vector harness BEFORE translating any C to Rust. Use in Phase 2, or whenever the user needs to lock the reference behavior / build the input matrix / set up golden tests for a C-to-Rust port. Enforces "semantic equivalence, not it-builds" — the single biggest finding behind translation failures.
---

# Porting Kit — establish the oracle (test harness first)

Wraps the differential + golden harnesses and PLAYBOOK Phase 2 / synthesis Step 0.5.
**Do this before writing Rust.** TRACTOR's central finding: most failures are at the
semantic-comparison stage, not build time — "it builds" tells you almost nothing.

## Procedure
1. **Lock the C binary** at a known commit as the reference oracle.
2. **Build the input matrix** from `porting-kit/harnesses/differential/input-matrix.example.toml`.
   Cover: every output format, every flag, empty/edge inputs, large inputs, and —
   critically — malformed/hostile inputs and **every integer boundary**
   (`INT_MAX`/`CHAR_MAX`, off-by-one indices, empty buffers): the UB shapes a rewrite
   must handle better than C.
   Then **prove the matrix covers the C's enumerated surface** (LESSONS #8 —
   a green diff over an incomplete matrix is silent about what it omits):
   `python3 porting-kit/harnesses/coverage/coverage_gate.py --extract-options <main.c> --extract-types <print.c> --emit-inventory > inventory.toml`
   — curate it (waivers need reasons), then gate:
   `python3 porting-kit/harnesses/coverage/coverage_gate.py --inventory inventory.toml --matrix <m>`
   (fixture-borne coverage — the TYPEs a case creates — is declared per case via
   `covers = [...]`).
   Leave each option out once, vary every flag the harness always passes, pin the
   data files for both sides, and keep shared fixtures stateless
   (`porting-kit/MATRIX-CHECKLIST.md`, "What every case shares").
   Where the oracle is a C function lifted into a harness, **paste it, never
   retype it**: a retyped one lost a guard, and port and oracle then agreed on
   the wrong answer (the nmap line's entry 020).
3. **Capture + version the golden corpus**, flagging oracle nondeterminism so you
   normalize it instead of enshrining it:
   `python3 porting-kit/harnesses/golden/golden.py capture --oracle <c-bin> --matrix <m> --corpus <dir>`
   This copy's `golden.py` compares stdout only and stores a hung oracle's
   output as a golden (PLAYBOOK Phase 2): judge exit codes and hangs with
   `diff_run.py` against a live oracle until the primary's version is imported.
4. **Tune normalization** (`porting-kit/harnesses/differential/normalize.py`) so
   PIDs/timestamps/pointers/ephemeral-ports are masked *identically* on both sides —
   whatever you erase from C you must erase from Rust, or you manufacture a divergence.
5. **Validate every vector against the C first** — a wrong vector that "passes"
   teaches nothing. **Hold back a hidden acceptance set** (an LLM in the loop will
   overfit to visible vectors).
6. **Seed `DIVERGENCES.md`** (copy `porting-kit/skeleton/DIVERGENCES.md`) from the
   Phase-0 flaw scan — the intentional-divergence ledger the differential reads.
7. **Wire the differential** (used per module in `porting-kit-module`):
   `python3 porting-kit/harnesses/differential/diff_run.py --oracle <c> --rust <rust> --matrix <m> --ledger DIVERGENCES.md`
   The verdict is stdout **and** exit code; a per-case timeout is the liveness
   backstop (a hang isn't UB, so sanitizers miss it). For a C-ABI **library** rather
   than an executable, use a `cando`-style function-level harness (synthesis Step 0.5).
   Exit 1 means they differ; exit 2 means nothing was judged. A case both sides
   answer with silence fails unless it says `silent = true` (LESSONS #095), and
   `--fixture-check CMD` proves the fixture was up from the first case to the last.

## Integrity
Harness paths/subcommands/flags must match the kit. If they drift, fix the reference
and re-run `make -C porting-kit check-kit`.
