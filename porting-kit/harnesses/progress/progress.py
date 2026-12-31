#!/usr/bin/env python3
"""Progress tracker — a per-module status table so any session (human or agent)
orients in seconds: which modules are done, which are mid-port, what gate each is
stuck at. State lives in a human-editable JSON file (default: progress.json).

The gates mirror PLAYBOOK.md Phase 4, in order:
    ported -> differential -> fuzzed -> sanitized -> unsafe_audited
A module's status is the highest gate it has cleared. "Done" = unsafe_audited.

  init   --modules a,b,c            seed a fresh table (all not_started)
  set    MODULE GATE                mark MODULE as having cleared GATE
  show   [--json]                   render the table
  ingest --unsafe-json FILE ...     auto-advance from a harness's --json output
  drift  --src DIR ...              fail if a crate under DIR is in no row of the
                                    table, or a row names no crate

`drift` (LESSONS #096): every other reader trusts the table's own list, so a
crate nobody added is gated by nothing that reads it and missing from every
report. This port's three small `unsafe` crates were. A crate that is no module
says why under "not_modules": {"crate-dir": "reason"}. The primary line's drift
works by source file, because its ports' modules are files; this table's are
crates, so this one reads directories that hold a Cargo.toml.

Usage: progress.py [--file progress.json] {init,set,show,ingest,drift} ...
"""
from __future__ import annotations

import argparse
import json
import os
import sys

GATES = ["not_started", "ported", "differential", "fuzzed", "sanitized", "unsafe_audited"]
DONE = "unsafe_audited"


def load(path):
    if os.path.exists(path):
        return json.load(open(path, encoding="utf-8"))
    return {"modules": {}}


def save(path, state):
    json.dump(state, open(path, "w", encoding="utf-8"), indent=2, sort_keys=True)


def cmd_init(path, modules):
    state = {"modules": {m: "not_started" for m in modules}}
    save(path, state)
    print(f"seeded {len(modules)} module(s) into {path}")
    return 0


def cmd_set(path, module, gate):
    if gate not in GATES:
        print(f"error: gate must be one of {', '.join(GATES)}", file=sys.stderr)
        return 2
    state = load(path)
    state["modules"][module] = gate
    save(path, state)
    print(f"{module} -> {gate}")
    return 0


def render(state):
    mods = state["modules"]
    if not mods:
        return "(no modules; run `progress.py init --modules a,b,c`)"
    width = max((len(m) for m in mods), default=6)
    cols = GATES[1:]  # skip not_started in the tick columns
    head = "module".ljust(width) + "  " + "  ".join(c[:5].center(5) for c in cols) + "   status"
    rows = [head, "-" * len(head)]
    for m in sorted(mods):
        cur = mods[m]
        ci = GATES.index(cur) if cur in GATES else 0
        ticks = []
        for g in cols:
            ticks.append(" [x] " if ci >= GATES.index(g) else " [ ] ")
        status = "DONE" if cur == DONE else cur
        rows.append(m.ljust(width) + "  " + "  ".join(t[:5] for t in ticks) + "   " + status)
    done = sum(1 for v in mods.values() if v == DONE)
    rows.append("")
    rows.append(f"{done}/{len(mods)} modules fully gated (unsafe-audited).")
    return "\n".join(rows)


def cmd_show(path, as_json):
    state = load(path)
    if as_json:
        print(json.dumps(state, indent=2, sort_keys=True))
    else:
        print(render(state))
    return 0


def cmd_ingest(path, unsafe_jsons):
    """Advance modules to `unsafe_audited` when an audit_unsafe.py --json report
    shows zero undocumented findings for their files. Conservative: only ticks
    the final gate, and only for modules already at `sanitized`."""
    state = load(path)
    clean_files = set()
    for jf in unsafe_jsons:
        rep = json.load(open(jf, encoding="utf-8"))
        # A report that audited no block (a forbid-unsafe crate, or the wrong
        # path) is not evidence of a clean unsafe surface (LESSONS #036's
        # 0-of-0): `documented` is the count audit_unsafe.py writes (LESSONS #087).
        audited = rep.get("documented")
        if not (isinstance(audited, int) and audited > 0):
            continue
        if rep.get("undocumented", 1) == 0:
            clean_files.add(os.path.basename(jf))
    # Heuristic: match module names appearing in the report path.
    for m in state["modules"]:
        if state["modules"][m] == "sanitized" and any(m in f for f in clean_files):
            state["modules"][m] = "unsafe_audited"
    save(path, state)
    print("ingest complete")
    return 0


def cmd_drift(path, srcs):
    """Exit 1 if a crate is claimed by no row, or a row names no crate; 2 if
    there was nothing to compare."""
    state = load(path)
    mods, excused = set(state["modules"]), state.get("not_modules", {})
    crates = {os.path.basename(d) for src in srcs for d, dirs, files in os.walk(src)
              if "Cargo.toml" in files and "target" not in os.path.relpath(d, src).split(os.sep)}
    if not crates or not mods:
        print(f"error: {len(crates)} crate(s) under {', '.join(srcs)} and {len(mods)} module(s) "
              f"in {path}: a drift check over nothing cannot pass", file=sys.stderr)
        return 2
    bad = [f"UNTRACKED  {c}: no row of the table names this crate"
           for c in sorted(crates - mods - set(excused))]
    bad += [f"STALE  {m}: the table names it, and there is no such crate"
            for m in sorted((mods | set(excused)) - crates)]
    bad += [f"NO REASON  not_modules.{c}" for c, why in sorted(excused.items())
            if not str(why).strip()]
    for line in bad:
        print(line)
    print(f"drift: {len(crates)} crate(s), {len(bad)} problem(s), {len(excused)} excused as no module")
    return 1 if bad else 0


def _self_test():
    import tempfile
    ok = True

    def check(name, cond):
        nonlocal ok
        print(("PASS" if cond else "FAIL") + f"  {name}")
        ok = ok and cond

    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "progress.json")
        cmd_init(p, ["process", "sockets", "handles"])
        st = load(p)
        check("init seeds 3 not_started modules",
              len(st["modules"]) == 3 and all(v == "not_started" for v in st["modules"].values()))
        cmd_set(p, "process", "unsafe_audited")
        cmd_set(p, "sockets", "differential")
        st = load(p)
        check("set advances a module to DONE", st["modules"]["process"] == "unsafe_audited")
        out = render(st)
        check("render marks the done module", "DONE" in out)
        check("render shows partial progress", "differential" in out)
        check("render counts 1/3 fully gated", "1/3 modules fully gated" in out)

        # `ingest` had NO self-test at all — the gate-mutation sweep found it by
        # neutralizing its verdict (`undocumented == 0` -> True) and watching
        # this suite stay green. That verdict is the whole gate: it decides
        # whether an unsafe-audit report is clean enough to advance a module to
        # its final state. Both directions are pinned below, because a check
        # that only ever sees a clean report proves detection and never refusal
        # (LESSONS #036). The missing test was found by the gate-mutation
        # sweep's first run in this kit (LESSONS #053).
        q = os.path.join(d, "ingest.json")
        cmd_init(q, ["sockets", "handles", "process"])
        cmd_set(q, "sockets", "sanitized")
        cmd_set(q, "handles", "sanitized")
        cmd_set(q, "process", "differential")

        clean = os.path.join(d, "sockets.json")
        # The keys audit_unsafe.py --json writes. These fixtures used to carry a
        # `total` it never wrote, and nothing refused a 0-of-0 report (LESSONS #087).
        open(clean, "w").write(json.dumps({"documented": 12, "undocumented": 0}))
        dirty = os.path.join(d, "handles.json")
        open(dirty, "w").write(json.dumps({"documented": 6, "undocumented": 3}))
        silent = os.path.join(d, "process.json")
        open(silent, "w").write(json.dumps({"documented": 4}))  # no `undocumented` key

        cmd_ingest(q, [clean, dirty, silent])
        st = load(q)
        check("ingest advances a sanitized module on a CLEAN audit report",
              st["modules"]["sockets"] == "unsafe_audited")
        check("ingest does NOT advance on a report with undocumented unsafe",
              st["modules"]["handles"] == "sanitized")
        check("a report missing `undocumented` is treated as dirty, not clean",
              st["modules"]["process"] == "differential")

        # Conservative by design: only `sanitized` advances. A module earlier in
        # the chain must not jump the gates it has not passed.
        cmd_set(q, "process", "ported")
        p_clean = os.path.join(d, "process-clean.json")
        open(p_clean, "w").write(json.dumps({"documented": 2, "undocumented": 0}))
        cmd_ingest(q, [p_clean])
        check("ingest never skips gates: a `ported` module stays put",
              load(q)["modules"]["process"] == "ported")

        # 0-of-0 (LESSONS #087): audit_unsafe.py's own report on a crate with no
        # unsafe block, and a report with no count at all, advance nothing.
        import subprocess
        audit = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "..", "unsafe-audit", "audit_unsafe.py")
        crate = os.path.join(d, "forbid-crate")
        os.makedirs(crate)
        with open(os.path.join(crate, "lib.rs"), "w") as fh:
            fh.write("fn safe_only() {}\n")
        zero = os.path.join(d, "zero.json")
        with open(zero, "w") as fh:
            fh.write(subprocess.run([sys.executable, audit, crate, "--json"],
                                    capture_output=True, text=True).stdout)
        nocount = os.path.join(d, "nocount.json")
        open(nocount, "w").write(json.dumps({"undocumented": 0}))
        cmd_init(q, ["zero", "nocount"])
        cmd_set(q, "zero", "sanitized")
        cmd_set(q, "nocount", "sanitized")
        cmd_ingest(q, [zero, nocount])
        st = load(q)
        check("a 0-of-0 report (audit_unsafe.py's own) does NOT advance",
              st["modules"]["zero"] == "sanitized")
        check("a report with no `documented` count does NOT advance",
              st["modules"]["nocount"] == "sanitized")
    # LESSONS #096: a crate no row names.
    import contextlib
    import io
    with tempfile.TemporaryDirectory() as d:
        crates, table = os.path.join(d, "crates"), os.path.join(d, "p.json")
        for c in ("core", "tiny", "core/target/package/copy"):
            os.makedirs(os.path.join(crates, c))
            open(os.path.join(crates, c, "Cargo.toml"), "w").close()
        os.makedirs(os.path.join(crates, "docs"))   # no Cargo.toml: not a crate

        def drift(src=crates, **state):
            save(table, state)
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                rc = main(["--file", table, "drift", "--src", src])
            return rc, out.getvalue()
        both = {"core": "ported", "tiny": "ported"}
        rc, out = drift(modules=both)
        check("drift: a table that names every crate passes, and counts them",
              rc == 0 and "2 crate(s), 0 problem(s)" in out)
        rc, out = drift(modules={"core": "ported"})
        check("drift: a crate in no row fails, by name", rc == 1 and "UNTRACKED  tiny" in out)
        check("drift: `not_modules` excuses a crate with a reason, and not without",
              drift(modules={"core": "ported"}, not_modules={"tiny": "a build script"})[0] == 0
              and drift(modules={"core": "ported"}, not_modules={"tiny": " "})[0] == 1)
        rc, out = drift(modules={**both, "gone": "ported"})
        check("drift: a row, or an excuse, for a crate that is gone is stale",
              rc == 1 and "STALE  gone" in out
              and drift(modules=both, not_modules={"old": "x"})[0] == 1)
        check("drift: an empty table, or no crate at all, is exit 2",
              drift(modules={})[0] == 2
              and drift(src=os.path.join(crates, "docs"), modules=both)[0] == 2)

    print("\nself-test:", "OK" if ok else "FAILED")
    return 0 if ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--file", default="progress.json")
    ap.add_argument("--self-test", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    pi = sub.add_parser("init"); pi.add_argument("--modules", required=True, help="comma-separated")
    ps = sub.add_parser("set"); ps.add_argument("module"); ps.add_argument("gate")
    psh = sub.add_parser("show"); psh.add_argument("--json", action="store_true")
    pg = sub.add_parser("ingest"); pg.add_argument("--unsafe-json", nargs="+", default=[])
    pd = sub.add_parser("drift")
    pd.add_argument("--src", nargs="+", required=True, help="the crates/ directory (or several)")
    args = ap.parse_args(argv)

    if args.self_test:
        return _self_test()
    if args.cmd == "init":
        return cmd_init(args.file, [m.strip() for m in args.modules.split(",") if m.strip()])
    if args.cmd == "set":
        return cmd_set(args.file, args.module, args.gate)
    if args.cmd == "show":
        return cmd_show(args.file, args.json)
    if args.cmd == "ingest":
        return cmd_ingest(args.file, args.unsafe_json)
    if args.cmd == "drift":
        return cmd_drift(args.file, args.src)
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
