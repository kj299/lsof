#!/usr/bin/env python3
"""C vulnerability-class scanner — run at Phase 0, BEFORE porting, so the Rust
rewrite fixes C's latent flaws instead of faithfully re-implementing them.
("Recognize that the existing operating system running code may have other
flaws." — the prime directive.)

This is a fast, dependency-free heuristic grep over C sources for the classic
sink patterns. It is deliberately noisy: every hit is a *question* for the porter
("is this exploitable? does the Rust version close it?"), and confirmed ones go
into DIVERGENCES.md as intentional fix-of-C-defect entries. It does NOT replace a
real SAST pass (clang analyzer, CodeQL, cppcheck) — it bootstraps the flaw
inventory when you have minutes, not hours.

Categories flagged (CWE in parens):
  unbounded-copy      strcpy/strcat/sprintf/gets/scanf %s/memcpy/memmove (CWE-120/787)
  strncpy-noterm      strncpy (may leave dst non-NUL-terminated)   (CWE-170)
  format-string       printf-family with a non-literal format      (CWE-134)
  snprintf-truncation snprintf/vsnprintf whose return is discarded  (CWE-252)
  stack-vla-alloca    alloca (a variable-length array is NOT seen)  (CWE-770)
  int-overflow-mul    a product in the size argument of any         (CWE-190)
                      function in ALLOC_FUNCS, or `t = n*w; malloc(t)`
  command-exec        every system/popen/exec*/posix_spawn call    (CWE-78)
  toctou              every access()/stat()/lstat() call: a check  (CWE-367)
                      a later open()/fopen() of the path may race
  use-after-free      free(p) then p used before reassignment      (CWE-416)
  double-free         free(p) then free(p) before reassignment     (CWE-415)
  uninitialized-read  TYPE *p; then p used before `p =` / `&p`      (CWE-457)
  unterminated-list   a sentinel-terminated array, passed to an API (CWE-170)
                      that needs the sentinel, without one
  nonformatting-format  a conversion in a literal handed to an API  (CWE-628)
                      that prints it as is
  scanf-narrow-int    %h/%hh integer conversion: out-of-range input (CWE-190)
                      is UB, and wraps in practice
  index-rewind-in-stride-loop  a `for` stepping `i += <variable>`   (CWE-823)
                      whose body also moves `i` back
  negation-to-unsigned  `(size_t)(-x)`: INT_MIN overflows           (CWE-190)
  narrow-field-store  a variable stored in a `short` struct field   (CWE-197)
                      with no SHRT_MAX check within 3 lines
  ctype-signed-char   is*/to* on a plain `char`, no unsigned cast   (CWE-758)
  signed-char-compare a `char` compared with a number, no unsigned cast (CWE-195);
                      this copy's own rule: the primary line has none

Use-after-free, double-free and uninitialized-read are
**windowed-lexical** heuristics: a bounded forward look (≈400 chars, cut at the
next block-closing brace) that catches the common *local* pattern, not the sound
flow analysis a real SAST does — a freed-then-used pointer three functions away, or
a var initialized in another branch, is out of scope. They are questions, not
proofs. (No unchecked-malloc/CWE-690: use-after-NULL needs whole-program flow this
grep can't do honestly.)

Multi-line robustness: the sink checks scan the whole (comment-masked) file, so a
call split across lines — `malloc(a *\\n  b)`, `sscanf(u,\\n "%s", x)` — is not
missed by a per-line regex.

The last seven rules, ALLOC_FUNCS and the recursion inventory were written and
measured on nmap, by its port's copy of this kit (LESSONS #092, the nmap line's
entries 032 and 050). Three of them read tables of API contracts, because a
code's embedded libraries have contracts of their own: extend the tables per
target with `--config` or `--alloc-func`, not by editing this file.

WHAT IT READ. The report ends with the number of files read. A file named on
the command line is read whatever its extension; a directory is walked for C
and C++ sources (C_SOURCE_EXTS). A path that does not exist, or a run that read
no file at all, is exit 2: until LESSONS #092 this read only `.c` and `.h`, so
nmap's C++ core, 51 `.cc` files, scanned as "0 potential flaw site(s)".

WHAT IT CANNOT FIND. Everything above is API misuse, recognisable at the call.
So a clean scan means "no API-misuse flaw found", never "this file is safe".
Outside any rule here, each found on nmap by another control (LESSONS #092):
  * a guard that does not dominate the read it protects (`caplen` checked
    inside an `if`, the 16-byte memcpy after it);
  * a check that is absent: a reply accepted without the hop limit its RFC
    requires. No pattern matches what is not there: see THREAT-MODEL.md;
  * an out-parameter written by the callee and never read by the caller;
  * a buffer whose size is another function's business; a lifetime that ends
    in a callback; an `assert` that input can reach; a data file that is a FIFO.
What finds those is a pasted oracle under ASan fed TRUNCATED input, and reading.
When a later step finds a C flaw this missed, measure a rule for it then: hits
on the file, hits on the rest of the tree. Add it, or write down why not.

`--inventory recursion` lists, apart from the hits, every function on a
call-graph cycle in its own file that mentions no depth guard: often fine, but
over input-shaped nesting it is a stack overflow.

Usage:
  scan_c_flaws.py PATH [PATH ...] [--json] [--strict]
                  [--config FILE.json] [--alloc-func NAME[:ARG] ...]
                  [--inventory recursion]
  scan_c_flaws.py --self-test

  --config FILE.json  {"alloc_funcs": {"newtree": 1},
                       "sentinel_list_args": {"my_checkopt": [3, ["NULL"]]},
                       "non_formatting_args": {"my_argerror": 2}}
                      (indexes are 0-based; an alloc_funcs value of null means
                      every argument is a size)
Exit: 0 (this is an inventory, not a gate) unless --strict (then 1 if hits);
2 for a usage error, a path that does not exist, or no file read.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

# `scanf("%s")`: the evidence is in the format string — see READS_LITERALS.
_SCANF_PCT_S = re.compile(r"\b(scanf|fscanf|sscanf|vscanf|vfscanf|vsscanf)\s*\([^)]*%s")

CHECKS = [
    ("unbounded-copy", "CWE-120",
     re.compile(r"\b(strcpy|strcat|sprintf|vsprintf|gets)\s*\(")),
    ("unbounded-copy", "CWE-120", _SCANF_PCT_S),
    # memcpy/memmove with an attacker-controlled length is THE marquee CWE-120/787
    # buffer-overflow sink in real C — flag every call as a question (is the size
    # bounded by the destination?). Its total absence let the scanner report a
    # clean bill on genuinely overflowing code. LESSONS #036, #037.
    ("unbounded-copy", "CWE-120",
     re.compile(r"\b(memcpy|memmove)\s*\(")),
    ("strncpy-noterm", "CWE-170",
     re.compile(r"\bstrncpy\s*\(")),
    ("stack-vla-alloca", "CWE-770",
     re.compile(r"\balloca\s*\(")),
    # int-overflow-mul is table-driven (ALLOC_FUNCS, _scan_alloc_mul): the regex
    # that was here knew three allocators, took a dereference for a product, and
    # missed every product written sizeof-first (LESSONS #092).
    ("command-exec", "CWE-78",
     re.compile(r"\b(system|popen|execl|execle|execlp|execv|execvp|execvpe|execve|"
                r"posix_spawn|posix_spawnp)\s*\(")),
    ("toctou", "CWE-367",
     re.compile(r"\b(access|stat|lstat)\s*\(")),
]

# The generic checks above match FUNCTION NAMES, and a function name inside a
# string literal is prose, not a call: `fprintf(stderr, "can't stat() ", p)` is
# not a TOCTOU. On lsof that was the single largest remaining toctou noise
# source — 10 hits after comments were already masked — and a scanner whose noise
# concentrates in one mechanical class trains its reader to skim (LESSONS #002).
# So the generic checks run over text with literal CONTENTS blanked (quotes
# kept). EXCEPT the ones whose evidence lives inside a literal: `scanf("%s")` is
# unbounded only BECAUSE of what the format string says, and blanking it would
# silently stop that check firing — a false negative, the direction this scanner
# must never err in (LESSONS #036). Blanking every check was the obvious port from
# the lsof line's scanner; it was caught here by reading this list before writing
# the code, and the sscanf fixture in the self-test pins it (LESSONS #064).
#
# (In this copy the blanking is LESSONS #025's change.)
# LESSONS #064 also said the lsof scanner "has no such regex". It has one, and its
# literal blanking had silenced it: that copy reported no `scanf("%s")` at all
# from the day its blanking landed. The claim was written about the other copy
# without running its scanner once (LESSONS #064).
#
# Keeping literals for these checks re-admits what the blanking existed to
# exclude — a function NAME inside a literal: `puts("scanf(%s) is prose")` was
# flagged. So a match counts only if its call name is code: `masked` and
# `code_only` are offset-aligned, and a name inside a literal is blank in
# `code_only` (LESSONS #064).
READS_LITERALS = {_SCANF_PCT_S}

# Pre-computed overflow: `size_t total = n * w; ... malloc(total);`. The product
# is computed into a variable and the multiply is no longer inside the alloc call,
# so the malloc(a*b) regex above misses the most common real CWE-190 shape. This
# windowed check flags malloc/calloc/realloc of a single identifier that was
# assigned a product just above it. (Same windowed-lexical honesty caveat as the
# UAF/double-free checks — local pattern, not flow analysis.)
_ALLOC_VAR = re.compile(r"\b(?:malloc|realloc)\s*\(\s*(\w+)\s*\)")

# printf-family: name -> index of the *format-string* argument. The format is
# NOT always arg 0 — it follows the stream (fprintf), buffer (sprintf), size
# (snprintf), or priority/eval (syslog/err). Flagging arg 0 blindly produces a
# false positive on every `fprintf(stderr, "literal", ...)` — which is what
# buried the real findings when this scanner was first run against lsof
# (828 false positives). We flag only when the format-position arg is a
# *non-literal* (doesn't start with a string literal). (LESSONS #002)
FORMAT_FUNCS = {
    "printf": 0, "vprintf": 0, "warn": 0, "warnx": 0, "vwarn": 0,
    "fprintf": 1, "vfprintf": 1, "dprintf": 1, "sprintf": 1, "vsprintf": 1,
    "syslog": 1, "vsyslog": 1, "err": 1, "errx": 1, "asprintf": 1,
    "snprintf": 2, "vsnprintf": 2,
}
_FMT_CALL = re.compile(r"\b(" + "|".join(FORMAT_FUNCS) + r")\s*\(")
_SNPRINTF = re.compile(r"\b(v?snprintf)\s*\(")
_FREE = re.compile(r"\bfree\s*\(\s*(\*?\s*\w+)\s*\)")
# A local pointer declared with no initializer: `TYPE *p;` on its own line.
_UNINIT_DECL = re.compile(
    r"(?m)^[ \t]*"
    r"(?:const |volatile |unsigned |signed )*"
    r"(?:void|char|short|int|long|float|double|size_t|ssize_t|wchar_t|"
    r"u?int(?:8|16|32|64|ptr|max)_t|struct \w+|enum \w+|union \w+|\w+_t)"
    r"\s+\*\s*(\w+)\s*;[ \t]*$")

_WINDOW = 400  # forward look for the free/uninit heuristics


def _lineno(src, pos):
    return src.count("\n", 0, pos) + 1


def _line_text(orig_lines, line):
    return orig_lines[line - 1].strip()[:120] if 0 <= line - 1 < len(orig_lines) else ""


def _call_args(src, open_paren):
    """Return the top-level comma-separated argument strings of a call whose
    '(' is at index `open_paren`, plus the index just past the ')'. Skips string
    and char literals and nested parens. Best-effort on an unbalanced tail."""
    depth, args, cur, j, n = 0, [], [], open_paren, len(src)
    while j < n:
        c = src[j]
        if c in '"\'':
            quote = c
            cur.append(c); j += 1
            while j < n and src[j] != quote:
                if src[j] == "\\" and j + 1 < n:
                    cur.append(src[j]); cur.append(src[j + 1]); j += 2; continue
                cur.append(src[j]); j += 1
            if j < n:
                cur.append(src[j]); j += 1
            continue
        if c == "(":
            depth += 1
            if depth > 1:
                cur.append(c)
            j += 1; continue
        if c == ")":
            depth -= 1
            if depth == 0:
                args.append("".join(cur))
                return args, j + 1
            cur.append(c); j += 1; continue
        if c == "," and depth == 1:
            args.append("".join(cur)); cur = []; j += 1; continue
        cur.append(c); j += 1
    args.append("".join(cur))
    return args, n


def _mask_c_comments(src):
    """Return src with // and /* */ comment contents (delimiters included)
    replaced by spaces, preserving every byte offset and newline so line
    numbers in the masked text match the original. String and char literals
    are left intact — a `//` inside "http://x" is not a comment, and the
    format-string pass needs the literals to tell a constant format from a
    variable one. C block comments do not nest.

    This replaces the old skip-lines-starting-with-*-or-// heuristic, which
    also swallowed real code: `*out = malloc(a * b);` (pointer-deref
    assignment) begins with `*` and was silently never scanned — a false
    negative, the one direction a Phase-0 security scanner must not err in
    (LESSONS #036)."""
    out = []
    i, n = 0, len(src)
    while i < n:
        two = src[i : i + 2]
        if two == "//":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if two == "/*":
            out.append("  ")
            i += 2
            while i < n and src[i : i + 2] != "*/":
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
            if i < n:
                out.append("  ")
                i += 2
            continue
        c = src[i]
        if c in "\"'":
            out.append(c)
            i += 1
            while i < n and src[i] != c:
                if src[i] == "\\" and i + 1 < n:
                    out.append(src[i]); out.append(src[i + 1])
                    i += 2
                    continue
                out.append(src[i])
                i += 1
            if i < n:
                out.append(c)
                i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _blank_literals(masked):
    """`masked` with string/char literal CONTENTS blanked as well — quotes kept,
    every byte offset and newline preserved, so line numbers still match. Takes
    the comment-masked text, so a quote inside a comment is already gone."""
    out = []
    i, n = 0, len(masked)
    while i < n:
        c = masked[i]
        if c in "\"'":
            out.append(c)
            i += 1
            while i < n and masked[i] != c:
                if masked[i] == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if masked[i + 1] == "\n" else " ")
                    i += 2
                    continue
                out.append("\n" if masked[i] == "\n" else " ")
                i += 1
            if i < n:
                out.append(c)
                i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _scan_format_strings(src, orig_lines):
    hits = []
    for m in _FMT_CALL.finditer(src):
        name = m.group(1)
        args, _end = _call_args(src, m.end() - 1)
        idx = FORMAT_FUNCS[name]
        if idx >= len(args):
            continue  # too few args to tell; don't cry wolf
        fmt = args[idx].strip()
        # Literal format (starts with a string, or a wide/utf literal) is safe.
        if fmt.startswith(('"', 'L"', 'u8"', 'u"', 'U"')):
            continue
        if not fmt:
            continue
        lineno = _lineno(src, m.start())
        hits.append({"line": lineno, "category": "format-string", "cwe": "CWE-134",
                     "text": (name + "(" + args[idx].strip())[:120]})
    return hits


def _scan_snprintf_truncation(src, orig_lines):
    """Flag snprintf/vsnprintf whose return value is DISCARDED — a bare
    statement — so a truncated write goes undetected (CWE-252). We look at the
    first non-space char before the call: a statement boundary (`;`, `{`, `}`)
    or a control-flow `)` (as in `if (x) snprintf(...);`) means the result is
    thrown away; `=`, `(`, `,`, an operator, or `return` means it is used."""
    hits = []
    for m in _SNPRINTF.finditer(src):
        j = m.start() - 1
        while j >= 0 and src[j] in " \t\r\n":
            j -= 1
        prev = src[j] if j >= 0 else ";"   # start-of-file behaves like a statement start
        if prev in ";{})":
            line = _lineno(src, m.start())
            hits.append({"line": line, "category": "snprintf-truncation", "cwe": "CWE-252",
                         "text": _line_text(orig_lines, line)})
    return hits


def _var_regexes(var):
    ev = re.escape(var)
    return (
        re.compile(r"\bfree\s*\(\s*\*?\s*" + ev + r"\s*\)"),   # re-free of var
        # a WRITE of `var` (not `*var =` deref-write, not `p->var =` member-write,
        # both of which READ var) — a genuine reassignment makes the pointer safe.
        re.compile(r"(?<![\w.>&*])" + ev + r"\s*=(?!=)"),
        re.compile(r"&\s*" + ev + r"\b"),                     # address taken → callee may fill
        re.compile(r"(?<![\w])" + ev + r"(?![\w])"),          # any use of var
    )


def _cut_at_block_end(w):
    """Truncate the forward window at the close of the ENCLOSING block, found by
    brace depth — not at the first `}` (which may close a nested block between
    the free/decl and the use). `free(p); if (x) { log(); } use(p);` must keep
    `use(p)` in scope. Braces in comments/strings are already masked out."""
    depth = 0
    for i, c in enumerate(w):
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth < 0:
                return w[:i]
    return w


def _scan_use_after_free(src, orig_lines):
    hits = []
    for m in _FREE.finditer(src):
        var = m.group(1).replace("*", "").strip()
        if not var or var == "NULL" or var.isdigit():
            continue
        w = _cut_at_block_end(src[m.end(): m.end() + _WINDOW])
        refree, write, addr, use = _var_regexes(var)
        r_, wr, ad, us = refree.search(w), write.search(w), addr.search(w), use.search(w)
        stop = min([x.start() for x in (wr, ad) if x], default=len(w) + 1)
        if r_ and r_.start() < stop:
            line = _lineno(src, m.end() + r_.start())
            hits.append({"line": line, "category": "double-free", "cwe": "CWE-415",
                         "text": _line_text(orig_lines, line)})
        elif us and us.start() < stop:
            line = _lineno(src, m.end() + us.start())
            hits.append({"line": line, "category": "use-after-free", "cwe": "CWE-416",
                         "text": _line_text(orig_lines, line)})
    return hits


def _scan_uninit(src, orig_lines):
    """Uninitialized POINTER read: `TYPE *p;` (no initializer), then p is used
    before any `p =` (write) or `&p` (address taken → a callee fills it). Scoped
    to pointers — a wild-pointer read is the high-value case; scalar uninit is
    lower-stakes and much noisier."""
    hits = []
    for m in _UNINIT_DECL.finditer(src):
        var = m.group(1)
        w = _cut_at_block_end(src[m.end(): m.end() + _WINDOW])
        _rf, write, addr, use = _var_regexes(var)
        wr, ad, us = write.search(w), addr.search(w), use.search(w)
        stop = min([x.start() for x in (wr, ad) if x], default=len(w) + 1)
        if us and us.start() < stop:
            line = _lineno(src, m.end() + us.start())
            hits.append({"line": line, "category": "uninitialized-read", "cwe": "CWE-457",
                         "text": _line_text(orig_lines, line)})
    return hits


def _scan_precomputed_overflow(src, orig_lines):
    """`size_t total = n * w; ... malloc(total);` — the product is computed into a
    variable, so the `malloc(a*b)` regex misses it (the most common real CWE-190
    shape). Flag a malloc/realloc of a single identifier that was assigned a
    product (`ident = ... word * word`) within a short window above. Windowed-
    lexical, not flow analysis — a question, not a proof."""
    hits = []
    for m in _ALLOC_VAR.finditer(src):
        var = m.group(1)
        back = src[max(0, m.start() - 250): m.start()]
        # `var = <...> word * word` (a real multiply), not `var = *ptr` (deref).
        if re.search(rf"\b{re.escape(var)}\s*=\s*[^;]*\w\s*\*\s*\w", back):
            line = _lineno(src, m.start())
            hits.append({"line": line, "category": "int-overflow-mul", "cwe": "CWE-190",
                         "text": _line_text(orig_lines, line)})
    return hits


# Embedded-API contracts (LESSONS #092). Extend these per target: a function
# whose argument must be an array ending in a sentinel, and a function whose
# message argument is printed as is.
#   name -> (0-based index of the array argument, accepted sentinels)
SENTINEL_LIST_ARGS = {
    "luaL_checkoption": (3, ("NULL", "0", "nullptr")),
}
#   name -> 0-based index of the message argument
NON_FORMATTING_ARGS = {
    "luaL_argerror": 2,
}
# Allocators whose size argument is checked for a multiplication: name -> 0-based
# index of the size argument, or None when every argument is a size (calloc).
# Add a target's own wrappers with --config or --alloc-func, not here.
ALLOC_FUNCS = {
    "malloc": 0, "calloc": None, "realloc": 1,
    "lua_newuserdata": 1, "lua_newuserdatauv": 1,   # Lua C API
    "xmalloc": 0, "xcalloc": None, "xrealloc": 1,   # the usual GNU wrappers
    "safe_malloc": 0, "safe_zalloc": 0, "safe_realloc": 1,   # nmap's nbase
}


def _alt(names):
    return re.compile(r"\b(" + "|".join(map(re.escape, sorted(names))) + r")\s*\(")


def _compile_tables():
    """(Re)build the call regexes from the tables; call after extending them."""
    global _SENTINEL_CALL, _NONFMT_CALL, _ALLOC_CALL
    _SENTINEL_CALL = _alt(SENTINEL_LIST_ARGS)
    _NONFMT_CALL = _alt(NON_FORMATTING_ARGS)
    _ALLOC_CALL = _alt(ALLOC_FUNCS)


def extend_tables(cfg):
    """Merge a per-target config dict into the contract tables."""
    for k, v in (cfg.get("alloc_funcs") or {}).items():
        ALLOC_FUNCS[k] = None if v is None else int(v)
    for k, v in (cfg.get("sentinel_list_args") or {}).items():
        SENTINEL_LIST_ARGS[k] = (int(v[0]), tuple(v[1]))
    for k, v in (cfg.get("non_formatting_args") or {}).items():
        NON_FORMATTING_ARGS[k] = int(v)
    _compile_tables()


_compile_tables()
def _calls(rx, src, code):
    """Matches of `rx` in `src` whose function name is code: `src` keeps string
    literals (a rule may need the format), and a name inside one is prose
    (LESSONS #064). `code` is the same text with literals blanked."""
    return (m for m in rx.finditer(src) if code[m.start(1):m.end(1)] == m.group(1))


_ARRAY_DEF = r"\b{name}\s*\[\s*\w*\s*\]\s*=\s*\{{([^}}]*)\}}"
_CONVERSION = re.compile(r"%[-+ #0]*\d*(?:\.\d+)?[hlLqjzt]*[diouxXeEfgGcspn]")


def _scan_contracts(src, code):
    hits = []
    for m in _calls(_SENTINEL_CALL, src, code):
        idx, sentinels = SENTINEL_LIST_ARGS[m.group(1)]
        args, _end = _call_args(src, m.end() - 1)
        if idx >= len(args):
            continue
        name = args[idx].strip()
        if not re.fullmatch(r"[A-Za-z_]\w*", name):
            continue  # an expression: cannot tell
        # The nearest definition before the call (a function-local static).
        defs = [d for d in re.finditer(_ARRAY_DEF.format(name=re.escape(name)), src)
                if d.start() < m.start()]
        if not defs:
            continue
        elems = [e.strip() for e in defs[-1].group(1).split(",") if e.strip()]
        if elems and elems[-1] not in sentinels:
            lineno = _lineno(src, m.start())
            hits.append({"line": lineno, "category": "unterminated-list",
                         "cwe": "CWE-170",
                         "text": f"{m.group(1)}(..., {name}) but {name}[] ends in {elems[-1][:40]}"})
    for m in _calls(_NONFMT_CALL, src, code):
        idx = NON_FORMATTING_ARGS[m.group(1)]
        args, _end = _call_args(src, m.end() - 1)
        if idx >= len(args):
            continue
        msg = args[idx].strip()
        if msg.startswith('"') and _CONVERSION.search(msg.replace("%%", "")):
            lineno = _lineno(src, m.start())
            hits.append({"line": lineno, "category": "nonformatting-format",
                         "cwe": "CWE-628", "text": (m.group(1) + "(... " + msg)[:120]})
    return hits


def _hit(src, pos, cat, cwe, text):
    return {"line": _lineno(src, pos), "category": cat, "cwe": cwe, "text": text[:120]}


def _is_definition(src, end):
    """True if the call-shaped text ending at `end` is a function definition."""
    return src[end:end + 40].lstrip().startswith("{")


# int-overflow-mul ------------------------------------------------------------
_SIZEOF = re.compile(r"\bsizeof\s*(?:\((?:[^()]|\([^()]*\))*\)|\**\s*[A-Za-z_][\w.>-]*)")
# A BINARY `*`: an operand on both sides. `*len` (a dereference) is not one.
_BINARY_MUL = re.compile(r"[\w)\]]\s*\*\s*[\w(]")
_TOKEN = re.compile(r"[A-Za-z_]\w*|\d\w*")


def _constant_expr(expr):
    """True when every operand is a sizeof (already `S`), a number, or an
    ALL-CAPS macro: `sizeof(u_int) * 2` cannot overflow at run time."""
    return all(t == "S" or t[0].isdigit() or re.fullmatch(r"[A-Z_][A-Z0-9_]*", t)
               for t in _TOKEN.findall(expr))


def _scan_alloc_mul(src, code):
    hits = []
    for m in _calls(_ALLOC_CALL, src, code):
        args, end = _call_args(src, m.end() - 1)
        if _is_definition(src, end):
            continue
        idx = ALLOC_FUNCS[m.group(1)]
        sizes = args if idx is None else (args[idx:idx + 1] if idx < len(args) else [])
        for a in sizes:
            e = _SIZEOF.sub("S", a)
            if _BINARY_MUL.search(e) and not _constant_expr(e):
                hits.append(_hit(src, m.start(), "int-overflow-mul", "CWE-190",
                                 m.group(1) + "(" + " ".join(a.split())))
                break
    return hits


# scanf-narrow-int ------------------------------------------------------------
_SCANF_FMT = {"scanf": 0, "sscanf": 1, "fscanf": 1, "vscanf": 0, "vsscanf": 1, "vfscanf": 1}
_SCANF_CALL = _alt(_SCANF_FMT)
_NARROW_CONV = re.compile(r"%\*?\d*hh?[diouxX]")


def _scan_scanf_narrow(src, code):
    hits = []
    for m in _calls(_SCANF_CALL, src, code):
        args, _end = _call_args(src, m.end() - 1)
        i = _SCANF_FMT[m.group(1)]
        if i < len(args):
            f = args[i].strip()
            if f.startswith('"') and _NARROW_CONV.search(f.replace("%%", "")):
                hits.append(_hit(src, m.start(), "scanf-narrow-int", "CWE-190",
                                 m.group(1) + "(... " + f))
    return hits


# index-rewind-in-stride-loop -------------------------------------------------
_FOR = re.compile(r"\bfor\s*\(")


def _block_after(src, k):
    """The statement or braced block starting at or after index k."""
    while k < len(src) and src[k] in " \t\r\n":
        k += 1
    if k < len(src) and src[k] == "{":
        depth, j = 0, k
        while j < len(src):
            if src[j] == "{":
                depth += 1
            elif src[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        return k, src[k:j + 1]
    end = src.find(";", k)
    return k, src[k:(len(src) if end < 0 else end + 1)]


def _scan_stride_rewind(_src, src):
    hits = []
    for m in _FOR.finditer(src):
        args, end = _call_args(src, m.end() - 1)
        parts = ",".join(args).split(";")   # _call_args splits on commas
        if len(parts) != 3:
            continue
        um = re.fullmatch(r"\s*([A-Za-z_]\w*)\s*\+=\s*(.+?)\s*", parts[2])
        if not um:
            continue
        var, step = um.group(1), um.group(2)
        if re.fullmatch(r"\d+|[A-Z_][A-Z0-9_]*|sizeof\s*\(.*\)", step):
            continue  # a constant stride cannot skip past the end
        k, body = _block_after(src, end)
        v = re.escape(var)
        rx = re.compile(r"\b" + v + r"\s*--|--\s*" + v + r"\b|\b" + v + r"\s*-=|\b" + v + r"\s*=(?!=)")
        for bm in rx.finditer(body):
            hits.append(_hit(src, k + bm.start(), "index-rewind-in-stride-loop", "CWE-823",
                             f"for (...; {var} += {step}) body: {bm.group(0).strip()}"))
    return hits


# negation-to-unsigned --------------------------------------------------------
_NEG_UNSIGNED = re.compile(r"\(\s*(?:size_t|unsigned(?:\s+(?:int|long|char|short))*|u_?int\d+_t|lua_Unsigned)\s*\)"
                           r"\s*\(\s*-\s*[A-Za-z_]\w*\s*\)")


def _scan_negation_unsigned(_src, src):
    return [_hit(src, m.start(), "negation-to-unsigned", "CWE-190", m.group(0))
            for m in _NEG_UNSIGNED.finditer(src)]


# narrow-field-store ----------------------------------------------------------
_STRUCT_BODY = re.compile(r"\b(?:struct|union)\s*\w*\s*\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}", re.S)
_SHORT_FIELD = re.compile(r"\b(?:(?:unsigned|signed)\s+)?short(?:\s+int)?\s+(\w+)\s*(?:\[[^\]]*\])?\s*;")
_SHORT_GUARD = re.compile(r"\bU?SHRT_MAX\b|\bU?INT16_MAX\b")
_MASKED = re.compile(r"&\s*0x[fF]{2,4}\b")


def _scan_narrow_store(_src, src):
    names = set()
    for b in _STRUCT_BODY.finditer(src):
        names.update(_SHORT_FIELD.findall(b.group(1)))
    if not names:
        return []
    lines = src.split("\n")
    rx = re.compile(r"(?:\.|->)(" + "|".join(map(re.escape, sorted(names))) + r")\s*[-+]?=(?!=)\s*([^;]*);")
    hits = []
    for m in rx.finditer(src):
        rhs = m.group(2).strip()
        if re.fullmatch(r"-?\d+|0x[0-9a-fA-F]+|'.'|[A-Z_][A-Z0-9_]*", rhs) or _MASKED.search(rhs):
            continue  # a literal, a constant macro, or a value masked to fit
        ln = _lineno(src, m.start())
        near = "\n".join(lines[max(0, ln - 4):ln + 3])
        if _SHORT_GUARD.search(near):
            continue  # a range check within 3 lines either side
        hits.append(_hit(src, m.start(), "narrow-field-store", "CWE-197", " ".join(m.group(0).split())))
    return hits


# ctype-signed-char [weak] ----------------------------------------------------
_CTYPE = re.compile(r"\b(is(?:alnum|alpha|blank|cntrl|digit|graph|lower|print|punct|space|upper|xdigit)"
                    r"|to(?:lower|upper))\s*\(")
_UNSIGNED_CAST = re.compile(r"\(\s*(?:const\s+)?(?:unsigned\s+char|u_char|u8|uint8_t|u_int8_t|byte|unsigned)\s*\)")
_SUBSCRIPT_OR_DEREF = re.compile(
    r"\*?\s*\(?\s*([A-Za-z_]\w*)(?:\s*\[[^\]]*\]|\s*\+\+|\s*\+\s*\w+\)?)*\s*\)?")


def _plain_char_decl(src, name):
    n = re.escape(name)
    if re.search(r"\b(?:unsigned\s+char|u_char|u8|uint8_t|u_int8_t|byte)\s*(?:const\s*)?\**\s*(?:const\s*)?\b"
                 + n + r"\b", src):
        return False
    return bool(re.search(r"(?<!unsigned )(?<!signed )\bchar\s*(?:const\s*)?\**\s*(?:const\s*)?\b"
                          + n + r"\s*(?:\[|[,;=)])", src))


def _scan_ctype_signed(src, code):
    hits = []
    for m in _calls(_CTYPE, src, code):
        args, _end = _call_args(src, m.end() - 1)
        if len(args) != 1:
            continue
        a = args[0].strip()
        if _UNSIGNED_CAST.search(a) or not (a.startswith("*") or "[" in a):
            continue
        mm = _SUBSCRIPT_OR_DEREF.fullmatch(a)
        if mm and _plain_char_decl(src, mm.group(1)):
            hits.append(_hit(src, m.start(), "ctype-signed-char", "CWE-758", f"{m.group(1)}({a})"))
    return hits


# signed-char-compare -------------------------------------------------------
# `char` is signed on x86-64, ARM64 Linux and most other ABIs, so a byte >= 0x80
# read through a `char *` is NEGATIVE. Comparing it with a numeric literal then
# takes the wrong branch, and the classic symptom is a length or width computed
# differently from how the same bytes are printed.
#
# This rule exists because a hand-run differential found exactly that in lsof's
# `safestrlen()` — `(*sp < 0x20)` with no cast, in a function that casts
# `(unsigned char)` twice on adjacent lines — and no pattern here flagged it.
# A scanner that misses the bug the porter found by hand is a scanner with a
# hole in it (LESSONS #023).
#
# Types cannot be inferred by regex, so the identifiers declared `char` in the
# same file are collected first and only those are flagged. `unsigned char` is
# safe and excluded; `signed char` is explicitly signed and is not.
_CHAR_DECL = re.compile(r"(?<!unsigned )\bchar\s+(\*\s*)*(\w+)\s*[;,)\[=]")
# The operand must not be a STRUCT FIELD: `Lf->lts.type >= 0` is not the local
# `char type` that happens to share the name, and matching it produced four
# false positives on lsof's print.c alone.
_CHAR_CMP = re.compile(
    r"(?<![\w.])(?<!->)(\*\s*)?\b(\w+)\s*(<=|>=|<|>)\s*(0x[0-9A-Fa-f]+|\d+)"
)
_UCHAR_CAST = re.compile(r"\(\s*unsigned\s+char\s*\)\s*$")


def _char_decls(src):
    """Identifiers declared `char` (not `unsigned char`) anywhere in the file."""
    return {m.group(2) for m in _CHAR_DECL.finditer(src)}


def _scan_signed_char(src, code):
    """Comparisons of a `char` (or a deref of a `char *`) with a numeric
    literal, where that operand carries no `(unsigned char)` cast."""
    names = _char_decls(code)
    return [_hit(src, m.start(), "signed-char-compare", "CWE-195", m.group(0))
            for m in _CHAR_CMP.finditer(code)
            # An explicit cast on this operand is the fix, not the bug.
            if m.group(2) in names and not _UCHAR_CAST.search(code[:m.start()])]


# --inventory recursion -------------------------------------------------------
# The return type may be wrapped in an export macro, `PUBLIC(int) name(...)`: a
# pattern without that missed cJSON_Compare, whose unguarded recursion was the
# port's one exponential cost (the primary line's entry 067; LESSONS #092).
_FUNC_DEF = re.compile(r"^[A-Za-z_][\w \t*]*?(?:\([\w \t*]*\)[ \t*]*(?:[\w \t*]*?))?"
                       r"\b([A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*\{", re.M)
_DEPTH_GUARD = re.compile(r"depth|level|limit|nest|ccall|recurs|MAX|LIMIT|checkstack|incCstack|luaE_|count",
                          re.I)
_NOT_FUNCS = {"if", "while", "for", "switch", "return", "sizeof"}


def _function_bodies(src):
    for m in _FUNC_DEF.finditer(src):
        if m.group(1) in _NOT_FUNCS:
            continue
        _k, body = _block_after(src, m.end() - 1)
        yield m.group(1), m.group(2), m.start(), body


def _sccs(graph):
    """Tarjan's strongly connected components, iteratively (deep call graphs
    must not overflow *this* stack)."""
    index, low, on, stack, out, counter = {}, {}, set(), [], [], [0]
    for root in graph:
        if root in index:
            continue
        work = [(root, iter(sorted(graph[root])))]
        index[root] = low[root] = counter[0]; counter[0] += 1
        stack.append(root); on.add(root)
        while work:
            v, it = work[-1]
            w = next(it, None)
            if w is not None:
                if w not in index:
                    index[w] = low[w] = counter[0]; counter[0] += 1
                    stack.append(w); on.add(w)
                    work.append((w, iter(sorted(graph[w]))))
                elif w in on:
                    low[v] = min(low[v], index[w])
                continue
            work.pop()
            if work:
                low[work[-1][0]] = min(low[work[-1][0]], low[v])
            if low[v] == index[v]:
                comp = []
                while True:
                    w = stack.pop(); on.discard(w); comp.append(w)
                    if w == v:
                        break
                out.append(comp)
    return out


def recursion_inventory(src):
    """Functions on a call-graph cycle within this file whose parameters and
    body mention no depth guard. An inventory, not a flaw list."""
    funcs = {}
    for name, params, pos, body in _function_bodies(src):
        funcs.setdefault(name, (params, pos, body))
    graph = {n: {c for c in re.findall(r"\b([A-Za-z_]\w*)\s*\(", b[2]) if c in funcs}
             for n, b in funcs.items()}
    found = []
    for comp in _sccs(graph):
        if len(comp) > 1 or comp[0] in graph[comp[0]]:
            for n in comp:
                params, pos, body = funcs[n]
                if not (_DEPTH_GUARD.search(params) or _DEPTH_GUARD.search(body)):
                    found.append({"line": _lineno(src, pos), "function": n, "cycle_size": len(comp)})
    return sorted(found, key=lambda f: f["line"])


_RULES = (_scan_contracts, _scan_alloc_mul, _scan_scanf_narrow, _scan_stride_rewind,
          _scan_negation_unsigned, _scan_narrow_store, _scan_ctype_signed,
          _scan_signed_char)


def scan_text(src):
    # Mask comments ONCE, then scan the masked text WHOLE-FILE (a sink call can
    # span lines): commented-out code can't fire (no noise), and real code that
    # merely looks comment-like (`*out = ...`) is still scanned (no false
    # negatives). Line numbers survive masking (newlines preserved).
    masked = _mask_c_comments(src)
    code_only = _blank_literals(masked)
    orig_lines = src.split("\n")  # as _lineno counts: a form feed is not a line
    hits = []
    for cat, cwe, rx in CHECKS:
        text = masked if rx in READS_LITERALS else code_only
        for m in rx.finditer(text):
            if rx in READS_LITERALS and code_only[m.start(1):m.end(1)] != m.group(1):
                continue  # the call name sat inside a literal: prose, not a call
            line = _lineno(text, m.start())
            hits.append({"line": line, "category": cat, "cwe": cwe,
                         "text": _line_text(orig_lines, line)})
    hits.extend(_scan_format_strings(masked, orig_lines))
    hits.extend(_scan_snprintf_truncation(masked, orig_lines))
    hits.extend(_scan_use_after_free(masked, orig_lines))
    hits.extend(_scan_uninit(masked, orig_lines))
    hits.extend(_scan_precomputed_overflow(masked, orig_lines))
    for rule in _RULES:
        hits.extend(rule(masked, code_only))
    hits.sort(key=lambda h: (h["line"], h["category"]))
    return hits


# C and C++: the sinks above are as real in C++, and reading only `.c` and `.h`
# is how a C++ codebase scans clean (LESSONS #092).
C_SOURCE_EXTS = (".c", ".h", ".cc", ".cpp", ".cxx", ".c++",
                 ".hh", ".hpp", ".hxx", ".h++")


def iter_c_files(paths):
    """Every file to read. A file NAMED is read whatever it is called: skipping
    it for its extension reported nothing, and nothing reads as clean."""
    for p in paths:
        if os.path.isfile(p):
            yield p
        elif os.path.isdir(p):
            for root, _d, files in os.walk(p):
                for f in files:
                    if f.lower().endswith(C_SOURCE_EXTS):
                        yield os.path.join(root, f)


def refusal(paths, files):
    """Why this run cannot report, or None: a scan of nothing is not a clean
    scan (LESSONS #092)."""
    missing = [p for p in paths if not os.path.exists(p)]
    if missing:
        return f"no such path: {', '.join(missing)} — nothing there was scanned"
    if not files:
        return (f"read 0 files under {', '.join(paths)} (looked for "
                f"{' '.join(C_SOURCE_EXTS)}): a scan of nothing is not a clean scan")
    return None


def run(paths, as_json, strict, inventory=()):
    all_hits, by_cat, recursion = [], {}, []
    files = sorted(set(iter_c_files(paths)))
    why = refusal(paths, files)
    if why:
        print(f"error: {why}", file=sys.stderr)
        return 2
    for path in files:
        try:
            src = open(path, encoding="utf-8", errors="replace").read()
        except OSError as e:
            print(f"error: cannot read {path}: {e}", file=sys.stderr)
            return 2
        for h in scan_text(src):
            h["file"] = path
            all_hits.append(h)
            by_cat[h["category"]] = by_cat.get(h["category"], 0) + 1
        if "recursion" in inventory:
            for f in recursion_inventory(_blank_literals(_mask_c_comments(src))):
                f["file"] = path
                recursion.append(f)

    if as_json:
        out = {"files_read": len(files), "total": len(all_hits), "by_category": by_cat,
               "hits": all_hits}
        if "recursion" in inventory:
            out["inventory"] = {"recursion": recursion}
        print(json.dumps(out, indent=2))
    else:
        for h in all_hits:
            print(f"{h['file']}:{h['line']}  [{h['category']}/{h['cwe']}]  {h['text']}")
        if "recursion" in inventory:
            print("\nInventory (not flaws): functions on an unguarded call-graph cycle")
            for f in recursion:
                print(f"{f['file']}:{f['line']}  {f['function']} (cycle of {f['cycle_size']})")
        print(f"\n{len(all_hits)} potential flaw site(s) in {len(files)} file(s) read; by category:")
        for cat, n in sorted(by_cat.items(), key=lambda kv: -kv[1]):
            print(f"    {n:4}  {cat}")
        print("\nTriage each: does the Rust port close it? Record confirmed fixes in DIVERGENCES.md.")
    return 1 if (strict and all_hits) else 0


SELF_TEST_C = r'''
#include <stdio.h>
void bad(char *u, char *dynfmt, char **dst) {
    char buf[16];
    strcpy(buf, u);                     /* unbounded-copy */
    *dst = strcpy(buf, u);              /* unbounded-copy: deref-assign line
                                           starts with '*' but IS code */
    r = "http://x"; q = strcat(p, u);   /* unbounded-copy; the // inside the
                                           string literal is NOT a comment */
    sscanf(u, "%s", buf);               /* unbounded-copy: scanf-family %s */
    memcpy(buf, u, n);                  /* unbounded-copy: memcpy (attacker len) */
    strncpy(buf, u, 8);                 /* strncpy-noterm */
    printf(u);                          /* format-string: arg 0 non-literal */
    fprintf(stderr, "literal %s\n", u); /* SAFE: format arg is a literal */
    fprintf(stderr, dynfmt, u);         /* format-string: arg 1 non-literal */
    int cap = snprintf(buf, 8, "%d", 1);/* SAFE snprintf: return is captured */
    snprintf(buf, 8, "%s", u);          /* snprintf-truncation: return discarded */
    char *p = malloc(n * width);        /* int-overflow-mul */
    *dst = malloc(n * m);               /* int-overflow-mul: deref-assign */
    size_t total = n * w;               /* size computed into a variable... */
    char *pp = malloc(total);           /* int-overflow-mul: malloc(precomputed product) */
    system(cmd);                        /* command-exec */
    execve(path, argv, envp);           /* command-exec: execve */
    if (access(path, R_OK)) {}          /* toctou */
    char *d1 = grab(); free(d1); free(d1);   /* double-free of d1 */
    char *d2 = grab(); free(d2); sink(d2);   /* use-after-free: d2 read after free */
    char *e = grab(); free(e); if (z) { note(); } sink(e); /* UAF across a nested block */
    char *d3 = grab(); free(d3); d3 = 0;     /* SAFE: reassigned after free */
    int *wild;                          /* uninitialized pointer... */
    *wild = 7;                          /* ...deref before write: uninitialized-read */
    char *set; set = pick(); *set = 1;  /* SAFE: assigned before deref */
    /* strcpy(x, y);  in a comment - must be ignored */
    /* printf(old_fmt);  commented-out format call - must be ignored */
    // fprintf(stderr, dynfmt, u);      commented-out too - must be ignored
}
'''


# Each rule added in LESSONS #092, with the shape it was measured on (LPeg 0.12,
# nmapdb, protocols.cc/services.cc) and the near miss it must NOT flag.
SELF_TEST_NMAP = r'''
static int opts_bad (lua_State *L) {
  static const char *op[] = {"wait", "signal", "broadcast"};
  return luaL_checkoption(L, 1, NULL, op);          /* unterminated-list */
}
static int opts_ok (lua_State *L) {
  static const char *const ok[] = {"tcp", "udp", NULL};
  luaL_argerror(L, 1, "invalid option");            /* SAFE: no specifier */
  luaL_argerror(L, 1, "100%% sure");                /* SAFE: escaped percent */
  return luaL_checkoption(L, 2, "tcp", ok);         /* SAFE: terminated */
}
static int bad_msg (lua_State *L) {
  return luaL_argerror(L, 1, "device %s not found"); /* nonformatting-format */
}
typedef struct TTree { unsigned char tag; unsigned short key; int ps; } TTree;
typedef struct Capture { const char *s; short idx; unsigned char kind; } Capture;
static void *newtree (lua_State *L, int len) {
  return lua_newuserdatauv(L, (len - 1) * sizeof(TTree), 1);  /* int-overflow-mul (Lua API) */
}
static void sizes (lua_State *L, int n, size_t *len) {
  char *a = safe_malloc(n * sizeof(int));          /* int-overflow-mul (nbase) */
  char *b = malloc(sizeof(TTree) * n);             /* int-overflow-mul: sizeof first */
  char *c = malloc(*len);                          /* SAFE: a dereference, not a product */
  char *d = malloc(sizeof(int) * 2 + MAXLEN);      /* SAFE: a constant product */
  TTree *t = newtree(L, 2 * n - 1);                /* only with --alloc-func newtree:1 */
}
static void ports (const char *line, char *name, unsigned short *port, int *x) {
  sscanf(line, "%127s %hu", name, port);           /* scanf-narrow-int */
  sscanf(line, "%d 100%%hd", x);                    /* SAFE: %% escapes the h */
}
static void jumps (Instruction *code, int n) {
  int i;
  for (i = 0; i < n; i += sizei(&code[i])) {
    if (code[i].i.code == IJmp) { code[i].i.code = INop; i--; }  /* index-rewind-in-stride-loop */
  }
  for (i = 0; i < n; i += 2) { if (code[i].i.code) i--; }       /* SAFE: constant stride */
}
static void init (lua_Integer ii, size_t len) {
  size_t a = (size_t)(-ii);                         /* negation-to-unsigned */
  size_t b = (size_t)(ii);                          /* SAFE: no negation */
}
static void keys (TTree *t, int idx, unsigned raw) {
  t->key = addtoktable(L, idx);                     /* narrow-field-store */
  t->key = 0;                                       /* SAFE: a constant */
  t->key = (raw >> 4) & 0xffff;                     /* SAFE: masked to fit */
}
static void capidx (Capture *cap, int n) {
  /* the guard must be no more than 3 lines away; keep the masked store above
     out of its reach so each exemption is tested on its own */
  luaL_argcheck(L, 0 <= n && n <= SHRT_MAX, 1, "invalid number");
  cap->idx = n;                                     /* SAFE: range-checked just above */
}
static int mac (lua_State *L, const char *buf, const unsigned char *ubuf) {
  int i = 0;
  if (!isxdigit(buf[i])) return 0;                  /* ctype-signed-char */
  if (!isxdigit((unsigned char)buf[i])) return 0;   /* SAFE: cast */
  return isdigit(ubuf[0]);                          /* SAFE: unsigned char */
}
static int walk (TTree *tree) {                      /* recursion inventory: walk<->walk2 */
  if (tree->tag) return walk2(tree);
  return 0;
}
static int walk2 (TTree *tree) { return walk(tree + 1); }
PUBLIC(int) exported(TTree *tree) { return exported(tree + 1); }   /* a macro-wrapped type */
static void prose (lua_State *L) {
  puts("malloc(n * w) and sscanf(a, \"%hu\", b)");     /* SAFE: a call named in a message */
}
static int guarded (TTree *tree, int depth) {        /* SAFE: depth guard */
  if (depth > 200) return 0;
  return guarded(tree + 1, depth + 1);
}
'''


def _self_test():
    hits = scan_text(SELF_TEST_C)
    cats = {h["category"] for h in hits}
    n = lambda c: sum(1 for h in hits if h["category"] == c)
    fmt_hits = [h for h in hits if h["category"] == "format-string"]
    ok = True

    def check(name, cond):
        nonlocal ok
        print(("PASS" if cond else "FAIL") + f"  {name}")
        ok = ok and cond

    check("flags unbounded-copy", "unbounded-copy" in cats)
    check("flags format-string", "format-string" in cats)
    check("flags int-overflow-mul", "int-overflow-mul" in cats)
    check("flags command-exec", "command-exec" in cats)
    check("flags toctou", "toctou" in cats)
    # Comment masking, both directions: commented-out strcpy must NOT count,
    # while the deref-assign line (`*dst = strcpy(...)`, starts with '*'), the
    # call after a "//"-containing string literal, and the scanf-family %s
    # MUST. 4 real copy sites.
    check("copy sites: deref-assign + string-'//' + sscanf + memcpy scanned, comment ignored",
          n("unbounded-copy") == 5)
    check("memcpy is flagged (the marquee CWE-120 sink)",
          any(h["category"] == "unbounded-copy" and "memcpy" in h["text"] for h in hits))
    check("mul sites: two inline malloc(a*b) + one precomputed malloc(total)",
          n("int-overflow-mul") == 3)
    check("precomputed overflow (t = n*w; malloc(t)) is flagged",
          any(h["category"] == "int-overflow-mul" and "malloc(total)" in h["text"] for h in hits))
    check("execve is flagged as command-exec",
          any(h["category"] == "command-exec" and "execve" in h["text"] for h in hits))
    check("use-after-free caught ACROSS a nested block (brace-depth window)",
          any(h["category"] == "use-after-free" and "sink(e)" in h["text"] for h in hits))
    # The format-string fix (LESSONS #002): only NON-LITERAL format args flag.
    check("format-string flags exactly the 2 real non-literal calls "
          "(literal + commented-out calls ignored)", len(fmt_hits) == 2)
    check("literal-format fprintf/snprintf NOT flagged",
          not any("literal" in h["text"] or '"%d"' in h["text"] for h in fmt_hits))

    # --- new categories (P1 #6) ---
    check("flags strncpy-noterm", n("strncpy-noterm") == 1)
    # snprintf-truncation: the discarded call is flagged; the captured `cap =` is not
    check("snprintf-truncation flags the discarded call", n("snprintf-truncation") >= 1)
    check("snprintf with a captured return is NOT flagged as truncation",
          not any(h["category"] == "snprintf-truncation" and "cap" in h["text"] for h in hits))
    check("flags double-free (free(d1); free(d1))", n("double-free") == 1)
    check("flags use-after-free (d2 used after free)",
          any(h["category"] == "use-after-free" and "d2" in h["text"] for h in hits))
    check("free-then-reassign (d3 = 0) is NOT flagged",
          not any("d3" in h["text"] for h in hits if h["category"] in ("use-after-free", "double-free")))
    check("flags uninitialized-read (wild pointer deref before write)",
          any(h["category"] == "uninitialized-read" and "wild" in h["text"] for h in hits))
    check("pointer assigned before deref (set) is NOT flagged uninitialized",
          not any(h["category"] == "uninitialized-read" and "set" in h["text"] for h in hits))

    # --- multi-line robustness: a call split across lines is still caught ---
    ml = "void f(){ char *p = malloc(count *\n                 width); }"
    check("whole-file scan catches a multi-line malloc(a *\\n b)",
          any(h["category"] == "int-overflow-mul" for h in scan_text(ml)))

    # --- a function NAME inside a string literal is prose, not a call ---
    # LESSONS #064. Both directions, because the obvious fix breaks the second:
    # blanking literals for every check silences `scanf("%s")`, whose evidence
    # IS the literal. Line numbers must survive the blanking too.
    lit = ('void f(char *p){\n'
           '  fprintf(stderr, "%s: can\'t stat() or access() it", p);\n'
           '  char c = \'"\'; puts("strcpy(a, b) and system(x)");\n'
           '  struct stat sb; stat(p, &sb);\n'
           '  sscanf(p, "%s", out);\n'
           '  puts("scanf(%s) and sscanf(b, \\"%s\\", x) are prose");\n'
           '}\n')
    lh = scan_text(lit)
    toc = [h["line"] for h in lh if h["category"] == "toctou"]
    check("a sink named inside a string literal is NOT flagged; the real call is, "
          "on its own line", toc == [4])
    check("no copy/exec sink is read out of a literal (a `'\"'` char literal "
          "does not unbalance the quote tracking)",
          not any(h["category"] in ("command-exec",) or
                  (h["category"] == "unbounded-copy" and h["line"] == 3) for h in lh))
    # LESSONS #064: the scanf check reads literals, so without the call-must-be-
    # code rule it also read `scanf(%s)` INSIDE a message (line 6) — including
    # one after an escaped quote, which is still inside the literal.
    check("scanf(\"%s\") is STILL flagged — its evidence is the literal itself — "
          "and a scanf named inside a message is not",
          [h["line"] for h in lh if h["category"] == "unbounded-copy"] == [5])

    # A form feed — a page break, common in old C — is not a line. Found beside
    # the same bug in audit_unsafe while triaging LESSONS #069/#072's ledger: the
    # hit's line was right and the text shown with it was the line above.
    ff = scan_text("int a;\x0cint b;\nvoid f(char *d, char *s) {\n  strcpy(d, s);\n}\n")
    check("after a form feed, a hit shows its own line's text",
          [(h["line"], h["text"]) for h in ff] == [(3, "strcpy(d, s);")])

    # LESSONS #092: nmap's rules. Each fires on its line and stays quiet on the
    # near miss beside it.
    src = SELF_TEST_NMAP
    nm = scan_text(src)

    def lines_of(cat):
        return sorted({h["line"] for h in nm if h["category"] == cat})

    def line_with(marker):
        return next(i for i, l in enumerate(src.split("\n"), 1) if marker in l)

    check("int-overflow-mul reads ALLOC_FUNCS: lua_newuserdatauv, safe_malloc, "
          "and a sizeof-first malloc; not a dereference or a constant product",
          lines_of("int-overflow-mul") == sorted([
              line_with("int-overflow-mul (Lua API)"), line_with("int-overflow-mul (nbase)"),
              line_with("sizeof first")]))
    check("a file-local allocator is not in the default table",
          line_with("--alloc-func newtree") not in lines_of("int-overflow-mul"))
    saved = dict(ALLOC_FUNCS)
    try:
        extend_tables({"alloc_funcs": {"newtree": 1}})
        check("--config/--alloc-func adds a target's allocator",
              line_with("--alloc-func newtree") in
              [h["line"] for h in scan_text(src) if h["category"] == "int-overflow-mul"])
    finally:
        ALLOC_FUNCS.clear(); ALLOC_FUNCS.update(saved); _compile_tables()
    check("scanf-narrow-int flags %hu and not an escaped %%h",
          lines_of("scanf-narrow-int") == [line_with('"%127s %hu"')])
    check("index-rewind-in-stride-loop flags i-- under a variable stride only",
          lines_of("index-rewind-in-stride-loop") == [line_with("index-rewind-in-stride-loop")])
    check("negation-to-unsigned flags (size_t)(-ii) only",
          lines_of("negation-to-unsigned") == [line_with("negation-to-unsigned")])
    check("narrow-field-store skips constants, masks and range-checked stores",
          lines_of("narrow-field-store") == [line_with("narrow-field-store")])
    check("ctype-signed-char flags a plain char subscript, not a cast or unsigned char",
          lines_of("ctype-signed-char") == [line_with("ctype-signed-char")])
    inv = {f["function"] for f in recursion_inventory(_blank_literals(_mask_c_comments(src)))}
    check("recursion inventory lists the unguarded cycle and not the guarded one",
          inv == {"walk", "walk2", "exported"})
    check("unterminated-list flags the list with no NULL, by name, and only it",
          [h["text"] for h in nm if h["category"] == "unterminated-list"]
          == ['luaL_checkoption(..., op) but op[] ends in "broadcast"'])
    check("nonformatting-format flags the %s luaL_argerror prints as is, only",
          lines_of("nonformatting-format") == [line_with("nonformatting-format")])

    # LESSONS #092: what was READ. nmap's four worst .cc files, named, gave
    # "0 potential flaw site(s)" and exit 0.
    import contextlib, io, tempfile

    def cli(*argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    with tempfile.TemporaryDirectory() as d:
        bad = "void f(char *d, char *s) { strcpy(d, s); }\n"
        for fn in ("engine.cc", "HEADER.HPP", "mod.cpp", "legacy.c", "notes.txt", "gen.inc"):
            open(os.path.join(d, fn), "w").write(bad)
        os.mkdir(os.path.join(d, "empty"))
        rc, out, _ = cli(d, "--json")
        got = json.loads(out)
        check("a directory is walked for C++ as well as C, and no other file",
              {os.path.basename(h["file"]) for h in got["hits"]}
              == {"engine.cc", "HEADER.HPP", "mod.cpp", "legacy.c"} and got["files_read"] == 4)
        rc, out, _ = cli(os.path.join(d, "gen.inc"))
        check("a file named on the command line is read whatever its extension",
              rc == 0 and "1 potential flaw site(s) in 1 file(s) read" in out)
        rc, out, err = cli(os.path.join(d, "empty"))
        check("a run that read no file is exit 2, not a clean scan",
              rc == 2 and "read 0 files" in err and "potential flaw" not in out)
        rc, out, err = cli(os.path.join(d, "legacy.c"), os.path.join(d, "renamed"))
        check("a path that does not exist is exit 2, naming it",
              rc == 2 and "renamed" in err and "potential flaw" not in out)
        rec = os.path.join(d, "legacy.c")
        open(rec, "w").write("int w(int *t)\n{\n  return w(t + 1);\n}\n")
        rc, out, _ = cli(rec, "--inventory", "recursion")
        check("--inventory recursion reports the cycle apart from the hits",
              "w (cycle of 1)" in out and "0 potential flaw site(s)" in out)

    # signed-char-compare, this copy's own rule: the differential found lsof's
    # safestrlen() by hand while nothing here flagged it (LESSONS #023).
    sc = [h for h in scan_text(
        "int len_of(char *sp) {\n"
        "  char c = ' ';\n"
        "  if (*sp < 0x20) return 2;\n"
        "  if ((unsigned char)*sp == 0xff || (unsigned char)*sp > 0x7f) return 4;\n"
        "  if (c > 0x7e) return 1;  /* c < 3 in a comment */\n"
        "  puts(\"c < 3 in a string\");\n"
        "  return 0;\n}\n"
        "struct s { int c; };\nint field(struct s *lf) { return lf->c >= 0; }\n"
        "int plain(int n) { return n < 0x20; }\n") if h["category"] == "signed-char-compare"]
    check("signed-char-compare flags the uncast deref and the char variable, and nothing cast, "
          "commented, quoted, a field, or not a char", [h["line"] for h in sc] == [3, 5])

    print("\nself-test:", "OK" if ok else "FAILED")
    return 0 if ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--strict", action="store_true", help="exit 1 if any hit (for a gate)")
    ap.add_argument("--config", help="JSON extending the contract tables for this target")
    ap.add_argument("--alloc-func", action="append", default=[], metavar="NAME[:ARG]",
                    help="add an allocator whose ARG-th (0-based) argument is a size")
    ap.add_argument("--inventory", action="append", default=[], choices=["recursion"],
                    help="also list functions on an unguarded call-graph cycle")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return _self_test()
    if not args.paths:
        ap.print_usage(sys.stderr)
        print("error: give at least one PATH, or --self-test", file=sys.stderr)
        return 2
    try:
        if args.config:
            with open(args.config, encoding="utf-8") as f:
                extend_tables(json.load(f))
        for spec in args.alloc_func:
            name, _, arg = spec.partition(":")
            extend_tables({"alloc_funcs": {name: int(arg) if arg else 0}})
    except (OSError, ValueError, TypeError, IndexError, AttributeError) as e:
        print(f"error: contract tables: {e}", file=sys.stderr)
        return 2
    return run(args.paths, args.json, args.strict, args.inventory)


if __name__ == "__main__":
    sys.exit(main())
