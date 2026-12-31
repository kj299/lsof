# Resource bounds: gating time and memory on untrusted input

A differential compares answers. It does not see that the port took 270 s and the
C 0.17 s, as nmap's port did on 1.8 MB of JSON (the nmap line's entry 040), and
neither does a fuzzer whose inputs are small. The rule:
**declare how cost may grow with each size an attacker controls, then measure
it**, in a release build, by wall clock and peak RSS (LESSONS #093).

1. **List the axes in `THREAT-MODEL.md` §2b.** One row per size, not per entry
   point: bytes of the input, items in it, distinct keys, nesting, a count given
   on the command line, the length of a line. For each, the exponent (1 =
   linear) or the ceiling at which the port refuses.
2. **One `scale_check.py` run per row**, over sizes that span 16x or more:

       harnesses/scaling/scale_check.py \
         --gen  'python3 oracle/gen_scale.py keys {n} > {input}' \
         --cmd  './target/release/port sort < {input}' \
         --oracle-cmd './oracle/oracle sort < {input}' \
         --sizes 25000,100000,400000 --time-exp 1 --mem-exp 1

   Shape each generator by the worst case: many distinct keys, long runs of one
   byte, everything nested as deep as the port allows. The worked reference
   is `lsof-rs/differential/scale_gate.py`, whose sizes are live fixtures (open
   descriptors, mappings, threads) rather than bytes of a file.
3. **Declare the exponent; do not only copy the C's.** C can be quadratic, or
   exponential (the primary line's entry 067). Where the port keeps a cost above linear because
   the C has it, the threat model says so and says what it means for a caller.
4. **"Yields" is not "bounded".** Code that pre-empts or meters itself still
   needs this: a meter counts what it was told to count.

What it cannot see: a shape nobody listed, and a cost below `--min-time` at the
sizes given (it says UNMEASURABLE, and that fails). A peak that never exceeds
twice start-up's is reported as an amount, not a rate.
