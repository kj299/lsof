#!/usr/bin/env python3
"""Scaling gate — does lsof-rs's cost grow no faster than THREAT-MODEL.md §2b says?

`resource_gate.py` compares peak memory with the C at one load, and a ratio at
one size cannot see growth: a port whose cost is quadratic in the descriptors
one process holds passes at 40 of them (porting-kit LESSONS #093). Any local
user chooses these sizes, and lsof is often run by someone else, as root.

One axis at a time, this hands the command to the kit's `scale_check.py` with
the bound declared for the axis, and a generator that makes what the axis counts
just before each size is run and takes away the size before it. Only one is ever
alive: `-i`, `+E` and `-K` read the whole host, so with every size held at once
each run cost the same and any growth read as none. `--measure` judges nothing and prints the C's growth and
then the port's, which is how a bound above linear is shown to be the C's too.

An axis is a size the untrusted side chooses:

  fds       descriptors one process holds             -p PID
  sockets   UDP sockets one process holds             -a -i -p PID
  maps      files one process has mapped              -p PID
  tasks     threads of one process                    -a -K -p PID
  pipes     pipes one process holds, with +E, which   +E -p PID
            looks for each one's other end
  names     path arguments                            NAME...
  pids      ids given to -p                           -p N,N,...
  dir       entries of a directory given to +d        +d DIR

Usage:
  scale_gate.py --rust PATH [--axis NAME]...
  scale_gate.py --rust PATH --oracle PATH --measure [--axis NAME]...
  scale_gate.py --self-test
Exit: 0 = every axis within its bound; 1 = one is not, or could not be measured
(a fixture that could not be made included); 2 = usage.
"""
from __future__ import annotations

import argparse
import os
import resource
import shlex
import signal
import subprocess
import sys
import tempfile
import time

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SCALE_CHECK = os.path.join(REPO, "porting-kit", "harnesses", "scaling", "scale_check.py")

# A holder makes N of something, says so, and lives until its stdin ends: a FIFO
# this gate holds open, so no holder outlives it however it dies.
WAIT = "\nprint('ready', flush=True)\nsys.stdin.read()\n"
HOLDERS = {
    "fds": "import os,sys\nn=int(sys.argv[1])\n"
           "keep=[os.open(sys.argv[2], os.O_RDONLY) for _ in range(n)]",
    "sockets": "import socket,sys\nn=int(sys.argv[1])\nkeep=[]\n"
               "for _ in range(n):\n"
               "    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('127.0.0.1',0)); keep.append(s)",
    # Alternate pages, so the kernel cannot merge neighbours into one entry.
    "maps": "import mmap,os,sys\nn=int(sys.argv[1])\nfd=os.open(sys.argv[2],os.O_RDONLY)\n"
            "keep=[mmap.mmap(fd,4096,mmap.MAP_PRIVATE,mmap.PROT_READ,offset=4096*(i%2*2)) for i in range(n)]",
    "tasks": "import sys,threading,time\nn=int(sys.argv[1])\nthreading.stack_size(65536)\n"
             "for _ in range(n):\n    threading.Thread(target=time.sleep,args=(3600,),daemon=True).start()",
    "pipes": "import os,sys\nn=int(sys.argv[1])\nkeep=[os.pipe() for _ in range(n//2)]",
}

# axis: (sizes, arguments, time exponent, memory exponent). The bounds are the
# rows of THREAT-MODEL.md §2b; change them together.
AXES = {
    "fds": ((1000, 4000, 16000), "-p {pid}", 1.0, 1.0),
    "sockets": ((1000, 4000, 16000), "-a -i -p {pid}", 1.0, 1.0),
    "maps": ((1000, 4000, 16000), "-p {pid}", 1.0, 1.0),
    "tasks": ((500, 1000, 2000), "-a -K -p {pid}", 2.0, 1.0),
    "pipes": ((1000, 4000, 16000), "+E -p {pid}", 1.0, 1.0),
    "names": ((4000, 8000, 16000), "-- {list}", 1.0, 1.0),
    "pids": ((20000, 80000, 320000), "{list}", 1.0, 1.0),
    "dir": ((8000, 32000, 128000), "+d {dir}", 1.0, 1.0),
}


class Unmade(Exception):
    """A fixture this host cannot make: no measurement, so never a pass."""


def holder(axis, n, work, stdin=subprocess.PIPE):
    data = os.path.join(work, "data")
    if not os.path.exists(data):
        with open(data, "wb") as f:
            f.write(b"\0" * 4096 * 4)
    p = subprocess.Popen([sys.executable, "-c", HOLDERS[axis] + WAIT, str(n), data],
                         stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if p.stdout.readline() != b"ready\n":
        p.kill()
        raise Unmade(f"{axis}: a process with {n} could not be made: "
                     f"{p.stderr.read().decode(errors='replace').strip()[-200:]}")
    return p


def fixture(axis, n, work, stdin=subprocess.PIPE):
    """-> (the holder process or None, the arguments for this size)."""
    args = AXES[axis][1]
    if axis in HOLDERS:
        p = holder(axis, n, work, stdin)
        return p, args.format(pid=p.pid)
    if axis == "pids":
        # Above any pid the kernel gives out, so each is looked for and none found.
        # In several -p, since one argument may be no longer than 128 KiB.
        ids = [str(2 ** 22 + 1 + i) for i in range(n)]
        return None, " ".join("-p " + ",".join(ids[i:i + 4000]) for i in range(0, n, 4000))
    d = os.path.join(work, f"{axis}.{n}")
    os.mkdir(d)
    for i in range(n):
        open(os.path.join(d, f"f{i}"), "w").close()
    return None, args.format(dir=shlex.quote(d), list=f"{shlex.quote(d)}/*")


def swap(axis, n, work, out):
    """scale_check's --gen: end the last size's holder, make this size, and write
    the arguments that name it to `out`."""
    last = os.path.join(work, "holder")
    if os.path.exists(last):
        pid = int(open(last).read())
        os.kill(pid, signal.SIGKILL)
        while os.path.exists(f"/proc/{pid}"):
            time.sleep(0.01)
        os.unlink(last)
    with open(os.path.join(work, "alive"), "rb") as alive:
        p, args = fixture(axis, n, work, alive)
    if p:
        with open(last, "w") as f:
            f.write(str(p.pid))
    with open(out, "w") as f:
        # A command line may be as long as a quarter of the stack limit, and
        # 6 MiB at most: 320,000 ids are 2.5 MiB, past the usual 2.
        if axis == "pids":
            f.write("ulimit -s 32768 || exit 3\n")
        # -w: no warnings; exit 1 is "something named was not found".
        f.write(f'"$LSOF" -w {args}\n[ $? -le 1 ]\n')


def run_axis(axis, oracle, rust, measure):
    sizes, _args, time_exp, mem_exp = AXES[axis]

    def scale(binary, *bounds):
        with tempfile.TemporaryDirectory(prefix="lsof-scale-") as work:
            fifo = os.path.join(work, "alive")
            os.mkfifo(fifo)
            alive = os.open(fifo, os.O_RDWR)
            try:
                gen = [sys.executable, os.path.abspath(__file__), "--swap", axis, "{n}", work, "{input}"]
                return subprocess.run(
                    [sys.executable, SCALE_CHECK, "--sizes", ",".join(map(str, sizes)),
                     "--gen", " ".join(gen), "--cmd", f"LSOF={shlex.quote(binary)} sh {{input}}",
                     "--repeat", "5", "--timeout", "60", *bounds]).returncode
            finally:
                os.close(alive)
    if measure:
        return scale(oracle, "--measure") or scale(rust, "--measure")
    return scale(rust, "--time-exp", str(time_exp), "--mem-exp", str(mem_exp))


def self_test():
    ok = True

    def check(name, cond):
        nonlocal ok
        print(("PASS" if cond else "FAIL") + f"  {name}")
        ok = ok and cond

    # Each fixture holds as many as it says, counted by the kernel.
    with tempfile.TemporaryDirectory() as work:
        def count(axis, n, of):
            p, _args = fixture(axis, n, work)
            try:
                return of(f"/proc/{p.pid}")
            finally:
                p.stdin.close()
                p.wait()

        def links(prefix):
            def of(proc):
                seen = [os.readlink(f"{proc}/fd/{fd}") for fd in os.listdir(proc + "/fd")]
                return sum(s.startswith(prefix) for s in seen)
            return of
        data = os.path.realpath(os.path.join(work, "data"))
        check("fds: 50 descriptors of the file", count("fds", 50, links(data)) == 50)
        check("sockets: 50 sockets", count("sockets", 50, links("socket:")) == 50)
        # stdin, stdout and stderr are pipes too.
        check("pipes: 50 pipe ends", count("pipes", 50, links("pipe:")) - 3 == 50)
        check("maps: 50 entries, none merged",
              count("maps", 50, lambda p: open(p + "/maps").read().count(data)) == 50)
        check("tasks: 50 threads beside the first",
              count("tasks", 50, lambda p: len(os.listdir(p + "/task"))) == 51)
        _p, args = fixture("dir", 7, work)
        check("dir: 7 entries", len(os.listdir(args.split()[-1])) == 7)
        check("pids: 7 of them", fixture("pids", 7, work)[1].count(",") == 6)
        # A size's holder is gone once the next is made, so sizes never add up.
        os.mkfifo(os.path.join(work, "alive"))
        alive = os.open(os.path.join(work, "alive"), os.O_RDWR)
        out = os.path.join(work, "args")

        def held():
            return int(open(os.path.join(work, "holder")).read())
        subprocess.run([sys.executable, os.path.abspath(__file__), "--swap", "fds", "9", work, out], check=True)
        first = held()
        subprocess.run([sys.executable, os.path.abspath(__file__), "--swap", "fds", "5", work, out], check=True)
        second = held()
        check("a new size ends the one before, and its arguments name the new holder",
              not os.path.exists(f"/proc/{first}") and links(data)(f"/proc/{second}") == 5
              and f"-p {second}" in open(out).read())
        os.close(alive)
        for _ in range(500):
            if not os.path.exists(f"/proc/{second}"):
                break
            time.sleep(0.01)
        check("a holder ends when the gate does", not os.path.exists(f"/proc/{second}"))
    # A command that fails is not a fast one.
    check("a binary that cannot run fails the axis",
          run_axis("pids", None, "/nonexistent/lsof", False) == 1)
    print("\nself-test:", "OK" if ok else "FAILED")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--oracle")
    ap.add_argument("--rust")
    ap.add_argument("--axis", action="append", choices=sorted(AXES))
    ap.add_argument("--measure", action="store_true", help="print both sides' growth, judge nothing")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--swap", nargs=4, metavar=("AXIS", "N", "WORK", "OUT"), help=argparse.SUPPRESS)
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    if a.swap:
        axis, n, work, out = a.swap
        try:
            swap(axis, int(n), work, out)
        except Unmade as e:
            sys.exit(f"error: {e}")
        return 0
    if not a.rust or (a.measure and not a.oracle):
        ap.error("--rust is required, and --oracle with --measure")
    # The descriptor axes need more than the usual 1024.
    _soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    bad = []
    for axis in a.axis or AXES:
        print(f"== {axis}: lsof {AXES[axis][1]}", flush=True)
        if run_axis(axis, a.oracle and os.path.abspath(a.oracle), os.path.abspath(a.rust), a.measure):
            bad.append(axis)
    print(f"scale_gate: {len(a.axis or AXES)} axes, " + (f"FAILED: {', '.join(bad)}" if bad else "all within bounds"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
