#!/usr/bin/env python3
"""Per-execution cost of QEMU builds on fixed inputs.

    bench.py --qemu 4.2=<qemu-nyx-4.2> --qemu nyx=<bridge build>[::<extra QEMU args>] ... \
        --inputs a.img,b.bin [--execs 2000] [--boots 3] [--json out.json] \
        [every kafl debug argument for the target]

Each arm is a QEMU binary: the QEMU-Nyx 4.2 fork is launched with the kafl
config's qemu_base, a qemu-libafl-bridge build with ptdiff.BRIDGE_BASE. Every
(arm, input) pair is replayed --execs times on --boots fresh boots, boots of
the arms interleaved so that machine drift does not land on one arm. The time
is that of the replay loop only (set_payload + send_payload), boot excluded.

--strace replaces the timing with the syscalls QEMU makes per execution
(one boot per arm and input; the times under strace mean nothing).

Pin to one core type on a hybrid host, e.g. `taskset -c 0-7 bench.py ...`:
the time of an execution differs between P and E cores.
"""
import argparse
import collections
import json
import os
import re
import statistics
import stat
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ptdiff  # noqa: E402
from ptdiff import (ConfigParserBuilder, prepare_working_dir, qemu,  # noqa: E402
                    read_binary_file, settings, update_from_namespace, validate)
from kafl_fuzzer.common.self_check import qemu_is_legacy  # noqa: E402

OWN_ARGS = ("--qemu", "--inputs", "--execs", "--boots", "--json", "--strace")
SYSCALL = re.compile(r'^\d+\s+(\w+)\((?:\d+(?:<[^>]*>)?,\s*([A-Z][A-Z_0-9]+))?')


def parse_args(argv):
    own, rest, i = [], [], 0
    while i < len(argv):
        if argv[i] in OWN_ARGS:
            own.append(argv[i])
            if argv[i] != "--strace":
                own.append(argv[i + 1])
                i += 1
        else:
            rest.append(argv[i])
        i += 1
    ap = argparse.ArgumentParser()
    ap.add_argument("--qemu", action="append", required=True, metavar="NAME=PATH")
    ap.add_argument("--inputs", required=True)
    ap.add_argument("--execs", type=int, default=2000)
    ap.add_argument("--boots", type=int, default=3)
    ap.add_argument("--json")
    ap.add_argument("--strace", action="store_true")
    return ap.parse_args(own), rest


def strace_wrapper(path, log):
    """A qemu_path that runs the binary under strace, except for the frontend's probes."""
    fd, wrapper = tempfile.mkstemp(suffix=".sh")
    os.write(fd, ('#!/bin/sh\ncase "$1" in -version|-device) exec %s "$@";; esac\n'
                  'exec strace -f -o %s %s "$@"\n' % (path, log, path)).encode())
    os.close(fd)
    os.chmod(wrapper, stat.S_IRWXU)
    return wrapper


def syscalls_per_exec(log, execs):
    """Syscall counts over the second half of the replay loop, per execution.

    Both QEMUs enable the perf PT event exactly once per execution: those
    ioctls delimit the window.
    """
    lines = open(log, errors="replace").read().split("\n")
    marks = [i for i, line in enumerate(lines) if "PERF_EVENT_IOC_ENABLE" in line]
    half = execs // 2
    counts = collections.Counter()
    for line in lines[marks[-half]:marks[-1]]:
        m = SYSCALL.match(line)
        if m:
            counts[m.group(1) + (":" + m.group(2) if m.group(2) else "")] += 1
    return {k: v / (half - 1) for k, v in counts.items()}


def run(name, path, legacy_base, input_path, execs, workdir, strace_log=None):
    """One boot: returns (ms per execution, executions flagged pt_overflow)."""
    path, _, extra = path.partition("::")
    qemu_path = strace_wrapper(path, strace_log) if strace_log else path
    settings.update({
        "qemu_path": qemu_path,
        "qemu_base": (legacy_base if qemu_is_legacy(path) else ptdiff.BRIDGE_BASE) + " " + extra,
        "workdir": "%s_%s" % (workdir.rstrip("/"), name),
        "purge": True,
        "resume": False,
    })
    if not prepare_working_dir(settings):
        raise RuntimeError("could not prepare the workdir")
    q = qemu(1337, settings)
    if not q.start():
        raise RuntimeError("qemu failed to start for arm %s" % name)
    try:
        payload = read_binary_file(input_path)[:q.get_payload_limit()]
        overflows = 0
        start = time.monotonic()
        for _ in range(execs):
            q.set_payload(payload)
            overflows += q.send_payload().trashed
        elapsed = time.monotonic() - start
    finally:
        q.shutdown()
        if strace_log:
            os.unlink(qemu_path)
    ptdiff.drop_workdir(settings.workdir)
    return 1000 * elapsed / execs, overflows


def main():
    own, kafl_argv = parse_args(sys.argv[1:])
    args = ConfigParserBuilder()().parse_args(["debug", "--action", "single"] + kafl_argv)
    update_from_namespace(args)
    validate()
    arms = [a.split("=", 1) for a in own.qemu]
    inputs = own.inputs.split(",")
    legacy_base, workdir = settings.qemu_base, settings.workdir

    if own.strace:
        table = {}
        for name, path in arms:
            for inp in inputs:
                log = tempfile.mktemp(suffix=".strace")
                run(name, path, legacy_base, inp, own.execs, workdir, log)
                table[(name, os.path.basename(inp))] = syscalls_per_exec(log, own.execs)
                os.unlink(log)
        for (name, inp), counts in table.items():
            print("\n%s, %s: %.0f syscalls per execution" % (name, inp, sum(counts.values())))
            for k, v in sorted(counts.items(), key=lambda kv: -kv[1])[:16]:
                print("  %8.1f %s" % (v, k))
        if own.json:
            json.dump({"%s|%s" % k: v for k, v in table.items()}, open(own.json, "w"), indent=1)
        return 0

    samples = collections.defaultdict(list)
    for _boot in range(own.boots):
        for inp in inputs:
            for name, path in arms:
                samples[(name, inp)].append(run(name, path, legacy_base, inp, own.execs, workdir))

    ref = arms[0][0]
    out = {}
    print("%-14s %-16s %9s %15s %8s %8s %6s" % ("input", "arm", "ms/exec", "[min - max]", "exec/s",
                                                "vs " + ref, "ovf%"))
    for inp in inputs:
        base = statistics.median(ms for ms, _ in samples[(ref, inp)])
        for name, _path in arms:
            ms = [m for m, _ in samples[(name, inp)]]
            med = statistics.median(ms)
            ovf = 100 * sum(o for _, o in samples[(name, inp)]) / (own.execs * own.boots)
            print("%-14s %-16s %9.2f %15s %8.0f %7.2fx %6.1f" % (
                os.path.basename(inp), name, med, "[%.2f - %.2f]" % (min(ms), max(ms)),
                1000 / med, med / base, ovf))
            out["%s|%s" % (name, os.path.basename(inp))] = {"ms": ms, "overflow_pct": ovf}
    if own.json:
        json.dump(out, open(own.json, "w"), indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
