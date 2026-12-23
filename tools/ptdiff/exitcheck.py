#!/usr/bin/env python3
"""How QEMU builds report every way an execution can end.

    exitcheck.py --qemu [NAME=]<qemu binary> [--qemu ...] \
        [every kafl debug argument for the exit_test target, e.g. -t 1]

The target is kafl.targets linux-user/exit_test: its agent ends the execution
as the first payload byte says (CASES below). Each case is sent twice, then a
plain release, which must come back regular with the edge count of the
releases before it: the guest was restored. A QEMU that dies or stops answering
on a case (reported as "none: <why>") is booted again for the next one.

Prints, per case and arm, the exit reason the frontend saw, the text of the
aux buffer's misc area for a crash and the verdict against CASES. The exit
code is the number of failed cases.

Arms are launched as in bench.py: the QEMU-Nyx 4.2 fork with the kafl config's
qemu_base, a qemu-libafl-bridge build with ptdiff.BRIDGE_BASE.
"""
import argparse
import os
import select
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ptdiff  # noqa: E402
from ptdiff import (ConfigParserBuilder, prepare_working_dir, qemu,  # noqa: E402
                    settings, update_from_namespace, validate)
from kafl_fuzzer.common.self_check import qemu_is_legacy  # noqa: E402

RELEASE = b"R"
# (payload byte, what the agent does, expected exit reason, expected text in the crash message)
CASES = (
    (b"P", "HYPERCALL_KAFL_PANIC(1)", "crash", "PANIC IN USER MODE!"),
    (b"E", "HYPERCALL_KAFL_PANIC_EXTENDED", "crash", "exit_test: extended panic"),
    (b"K", "HYPERCALL_KAFL_KASAN", "kasan", ""),
    (b"B", "busy loop in ring 3", "timeout", ""),
    (b"S", "pause() forever, vCPU idle", "timeout", ""),
    (b"o", "kernel panic, kernel.panic=-1", "crash", ""),  # sysrq crash, panic() reboots
    # A stock kernel spins in panic() for good: nothing tells the host but the clock.
    # A crash here means the restore left kernel.panic=-1 of the case above in place.
    (b"O", "kernel panic", "timeout", ""),
    (b"r", "reboot(RB_AUTOBOOT)", "crash", ""),
    (b"t", "reboot by triple fault", "crash", ""),
    (b"p", "reboot(RB_POWER_OFF)", "crash", ""),
    (b"h", "reboot(RB_HALT_SYSTEM)", "timeout", ""),
    (b"z", "suspend to RAM", "crash", ""),
)


class Arm:
    def __init__(self, name, path, legacy_base, workdir):
        self.name, self.path, self.legacy_base = name, path, legacy_base
        self.workdir = "%s_%s" % (workdir.rstrip("/"), name)
        self.q = None

    def boot(self):
        settings.update({
            "qemu_path": self.path,
            "qemu_base": self.legacy_base if qemu_is_legacy(self.path) else ptdiff.BRIDGE_BASE,
            "workdir": self.workdir,
            "purge": True,
            "resume": False,
        })
        if not prepare_working_dir(settings):
            raise RuntimeError("could not prepare the workdir")
        self.q = qemu(1337, settings)
        if not self.q.start():
            raise RuntimeError("qemu failed to start for arm %s" % self.name)
        # A QEMU that misses the end of an execution must not hang the check.
        self.q.control.settimeout(5 + 5 * settings.timeout_hard)

    def execute(self, payload):
        """Returns (exit reason, crash message, edges, seconds); edges is None without a result."""
        try:
            self.q.set_payload(payload)
            res = self.q.send_payload()
            # The frontend takes a closed socket for an answer, and reads a stale result.
            # After the ping-pong, only the end of the stream makes the socket readable.
            if select.select([self.q.control], [], [], 0)[0]:
                raise OSError("QEMU exited")
        except OSError as e:  # socket.timeout included
            self.q.shutdown()
            self.boot()
            return "none: %s" % e, "", None, 0.0
        msg = ""
        if res.exit_reason in ("crash", "kasan"):
            msg = self.q.qemu_aux_buffer.get_misc_buf().decode("latin-1").strip()
        return res.exit_reason, msg, sum(1 for b in res.copy_to_array() if b), res.performance


def check(arm):
    """Rows of (case, expected, reason, seconds, message, restore verdict, passed)."""
    arm.boot()
    base = [arm.execute(RELEASE) for _ in range(3)]
    edges = base[0][2]
    ok = all(r[0] == "regular" and r[2] == edges for r in base) and bool(edges)
    rows = [("release x3", "regular", "/".join(sorted({r[0] for r in base})), base[-1][3], "",
             "edges " + "/".join(str(r[2]) for r in base), ok)]
    for byte, what, expect, expect_msg in CASES:
        # Twice in a row: the second one starts from the restore after an abnormal end.
        runs = [arm.execute(byte) for _ in range(2)]
        _, msg, answered, secs = runs[1]
        after = arm.execute(RELEASE)
        restored = after[0] == "regular" and after[2] == edges
        rows.append((what, expect, "/".join(sorted({r[0] for r in runs})), secs, msg,
                     "QEMU restarted" if answered is None else "ok" if restored else
                     "%s, edges %s != %s" % (after[0], after[2], edges),
                     all(r[0] == expect and expect_msg in r[1] for r in runs) and restored))
    arm.q.shutdown()
    return rows


def main():
    own, kafl_argv, argv = [], [], sys.argv[1:]
    while argv:
        (own if argv[0] == "--qemu" else kafl_argv).extend(argv[:2] if argv[0] == "--qemu" else argv[:1])
        argv = argv[2:] if argv[0] == "--qemu" else argv[1:]
    ap = argparse.ArgumentParser()
    ap.add_argument("--qemu", action="append", required=True, metavar="[NAME=]PATH")
    own = ap.parse_args(own)
    args = ConfigParserBuilder()().parse_args(["debug", "--action", "single"] + kafl_argv)
    update_from_namespace(args)
    validate()
    legacy_base, workdir = settings.qemu_base, settings.workdir

    failed = 0
    for spec in own.qemu:
        name, _, path = spec.rpartition("=")
        arm = Arm(name or os.path.basename(path), path, legacy_base, workdir)
        rows = check(arm)
        print("\n== %s: %s" % (arm.name, path))
        print("%-30s %-8s %-18s %5s  %-17s %-4s %s" % ("case", "expect", "got", "sec", "next release",
                                                       "", "crash message"))
        for what, expect, reason, secs, msg, restore, ok in rows:
            print("%-30s %-8s %-18s %5.2f  %-17s %-4s %s" % (what, expect, reason, secs, restore,
                                                             "pass" if ok else "FAIL", msg))
            failed += not ok
        ptdiff.drop_workdir(arm.workdir)  # with its RAM-sized snapshot, failed or not
    return failed


if __name__ == "__main__":
    sys.exit(main())
