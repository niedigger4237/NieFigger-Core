#!/usr/bin/env python3
"""Aggregate inclusive stack samples for each instrumented grpc.py run."""
from collections import Counter
import csv
from pathlib import Path
import re
import subprocess
import sys

# Columns overlap: a single HTTP/2 stack may also include GunConn.Write.
CATEGORIES = {
    "memmove": ["runtime.memmove"],
    "syscall": ["syscall/linux.Syscall6"],
    "gun_write": ["v2raygrpclite.(*GunConn).Write\n"],
    "gun_buffer": ["v2raygrpclite.(*GunConn).WriteBuffer"],
    "pool": ["sync.(*Pool)."],
    "buffer_allocator": ["/common/buf.(*defaultAllocator)."],
    "http2": ["/http2."],
    "cond": ["sync.(*Cond).Wait"],
    "select": ["runtime.selectgo"],
    "gc": ["runtime.gcBgMarkWorker", "runtime.gcAssistAlloc"],
}


def scan(profile, unit, flags):
    output = subprocess.check_output(
        ["go", "tool", "pprof", "-traces", "-unit=" + unit, *flags, profile], text=True)
    suffix = "B" if unit == "bytes" else "ns"
    totals = Counter()
    for stack in re.split(r"(?m)^-+\+-+\n", output):
        match = re.search(r"(?m)^\s*(\d+)" + suffix + r"\s+", stack)
        if not match:
            continue
        value = int(match[1])
        totals["total"] += value
        for name, tokens in CATEGORIES.items():
            if any(token in stack for token in tokens):
                totals[name] += value
    if not totals["total"]:
        raise ValueError(f"empty profile {profile}")
    return [totals[k] for k in ["total", *CATEGORIES]]


src = Path(sys.argv[1])
out = csv.writer(sys.stdout, lineterminator="\n")
out.writerow(["workload", "version", "sample", "total", *CATEGORIES])
for row in csv.DictReader((src / "profile.csv").open()):
    root = "profile-{workload}-{block}-{version}.".format(**row)
    for ext, kind, unit, flags in [
        ("cpu", "cpu_ns", "ns", []),
        ("mem", "alloc_space_B", "bytes", ["-alloc_space"]),
        ("mem", "inuse_space_B", "bytes", ["-inuse_space"]),
        ("mutex", "mutex_ns", "ns", []),
        ("block", "block_ns", "ns", []),
    ]:
        out.writerow([row["workload"], row["version"], kind,
                      *scan(src / (root + ext), unit, flags)])
