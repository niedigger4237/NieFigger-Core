#!/usr/bin/env python3
"""Summarize NF572 snapshots. Pass directories with adjacent <dir>.log files."""
import csv
from pathlib import Path
import re
import subprocess
import sys

# Match each sample stack once, in order. A counter may be updated by
# a session, so it takes precedence over general transport attribution.
GROUPS = {
    "replay": ["/mieru/v3/pkg/replay."],
    "metrics": ["/mieru/v3/pkg/metrics.", "/mieru/v3/pkg/metrics/"],
    "session": ["/mieru/v3/pkg/protocol.NewSession", "/mieru/v3/pkg/protocol.newSegmentTree"],
    "buffers": ["sliceForAppend", "/common/buf.", ".(*Session).Write", ".(*Session).Read"],
    "other_mieru": ["/mieru/v3/"],
    "other": [""],
}


def traces(path):
    data = subprocess.check_output(
        ["go", "tool", "pprof", "-traces", "-unit=bytes", "-inuse_space", path],
        text=True)
    totals = dict.fromkeys(GROUPS, 0)
    for trace in re.split(r"(?m)^-+\+-+\n", data):
        match = re.search(r"(?m)^\s*(\d+)B\s+", trace)
        if not match:
            continue
        for group, tokens in GROUPS.items():
            if any(token in trace for token in tokens):
                totals[group] += int(match[1])
                break
    if not sum(totals.values()):
        raise ValueError(f"no inuse samples in {path}")
    return totals.values()


def workers(path):
    data = subprocess.check_output(["go", "tool", "pprof", "-traces", path], text=True)
    return sum(int(re.search(r"(?m)^\s*(\d+)\s+", stack)[1])
               for stack in re.split(r"(?m)^-+\+-+\n", data)
               if "/mieru/v3/pkg/protocol.NewMux.func1" in stack)


out = csv.writer(sys.stdout, lineterminator="\n")
out.writerow(("case,mode,n,phase,seconds,heap_alloc_B,heap_inuse_B,rss_B,goroutines,"
              "sockets,sessions,underlays,cur,prev,udp_cur,udp_prev,groups,counters,"
              "history_entries,history_cap,mux_workers").split(",") +
             [g + "_profile_B" for g in GROUPS])
for name in sys.argv[1:]:
    folder = Path(name)
    lines = folder.with_suffix(".log").read_text().splitlines()
    if lines[-1] != "PASS":
        raise ValueError(f"incomplete measurement in {folder}")
    for line in lines:
        if not line.startswith("NF572,"):
            continue
        fields = line.split(",")[1:]
        phase = fields[2]
        out.writerow([folder.name, *fields, workers(folder / (phase + ".goroutine")),
                      *traces(folder / (phase + ".heap"))])
