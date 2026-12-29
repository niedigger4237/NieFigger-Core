#!/usr/bin/env python3
"""Linux. Run from source/sing-box with a full checkout. Overlays only affect test binaries."""
import csv
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time

DEST = Path(sys.argv[1]).resolve()
DEST.mkdir(parents=True, exist_ok=True)
TAGS = ("with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,"
        "with_clash_api,badlinkname,tfogo_checklinkname0,with_masque")
TARGET = Path("transport/v2raygrpclite/conn.go").resolve()
VARIANTS = ["old", "count", "pool", "both"]
# Balanced position and first-order carryover within each four-block cycle.
ORDERS = ["0132", "1203", "2310", "3021"]
ENV = dict(os.environ, GOMAXPROCS="2", GOWORK="off", GOTOOLCHAIN="local")
for name in ("NF57_CASE", "NF57_LONG", "NF571_MIB", "NF57_N", "NF57_WORKERS"):
    ENV.pop(name, None)


def build():
    def at(rev):
        return subprocess.check_output(
            ["git", "show", rev + ":source/sing-box/transport/v2raygrpclite/conn.go"], text=True)
    old, both = at("ffb62a4^"), at("fdbc09f")
    assert TARGET.read_text() == both
    release = "\tdefer buffer.Release()\n"
    anchor = "\tbuffer := buf.NewSize(6 + varLen + len(b))\n"
    assert old.count(anchor) == both.count(anchor + release) == 1
    sources = [old, both.replace(anchor + release, anchor),
               old.replace(anchor, anchor + release), both]
    for label, source in zip(VARIANTS, sources):
        alt = DEST / (label + ".go")
        alt.write_text(source)
        overlay = DEST / (label + ".json")
        overlay.write_text(json.dumps({"Replace": {str(TARGET): str(alt)}}))
        for pkg, ext in [("./include", "test"), ("./transport/v2raygrpclite", "micro")]:
            subprocess.run(["go", "test", "-c", "-mod=readonly", "-overlay", overlay,
                            "-tags", TAGS, "-ldflags", Path("release/LDFLAGS").read_text().strip(),
                            "-o", DEST / (label + "." + ext), pkg], check=True)
        print("built", label, flush=True)


def throttles():
    stat = Path("/sys/fs/cgroup/cpu.stat")
    if not stat.exists():
        return -1
    return int(dict(l.split() for l in stat.read_text().splitlines()).get("nr_throttled", -1))


def run(label, workload, block, profile=False):
    stem = ("profile-" if profile else "") + f"{workload}-{block}-{label}"
    flags = ["-test.timeout=125s"]
    env = ENV.copy()
    micro = workload == "micro"
    if micro:
        flags += ["-test.run=^$", "-test.bench=^BenchmarkNFS57", "-test.benchtime=300ms",
                  "-test.benchmem"]
    elif workload.startswith("churn"):
        flags += ["-test.run=^TestNFS57Resources$"]
        env.update(NF57_N=workload[5:], NF57_WORKERS="8", NF57_CASE="vless/grpc")
    else:
        size, workers = workload.split("x")
        flags += ["-test.run=^TestNFS571Transfer$"]
        env.update(NF571_MIB=size, NF571_WORKERS=workers)
    if profile:
        flags += ["-test.memprofilerate=65536", "-test.mutexprofilefraction=10",
                  "-test.blockprofilerate=100000"]
        for kind in ["cpu", "mem", "mutex", "block"]:
            flags += [f"-test.{kind}profile={DEST}/{stem}.{kind}"]
    binary = DEST / (label + (".micro" if micro else ".test"))
    start = time.time()
    throttled = throttles()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    with (DEST / (stem + ".log")).open("x") as output:
        subprocess.run([binary, *flags], stdout=output, stderr=subprocess.STDOUT,
                       check=True, env=env, timeout=140)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    return [f"{start:.3f}", f"{time.time():.3f}", throttles() - throttled,
            round(after.ru_utime - before.ru_utime, 4), round(after.ru_stime - before.ru_stime, 4)]


def measure(action):
    cpu = os.environ.get("NF571_CPU", "0,1")
    os.sched_setaffinity(0, set(map(int, cpu.split(","))))
    print("affinity", os.sched_getaffinity(0), flush=True)
    samples = int(os.environ.get("NF571_BLOCKS", "16"))
    profile = action == "profile"
    workloads = {"bench": ["churn1000", "churn5000", "256x1", "256x8"],
                 "profile": ["churn5000", "1024x8"], "micro": ["micro"],
                 "long": ["2048x8"]}[action]
    with (DEST / (action + ".csv")).open("x", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow("workload,block,order,version,start,end,throttles,user_s,system_s".split(","))
        for block in range(1 if profile else samples):
            for i, workload in enumerate(workloads):
                order = ORDERS[(block + i) % len(ORDERS)]
                for pos, index in enumerate(order):
                    label = VARIANTS[int(index)]
                    stats = run(label, workload, block, profile)
                    w.writerow([workload, block, pos, label, *stats])
                    f.flush()
                print(block, workload, flush=True)


if __name__ == "__main__":
    if sys.argv[2] == "build":
        build()
    else:
        measure(sys.argv[2])
