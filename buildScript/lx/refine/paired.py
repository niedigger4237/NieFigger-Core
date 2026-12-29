#!/usr/bin/env python3
"""Reduce closed blocks from grpc.py without dropping slow observations."""
from collections import defaultdict
import csv
import math
from pathlib import Path
from statistics import median
import sys

src, dest = map(Path, sys.argv[1:])
dest.mkdir(parents=True, exist_ok=True)


def save(filename, rows):
    with (dest / filename).open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def metrics(key):
    for row in csv.DictReader((src / (key + ".csv")).open()):
        workload, block, version = [row[k] for k in ("workload", "block", "version")]
        lines = (src / f"{workload}-{block}-{version}.log").read_text().splitlines()
        assert lines[-1] == "PASS"
        if key == "micro":
            for line in lines:
                if line.startswith("BenchmarkNFS571"):
                    fields = line.split()
                    yield dict(row, size=fields[0].split("/")[1].split("-")[0],
                               ns=fields[2], allocated=fields[6], allocs=fields[8])
            continue
        data, = [l.split(",") for l in lines if l.startswith(("NF57,", "NF571,"))]
        if data[0] == "NF57":
            assert workload == "churn" + data[2] and data[3] == "8"
            assert any(l.startswith("NF57C,") and ",500ms," in l and l.endswith(",0") for l in lines)
            allocs, allocated, p50, p95, speed = data[-5:]
        else:
            assert workload == data[1] + "x" + data[2]
            speed, p50, p95, allocated, allocs = data[3:8]
        yield dict(row, MiB_s=speed, p50_us=p50, p95_us=p95, bytes_per_op=allocated,
                   allocs_per_op=allocs)


def effects(blocks):
    # Paired percentage ratios on the same workload and block. Factor
    # effects average the two conditional ratios on a log scale.
    results = defaultdict(list)
    for sample in blocks:
        x = {r["version"]: float(r["MiB_s"]) for r in sample}
        a, b, c, d = (x[k] for k in ("old", "count", "pool", "both"))
        for key, value in [("count/old", b/a), ("pool/old", c/a), ("both/old", d/a),
                           ("both/count", d/b), ("both/pool", d/c),
                           ("count_factor", math.sqrt((b/a)*(d/c))),
                           ("pool_factor", math.sqrt((c/a)*(d/b)))]:
            results[key].append(100*(value-1))
    for key, changes in results.items():
        # Conservative two-sided nonparametric median interval (sign test).
        n = len(changes)
        k, tail = 0, 0
        while tail + math.comb(n, k) <= 0.025 * 2**n:
            tail += math.comb(n, k)
            k += 1
        changes.sort()
        yield dict(effect=key, blocks=n, faster=sum(v > 0 for v in changes),
                   median_pct=round(median(changes), 3),
                   low_pct=round(changes[k-1], 3) if k else "",
                   high_pct=round(changes[n-k], 3) if k else "",
                   nominal_coverage=round(100*(1-2*tail/2**n), 3) if k else "")


observations = list(metrics("bench")) + list(metrics("long"))
save("grpc.csv", observations)
save("micro.csv", list(metrics("micro")))
paired = []
summary = []
for workload in dict.fromkeys(row["workload"] for row in observations):
    blocks = defaultdict(list)
    for row in observations:
        if row["workload"] == workload:
            blocks[row["block"]].append(row)
    for group in blocks.values():
        assert len(group) == 4 and len({row["version"] for row in group}) == 4
    for view in ("all", "unthrottled"):
        groups = [group for group in blocks.values() if view == "all" or
                  all(int(row["throttles"]) == 0 for row in group)]
        if not groups:
            continue
        paired.extend(dict(workload=workload, view=view, **e) for e in effects(groups))
        for version in ("old", "count", "pool", "both"):
            rows = [row for g in groups for row in g if row["version"] == version]
            values = {k: round(median(float(r[k]) for r in rows), 3)
                      for k in ("MiB_s", "p50_us", "p95_us", "bytes_per_op", "allocs_per_op")}
            summary.append(dict(workload=workload, view=view, version=version, n=len(rows), **values))
save("effects.csv", paired)
save("medians.csv", summary)
