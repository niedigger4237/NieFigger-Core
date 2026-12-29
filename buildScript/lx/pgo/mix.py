"""Run the opt-in Linux workload offline, one fresh process per role."""
import argparse
import csv
import os
from pathlib import Path
import subprocess as sp
import time

roles = {"wireguard": "", "masque-h2": "", "masque-h3": "", "dns": "", "route": "",
         "vless": "vless", "xhttp": "vless/xhttp", "hy2": "hysteria2", "tuic": "tuic"}
columns = ("variant,load,pair,role,ops,scale,setup_us,work_us,stop_us,cpu_us,"
           "bytes,allocs,gc,pause_ns,heap_B,inuse_B,maxrss_KiB,goroutines").split(",")


def batch(folder, variant, load, pair, mode):
    directory = folder / f"{mode}-{variant}-{load}-{pair}"
    directory.mkdir()
    barrier = time.time_ns() + 750_000_000
    processes = []
    try:
        for name, stream in roles.items():
            pkg = "include" if stream else name.split("-")[0]
            binary = folder / variant / (pkg + ".test")
            prefix = directory / name
            args = [str(binary), "-test.run=^TestNFS65", "-test.timeout=90s"]
            if mode in ("train", "profile"):
                args += ["-test.cpuprofile=" + str(prefix) + ".cpu"]
            if mode == "profile":
                args += ["-test." + kind + "profile=" + str(prefix) + "." + kind
                         for kind in ("mutex", "block", "mem")]
            if mode == "trace":
                args = ["strace", "-f", "-c", "-o", str(prefix) + ".sys"] + args
            env = dict(os.environ, GOMAXPROCS="2", NF65_LOAD=load, NF65_STREAM=stream, NF65_MASQUE=name,
                       NF65_AT=str(barrier))
            log = prefix.with_suffix(".log")
            with log.open("wb") as out:
                p = sp.Popen(args, env=env, stdout=out, stderr=sp.STDOUT)
            processes.append((p, log))
        rows = []
        for p, log in processes:
            if p.wait(timeout=100):
                raise RuntimeError(f"{log}: {log.read_text()[-800:]}")
            for line in log.read_text().splitlines():
                if line.startswith("NF65,"):
                    rows.append([variant, load, pair, *line.split(",")[1:]])
        expected = {"wireguard", "masque-h2", "masque-h3", "dns", "route",
                    "vless", "vless/xhttp", "hysteria2", "tuic"}
        if len(rows) != len(expected) or {row[3] for row in rows} != expected:
            raise RuntimeError("incomplete matrix")
        return rows
    finally:
        for p, _ in processes:
            if p.poll() is None:
                p.kill()
                p.wait()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("mode", choices=["train", "measure", "trace", "profile"])
    args = parser.parse_args()
    folder = args.folder.resolve()
    mode = args.mode
    train = mode == "train"
    with (folder / (mode + ".csv")).open("x") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(columns)
        for pair in range(1, 6 if mode == "measure" else 2):
            for load in (["train"] if train else (["holdout", "small"] if mode == "measure" else ["holdout"])):
                variants = ["off"] if train else ["off", "pgo"]
                if (pair % 2 == 0) != (load == "small"):
                    variants.reverse()
                for variant in variants:
                    print(mode, pair, variant, load, flush=True)
                    w.writerows(batch(folder, variant, load, pair, mode))
                    f.flush()
    if train:
        cpu = sorted((folder / "train-off-train-1").glob("*.cpu"))
        if len(cpu) != len(roles):
            raise RuntimeError("incomplete training profile")
        sp.run(["go", "tool", "pprof", "-proto", "-output=" + str(folder / "train.pprof"), *cpu], check=True)


if __name__ == "__main__":
    main()
