"""Measure CLI launch through the first SOCKS greeting and clean SIGTERM."""
import csv
import json
from pathlib import Path
import signal
import os
import select
import socket
import subprocess as sp
import sys
import time

lab = Path(sys.argv[1]).resolve()


def run(variant):
    binary = lab / variant / "nf"
    config = lab / "local.json"
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        address = s.getsockname()
    config.write_text(json.dumps({
        "log": {"level": "info"},
        "inbounds": [{"type": "socks", "listen": address[0], "listen_port": address[1]}],
        "outbounds": [{"type": "direct"}],
    }))
    start = time.perf_counter_ns()
    p = sp.Popen([binary, "run", "-c", config], cwd=lab, stdout=sp.PIPE, stderr=sp.STDOUT)
    try:
        while p.poll() is None and time.perf_counter_ns() - start < 5_000_000_000:
            try:
                sock = socket.create_connection(address, timeout=1)
            except ConnectionRefusedError:
                time.sleep(0.0005)
                continue
            with sock:
                sock.sendall(bytes([5, 1, 0]))
                if sock.recv(2, socket.MSG_WAITALL) != bytes([5, 0]):
                    raise RuntimeError("SOCKS greeting failed")
                ready = time.perf_counter_ns()
            break
        else:
            raise RuntimeError("no valid greeting")
        # A listener can accept before instance.Start has completed.
        # Keep the readiness and shutdown intervals disjoint.
        data = b""
        while b"sing-box started (" not in data:
            if not select.select([p.stdout], [], [], 5)[0]:
                raise RuntimeError("missing start confirmation")
            chunk = os.read(p.stdout.fileno(), 4096)
            if not chunk:
                raise RuntimeError("early exit")
            data += chunk
        time.sleep(0.05)
        fd = os.pidfd_open(p.pid)
        try:
            stop = time.perf_counter_ns()
            p.send_signal(signal.SIGTERM)
            readable, _, _ = select.select([fd], [], [], 5)
            finished = time.perf_counter_ns()
            if not readable or p.wait() != 0:
                raise RuntimeError("unexpected exit")
        finally:
            os.close(fd)
        return [binary.stat().st_size, (ready - start) // 1000, (finished - stop) // 1000]
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()


with (lab / "cli.csv").open("x") as f:
    out = csv.writer(f, lineterminator="\n")
    out.writerow(["pair", "variant", "size_B", "start_us", "stop_us"])
    for i in range(21):
        for v in (["off", "pgo"] if i % 2 else ["pgo", "off"]):
            result = run(v)
            if i:
                out.writerow([i, v, *result])
