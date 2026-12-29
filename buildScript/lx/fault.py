#!/usr/bin/env python3
"""Run only under unshare -n. No host interface, resolver or external service."""
import os
import selectors
import socket
import subprocess as sp
import sys
import threading
import time
from pathlib import Path

TARGET = "198.18.0.1"
PORT = 32161


def ip(*args):
    sp.run(["ip", *args], check=True)


def peer():
    print("ready", flush=True)
    assert input() == "configure"
    ip("addr", "add", TARGET + "/32", "dev", "lo")
    for i in (1, 2):
        ip("addr", "add", f"192.0.2.{4*i+2}/30", "dev", f"peer{i}")
        ip("link", "set", f"peer{i}", "up")
    with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        tcp.bind((TARGET, PORT))
        udp.bind((TARGET, PORT))
        tcp.listen()
        print("online", flush=True)
        with selectors.DefaultSelector() as poll:
            for sock in (tcp, udp):
                poll.register(sock, selectors.EVENT_READ)
            while True:
                for key, _ in poll.select():
                    if key.fileobj is udp:
                        data, addr = udp.recvfrom(2048)
                        udp.sendto(data, addr)
                    else:
                        conn, _ = tcp.accept()
                        with conn:
                            conn.settimeout(7)
                            try:
                                while data := conn.recv(65536):
                                    conn.sendall(data)
                            except (ConnectionError, TimeoutError):
                                pass


def train():
    # The sequence numbers are local diagnostics, separate from NF traffic.
    received = []
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.connect((TARGET, PORT))
        sock.settimeout(0.6)

        def collect():
            try:
                while True:
                    received.append(int.from_bytes(sock.recv(64), "big"))
            except TimeoutError:
                pass

        reader = threading.Thread(target=collect)
        reader.start()
        for i in range(512):
            sock.send(i.to_bytes(4, "big"))
            time.sleep(0.002)
        reader.join()
    unique = set(received)
    assert unique and unique <= set(range(512))
    print(f"NF61 train sent=512 missing={512-len(unique)} duplicates={len(received)-len(unique)} "
          f"backward={sum(b<a for a,b in zip(received,received[1:]))}", flush=True)


def run(child, binary, links_only):
    assert child.stdout.readline().strip() == "ready"
    for i in (1, 2):
        dev = f"nf{i}"
        ip("link", "add", dev, "type", "veth", "peer", "name", f"peer{i}")
        ip("link", "set", f"peer{i}", "netns", str(child.pid))
        ip("addr", "add", f"192.0.2.{4*i+1}/30", "dev", dev)
        ip("link", "set", dev, "up")
    child.stdin.write("configure\n")
    child.stdin.flush()
    assert child.stdout.readline().strip() == "online"
    ip("route", "add", TARGET + "/32", "via", "192.0.2.6", "dev", "nf1")
    cmd = [binary, "-test.run=^TestNFS61Link$", "-test.v", "-test.timeout=90s"]
    if "SUDO_UID" in os.environ:
        cmd = ["setpriv", "--reuid="+os.environ["SUDO_UID"], "--regid="+os.environ["SUDO_GID"],
               "--clear-groups", "--no-new-privs", "--", *cmd]
    with sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.STDOUT, text=True,
                  env=dict(os.environ, NF61_LINK="1")) as process:
        results = 0
        try:
            for line in process.stdout:
                print(line, end="", flush=True)
                results += line.startswith("NF61,")
                if not line.startswith("NF61 ready "):
                    continue
                stage = line.split()[-1]
                if stage == "outage":
                    ip("link", "set", "nf1", "down")
                elif stage == "switched":
                    ip("link", "set", "nf2", "mtu", "1280")
                    ip("route", "replace", TARGET + "/32", "via", "192.0.2.10", "dev", "nf2")
                elif stage == "impaired":
                    if not links_only:
                        sp.run(["tc", "qdisc", "add", "dev", "nf2", "root", "netem",
                                "delay", "15ms", "4ms", "loss", "1%", "duplicate", "5%",
                                "reorder", "12%", "25%"], check=True)
                    train()
                elif stage == "recovered":
                    if not links_only:
                        sp.run(["tc", "-s", "qdisc", "show", "dev", "nf2"], check=True)
                        sp.run(["tc", "qdisc", "del", "dev", "nf2", "root"], check=True)
                    ip("link", "set", "nf2", "mtu", "1500")
                process.stdin.write(stage+"\n")
                process.stdin.flush()
            if process.wait() or results != 25:
                raise RuntimeError("incomplete NF61 matrix")
        finally:
            if process.poll() is None:
                process.terminate()


if __name__ == "__main__":
    # Refuse to change any interface outside a fresh empty namespace.
    parent = os.environ.get("NF61_PARENT_NET")
    current = os.readlink("/proc/self/ns/net")
    if not parent or parent == current or socket.if_nameindex() != [(1, "lo")]:
        sys.exit("a new isolated network namespace is required")
    os.environ["NF61_PARENT_NET"] = current
    ip("link", "set", "lo", "up")
    if sys.argv[1] == "peer":
        peer()
    else:
        with sp.Popen(["unshare", "-n", "--", sys.executable, str(Path(__file__).resolve()), "peer"],
                      stdin=sp.PIPE, stdout=sp.PIPE, text=True) as proc:
            try:
                run(proc, sys.argv[1], sys.argv[2:] == ["--links-only"])
            finally:
                proc.terminate()
