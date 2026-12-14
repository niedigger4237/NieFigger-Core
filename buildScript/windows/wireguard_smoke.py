"""End-to-end WireGuard endpoint data path without a system TUN adapter."""
import http.server
import pathlib
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading

from protocol_smoke import HOST, Handler, EchoUDP, core, ready, request, udp_request

SERVER_IP = "10.68.0.1"
CLIENT_IP = "10.68.0.2"

def keys(exe, home):
    output = subprocess.check_output([str(exe), "generate", "wg-keypair"], cwd=home, text=True, timeout=30)
    values = dict(line.split(": ", 1) for line in output.splitlines() if ": " in line)
    return values["PrivateKey"], values["PublicKey"]

def ports():
    # Reserve two UDP transport ports and a mixed inbound port while choosing.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as a, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as b, socket.socket() as c, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as d:
        a.bind((HOST, 0))
        b.bind((HOST, 0))
        c.bind((HOST, 0))
        d.bind((HOST, c.getsockname()[1]))
        return a.getsockname()[1], b.getsockname()[1], c.getsockname()[1]

def endpoint(tag, address, private, port, peer_address, peer_key, peer_port, awg):
    ep = {"type": "wireguard", "tag": tag, "system": False,
          "address": [address + "/32"], "private_key": private, "listen_port": port,
          "mtu": 1280, "peers": [{"address": HOST, "port": peer_port,
          "public_key": peer_key, "allowed_ips": [peer_address + "/32"]}]}
    if awg is not None:
        ep["amnezia"] = awg
    return ep

def main():
    exe = pathlib.Path(sys.argv[1]).resolve(strict=True)
    cases = [
        ("wireguard", None),
        ("awg-1-fixed", {"jc": 2, "jmin": 10, "jmax": 30, "s1": 7, "s2": 13,
                         "h1": 1000, "h2": 2000, "h3": 3000, "h4": 4000}),
        ("awg-fixed-s4", {"jc": 2, "jmin": 10, "jmax": 30, "s1": 7, "s2": 13,
                          "s4": 21, "h1": 1000, "h2": 2000, "h3": 3000, "h4": 4000}),
        ("awg-ranged-no-s4", {"jc": 2, "jmin": 10, "jmax": 30, "s1": 7, "s2": 13,
                              "h1": "1000-1010", "h2": "2000-2010", "h3": "3000-3010", "h4": "4000-4010"}),
        ("awg-2-ranged", {"jc": 2, "jmin": 10, "jmax": 30, "s1": 7, "s2": 13,
                          "s3": 5, "s4": 21, "h1": "1000-1010", "h2": "2000-2010",
                          "h3": "3000-3010", "h4": "4000-4010"}),
    ]
    failures = []
    with tempfile.TemporaryDirectory(prefix="nf-win-wg-") as temp, http.server.ThreadingHTTPServer((HOST, 0), Handler) as backend, socketserver.ThreadingUDPServer((HOST, 0), EchoUDP) as udp_backend:
        home = pathlib.Path(temp)
        threading.Thread(target=backend.serve_forever, daemon=True).start()
        threading.Thread(target=udp_backend.serve_forever, daemon=True).start()
        try:
            for name, awg in cases:
                print("BEGIN " + name, flush=True)
                try:
                    a_priv, a_pub = keys(exe, home)
                    b_priv, b_pub = keys(exe, home)
                    a_port, b_port, local = ports()
                    a = endpoint("wg-server", SERVER_IP, a_priv, a_port, CLIENT_IP, b_pub, b_port, awg)
                    b = endpoint("wg-client", CLIENT_IP, b_priv, b_port, SERVER_IP, a_pub, a_port, awg)
                    server = {"log": {"level": "debug" if awg is not None else "info"}, "endpoints": [a],
                              "outbounds": [{"type": "direct", "tag": "direct"}],
                              "route": {"final": "direct"}}
                    client = {"log": {"level": "debug" if awg is not None else "info"}, "endpoints": [b],
                              "inbounds": [{"type": "mixed", "tag": "local", "listen": HOST, "listen_port": local}],
                              "route": {"final": "wg-client"}}
                    # The peer's local tunnel IP is translated to loopback by the
                    # server endpoint. The HTTP/UDP servers bind only to loopback.
                    with core(exe, home / (name + "-server"), server) as server_proc:
                        with core(exe, home / (name + "-client"), client) as client_proc:
                            ready(client_proc, local)
                            for _ in range(3):
                                request(local, backend.server_port, target=SERVER_IP)
                            udp_request(local, udp_backend.server_address[1], target=SERVER_IP)
                            if server_proc.poll() is not None or client_proc.poll() is not None:
                                raise RuntimeError("core exited during traffic")
                    print("PASS " + name, flush=True)
                except Exception as err:
                    failures.append(name)
                    print(f"FAIL {name}: {err!r}", flush=True)
        finally:
            backend.shutdown()
            udp_backend.shutdown()
    if failures:
        raise SystemExit("Failed WireGuard loopbacks: " + ", ".join(failures))
    print(f"PASS all {len(cases)} WireGuard endpoint loopbacks", flush=True)

if __name__ == "__main__":
    main()
