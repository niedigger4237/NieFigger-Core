"""Two independent NF Core processes; loopback-only TCP protocol integration."""
import contextlib
import http.client
import http.server
import json
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid

HOST = "127.0.0.1"
USER = "d342d9e3-4a51-480e-8662-a1b84167b96d"
PASSWORD = "nf-loopback-test-only"

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.path.encode("ascii")
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

def free_ports():
    with socket.socket() as a, socket.socket() as b:
        a.bind((HOST, 0))
        b.bind((HOST, 0))
        return a.getsockname()[1], b.getsockname()[1]

@contextlib.contextmanager
def core(exe, folder, config):
    folder.mkdir()
    cfg = folder / "config.json"
    cfg.write_text(json.dumps(config), encoding="utf-8")
    subprocess.run([str(exe), "check", "-c", str(cfg)], cwd=folder, check=True, timeout=30)
    log = folder / "core.log"
    with log.open("wb") as output:
        proc = subprocess.Popen([str(exe), "run", "-c", str(cfg)], cwd=folder, stdout=output, stderr=subprocess.STDOUT)
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
            output.flush()
            print(log.read_text(encoding="utf-8", errors="replace"), flush=True)

def ready(proc, port):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"core exited: {proc.returncode}")
        try:
            with socket.create_connection((HOST, port), timeout=1):
                return
        except OSError:
            time.sleep(0.15)
    raise TimeoutError(f"listener {port} not ready")

def configs(kind, transport, inbound_tls, outbound_tls, port, client_port):
    inbound = {"type": kind, "tag": "server", "listen": HOST, "listen_port": port}
    outbound = {"type": kind, "tag": "tunnel", "server": HOST, "server_port": port}
    if kind in ("vless", "vmess"):
        inbound["users"] = [{"name": "test", "uuid": USER}]
        outbound["uuid"] = USER
        if kind == "vmess":
            outbound["security"] = "aes-128-gcm"
    elif kind == "shadowsocks":
        for options in (inbound, outbound):
            options.update(method="aes-128-gcm", password=PASSWORD)
    elif kind == "trojan":
        inbound["users"] = [{"name": "test", "password": PASSWORD}]
        outbound["password"] = PASSWORD
    else:
        raise ValueError(kind)
    if transport:
        inbound["transport"] = transport
        outbound["transport"] = transport
    if inbound_tls:
        inbound["tls"] = inbound_tls
        outbound["tls"] = outbound_tls
    server = {"log": {"level": "info"}, "inbounds": [inbound],
              "outbounds": [{"type": "direct", "tag": "direct"}], "route": {"final": "direct"}}
    client = {"log": {"level": "info"},
              "inbounds": [{"type": "mixed", "tag": "local", "listen": HOST, "listen_port": client_port}],
              "outbounds": [outbound], "route": {"final": "tunnel"}}
    return server, client

def request(port, backend_port):
    token = "/nf-" + uuid.uuid4().hex
    with contextlib.closing(http.client.HTTPConnection(HOST, port, timeout=15)) as conn:
        conn.request("GET", f"http://{HOST}:{backend_port}{token}")
        response = conn.getresponse()
        if response.status != 200 or response.read() != token.encode("ascii"):
            raise RuntimeError("unexpected end-to-end payload")

def make_tls(exe, home):
    output = subprocess.check_output([str(exe), "generate", "tls-keypair", "localhost"], cwd=home, text=True, timeout=30)
    key = re.search(r"-----BEGIN ([A-Z ]*PRIVATE KEY)-----[\s\S]+?-----END \1-----", output)
    cert = re.search(r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----", output)
    if not key or not cert:
        raise RuntimeError("core TLS keypair generation did not emit PEM")
    key_path, cert_path = home / "key.pem", home / "cert.pem"
    key_path.write_text(key.group(0) + "\n", encoding="ascii")
    cert_path.write_text(cert.group(0) + "\n", encoding="ascii")
    return ({"enabled": True, "certificate_path": str(cert_path), "key_path": str(key_path)},
            {"enabled": True, "server_name": "localhost", "certificate_path": str(cert_path)})

def main():
    exe = pathlib.Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="nf-win-protocol-") as temp:
        home = pathlib.Path(temp)
        server_tls, client_tls = make_tls(exe, home)
        cases = [
            ("vless-tcp", "vless", None, None, None),
            ("vless-ws", "vless", {"type": "ws", "path": "/nf-ws"}, None, None),
            ("vless-xhttp", "vless", {"type": "xhttp", "path": "/nf-xhttp", "mode": "packet-up", "x_padding_bytes": "100-1000"}, None, None),
            ("vmess-tcp", "vmess", None, None, None),
            ("shadowsocks-aes-gcm", "shadowsocks", None, None, None),
            ("trojan-tls", "trojan", None, server_tls, client_tls),
            ("vless-tls-firefox", "vless", None, server_tls, dict(client_tls, utls={"enabled": True, "fingerprint": "firefox"})),
        ]
        failures = []
        with http.server.ThreadingHTTPServer((HOST, 0), Handler) as backend:
            threading.Thread(target=backend.serve_forever, daemon=True).start()
            try:
                for name, kind, transport, stls, ctls in cases:
                    print("BEGIN " + name, flush=True)
                    try:
                        port, client_port = free_ports()
                        server, client = configs(kind, transport, stls, ctls, port, client_port)
                        with core(exe, home / (name + "-server"), server) as s:
                            ready(s, port)
                            with core(exe, home / (name + "-client"), client) as c:
                                ready(c, client_port)
                                for _ in range(3):
                                    request(client_port, backend.server_port)
                                if s.poll() is not None or c.poll() is not None:
                                    raise RuntimeError("core exited during test")
                        print("PASS " + name, flush=True)
                    except Exception as err:
                        failures.append(name)
                        print(f"FAIL {name}: {err!r}", flush=True)
            finally:
                backend.shutdown()
        if failures:
            raise SystemExit("Failed loopbacks: " + ", ".join(failures))
        print(f"PASS all {len(cases)} protocol loopbacks", flush=True)

if __name__ == "__main__":
    main()
