"""Two independent NF Core processes; loopback-only TCP and UDP integration."""
import contextlib
import http.client
import http.server
import json
import pathlib
import re
import socket
import socketserver
import ssl
import struct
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

def free_ports(udp=False):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as a, socket.socket() as b:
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
    elif kind in ("trojan", "hysteria2", "tuic"):
        inbound["users"] = [{"name": "test", "password": PASSWORD}]
        outbound["password"] = PASSWORD
        if kind == "tuic":
            inbound["users"][0]["uuid"] = USER
            outbound["uuid"] = USER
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

def request(port, backend_port, target=HOST):
    token = "/nf-" + uuid.uuid4().hex
    with contextlib.closing(http.client.HTTPConnection(HOST, port, timeout=15)) as conn:
        conn.request("GET", f"http://{target}:{backend_port}{token}")
        response = conn.getresponse()
        if response.status != 200 or response.read() != token.encode("ascii"):
            raise RuntimeError("unexpected end-to-end payload")

class EchoUDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)

def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError("SOCKS control closed")
        data.extend(chunk)
    return bytes(data)

def udp_request(port, backend_port, target=HOST):
    # SOCKS5 UDP ASSOCIATE, with the TCP control session held open.
    with socket.create_connection((HOST, port), timeout=15) as control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as data:
        data.bind((HOST, 0))
        data.settimeout(15)
        control.sendall(b"\x05\x01\x00")
        if read_exact(control, 2) != b"\x05\x00":
            raise RuntimeError("SOCKS authentication negotiation failed")
        control.sendall(b"\x05\x03\x00\x01" + socket.inet_aton(HOST) + struct.pack("!H", data.getsockname()[1]))
        header = read_exact(control, 4)
        if header[:3] != b"\x05\x00\x00" or header[3] != 1:
            raise RuntimeError(f"unexpected UDP ASSOCIATE reply: {header.hex()}")
        relay_host = socket.inet_ntoa(read_exact(control, 4))
        relay_port = struct.unpack("!H", read_exact(control, 2))[0]
        if relay_host not in ("0.0.0.0", HOST):
            raise RuntimeError("non-loopback UDP relay")
        prefix = b"\x00\x00\x00\x01" + socket.inet_aton(target) + struct.pack("!H", backend_port)
        for _ in range(3):
            payload = uuid.uuid4().bytes
            data.sendto(prefix + payload, (HOST, relay_port))
            reply, sender = data.recvfrom(65535)
            if sender != (HOST, relay_port) or reply != prefix + payload:
                raise RuntimeError("unexpected end-to-end UDP payload")

class TLSOrigin(http.server.ThreadingHTTPServer):
    def get_request(self):
        conn, addr = super().get_request()
        conn.settimeout(5)
        try:
            return self.tls_context.wrap_socket(conn, server_side=True), addr
        except BaseException:
            conn.close()
            raise

@contextlib.contextmanager
def reality_origin(exe, home, server_tls):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(server_tls["certificate_path"], server_tls["key_path"])
    context.set_alpn_protocols(["h2", "http/1.1"])
    keys = dict(line.split(": ", 1) for line in subprocess.check_output(
        [str(exe), "generate", "reality-keypair"], cwd=home, text=True, timeout=30).splitlines() if ": " in line)
    with TLSOrigin((HOST, 0), Handler) as origin:
        origin.tls_context = context
        thread = threading.Thread(target=origin.serve_forever, daemon=True)
        thread.start()
        try:
            inbound = {"enabled": True, "server_name": "localhost", "reality": {
                "enabled": True, "private_key": keys["PrivateKey"], "short_id": ["01"],
                "handshake": {"server": HOST, "server_port": origin.server_port}}}
            outbound = {"enabled": True, "server_name": "localhost", "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {"enabled": True, "public_key": keys["PublicKey"], "short_id": "01"}}
            yield inbound, outbound
        finally:
            origin.shutdown()
            thread.join(timeout=6)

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
        with reality_origin(exe, home, server_tls) as (reality_server, reality_client):
            run_cases(exe, home, server_tls, client_tls, reality_server, reality_client)


def run_cases(exe, home, server_tls, client_tls, reality_server, reality_client):
    cases = [
        ("vless-tcp", "vless", None, None, None),
        ("vless-ws", "vless", {"type": "ws", "path": "/nf-ws"}, None, None),
        ("vless-xhttp", "vless", {"type": "xhttp", "path": "/nf-xhttp", "mode": "packet-up", "x_padding_bytes": "100-1000"}, None, None),
        ("vmess-tcp", "vmess", None, None, None),
        ("shadowsocks-aes-gcm", "shadowsocks", None, None, None),
        ("trojan-tls", "trojan", None, server_tls, client_tls),
        ("vless-tls-firefox", "vless", None, server_tls, dict(client_tls, utls={"enabled": True, "fingerprint": "firefox"})),
        ("vless-reality", "vless", None, reality_server, reality_client),
        ("hysteria2", "hysteria2", None, server_tls, client_tls),
        ("tuic", "tuic", None, server_tls, client_tls),
    ]
    failures = []
    with http.server.ThreadingHTTPServer((HOST, 0), Handler) as backend, socketserver.ThreadingUDPServer((HOST, 0), EchoUDP) as udp_backend:
        threading.Thread(target=backend.serve_forever, daemon=True).start()
        threading.Thread(target=udp_backend.serve_forever, daemon=True).start()
        try:
            for name, kind, transport, stls, ctls in cases:
                print("BEGIN " + name, flush=True)
                try:
                    quic = kind in ("hysteria2", "tuic")
                    port, client_port = free_ports(udp=quic)
                    server, client = configs(kind, transport, stls, ctls, port, client_port)
                    with core(exe, home / (name + "-server"), server) as s:
                        if not quic:
                            ready(s, port)
                        with core(exe, home / (name + "-client"), client) as c:
                            ready(c, client_port)
                            for _ in range(3):
                                request(client_port, backend.server_port)
                            if quic:
                                udp_request(client_port, udp_backend.server_address[1])
                            if s.poll() is not None or c.poll() is not None:
                                raise RuntimeError("core exited during test")
                    print("PASS " + name, flush=True)
                except Exception as err:
                    failures.append(name)
                    print(f"FAIL {name}: {err!r}", flush=True)
        finally:
            backend.shutdown()
            udp_backend.shutdown()
    if failures:
        raise SystemExit("Failed loopbacks: " + ", ".join(failures))
    print(f"PASS all {len(cases)} protocol loopbacks", flush=True)

if __name__ == "__main__":
    main()
