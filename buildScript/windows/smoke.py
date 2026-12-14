"""Unprivileged, loopback-only smoke test. Does not touch TUN or system proxy."""
import http.client
import http.server
import json
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time

BODY = b"NF Core Windows smoke OK"

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)

def main():
    exe = pathlib.Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="nf-win-smoke-") as tmp:
        home = pathlib.Path(tmp)
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                with socket.socket() as probe:
                    probe.bind(("127.0.0.1", 0))
                    port = probe.getsockname()[1]
                config = home / "config.json"
                config.write_text(json.dumps({
                    "log": {"level": "info"},
                    "inbounds": [{"type": "mixed", "tag": "local", "listen": "127.0.0.1", "listen_port": port}],
                    "outbounds": [{"type": "direct", "tag": "direct"}],
                    "route": {"final": "direct"}
                }), encoding="utf-8")
                subprocess.run([str(exe), "check", "-c", str(config)], cwd=home, check=True, timeout=30)
                log = home / "core.log"
                with log.open("wb") as output:
                    proc = subprocess.Popen([str(exe), "run", "-c", str(config)], cwd=home, stdout=output, stderr=subprocess.STDOUT)
                    try:
                        deadline = time.monotonic() + 20
                        while time.monotonic() < deadline:
                            if proc.poll() is not None:
                                raise RuntimeError("core exited before proxy was ready")
                            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                            try:
                                target = f"http://127.0.0.1:{server.server_port}/smoke"
                                conn.request("GET", target)
                                reply = conn.getresponse()
                                if reply.status != 200 or reply.read() != BODY:
                                    raise RuntimeError("unexpected proxy response")
                                print("PASS: native Windows CLI, config check, mixed HTTP inbound and direct outbound")
                                break
                            except (OSError, http.client.HTTPException):
                                time.sleep(0.25)
                            finally:
                                conn.close()
                        else:
                            raise RuntimeError("local proxy did not become ready")
                    finally:
                        if proc.poll() is None:
                            proc.terminate()
                            try:
                                proc.wait(timeout=5)
                            except subprocess.TimeoutExpired:
                                proc.kill()
                                proc.wait(timeout=5)
                        output.flush()
                        print(log.read_text(encoding="utf-8", errors="replace"))
            finally:
                server.shutdown()

if __name__ == "__main__":
    main()
