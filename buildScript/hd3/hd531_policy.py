"""Run the HD5.3.1 peer restriction regression. Never edits the module cache."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

parser = argparse.ArgumentParser()
parser.add_argument("tags")
parser.add_argument("--race", action="store_true")
args = parser.parse_args()
os.chdir(Path(__file__).resolve().parents[2] / "source/sing-box")
module = json.loads(subprocess.check_output(
    ["go", "list", "-mod=readonly", "-m", "-json", "github.com/sagernet/quic-go"]))
if module["Version"] != "v0.61.0-sing-box-mod.15" or "Replace" in module:
    raise RuntimeError("review the server fixture for the new quic-go pin")
original = Path(module["Dir"]) / "connection.go"
src = original.read_text(encoding="utf8")
anchor = "StatelessResetToken:             &statelessResetToken,"
if src.count(anchor) != 1:
    raise RuntimeError("missing server transport parameter block")
with tempfile.TemporaryDirectory(prefix="hd531-") as tmp:
    root = Path(tmp)
    local = root / "quic-go"
    shutil.copytree(original.parent, local, copy_function=shutil.copyfile)
    server = local / original.name
    # Only the parameters emitted by the local server change. Leave the
    # client parameter parser, TLS validation, AddPath and transport intact.
    server.write_text(src.replace(anchor, anchor + "\n\t\tDisableActiveMigration: true,"), encoding="utf8")
    mod = root / "policy.mod"
    shutil.copyfile("go.mod", mod)
    shutil.copyfile("go.sum", root / "policy.sum")
    subprocess.run(["go", "mod", "edit", "-modfile", mod,
                    f"-replace=github.com/sagernet/quic-go={local.as_posix()}"], check=True)
    exe = root / ("policy.exe" if os.name == "nt" else "policy")
    start = time.monotonic()
    subprocess.run(["go", "test", "-c", "-mod=readonly", "-ldflags=-checklinkname=0",
                    "-modfile", mod, "-tags", args.tags + ",hd531_peer_disabled",
                    *(["-race"] if args.race else []), "-o", exe, "./transport/masque"], check=True)
    print(f"compile_ms={round(1000*(time.monotonic()-start))}", flush=True)
    start = time.monotonic()
    subprocess.run([exe, "-test.run=^TestHD531RemotePolicy$", "-test.v", "-test.timeout=45s"], check=True)
    print(f"tests_ms={round(1000*(time.monotonic()-start))}")
