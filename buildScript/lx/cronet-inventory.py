"""Verify cached Cronet modules from the sing-box directory. No downloads."""
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import sys

manifest = json.loads(Path("../../docs/security/s17g/cronet-artifacts.json").read_text())
pinned = {s[0].split("/")[-1]: s[1:] for line in Path("go.sum").read_text().splitlines()
          if (s := line.split()) and s[0].startswith("github.com/sagernet/cronet-go/lib/")
          and not s[1].endswith("/go.mod")}
root = Path(subprocess.check_output(["go", "env", "GOMODCACHE"], text=True).strip())
w = csv.writer(sys.stdout, lineterminator="\n")
w.writerow(["file", "version", "go_h1", "size", "sha256", "git_blob", "members", "dsa_objects", "member_list_sha256"])
seen = set()
for row in manifest:
    abi, filename = row["path"].split("/")
    version, expected = pinned[abi]
    module = "github.com/sagernet/cronet-go/lib/" + abi
    ziphash = root / "cache/download" / module / "@v" / (version + ".ziphash")
    if expected != ziphash.read_text().strip():
        raise ValueError(module)
    file = root / (module + "@" + version) / filename
    data = file.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    blob = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
    if (len(data), sha, blob) != (row["size"], row["sha256"], row["git_blob"]):
        raise ValueError(row["path"])
    stats = ["", "", ""]
    if file.suffix == ".a":
        names = subprocess.check_output(["ar", "t", file])
        lines = names.splitlines()
        stats = [len(lines), lines.count(b"dsa.o"), hashlib.sha256(names).hexdigest()]
    w.writerow([row["path"], version, expected, len(data), sha, blob, *stats])
    seen.add(abi)
if seen != set(pinned):
    raise ValueError("unaccounted native module")
