#!/usr/bin/env python3
"""Verify the built diagnostic Android AAR, not just generated Java source."""
import argparse
import hashlib
import io
import json
import re
import struct
import subprocess
import tempfile
import zipfile
from pathlib import Path


PACKAGE = "io.nekohasekai.libbox"
EXPECTED = {
    "NFMasqueSessionStatus": {
        "State": "String", "HTTPMajor": "int", "PublishedAtMillis": "long",
        "RetryAtMillis": "long", "ConsecutiveSetupFailures": "int",
    },
    "NFWireGuardSessionStatus": {
        "Status": "String", "TransportReady": "boolean", "DeviceState": "String",
        "PeerCount": "long", "None": "long", "Handshaking": "long",
        "Established": "long", "Expired": "long", "Unknown": "long",
    },
}


def verify(aar):
    with zipfile.ZipFile(aar) as archive:
        bad_entry = archive.testzip()
        if bad_entry:
            raise SystemExit(f"Invalid AAR ZIP entry: {bad_entry}")
        names = set(archive.namelist())
        required = {"AndroidManifest.xml", "classes.jar", "jni/arm64-v8a/libbox.so"}
        if not required.issubset(names):
            raise SystemExit(f"Missing AAR entries: {sorted(required - names)}")
        natives = sorted(n for n in names if re.fullmatch(r"jni/[^/]+/[^/]+\.so", n))
        if any(not n.startswith("jni/arm64-v8a/") for n in natives):
            raise SystemExit(f"Unexpected native ABI: {natives}")
        native = archive.read("jni/arm64-v8a/libbox.so")
        # ELFCLASS64, little-endian, EM_AARCH64. No native code is executed.
        if len(native) < 64 or native[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", native, 18)[0] != 183:
            raise SystemExit("libbox.so is not a 64-bit little-endian AArch64 ELF")
        jar = archive.read("classes.jar")

    prefix = PACKAGE.replace(".", "/")
    with zipfile.ZipFile(io.BytesIO(jar)) as classes:
        if classes.testzip():
            raise SystemExit("Invalid classes.jar")
        for name in ("CommandServer", *EXPECTED):
            if f"{prefix}/{name}.class" not in classes.namelist():
                raise SystemExit(f"Missing compiled class: {name}")

    result = {}
    with tempfile.TemporaryDirectory() as tmp:
        jarfile = Path(tmp) / "classes.jar"
        jarfile.write_bytes(jar)

        def javap(name):
            return subprocess.run(
                ["javap", "-public", "-classpath", str(jarfile), f"{PACKAGE}.{name}"],
                check=True, text=True, capture_output=True,
            ).stdout

        server = javap("CommandServer")
        for name, expected in EXPECTED.items():
            method = "get" + name
            signature = (
                rf"\bpublic\s+(?:final\s+)?native\s+{re.escape(PACKAGE + '.' + name)}\s+"
                rf"{method}\s*\(\s*java\.lang\.String\s*\)\s*;"
            )
            if not re.search(signature, server):
                raise SystemExit(f"Missing compiled method {method}(String)")
            dto = javap(name)
            fields = {
                field: typ.rsplit(".", 1)[-1]
                for typ, field in re.findall(
                    r"\bpublic\s+final\s+native\s+([\w.]+)\s+get([A-Za-z0-9_]+)\s*\(\s*\)\s*;",
                    dto,
                )
            }
            if fields != expected:
                raise SystemExit(f"{name} compiled getters: expected {expected}, got {fields}")
            result[name] = {"method": method, "getters": fields}
    return {
        "result": "pass",
        "scope": "ARM64 Android AAR archive, compiled JVM declarations, and ELF header; not a device execution test",
        "aar": aar.name,
        "sha256": hashlib.sha256(aar.read_bytes()).hexdigest(),
        "native_entries": natives,
        "contracts": result,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("aar", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    report = verify(args.aar)
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    args.report.write_text(text, encoding="utf-8")
    print(text, end="")


if __name__ == "__main__":
    main()
