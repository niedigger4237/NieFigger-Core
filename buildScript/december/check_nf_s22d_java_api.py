#!/usr/bin/env python3
"""Validate the generated Java binding surface of the passive diagnostic API."""
import argparse
import json
import re
from pathlib import Path


EXPECTED = {
    "NFMasqueSessionStatus": {
        "State": "String",
        "HTTPMajor": "int",
        "PublishedAtMillis": "long",
        "RetryAtMillis": "long",
        "ConsecutiveSetupFailures": "int",
    },
    "NFWireGuardSessionStatus": {
        "Status": "String",
        "TransportReady": "boolean",
        "DeviceState": "String",
        "PeerCount": "long",
        "None": "long",
        "Handshaking": "long",
        "Established": "long",
        "Expired": "long",
        "Unknown": "long",
    },
}


def java_class(root, name):
    candidates = list(root.rglob(f"{name}.java"))
    if len(candidates) != 1:
        raise SystemExit(f"Expected exactly one {name}.java; found {len(candidates)}")
    return candidates[0].read_text(encoding="utf-8")


def verify(root):
    server = java_class(root, "CommandServer")
    result = {}
    for class_name, expected in EXPECTED.items():
        method_name = "get" + class_name
        method_pattern = (
            rf"\bpublic\s+(?:final\s+)?native\s+(?:[\w.]+\.)?{class_name}"
            rf"\s+{method_name}\s*\(\s*(?:java\.lang\.)?String\s+[\w$]+\s*\)\s*;"
        )
        if not re.search(method_pattern, server):
            raise SystemExit(f"Missing generated CommandServer.{method_name}(String)")
        dto = java_class(root, class_name)
        fields = {
            name: java_type.rsplit(".", 1)[-1]
            for java_type, name in re.findall(
                r"\bpublic\s+final\s+native\s+([\w.]+)\s+get([A-Za-z0-9_]+)\s*\(\s*\)\s*;",
                dto,
            )
        }
        if fields != expected:
            raise SystemExit(f"{class_name} getter mismatch: expected {expected}, found {fields}")
        result[class_name] = {"method": method_name, "argument": "String", "getters": fields}
    return {
        "result": "pass",
        "scope": "generated Java bindings on host; not an Android AAR or runtime test",
        "contracts": result,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("generated", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    report = verify(args.generated)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
