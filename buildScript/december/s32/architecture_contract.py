"""Offline source compatibility assessment. Not a network or config builder."""
import argparse
import json
import re
from pathlib import Path

MODULES = (
    "github.com/sagernet/quic-go",
    "github.com/sagernet/sing",
    "github.com/sagernet/sing-tun",
    "github.com/sagernet/cronet-go",
    "github.com/sagernet/wireguard-go",
    "github.com/sagernet/sing-wireguard",
    "github.com/Diniboy1123/connect-ip-go",
)

class EvidenceError(ValueError):
    pass


def parse_go_mod(text):
    modules = {}
    replacements = set()
    block = None
    go = None
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line in ("require (", "replace ("):
            block = line.split()[0]
            continue
        if line == ")" and block:
            block = None
            continue
        if line.startswith("go "):
            if go is not None:
                raise EvidenceError("duplicate Go version")
            go = line.split()[1]
            continue
        if block == "require" or line.startswith("require "):
            parts = line.removeprefix("require ").split()
            if len(parts) != 2 or parts[0] in modules:
                raise EvidenceError("malformed or duplicate dependency")
            modules[parts[0]] = parts[1]
        if block == "replace" or line.startswith("replace "):
            lhs, sep, rhs = line.removeprefix("replace ").partition("=>")
            if not sep or not lhs.strip() or not rhs.strip():
                raise EvidenceError("malformed replacement")
            if rhs.strip().startswith(("./", "../", "/")):
                replacements.add(lhs.split()[0])
    if not go or not modules or block:
        raise EvidenceError("incomplete Go module evidence")
    return go, modules, replacements


def declared_struct(text, name):
    return bool(re.search(r"(?m)^type\s+" + re.escape(name) + r"\s+struct\s*\{", text))


def describe(root):
    go_mod = (root / "go.mod").read_text(encoding="utf-8")
    masque = (root / "option" / "masque.go").read_text(encoding="utf-8")
    wg = (root / "option" / "wireguard.go").read_text(encoding="utf-8")
    go, modules, replacements = parse_go_mod(go_mod)
    roles = [label for label, name in (
        ("outbound", "MASQUEOutboundOptions"),
        ("endpoint", "MASQUEEndpointOptions"),
    ) if declared_struct(masque, name)]
    if not roles or not declared_struct(wg, "WireGuardEndpointOptions"):
        raise EvidenceError("protocol role could not be verified")

    wireguard = "github.com/sagernet/wireguard-go"
    sing_wireguard = "github.com/sagernet/sing-wireguard"
    if sing_wireguard in modules:
        backend = ("sing-wireguard-submodule" if sing_wireguard in replacements
                   else "sing-wireguard-declared")
    elif wireguard in modules and wireguard in replacements:
        backend = "wireguard-go-local"
    elif wireguard in modules:
        backend = "wireguard-go-declared"
    else:
        raise EvidenceError("WireGuard backend could not be identified")

    return {
        "go": go,
        "masque_roles": roles,
        "wireguard_backend": backend,
        "selected_modules": {name: modules.get(name) for name in MODULES},
        "local_replacements": sorted(replacements.intersection(MODULES)),
    }


def validate_reference(reference):
    if not isinstance(reference, dict):
        raise EvidenceError("reference is not an object")
    if not re.fullmatch(r"[0-9a-f]{40}", str(reference.get("revision", ""))):
        raise EvidenceError("reference revision is not pinned")
    roles = reference.get("masque_roles")
    if not isinstance(roles, list) or not roles or any(
        role not in ("outbound", "endpoint") for role in roles
    ):
        raise EvidenceError("reference protocol roles are unknown")
    if reference.get("wireguard_backend") not in (
        "wireguard-go-local", "wireguard-go-declared",
        "sing-wireguard-submodule", "sing-wireguard-declared",
    ):
        raise EvidenceError("reference backend is unknown")
    modules = reference.get("selected_modules")
    if not isinstance(modules, dict) or set(modules) != set(MODULES):
        raise EvidenceError("incomplete reference dependency evidence")
    if any(v is not None and (not isinstance(v, str) or not v) for v in modules.values()):
        raise EvidenceError("invalid reference dependency evidence")
    if not isinstance(reference.get("go"), str) or not reference["go"]:
        raise EvidenceError("reference Go version is unknown")


def assess(root, reference):
    validate_reference(reference)
    local = describe(root)
    differences = []
    for role in ("masque_roles", "wireguard_backend"):
        if local[role] != reference[role]:
            differences.append({"component": role, "local": local[role],
                                "reference": reference[role], "kind": "structural"})
    for name in MODULES:
        a, b = local["selected_modules"][name], reference["selected_modules"][name]
        if a != b:
            differences.append({"component": name, "local": a, "reference": b,
                                "kind": "declared_dependency"})
    if local["go"] != reference["go"]:
        differences.append({"component": "go", "local": local["go"],
                            "reference": reference["go"], "kind": "toolchain_metadata"})

    # A textual match is never authorization to import code or change a pin.
    # This assessment cannot establish ABI compatibility or runtime behavior.
    return {
        "reference_revision": reference["revision"],
        "verdict": "NO_GO_DIRECT_BACKPORT" if any(
            x["kind"] == "structural" for x in differences
        ) else "REVIEW_REQUIRED",
        "runtime_compatibility": "NOT_ESTABLISHED",
        "local": local,
        "differences": differences,
        "scope": "offline declared source roles and dependency versions",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-root", type=Path, required=True)
    parser.add_argument("--reference", type=Path,
                        default=Path(__file__).with_name("reference-lx.json"))
    args = parser.parse_args()
    try:
        reference = json.loads(args.reference.read_text(encoding="utf-8"))
        report = assess(args.core_root, reference)
    except (OSError, UnicodeError, ValueError) as exc:
        print(json.dumps({"verdict": "INSUFFICIENT_EVIDENCE",
                          "runtime_compatibility": "NOT_ESTABLISHED",
                          "reason": str(exc)}, ensure_ascii=False, indent=2))
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
