"""Generate Go measurement overlays. Run inside source/sing-box on Linux."""
import argparse
import json
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("directory", type=Path, help="new directory outside the tree")
out = parser.parse_args().directory.resolve()
out.mkdir()
here = Path(__file__).resolve().parent
src = Path.cwd()
runtime = src / "include/nf_runtime_linux_test.go"
cooldown = src / "include/nf_h2_cooldown_linux_test.go"


def overlay(label, replacements):
    pairs = {str(src / k): str(v) for k, v in replacements.items()}
    (out / (label + ".json")).write_text(json.dumps({"Replace": pairs}, indent=2))


def with_probe():
    line = "runtime.ReadMemStats(&m)"
    source = runtime.read_text()
    assert source.count(line) == 1
    return source.replace(line, line + "\n\tnfProbeNative(phase)")


def natural_only():
    text = cooldown.read_text().replace('\n\t"runtime"', '')
    text = text.replace(
        "30 * time.Second}",
        "30 * time.Second, 60 * time.Second, 130 * time.Second, "
        "190 * time.Second, 250 * time.Second, 270 * time.Second}",
    )
    start = text.index("// Test-only control")
    end = text.index("func TestNFS63PoolCooldown")
    text = text[:start] + "// Natural GC only.\n" + text[end:]
    text = text[:text.index("\n\truntime.GC()")] + "\n}\n"
    assert "270 * time.Second" in text and "runtime.GC()" not in text
    return text


(out / "native.go").write_bytes((here / "native.go.in").read_bytes())
(out / "probe_test.go").write_text(with_probe())
(out / "natural_test.go").write_text(natural_only())
overlay("cache", {"dns/nf_load_test.go": here / "cache_test.go.in"})
native = {
    "include/nf_native.go": out / "native.go",
    runtime: out / "probe_test.go",
}
overlay("native", native)
overlay("natural", {**native, cooldown: out / "natural_test.go"})
