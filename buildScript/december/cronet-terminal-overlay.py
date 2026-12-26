"""Generate a test-only Go overlay for delaying a real native terminal callback."""
import json
import sys
from pathlib import Path

root = Path(sys.argv[1]).resolve()
output = Path(sys.argv[2]).resolve()
wrapper = root / "source/cronet-go-nf"
overlay = {}


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise ValueError(f"Expected one match for {old!r} in Cronet test overlay")
    return source.replace(old, new)


def replace_file(name, imports, old, new):
    original = wrapper / name
    copy = output / name
    contents = replace_once(original.read_text(), "import (\n", "import (\n" + imports)
    copy.write_text(replace_once(contents, old, new))
    overlay[str(original)] = str(copy)


# Record the pending buffer before the production terminal callback frees it.
replace_file(
    "bidirectional_stream_impl_cgo.go",
    '\t"fmt"\n\t"os"\n\t"path/filepath"\n\t"time"\n',
    "\tif b.terminal {",
    """	if dir := os.Getenv("NF_TEST_TERMINAL_GATE"); dir != "" {
		bidirectionalStreamAccess.RLock()
		count := len(bidirectionalStreamMap)
		bidirectionalStreamAccess.RUnlock()
		marker := filepath.Join(dir, "terminal")
		if err := os.WriteFile(marker+".tmp", fmt.Appendf(nil, "streams=%d read=%t bytes=%d", count, b.read != nil, len(b.readInto)), 0600); err == nil {
			_ = os.Rename(marker+".tmp", marker)
		}
		// Withholding the notification must leave the native thread free.
		if os.Getenv("NF_TEST_TERMINAL_MODE") == "withheld" {
			return nil
		}
		for {
			if _, err := os.Stat(filepath.Join(dir, "release")); err == nil { break }
			time.Sleep(10*time.Millisecond)
		}
	}
	if b.terminal {""",
)

replace_file(
    "bidirectional_buffer_cgo.go",
    '\t"os"\n\t"path/filepath"\n',
    "\t\t\tb.read = data",
    """			b.read = data
			if dir := os.Getenv("NF_TEST_TERMINAL_GATE"); dir != "" {
				_ = os.WriteFile(filepath.Join(dir, "reading"), nil, 0600)
			}""",
)

replace_file(
    "bidirectional_stream_map.go",
    '\t"fmt"\n\t"os"\n\t"path/filepath"\n',
    "\tdelete(bidirectionalStreamMap, ptr)",
    """	delete(bidirectionalStreamMap, ptr)
	if dir := os.Getenv("NF_TEST_TERMINAL_GATE"); dir != "" {
		marker := filepath.Join(dir, "released")
		if err := os.WriteFile(marker+".tmp", fmt.Appendf(nil, "streams=%d", len(bidirectionalStreamMap)), 0600); err == nil {
			_ = os.Rename(marker+".tmp", marker)
		}
	}""",
)

overlay[str(root / "source/sing-box/protocol/naive/cronet_terminal_probe_test.go")] = str(
    root / "buildScript/december/testdata/cronet_terminal_test.go"
)
(output / "terminal-overlay.json").write_text(json.dumps({"Replace": overlay}))
