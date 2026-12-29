"""From source/sing-box, supply an empty scratch directory for -overlay."""
import json
from pathlib import Path
import sys

work = Path(sys.argv[1]).resolve()
source = Path("include/nf_lifetime_linux_test.go").resolve()
body = source.read_text()
target = work / source.name
needle = 'if strings.HasPrefix(target, "socket:") {'
assert body.count(needle) == 1
body = body.replace(needle, '''
        kind := "file"
        switch {
        case target == "": kind = "closed"
        case strings.HasPrefix(target, "socket:"): kind = "socket"
        case strings.HasPrefix(target, "pipe:"): kind = "pipe"
        case strings.HasPrefix(target, "anon_inode:"): kind = target
        case strings.HasPrefix(target, "/proc/"): kind = "proc"
        }
        fmt.Printf("NF67FD,%s,%s\\n", phase, kind)
        ''' + needle)
target.write_text(body)
(work / "overlay.json").write_text(json.dumps({"Replace": {str(source): str(target)}}))
