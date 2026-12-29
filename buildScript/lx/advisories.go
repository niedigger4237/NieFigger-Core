// Compare the Go module manifest with local, read-only OSV snapshots.
// This checks published version ranges. Use govulncheck for reachability.
package main

import (
	"debug/buildinfo"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/mod/semver"
)

type module struct{ Path, Version string }
type manifest struct {
	Require []module
	Replace []struct{ Old, New module }
}
type interval struct {
	Type   string
	Events []struct {
		Introduced, Fixed string
		LastAffected      string `json:"last_affected"`
		Limit             string
	}
}
type affected struct {
	Package  struct{ Name, Ecosystem string }
	Ranges   []interval
	Versions []string
}
type record struct {
	ID, Withdrawn string
	Aliases       []string
	Affected      []affected
}

func version(s string) string {
	if s == "0" {
		return "v0.0.0"
	}
	if !strings.HasPrefix(s, "v") {
		return "v" + s
	}
	return s
}

// Preserve inclusive last_affected separately from exclusive fixed and limit.
func classify(a affected, v string) string {
	if !semver.IsValid(v) {
		return "review"
	}
	for _, s := range a.Versions {
		if semver.IsValid(version(s)) && semver.Compare(v, version(s)) == 0 {
			return "in_range"
		}
	}
	if len(a.Ranges) == 0 {
		return "review"
	}
	review := false
	for _, r := range a.Ranges {
		if (r.Type != "SEMVER" && r.Type != "ECOSYSTEM") || len(r.Events) == 0 {
			review = true
			continue
		}
		active := false
		for _, e := range r.Events {
			raw := e.Introduced + e.Fixed + e.LastAffected + e.Limit
			n := version(raw)
			if raw == "" || !semver.IsValid(n) {
				review = true
				continue
			}
			cmp := semver.Compare(v, n)
			switch {
			case e.Introduced != "":
				active = cmp >= 0
			case e.LastAffected != "":
				if active && cmp <= 0 {
					return "in_range"
				}
				active = false
			default:
				if active && cmp < 0 {
					return "in_range"
				}
				active = false
			}
		}
		if active {
			return "in_range"
		}
	}
	if review {
		return "review"
	}
	return "outside"
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	if len(os.Args) < 5 {
		panic("manifest.json CLI go-osv-dir ghsa-reviewed-dir")
	}
	var m manifest
	raw, err := os.ReadFile(os.Args[1])
	check(err)
	check(json.Unmarshal(raw, &m))
	b, err := buildinfo.ReadFile(os.Args[2])
	check(err)
	linked := map[string]bool{"stdlib": true}
	for _, dep := range b.Deps {
		linked[dep.Path] = true
	}
	pinned := map[string]string{"stdlib": version(strings.TrimPrefix(b.GoVersion, "go")), "toolchain": version(strings.TrimPrefix(b.GoVersion, "go"))}
	origin := map[string]string{}
	for _, dep := range m.Require {
		pinned[dep.Path] = dep.Version
	}
	for _, r := range m.Replace {
		if _, ok := pinned[r.Old.Path]; !ok {
			continue
		}
		origin[r.Old.Path] = "base-only"
		if r.New.Version != "" {
			pinned[r.New.Path] = r.New.Version
			linked[r.New.Path] = linked[r.Old.Path]
			origin[r.New.Path] = "replacement"
		}
	}
	w := csv.NewWriter(os.Stdout)
	check(w.Write([]string{"id", "aliases", "package", "module", "version", "origin", "linked", "range"}))
	for _, root := range os.Args[3:] {
		count := 0
		check(filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".json") {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var item record
			if err = json.Unmarshal(data, &item); err != nil {
				return err
			}
			if item.Withdrawn != "" {
				return nil
			}
			seen := false
			for _, a := range item.Affected {
				if a.Package.Ecosystem != "Go" {
					continue
				}
				seen = true
				key := a.Package.Name
				for key != "" {
					if v, ok := pinned[key]; ok {
						kind := origin[key]
						if kind == "" {
							kind = "declared"
						}
						result := classify(a, v)
						if key != a.Package.Name {
							result = "path-" + result
						}
						aliases := append([]string(nil), item.Aliases...)
						sort.Strings(aliases)
						check(w.Write([]string{item.ID, strings.Join(aliases, " "), a.Package.Name, key, v, kind, fmt.Sprint(linked[key]), result}))
						break
					}
					i := strings.LastIndexByte(key, '/')
					if i < 0 {
						break
					}
					key = key[:i]
				}
			}
			if seen {
				count++
			}
			return nil
		}))
		fmt.Fprintln(os.Stderr, filepath.Base(root), count)
	}
	w.Flush()
	check(w.Error())
}
