package plain

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"pault.ag/go/debian/dependency"
)

// Trim acts on the accepted packages before signing or rendering. Publication
// owns all file removal, including withdrawal and replacement of repo_complete.
func (s *scanResult) trim(dir string, protect []string) error {
	protected, err := s.trimProtection(dir, protect)
	if err != nil || protected == nil {
		return err
	}
	var agent, curses, alternative, proj bool
	for i := range s.kept {
		f := &s.kept[i]
		switch {
		case f.format == formatRPM:
			proj = proj || isProjData(f)
		case f.name == "gpg-agent":
			agent = true
		case f.name == "pinentry-curses":
			curses = true
		case !alternative:
			provides, _ := f.deb.ControlValue("Provides")
			alternative = f.name == "pinentry" || strings.Contains(provides, "pinentry")
		}
	}
	var dropDEB, dropRPM map[string]bool
	if agent && curses && alternative {
		dropDEB, err = trimPinentry(s.kept, protected)
		if err != nil {
			return &Error{Kind: KindRejected, Op: "trim pinentry", Err: err}
		}
	}
	if proj {
		dropRPM = trimProjData(s.kept, protected)
	}
	if len(dropDEB)+len(dropRPM) == 0 {
		return nil
	}
	kept := s.kept[:0]
	for _, f := range s.kept {
		if (f.format == formatDEB && dropDEB[f.name]) || (f.format == formatRPM && dropRPM[f.name] && isProjData(&f)) {
			s.removed = append(s.removed, f)
		} else {
			kept = append(kept, f)
		}
	}
	s.kept = kept
	sort.Slice(s.removed, func(i, j int) bool { return s.removed[i].base < s.removed[j].base })
	return nil
}

func (s *scanResult) trimProtection(dir string, protect []string) (func(string) bool, error) {
	keep := make(map[string]bool, len(protect))
	var globs []string
	for _, token := range protect {
		pattern, file := strings.CutPrefix(token, "./")
		if !file {
			// Debian selectors may include :arch, =version or /suite.
			if i := strings.IndexAny(pattern, ":=/"); i >= 0 {
				pattern = pattern[:i]
			}
		}
		if _, err := path.Match(pattern, ""); err != nil || pattern == "" || strings.Contains(pattern, "/") {
			return nil, &Error{Kind: KindUsage, Op: "protect", Path: token, Err: fmt.Errorf("invalid trim pattern")}
		}
		if !file {
			if strings.ContainsAny(pattern, "*?[") {
				globs = append(globs, pattern)
			} else {
				keep[pattern] = true
			}
			continue
		}
		// An explicit URL can be saved under a server-supplied basename.
		// If we can't identify the download, leave the optional trim off.
		found := false
		for i := range s.kept {
			f := &s.kept[i]
			if ok, _ := path.Match(pattern, f.base); ok {
				keep[f.name], found = true, true
			}
		}
		if !found {
			if info, err := os.Stat(filepath.Join(dir, pattern)); err == nil && info.Mode().IsRegular() {
				continue // Plain assets in the bundle are never trimmed.
			}
			s.warnings = append(s.warnings, "skipped --trim: no file matches "+token)
			return nil, nil
		}
	}
	return func(name string) bool {
		if keep[name] {
			return true
		}
		for _, pattern := range globs {
			if ok, _ := path.Match(pattern, name); ok {
				return true
			}
		}
		return false
	}, nil
}

var el9OrNewer = regexp.MustCompile("(^|[.])(el|rhel)(9|[1-9][0-9]+)([._+]|$)")

func isProjData(f *packageFact) bool {
	return (f.name == "proj-data" || strings.HasPrefix(f.name, "proj-data-")) && el9OrNewer.MatchString(f.rpm.Release)
}

// Only dependencies reachable from outside the optional set, or from
// explicitly requested grids, keep a grid. This also handles a data metapackage
// that requires several regional subpackages in the same trim.
func trimProjData(facts []packageFact, protected func(string) bool) map[string]bool {
	drop, keep := map[string]bool{}, map[string]bool{}
	providers := map[string][]string{}
	for i := range facts {
		f := &facts[i]
		if f.format != formatRPM || !isProjData(f) {
			continue
		}
		drop[f.name] = true
		if protected(f.name) || protected(f.name+"."+f.arch) {
			keep[f.name] = true
		}
		for name := range f.parsedRPM.ProvidedNames() {
			providers[name] = append(providers[name], f.name)
		}
	}
	deps := map[string][]string{}
	for i := range facts {
		f := &facts[i]
		if f.format != formatRPM {
			continue
		}
		for req := range f.parsedRPM.RequiredNames() {
			for _, target := range providers[req] {
				if isProjData(f) {
					deps[f.name] = append(deps[f.name], target)
				} else {
					keep[target] = true
				}
			}
		}
	}
	for name := range reachable(deps, keep) {
		delete(drop, name)
	}
	return drop
}

func relations(f *packageFact, field string) ([]dependency.Relation, error) {
	raw, _ := f.deb.ControlValue(field)
	if raw == "" {
		return nil, nil
	}
	d, err := dependency.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", f.base, field, err)
	}
	return d.Relations, nil
}

// Follow every hard dependency alternative except gpg-agent's specific
// pinentry choice. Union versions and architectures by name so that every
// consumer and every virtual provider gets a vote to keep the package.
func trimPinentry(facts []packageFact, protected func(string) bool) (map[string]bool, error) {
	providers := map[string][]string{}
	for i := range facts {
		f := &facts[i]
		if f.format != formatDEB {
			continue
		}
		providers[f.name] = append(providers[f.name], f.name)
		provides, err := relations(f, "Provides")
		if err != nil {
			return nil, err
		}
		for _, r := range provides {
			for _, p := range r.Possibilities {
				providers[p.Name] = append(providers[p.Name], f.name)
			}
		}
	}
	alternatives := map[string]bool{}
	for _, name := range providers["pinentry"] {
		if name != "pinentry-curses" {
			alternatives[name] = true
		}
	}
	if len(alternatives) == 0 {
		return nil, nil
	}

	deps := map[string][]string{}
	locked := map[string][]string{}
	found := false
	for i := range facts {
		f := &facts[i]
		if f.format != formatDEB {
			continue
		}
		for _, field := range []string{"Depends", "Pre-Depends"} {
			groups, err := relations(f, field)
			if err != nil {
				return nil, err
			}
			for _, group := range groups {
				choices := group.Possibilities
				if f.name == "gpg-agent" && group.String() == "pinentry-curses | pinentry" {
					choices = choices[:1]
					found = true
				}
				for _, p := range choices {
					for _, target := range providers[p.Name] {
						deps[f.name] = append(deps[f.name], target)
						if p.Version != nil && p.Version.Operator == "=" && !alternatives[f.name] {
							locked[target] = append(locked[target], f.name)
						}
					}
				}
			}
		}
	}
	if !found {
		return nil, nil
	}
	branch := reachable(deps, alternatives)
	keep := map[string]bool{"gpg-agent": true, "pinentry-curses": true}
	for name, packages := range providers {
		requested := protected(name)
		for _, pkg := range packages {
			if !branch[pkg] || requested {
				keep[pkg] = true
			}
		}
	}
	// Only the keep traversal follows reverse exact-version edges, e.g.
	// dbus-daemon must retain its version-locked dbus-user-session sibling.
	for target, siblings := range locked {
		deps[target] = append(deps[target], siblings...)
	}
	for name := range reachable(deps, keep) {
		delete(branch, name)
	}
	return branch, nil
}

func reachable(graph map[string][]string, seen map[string]bool) map[string]bool {
	queue := make([]string, 0, len(seen))
	for name := range seen {
		queue = append(queue, name)
	}
	for head := 0; head < len(queue); head++ {
		name := queue[head]
		for _, target := range graph[name] {
			if !seen[target] {
				seen[target] = true
				queue = append(queue, target)
			}
		}
	}
	return seen
}
