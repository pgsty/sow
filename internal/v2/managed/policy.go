package managed

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/pgsty/sow/internal/aptrepo"
	"github.com/pgsty/sow/internal/v2/config"
	"github.com/pgsty/sow/internal/v2/state"
	"github.com/pgsty/sow/internal/yumrepo"
	debversion "pault.ag/go/debian/version"
)

type PolicyResult struct {
	Kept     []state.PackageObject `json:"kept"`
	Excluded []state.PackageObject `json:"excluded"`
	Limited  []state.PackageObject `json:"limited"`
}

func ClassifyPackageKind(format, name string) string {
	switch format {
	case "rpm":
		for _, candidate := range []struct{ suffix, kind string }{
			{"-debugsource", "debugsource"}, {"-debuginfo", "debuginfo"}, {"-llvmjit", "llvmjit"},
		} {
			if strings.HasSuffix(name, candidate.suffix) {
				return candidate.kind
			}
		}
	case "deb":
		for _, candidate := range []struct{ suffix, kind string }{{"-dbgsym", "dbgsym"}, {"-dbg", "dbg"}} {
			if strings.HasSuffix(name, candidate.suffix) {
				return candidate.kind
			}
		}
	}
	return "main"
}

// ApplyPolicy evaluates exclude before Limit over a complete candidate set.
// The result is stable regardless of input order.
func ApplyPolicy(packages []state.PackageObject, dist config.EffectiveDist) (PolicyResult, error) {
	allowedArch := make(map[string]struct{}, len(dist.Architectures))
	for _, architecture := range dist.Architectures {
		allowedArch[architecture] = struct{}{}
	}
	unique := make(map[string]int, len(packages))
	ordered := make([]state.PackageObject, 0, len(packages))
	for _, object := range packages {
		if object.Format != dist.Format {
			continue
		}
		if object.CanonicalArch != "neutral" {
			if _, ok := allowedArch[object.CanonicalArch]; !ok {
				continue
			}
		}
		if previous, duplicate := unique[object.SHA256]; duplicate {
			if !samePolicyObject(ordered[previous], object) {
				return PolicyResult{}, fmt.Errorf("managed: sha256 %s has conflicting policy facts", object.SHA256)
			}
			continue
		}
		object.Kind = ClassifyPackageKind(object.Format, object.Name)
		unique[object.SHA256] = len(ordered)
		ordered = append(ordered, object)
	}
	sortPolicyObjects(ordered)

	result := PolicyResult{}
	eligible := ordered[:0]
	for _, object := range ordered {
		matched, err := excludedByPolicy(object, dist.Exclude)
		if err != nil {
			return PolicyResult{}, err
		}
		if matched {
			result.Excluded = append(result.Excluded, object)
			continue
		}
		eligible = append(eligible, object)
	}
	// The remaining objects are still ordered by name and architecture.
	// Reuse one scratch slice for version ranking and DEB identity checks.
	result.Kept = eligible[:0]
	var ranked []policyVersion
	var limited []bool
	for len(eligible) > 0 {
		end := 1
		for end < len(eligible) && eligible[end].Name == eligible[0].Name && eligible[end].CanonicalArch == eligible[0].CanonicalArch {
			end++
		}
		group := eligible[:end]
		eligible = eligible[end:]
		cut := len(group)
		if dist.Limit > 0 && dist.Limit < cut {
			cut = dist.Limit
		}
		if cut == len(group) && (dist.Format != "deb" || len(group) == 1) {
			result.Kept = append(result.Kept, group...)
			continue
		}
		var err error
		ranked, err = rankPolicyGroup(group, cut, ranked)
		if err != nil {
			return PolicyResult{}, err
		}
		if cut == len(group) {
			result.Kept = append(result.Kept, group...)
			continue
		}
		// Compact in the original order without sorting the repository again.
		limited = append(limited[:0], make([]bool, len(group))...)
		for _, v := range ranked[cut:] {
			limited[v.index] = true
		}
		for i := range group {
			if limited[i] {
				result.Limited = append(result.Limited, group[i])
			} else {
				result.Kept = append(result.Kept, group[i])
			}
		}
	}
	return result, nil
}

type policyVersion struct {
	index int
	epoch int64
	deb   debversion.Version
}

// Parse each native version once. Only versions retained in the same APT
// index must be distinct under Debian's semantic comparison.
func rankPolicyGroup(group []state.PackageObject, cut int, ranked []policyVersion) ([]policyVersion, error) {
	deb := group[0].Format == "deb"
	ranked = ranked[:0]
	for i := range group {
		entry := policyVersion{index: i}
		var err error
		if deb {
			entry.deb, err = debversion.Parse(group[i].Version)
		} else {
			entry.epoch, err = strconv.ParseInt(group[i].Epoch, 10, 64)
		}
		if err != nil || entry.epoch < 0 {
			return nil, fmt.Errorf("%w: invalid version for %s", ErrRejected, group[i].Coordinate)
		}
		ranked = append(ranked, entry)
	}
	slices.SortFunc(ranked, func(a, b policyVersion) int {
		left, right := &group[a.index], &group[b.index]
		var cmp int
		if deb {
			cmp = debversion.Compare(a.deb, b.deb)
		} else {
			cmp = yumrepo.CompareEVR(a.epoch, left.Version, left.Release, b.epoch, right.Version, right.Release)
		}
		if cmp != 0 {
			return -cmp
		}
		return strings.Compare(left.SHA256, right.SHA256)
	})
	if deb {
		for i := 1; i < cut; i++ {
			if debversion.Compare(ranked[i-1].deb, ranked[i].deb) == 0 {
				a, b := &group[ranked[i-1].index], &group[ranked[i].index]
				return nil, fmt.Errorf("%w: %w: %s:%s has equivalent versions %s and %s", ErrRejected, aptrepo.ErrDuplicatePackageIdentity, a.Name, a.Architecture, a.Version, b.Version)
			}
		}
	}
	return ranked, nil
}

func excludedByPolicy(object state.PackageObject, rules []config.ExcludeRule) (bool, error) {
	if len(rules) == 0 {
		return false, nil
	}
	values := map[string]string{
		"name": object.Name, "source": object.Source, "arch": object.CanonicalArch,
		"kind": object.Kind, "format": object.Format,
	}
	for index, rule := range rules {
		fields := map[string][]string{
			"name": rule.Name, "source": rule.Source, "arch": rule.Arch,
			"kind": rule.Kind, "format": rule.Format,
		}
		ruleMatches := true
		for field, patterns := range fields {
			if len(patterns) == 0 {
				continue
			}
			fieldMatches := false
			for _, pattern := range patterns {
				matched, err := path.Match(pattern, values[field])
				if err != nil {
					return false, fmt.Errorf("managed: exclude rule %d field %s pattern %q: %w", index, field, pattern, err)
				}
				fieldMatches = fieldMatches || matched
			}
			if !fieldMatches {
				ruleMatches = false
				break
			}
		}
		if ruleMatches {
			return true, nil
		}
	}
	return false, nil
}

func sortPolicyObjects(objects []state.PackageObject) {
	sort.Slice(objects, func(i, j int) bool {
		if objects[i].Format != objects[j].Format {
			return objects[i].Format < objects[j].Format
		}
		if objects[i].Name != objects[j].Name {
			return objects[i].Name < objects[j].Name
		}
		if objects[i].CanonicalArch != objects[j].CanonicalArch {
			return objects[i].CanonicalArch < objects[j].CanonicalArch
		}
		if objects[i].Coordinate != objects[j].Coordinate {
			return objects[i].Coordinate < objects[j].Coordinate
		}
		return objects[i].SHA256 < objects[j].SHA256
	})
}

func samePolicyObject(left, right state.PackageObject) bool {
	return left.Format == right.Format && left.Name == right.Name && left.Source == right.Source &&
		left.Version == right.Version && left.Epoch == right.Epoch && left.Release == right.Release &&
		left.Architecture == right.Architecture && left.CanonicalArch == right.CanonicalArch &&
		left.Coordinate == right.Coordinate
}
