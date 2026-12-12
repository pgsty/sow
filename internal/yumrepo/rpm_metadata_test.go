package yumrepo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	crpm "github.com/cavaliergopher/rpm"
)

func TestWeakDependenciesRoundTripThroughRPMAndPrimaryXML(t *testing.T) {
	rpmPath := filepath.Join(t.TempDir(), "weak-deps-1.2.3-4.x86_64.rpm")
	writeRPMFixture(t, rpmPath, "weak-deps",
		stringTag(5046, "docker-ce-rootless-extras"), intTag(5048, 0), stringTag(5047, ""),
		stringTag(5049, "suggested-tool"), intTag(5051, (1<<2)|(1<<3)), stringTag(5050, "1:2.0-3"),
		stringTag(5052, "(weak-deps if helper)"), intTag(5054, 0), stringTag(5053, ""),
		stringTag(5055, "docker-ce-cli"), intTag(5057, 1<<3), stringTag(5056, "0:29.6.1-1.el9"),
	)

	dest := filepath.Join(t.TempDir(), "repodata")
	generation, err := GenerateFlatUnsigned(context.Background(), dest, 1, &SliceIterator{Inputs: []PackageInput{{Path: rpmPath}}})
	if err != nil {
		t.Fatalf("GenerateFlatUnsigned: %v", err)
	}
	primary := readArtifact(t, dest, generation.Artifacts[0])
	groups, order, err := primaryDependencyGroups(primary)
	if err != nil {
		t.Fatalf("parse primary XML: %v", err)
	}

	want := map[string][]map[string]string{
		"suggests":    {{"name": "suggested-tool", "flags": "GE", "epoch": "1", "ver": "2.0", "rel": "3"}},
		"enhances":    {{"name": "docker-ce-cli", "flags": "EQ", "epoch": "0", "ver": "29.6.1", "rel": "1.el9"}},
		"recommends":  {{"name": "docker-ce-rootless-extras"}},
		"supplements": {{"name": "(weak-deps if helper)"}},
	}
	if !reflect.DeepEqual(groups, want) {
		t.Fatalf("weak dependency groups = %#v, want %#v\n%s", groups, want, primary)
	}
	if wantOrder := []string{"suggests", "enhances", "recommends", "supplements"}; !reflect.DeepEqual(order, wantOrder) {
		t.Fatalf("weak dependency XML order = %v, want %v", order, wantOrder)
	}
}

func TestGenerateManagedConcurrentIsWorkerDeterministic(t *testing.T) {
	view, err := ParseManagedRPMViewPath("dists/el9/x86_64")
	if err != nil {
		t.Fatal(err)
	}
	inputs := make([]PackageInput, 0, 4)
	for _, name := range []string{"alpha", "beta", "delta", "gamma"} {
		basename := name + "-1.2.3-4.x86_64.rpm"
		filename := filepath.Join(t.TempDir(), basename)
		writeRPMFixture(t, filename, name)
		pool, err := NewManagedPoolPath(name, basename)
		if err != nil {
			t.Fatal(err)
		}
		href, err := RPMParentRelativeHref(view, pool)
		if err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, PackageInput{Path: filename, Basename: basename, PoolPath: pool.String(), ViewPath: view, Location: href.String()})
	}
	left, right := filepath.Join(t.TempDir(), "repodata"), filepath.Join(t.TempDir(), "repodata")
	one, err := GenerateManagedConcurrent(context.Background(), left, 7, &SliceIterator{Inputs: inputs}, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	four, err := GenerateManagedConcurrent(context.Background(), right, 7, &SliceIterator{Inputs: inputs}, nil, 4)
	if err != nil {
		t.Fatal(err)
	}
	cachedDir := filepath.Join(t.TempDir(), "repodata")
	cachedPackages := make([]*ParsedManagedPackage, 0, len(inputs))
	for _, input := range inputs {
		facts, _, err := InspectManagedPackageFacts(context.Background(), PackageInput{Path: input.Path, Basename: input.Basename})
		if err != nil {
			t.Fatal(err)
		}
		blob, err := facts.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := ParsePackageFacts(blob)
		if err != nil {
			t.Fatal(err)
		}
		projected, err := ProjectManagedPackageFacts(decoded, input)
		if err != nil {
			t.Fatal(err)
		}
		cachedPackages = append(cachedPackages, projected)
	}
	cached, err := GenerateManagedParsed(context.Background(), cachedDir, 7, cachedPackages, nil)
	if err != nil {
		t.Fatal(err)
	}
	if one.Packages != four.Packages || one.Revision != four.Revision || one.RepomdSHA256 != four.RepomdSHA256 || one.IdentitySHA256 != four.IdentitySHA256 || !reflect.DeepEqual(one.Artifacts, four.Artifacts) || !reflect.DeepEqual(one.Artifacts, cached.Artifacts) || one.RepomdSHA256 != cached.RepomdSHA256 {
		t.Fatalf("worker count changed generation: one=%#v four=%#v", one, four)
	}
	paths := []string{"repomd.xml"}
	for _, artifact := range one.Artifacts {
		paths = append(paths, filepath.Base(artifact.Path))
	}
	for _, relative := range paths {
		leftBytes, leftErr := os.ReadFile(filepath.Join(left, filepath.FromSlash(relative)))
		rightBytes, rightErr := os.ReadFile(filepath.Join(right, filepath.FromSlash(relative)))
		if leftErr != nil || rightErr != nil || !bytes.Equal(leftBytes, rightBytes) {
			t.Fatalf("worker count changed %s: left=%v right=%v equal=%t", relative, leftErr, rightErr, bytes.Equal(leftBytes, rightBytes))
		}
		cachedBytes, cachedErr := os.ReadFile(filepath.Join(cachedDir, filepath.FromSlash(relative)))
		if cachedErr != nil || !bytes.Equal(leftBytes, cachedBytes) {
			t.Fatalf("cached facts changed %s: err=%v equal=%t", relative, cachedErr, bytes.Equal(leftBytes, cachedBytes))
		}
	}
	if _, err := GenerateManagedConcurrent(context.Background(), filepath.Join(t.TempDir(), "repodata"), 7, &SliceIterator{Inputs: inputs}, nil, 0); err == nil {
		t.Fatal("zero workers accepted")
	}
}

func TestManagedRevisionPreservesMaxUint64(t *testing.T) {
	repodata := filepath.Join(t.TempDir(), "repodata")
	written, err := GenerateManaged(context.Background(), repodata, math.MaxUint64, &SliceIterator{}, nil)
	if err != nil || written.Revision != math.MaxUint64 {
		t.Fatalf("generated=%#v err=%v", written, err)
	}
	repomd, err := os.ReadFile(filepath.Join(repodata, "repomd.xml"))
	if err != nil || !bytes.Contains(repomd, []byte("<revision>18446744073709551615</revision>")) {
		t.Fatalf("repomd MaxUint64 revision missing: err=%v\n%s", err, repomd)
	}
	validated, err := ValidateManagedUnsignedDirectory(context.Background(), repodata, CompressionGzip)
	if err != nil || validated.Revision != math.MaxUint64 {
		t.Fatalf("validated=%#v err=%v", validated, err)
	}
}

func TestValidateManagedRPMViewBindsHrefSizeAndDigestClosure(t *testing.T) {
	ctx := context.Background()
	view, err := ParseManagedRPMViewPath("dists/el9/x86_64")
	if err != nil {
		t.Fatal(err)
	}
	const basename = "fixture-1.2.3-4.x86_64.rpm"
	rpmPath := filepath.Join(t.TempDir(), basename)
	writeRPMFixture(t, rpmPath, "fixture")
	pool, err := NewManagedPoolPath("fixture", basename)
	if err != nil {
		t.Fatal(err)
	}
	href, err := RPMParentRelativeHref(view, pool)
	if err != nil {
		t.Fatal(err)
	}
	info, err := InspectPackage(ctx, PackageInput{Path: rpmPath})
	if err != nil {
		t.Fatal(err)
	}
	repodata := filepath.Join(t.TempDir(), "repodata")
	input := PackageInput{Path: rpmPath, Basename: basename, PoolPath: pool.String(), ViewPath: view, Location: href.String()}
	if _, err := GenerateManagedConcurrent(ctx, repodata, 7, &SliceIterator{Inputs: []PackageInput{input}}, nil, 1); err != nil {
		t.Fatal(err)
	}
	base, err := url.Parse("file:///srv/non-root/repo/")
	if err != nil {
		t.Fatal(err)
	}
	expected := []ManagedRPMPackageExpectation{{SHA256: info.SHA256, Size: info.Size, PoolPath: pool}}
	if _, err := ValidateManagedRPMViewUnsignedDirectory(ctx, repodata, CompressionGzip, base, view, expected); err != nil {
		t.Fatalf("exact managed view validation failed: %v", err)
	}
	wrongSize := append([]ManagedRPMPackageExpectation(nil), expected...)
	wrongSize[0].Size++
	if _, err := ValidateManagedRPMViewUnsignedDirectory(ctx, repodata, CompressionGzip, base, view, wrongSize); err == nil {
		t.Fatal("managed view validation accepted a wrong canonical Pool size")
	}
	wrongPool, err := NewManagedPoolPath("fixture2", basename)
	if err != nil {
		t.Fatal(err)
	}
	wrongTarget := append([]ManagedRPMPackageExpectation(nil), expected...)
	wrongTarget[0].PoolPath = wrongPool
	if _, err := ValidateManagedRPMViewUnsignedDirectory(ctx, repodata, CompressionGzip, base, view, wrongTarget); err == nil {
		t.Fatal("managed view validation accepted an href targeting another Pool path")
	}
}

func TestLegacyC2ViewValidationIsExplicitAndRejectsForwardHref(t *testing.T) {
	view, err := ParseManagedRPMViewPath("dists/el9/x86_64")
	if err != nil {
		t.Fatal(err)
	}
	pool, err := NewManagedPoolPath("pkg", "pkg-1-1.x86_64.rpm")
	if err != nil {
		t.Fatal(err)
	}
	identity := strings.Repeat("a", 64)
	expected := []ManagedRPMPackageExpectation{{SHA256: identity, Size: 5, PoolPath: pool}}
	legacy, err := newLegacyC2RPMViewValidation(view, expected)
	if err != nil {
		t.Fatal(err)
	}
	primary := `<metadata xmlns="` + commonNS + `" packages="1"><package type="rpm"><name>pkg</name><checksum type="sha256" pkgid="YES">` + identity + `</checksum><size package="5"/><location href="pool/p/pkg/pkg-1-1.x86_64.rpm"/></package></metadata>`
	if count, err := validateMetadataXMLMode(strings.NewReader(primary), "primary", false, true, nil, legacy); err != nil || count != 1 {
		t.Fatalf("legacy C2 primary count=%d err=%v", count, err)
	}
	if err := legacy.finish(); err != nil {
		t.Fatal(err)
	}
	base, err := url.Parse("file:///srv/repo/")
	if err != nil {
		t.Fatal(err)
	}
	forward, err := newManagedRPMViewValidation(base, view, expected)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validateMetadataXMLMode(strings.NewReader(primary), "primary", false, true, nil, forward); err == nil {
		t.Fatal("forward validator accepted legacy C2 view-local href")
	}
}

func TestManagedPackageLocationRequiresPortableLowercaseShard(t *testing.T) {
	const basename = "PolarDB-17.9.1.0-1.el10.aarch64.rpm"
	pool, err := ParseManagedPoolPath("pool/p/PolarDB/" + basename)
	if err != nil || pool.Source() != "PolarDB" {
		t.Fatalf("portable Pool path rejected: %#v %v", pool, err)
	}
	if _, err := ParseManagedPoolPath("pool/P/PolarDB/" + basename); err == nil {
		t.Fatal("case-preserving shard accepted")
	}
}

func TestManagedFactsSanitizeLegacyDisplayStringsAndNormalizeSourceAndEVR(t *testing.T) {
	if got := sourceNameFromRPM("perl-5.32.1-480.el9.src.rpm", "perl-ExtUtils-MakeMaker", "7.62", "480.el9"); got != "perl" {
		t.Fatalf("sourceNameFromRPM subpackage override = %q, want perl", got)
	}
	if epoch, ver, rel := splitEVR(":1.2.3-4"); epoch != "0" || ver != "1.2.3" || rel != "4" {
		t.Fatalf("splitEVR(:1.2.3-4) = (%q,%q,%q), want (0,1.2.3,4)", epoch, ver, rel)
	}
	if epoch, ver, rel := splitEVR("00:1.2.3-4"); epoch != "0" || ver != "1.2.3" || rel != "4" {
		t.Fatalf("splitEVR(00:1.2.3-4) = (%q,%q,%q), want (0,1.2.3,4)", epoch, ver, rel)
	}
	dedup := normalizeRPMRequires([]dependency{
		{Name: "alpha", Flags: "GE", Epoch: "0", Version: "1.0"},
		{Name: "beta"},
		{Name: "alpha", Flags: "GE", Epoch: "0", Version: "1.0"},
	}, nil, nil)
	if len(dedup) != 2 || dedup[0].Name != "alpha" || dedup[1].Name != "beta" {
		t.Fatalf("non-adjacent duplicate requires not deduplicated: %+v", dedup)
	}

	rpmPath := filepath.Join(t.TempDir(), "legacy-latin1-1.2.3-4.x86_64.rpm")
	writeRPMFixture(t, rpmPath, "legacy-latin1",
		stringTag(tagDescription, "formfeed\fand latin1 \xe9"),
		stringTag(tagChangelogName, "Author \xf6 <a@example.invalid>"),
		intTag(tagChangelogTime, 1_700_000_000),
		stringTag(tagChangelogText, "- note\fwith control"),
	)
	facts, info, err := InspectManagedPackageFacts(context.Background(), PackageInput{Path: rpmPath})
	if err != nil {
		t.Fatalf("InspectManagedPackageFacts rejected legacy display text: %v", err)
	}
	if info.Name != "legacy-latin1" {
		t.Fatalf("info.Name = %q", info.Name)
	}
	if _, err := facts.MarshalBinary(); err != nil {
		t.Fatalf("facts.MarshalBinary: %v", err)
	}
}

func TestWeakDependencyTagAlignmentTolerated(t *testing.T) {
	rpmPath := filepath.Join(t.TempDir(), "misaligned-1.2.3-4.x86_64.rpm")
	writeRPMFixture(t, rpmPath, "misaligned",
		stringTag(5046, "one", "two"), intTag(5048, 0), stringTag(5047, "", ""),
	)
	meta, err := readPackage(context.Background(), PackageInput{Path: rpmPath})
	if err != nil || len(meta.Recommends) != 2 {
		t.Fatalf("misaligned weak dependency meta=%v err=%v", meta, err)
	}
}

func TestLegacyMissingOKRequirementProjectsAsRecommend(t *testing.T) {
	rpmPath := filepath.Join(t.TempDir(), "legacy-weak-1.2.3-4.x86_64.rpm")
	writeRPMFixture(t, rpmPath, "legacy-weak",
		stringTag(tagRequireNames, "legacy-optional", "bash"),
		intTag(tagRequireFlags, 1<<19, (1<<2)|(1<<3)),
		stringTag(tagRequireEVRs, "0:2.0-1", "0:4.0-1"),
	)
	dest := filepath.Join(t.TempDir(), "repodata")
	generation, err := GenerateFlatUnsigned(context.Background(), dest, 1, &SliceIterator{Inputs: []PackageInput{{Path: rpmPath}}})
	if err != nil {
		t.Fatal(err)
	}
	primary := string(readArtifact(t, dest, generation.Artifacts[0]))
	requiresStart, requiresEnd := strings.Index(primary, "<rpm:requires>"), strings.Index(primary, "</rpm:requires>")
	if requiresStart < 0 || requiresEnd < requiresStart || !strings.Contains(primary[requiresStart:requiresEnd], `name="bash"`) || strings.Contains(primary[requiresStart:requiresEnd], `name="legacy-optional"`) {
		t.Fatalf("legacy weak dependency leaked into requires:\n%s", primary)
	}
	recommendsStart, recommendsEnd := strings.Index(primary, "<rpm:recommends>"), strings.Index(primary, "</rpm:recommends>")
	if recommendsStart < 0 || recommendsEnd < recommendsStart || !strings.Contains(primary[recommendsStart:recommendsEnd], `name="legacy-optional" epoch="0" ver="2.0" rel="1"`) {
		t.Fatalf("legacy weak dependency missing from recommends:\n%s", primary)
	}
	body, err := os.ReadFile(rpmPath)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	facts, _, err := InspectManagedPackageFactsReaderKnown(context.Background(), bytes.NewReader(body), filepath.Base(rpmPath), fmt.Sprintf("%x", digest), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := facts.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ParsePackageFacts(encoded)
	if err != nil {
		t.Fatal(err)
	}
	var catalogRequires []string
	for _, relation := range decoded.metadata.CatalogRequires {
		catalogRequires = append(catalogRequires, relation.Name)
	}
	if want := []string{"legacy-optional", "bash"}; !reflect.DeepEqual(catalogRequires, want) {
		t.Fatalf("raw facts requires = %v, want raw header requires %v", catalogRequires, want)
	}
}

// createrepo_c 1.1.1+ includes PRETRANS/POSTTRANS (upstream PR #427).
// https://github.com/rpm-software-management/createrepo_c/pull/427
func TestRequiresPreClassificationMatchesRPMMetadataConvention(t *testing.T) {
	names := []string{"posttrans", "prereq", "pretrans", "script-pre", "script-post", "interpreter", "script-preun", "script-postun", "verify", "ordinary"}
	flags := []int64{1 << 5, 1 << 6, 1 << 7, 1 << 9, 1 << 10, 1 << 8, 1 << 11, 1 << 12, 1 << 13, 0}
	header := &crpm.Header{Tags: map[int]*crpm.Tag{
		tagRequireNames: {ID: tagRequireNames, Type: crpm.TagTypeStringArray, Value: names},
		tagRequireFlags: {ID: tagRequireFlags, Type: crpm.TagTypeInt32, Value: flags},
		tagRequireEVRs:  {ID: tagRequireEVRs, Type: crpm.TagTypeStringArray, Value: make([]string, len(names))},
	}}
	dependencies, err := readDependencies(header, tagRequireNames, tagRequireFlags, tagRequireEVRs, true)
	if err != nil {
		t.Fatal(err)
	}
	for i, dependency := range dependencies {
		want := i < 5
		if dependency.Pre != want {
			t.Errorf("dependency %q pre=%t, want %t", dependency.Name, dependency.Pre, want)
		}
	}
}

func TestFilelistsDirectoryTakesPrecedenceOverGhostFlag(t *testing.T) {
	metadata := &packageMetadata{
		Name: "filesystem", Version: "1", Release: "1", Arch: "noarch", Checksum: strings.Repeat("a", 64),
		Files: []rpmFile{
			{Name: "/var/lib/example", Mode: 0040000, Flags: 1 << 6},
			{Name: "/var/lib/example/ghost", Mode: 0100000, Flags: 1 << 6},
		},
	}
	var output bytes.Buffer
	if err := writeFilelistsPackage(&output, metadata); err != nil {
		t.Fatal(err)
	}
	want := `<file type="dir">/var/lib/example</file>`
	if !strings.Contains(output.String(), want) {
		t.Fatalf("directory carrying ghost flag was not rendered as dir:\n%s", output.String())
	}
	if !strings.Contains(output.String(), `<file type="ghost">/var/lib/example/ghost</file>`) {
		t.Fatalf("regular ghost file lost ghost type:\n%s", output.String())
	}
}

func TestNormalizeRPMRequiresMatchesRepositoryProjection(t *testing.T) {
	provided := []dependency{{Name: "self", Flags: "EQ", Epoch: "0", Version: "1", Release: "1"}}
	requires := []dependency{
		{Name: "rpmlib(PayloadIsZstd)", Flags: "LE", Epoch: "0", Version: "5.4.18", Release: "1"},
		{Name: "/etc/fixture.conf"},
		{Name: "/usr/share/doc/fixture.txt"},
		{Name: "self", Flags: "EQ", Epoch: "0", Version: "1", Release: "1"},
		{Name: "bash", Pre: true},
		{Name: "bash", Pre: true},
		{Name: "bash"},
		{Name: "libc.so.6()(64bit)"},
		{Name: "libc.so.6(GLIBC_2.17)(64bit)"},
		{Name: "libc.so.6(GLIBC_2.34)(64bit)"},
	}
	files := []rpmFile{{Name: "/etc/fixture.conf"}, {Name: "/usr/share/doc/fixture.txt"}}
	got := normalizeRPMRequires(requires, provided, files)
	want := []dependency{
		{Name: "/usr/share/doc/fixture.txt"},
		{Name: "bash", Pre: true},
		{Name: "bash"},
		{Name: "libc.so.6(GLIBC_2.34)(64bit)"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("normalized requires = %#v, want %#v", got, want)
	}
}

func TestPrimaryPackageListsOnlyYUMPrimaryFiles(t *testing.T) {
	metadata := &packageMetadata{
		Name: "fixture", Version: "1", Release: "1", Arch: "noarch", Checksum: strings.Repeat("a", 64),
		Files: []rpmFile{
			{Name: "/etc/fixture.conf", Mode: 0100000},
			{Name: "/usr/bin/fixture", Mode: 0100000},
			{Name: "/usr/share/locale/bin/LC_MESSAGES", Mode: 0100000},
			{Name: "/usr/lib/sendmail", Mode: 0100000},
			{Name: "/usr/share/doc/fixture.txt", Mode: 0100000},
			{Name: "/etc/fixture.d", Mode: 0040000},
		},
	}
	var output bytes.Buffer
	if err := writePrimaryPackage(&output, metadata); err != nil {
		t.Fatal(err)
	}
	for _, wanted := range []string{"/etc/fixture.conf", "/usr/bin/fixture", "/usr/share/locale/bin/LC_MESSAGES", "/usr/lib/sendmail", "/etc/fixture.d"} {
		if !strings.Contains(output.String(), ">"+wanted+"</file>") {
			t.Errorf("primary XML missing %q:\n%s", wanted, output.String())
		}
	}
	if !strings.Contains(output.String(), `<file type="dir">/etc/fixture.d</file>`) {
		t.Errorf("primary XML lost primary directory type:\n%s", output.String())
	}
	for _, forbidden := range []string{"/usr/share/doc/fixture.txt"} {
		if strings.Contains(output.String(), forbidden) {
			t.Errorf("primary XML contains non-primary path %q:\n%s", forbidden, output.String())
		}
	}
}

func primaryDependencyGroups(document []byte) (map[string][]map[string]string, []string, error) {
	wanted := map[string]struct{}{"suggests": {}, "enhances": {}, "recommends": {}, "supplements": {}}
	groups := make(map[string][]map[string]string, len(wanted))
	var order []string
	var current string
	decoder := xml.NewDecoder(bytes.NewReader(document))
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		switch value := token.(type) {
		case xml.StartElement:
			if value.Name.Space != rpmNS {
				continue
			}
			if _, ok := wanted[value.Name.Local]; ok {
				current = value.Name.Local
				order = append(order, current)
				continue
			}
			if value.Name.Local == "entry" && current != "" {
				attrs := make(map[string]string, len(value.Attr))
				for _, attr := range value.Attr {
					attrs[attr.Name.Local] = attr.Value
				}
				groups[current] = append(groups[current], attrs)
			}
		case xml.EndElement:
			if value.Name.Space == rpmNS && value.Name.Local == current {
				current = ""
			}
		}
	}
	for group := range wanted {
		if _, ok := groups[group]; !ok {
			return nil, nil, fmt.Errorf("missing rpm:%s", group)
		}
	}
	return groups, order, nil
}

// These phase combinations were observed in the INFRA/PGSQL migration. Keep
// modern createrepo_c semantics even when the 0.20.1 XML had more duplicate rows.
func TestScriptInterpreterRequiresModernProjection(t *testing.T) {
	tests := []struct {
		name  string
		flags []int64
		pre   []bool
	}{
		{"posttrans-only", []int64{288}, []bool{true}},
		{"pretrans-only", []int64{384}, []bool{true}},
		{"cloudberry", []int64{288, 768, 1280}, []bool{true}},
		{"percona", []int64{288, 768, 1280, 2304, 4352}, []bool{true, false}},
		{"grafana", []int64{288, 1280}, []bool{true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			names := make([]string, len(tt.flags))
			for i := range names {
				names[i] = "/bin/sh"
			}
			header := &crpm.Header{Tags: map[int]*crpm.Tag{
				tagRequireNames: {ID: tagRequireNames, Type: crpm.TagTypeStringArray, Value: names},
				tagRequireFlags: {ID: tagRequireFlags, Type: crpm.TagTypeInt32, Value: tt.flags},
				tagRequireEVRs:  {ID: tagRequireEVRs, Type: crpm.TagTypeStringArray, Value: make([]string, len(names))},
			}}
			raw, err := readDependencies(header, tagRequireNames, tagRequireFlags, tagRequireEVRs, true)
			if err != nil {
				t.Fatal(err)
			}
			got := normalizeRPMRequires(raw, nil, nil)
			if len(got) != len(tt.pre) {
				t.Fatalf("requires=%+v", got)
			}
			for i, d := range got {
				if d.Name != "/bin/sh" || d.Pre != tt.pre[i] {
					t.Fatalf("requires=%+v", got)
				}
			}
		})
	}
}

func TestManagedExplicitPublicationTimestamp(t *testing.T) {
	ctx := context.Background()
	const timestamp int64 = 1792152000
	var baseline *Generation
	for _, workers := range []int{1, 4} {
		generation, err := GenerateManagedParsedConcurrentAt(ctx, filepath.Join(t.TempDir(), "repodata"), math.MaxUint64, timestamp, nil, nil, workers)
		if err != nil || generation.Revision != math.MaxUint64 {
			t.Fatalf("generation=%+v err=%v", generation, err)
		}
		for _, artifact := range generation.Artifacts {
			if artifact.Timestamp != timestamp {
				t.Fatalf("timestamp=%d want=%d", artifact.Timestamp, timestamp)
			}
		}
		if baseline != nil && (baseline.RepomdSHA256 != generation.RepomdSHA256 || !reflect.DeepEqual(baseline.Artifacts, generation.Artifacts)) {
			t.Fatal("workers changed timestamped metadata")
		}
		baseline = generation
	}
	legacy, err := GenerateManagedParsedConcurrent(ctx, filepath.Join(t.TempDir(), "repodata"), math.MaxUint64, nil, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	zero, err := GenerateManagedParsedConcurrentAt(ctx, filepath.Join(t.TempDir(), "repodata"), math.MaxUint64, 0, nil, nil, 1)
	if err != nil || legacy.RepomdSHA256 != zero.RepomdSHA256 || !reflect.DeepEqual(legacy.Artifacts, zero.Artifacts) {
		t.Fatalf("default legacy bytes changed: %v", err)
	}
	for index, artifact := range legacy.Artifacts {
		current := baseline.Artifacts[index]
		if artifact.Timestamp != 0 || artifact.SHA256 != current.SHA256 || artifact.OpenSHA256 != current.OpenSHA256 || artifact.Size != current.Size || artifact.OpenSize != current.OpenSize {
			t.Fatalf("timestamp changed index content: legacy=%+v current=%+v", artifact, current)
		}
	}
	for _, timestamp := range []int64{-1, MaxMetadataTimestamp + 1, math.MaxInt64} {
		parent := t.TempDir()
		if _, err := GenerateManagedParsedConcurrentAt(ctx, filepath.Join(parent, "repodata"), 1, timestamp, nil, nil, 1); err == nil {
			t.Fatalf("accepted timestamp %d", timestamp)
		}
		entries, err := os.ReadDir(parent)
		if err != nil || len(entries) != 0 {
			t.Fatalf("invalid timestamp wrote output: %v", err)
		}
	}
}

type rpmCoordinateProbeReader struct {
	*bytes.Reader
	read int64
}

func (r *rpmCoordinateProbeReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.read += int64(n)
	return n, err
}

func TestUnverifiedCoordinateProbeUsesBoundedRPMHeaders(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "fixture-1.2.3-4.x86_64.rpm")
	writeRPMFixture(t, filename, "fixture")
	data, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, make([]byte, 1<<20)...)
	reader := &rpmCoordinateProbeReader{Reader: bytes.NewReader(data)}
	probe, err := ProbeRPM(context.Background(), reader)
	if err != nil {
		t.Fatal(err)
	}
	hint := probe.Coordinate()
	if hint.Name != "fixture" || hint.Version != "1.2.3" || hint.Release != "4" || hint.Arch != "x86_64" {
		t.Fatalf("hint=%+v err=%v", hint, err)
	}
	if reader.read <= 0 || reader.read > 128<<10 {
		t.Fatalf("header probe read %d bytes of a %d byte package", reader.read, len(data))
	}
	if _, err := probe.ReadContent(context.Background(), nil); err != nil || reader.read != int64(len(data)) {
		t.Fatalf("probe + content read=%d size=%d err=%v", reader.read, len(data), err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ProbeRPM(cancelled, reader); err == nil {
		t.Fatal("cancelled probe accepted")
	}
	if _, _, err := InspectManagedPackageFactsReaderKnown(context.Background(), reader, "renamed.rpm", "", int64(len(data))); err == nil {
		t.Fatal("unverified coordinate satisfied Known digest contract")
	}
}

func TestRejectsMisalignedStrongDependenciesAndFilePaths(t *testing.T) {
	for _, tag := range []fixtureTag{stringTag(tagRequireNames, "a", "b"), stringTag(tagProvideNames, "a", "b"), stringTag(tagConflictNames, "a"), stringTag(tagObsoleteNames, "a"), intTag(tagDirIndexes, 9), intTag(tagFileModes, 0, 0)} {
		path := filepath.Join(t.TempDir(), "package.rpm")
		writeRPMFixture(t, path, "package", tag)
		if _, err := readPackage(context.Background(), PackageInput{Path: path}); err == nil {
			t.Errorf("accepted misaligned tag %d", tag.id)
		}
	}
}
