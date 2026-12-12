package aptrepo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func FuzzCompareVersionsAntisymmetric(f *testing.F) {
	for _, seed := range [][2]string{{"1.0~rc1", "1.0"}, {"1:0.1-1", "9.9-9"}, {"0:1.0+really0.9", "1.0"}} {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(func(t *testing.T, left, right string) {
		if len(left) > 1024 || len(right) > 1024 {
			t.Skip()
		}
		forward, forwardErr := CompareVersions(left, right)
		reverse, reverseErr := CompareVersions(right, left)
		if (forwardErr == nil) != (reverseErr == nil) {
			t.Fatalf("reversing operands changed parse validity: forward=%v reverse=%v", forwardErr, reverseErr)
		}
		if forwardErr != nil {
			return
		}
		if comparisonSign(forward) != -comparisonSign(reverse) {
			t.Fatalf("Debian comparison is not antisymmetric: %q ? %q = %d, reverse=%d", left, right, forward, reverse)
		}
		self, err := CompareVersions(left, left)
		if err != nil || self != 0 {
			t.Fatalf("valid Debian version is not reflexive: %q => %d, %v", left, self, err)
		}
	})
}

func comparisonSign(value int) int {
	switch {
	case value < 0:
		return -1
	case value > 0:
		return 1
	default:
		return 0
	}
}

const fixtureControl = `Package: libfoo-bin
Source: libfoo (1.2.3-1)
Version: 1:1.2.3-1
Architecture: amd64
Maintainer: SOW Test <sow@example.invalid>
Installed-Size: 1
Depends: libc6 (>= 2.36)
Section: utils
Priority: optional
Description: minimal real deb fixture
 second description line
X-Sow-Test: preserved
`

func TestInspectPackageAndReadablePoolPath(t *testing.T) {
	debPath := writeMinimalDeb(t, t.TempDir(), "libfoo-bin_1.2.3-1_amd64.deb", fixtureControl)
	pkg, err := InspectPackage(context.Background(), debPath, "main")
	if err != nil {
		t.Fatalf("InspectPackage: %v", err)
	}
	if pkg.Name != "libfoo-bin" || pkg.Source != "libfoo" || pkg.Version != "1:1.2.3-1" || pkg.Architecture != "amd64" {
		t.Fatalf("unexpected package identity: %+v", pkg)
	}
	wantPool := "pool/main/libf/libfoo/libfoo-bin_1.2.3-1_amd64.deb"
	if pkg.PoolPath != wantPool {
		t.Fatalf("PoolPath = %q, want %q", pkg.PoolPath, wantPool)
	}
	if pkg.Size <= 0 || len(pkg.SHA256) != 64 {
		t.Fatalf("invalid payload metadata: size=%d sha256=%q", pkg.Size, pkg.SHA256)
	}
	if got, ok := pkg.ControlValue("X-Sow-Test"); !ok || got != "preserved" {
		t.Fatalf("unknown control field was not preserved: %q, %v", got, ok)
	}
}

func TestPackageFactsRoundTripPreservesManagedParagraphBytes(t *testing.T) {
	control := strings.Replace(fixtureControl, "minimal real deb fixture", "caf\xe9", 1)
	debPath := writeMinimalDeb(t, t.TempDir(), "libfoo-bin_1.2.3-1_amd64.deb", control)
	pkg, err := InspectPackage(context.Background(), debPath, "main")
	if err != nil {
		t.Fatal(err)
	}
	facts, err := MarshalPackageFacts(pkg)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := PackageFromFacts(facts, debPath)
	if err != nil {
		t.Fatal(err)
	}
	managedPath := "pool/libf/libfoo/" + filepath.Base(debPath)
	var originalBytes, cachedBytes bytes.Buffer
	originalWriter, err := NewPackagesWriter(&originalBytes)
	if err != nil {
		t.Fatal(err)
	}
	cachedWriter, err := NewPackagesWriter(&cachedBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := originalWriter.WriteManaged(pkg, managedPath); err != nil {
		t.Fatal(err)
	}
	if err := cachedWriter.WriteManaged(decoded, managedPath); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(originalBytes.Bytes(), []byte("Description: café")) {
		t.Fatal("Packages lost the legacy description")
	}
	if !bytes.Equal(originalBytes.Bytes(), cachedBytes.Bytes()) {
		t.Fatalf("fact round-trip changed Packages paragraph:\noriginal:\n%s\ncached:\n%s", originalBytes.Bytes(), cachedBytes.Bytes())
	}
}

func TestInspectPackageDoesNotOpenDataArchive(t *testing.T) {
	debPath := writeDebWithDataMember(
		t,
		t.TempDir(),
		"libfoo-bin_1.2.3-1_amd64.deb",
		fixtureControl,
		"data.tar.zst",
		[]byte("intentionally not a zstd stream"),
	)
	pkg, err := InspectPackage(context.Background(), debPath, "main")
	if err != nil {
		t.Fatalf("control-only package inspection opened the irrelevant data archive: %v", err)
	}
	if pkg.Name != "libfoo-bin" || pkg.Architecture != "amd64" {
		t.Fatalf("unexpected package identity: %+v", pkg)
	}
}

func TestLoadDebControlRequiresUniqueStructuralMembers(t *testing.T) {
	controlTar := tarGzip(t, map[string][]byte{"control": []byte(fixtureControl)})
	type arMember struct {
		name string
		data []byte
	}
	tests := []struct {
		name    string
		members []arMember
		want    string
	}{
		{
			name:    "missing data",
			members: []arMember{{"debian-binary", []byte("2.0\n")}, {"control.tar.gz", controlTar}},
			want:    "missing data archive member",
		},
		{
			name:    "duplicate data",
			members: []arMember{{"debian-binary", []byte("2.0\n")}, {"control.tar.gz", controlTar}, {"data.tar.xz", []byte("one")}, {"data.tar.zst", []byte("two")}},
			want:    "duplicate data archive member",
		},
		{
			name:    "duplicate control",
			members: []arMember{{"debian-binary", []byte("2.0\n")}, {"control.tar.gz", controlTar}, {"control.tar.xz", []byte("duplicate")}, {"data.tar.gz", []byte("data")}},
			want:    "duplicate control archive member",
		},
		{
			name:    "duplicate version",
			members: []arMember{{"debian-binary", []byte("2.0\n")}, {"debian-binary", []byte("2.0\n")}, {"control.tar.gz", controlTar}, {"data.tar.gz", []byte("data")}},
			want:    "duplicate debian-binary member",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var archive bytes.Buffer
			archive.WriteString("!<arch>\n")
			for _, member := range tt.members {
				writeArMember(t, &archive, member.name, member.data)
			}
			if _, err := loadDebControl(context.Background(), bytes.NewReader(archive.Bytes()), int64(archive.Len())); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("loadDebControl error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestBinaryControlRequiresOneStrictParagraph(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{"duplicate", fixtureControl + "Package: duplicate\n", "repeats field"},
		{"case-insensitive duplicate", fixtureControl + "package: duplicate\n", "repeats field"},
		{"case-variant identical duplicate", fixtureControl + "package: libfoo-bin\n", "repeats field"},
		{"multiline differing duplicate", fixtureControl + "Description: short\n first body\nDescription: short\n second body\n", "repeats field"},
		{"second paragraph", fixtureControl + "\nPackage: second\n", "more than one paragraph"},
		{"invalid field", "Bad Field: value\n", "invalid field name"},
		{"comment", "# comment\n", "invalid field name"},
		{"orphan continuation", " continuation\n", "orphan continuation"},
		{"nul", "Package: good\x00bad\n", "forbidden control byte"},
		{"ansi escape", "Package: good\x1b[31mbad\n", "forbidden control byte"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := validateBinaryControlDocument([]byte(tt.body)); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("validateBinaryControlDocument error = %v, want %q", err, tt.want)
			}
		})
	}
	for _, accepted := range []struct {
		name string
		body string
	}{
		{"custom CRLF", strings.ReplaceAll(fixtureControl+"X_Custom: accepted\n", "\n", "\r\n")},
		{"legacy Latin-1 maintainer", "Package: good\nMaintainer: Jos\xe9\n"},
		{"leading blank line", "\nPackage: good\n"},
		{"identical duplicate field", fixtureControl + "Package: libfoo-bin\n"},
	} {
		t.Run(accepted.name, func(t *testing.T) {
			if err := validateBinaryControlDocument([]byte(accepted.body)); err != nil {
				t.Fatalf("validator rejected %s: %v", accepted.name, err)
			}
		})
	}

	duplicateDeb := writeMinimalDeb(t, t.TempDir(), "libfoo-bin_1.2.3-1_amd64.deb", fixtureControl+"Package: duplicate\n")
	if _, err := InspectPackage(context.Background(), duplicateDeb, "main"); err == nil || !strings.Contains(err.Error(), "repeats field") {
		t.Fatalf("InspectPackage duplicate-field error = %v", err)
	}
	identDeb := writeMinimalDeb(t, t.TempDir(), "libfoo-bin_1.2.3-1_amd64.deb", fixtureControl+"Package: libfoo-bin\n")
	identPkg, err := InspectFlatPackage(context.Background(), identDeb, "main")
	if err != nil {
		t.Fatalf("InspectFlatPackage identical duplicate field failed: %v", err)
	}
	var flatBuf bytes.Buffer
	if err := WriteInspectedFlatPackages(context.Background(), &flatBuf, []Package{identPkg}); err != nil {
		t.Fatalf("WriteInspectedFlatPackages identical duplicate field failed: %v", err)
	}
	if strings.Count(flatBuf.String(), "Package: libfoo-bin\n") != 1 {
		t.Fatalf("duplicate field emitted twice in Packages:\n%s", flatBuf.String())
	}

	var lzmaDeb bytes.Buffer
	lzmaDeb.WriteString("!<arch>\n")
	writeArMember(t, &lzmaDeb, "debian-binary", []byte("2.0\n"))
	lzmaPayload := []byte("lzma-payload")
	lzmaDeb.WriteString(fmt.Sprintf("%-16s%-12d%-6d%-6d%-8o%-10d`\n", "control.tar.lzma", 0, 0, 0, 0o644, len(lzmaPayload)))
	lzmaDeb.Write(lzmaPayload)
	writeArMember(t, &lzmaDeb, "data.tar.gz", []byte("data"))
	lzmaPath := filepath.Join(t.TempDir(), "legacy_1.0-1_amd64.deb")
	if err := os.WriteFile(lzmaPath, lzmaDeb.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectPackage(context.Background(), lzmaPath, "main"); err == nil || !strings.Contains(err.Error(), "unsupported control archive compression") {
		t.Fatalf("InspectPackage control.tar.lzma error = %v, want unsupported compression", err)
	}
}

func TestLoadDebControlRejectsNonAdvancingNegativeArMember(t *testing.T) {
	var archive bytes.Buffer
	archive.WriteString("!<arch>\n")
	header := []byte(fmt.Sprintf("%-16s%-12d%-6d%-6d%-8o%-10d`\n", "loop/", 0, 0, 0, 0o644, -60))
	if len(header) != 60 {
		t.Fatalf("malformed test header length = %d", len(header))
	}
	archive.Write(header)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := loadDebControl(ctx, bytes.NewReader(archive.Bytes()), int64(archive.Len())); err == nil || !strings.Contains(err.Error(), "invalid ar member size") {
		t.Fatalf("negative ar member size error = %v", err)
	}
}

func TestPoolPathRejectsUnsafeMetadata(t *testing.T) {
	tests := []struct {
		component string
		source    string
		filename  string
	}{
		{"../main", "foo", "foo_1_amd64.deb"},
		{"main", "../foo", "foo_1_amd64.deb"},
		{"main", "foo", "../foo_1_amd64.deb"},
		{"main", "foo", "foo_1_amd64.rpm"},
		{"main", "foo", "foo_1%2fescape_amd64.deb"},
	}
	for _, tt := range tests {
		if _, err := PoolPath(tt.component, tt.source, tt.filename); err == nil {
			t.Errorf("PoolPath(%q, %q, %q) unexpectedly succeeded", tt.component, tt.source, tt.filename)
		}
	}
}

func TestDebFilenamePercentEncodingPolicy(t *testing.T) {
	allowed := []string{
		"foo_1%3a2_amd64.deb",
		"foo_1%3A2_amd64.deb",
		"foo_1:2+build~1_amd64.deb",
	}
	for _, filename := range allowed {
		if _, err := PoolPath("main", "foo", filename); err != nil {
			t.Errorf("PoolPath rejected safe filename %q: %v", filename, err)
		}
	}

	rejected := []string{
		"foo_1%2fescape_amd64.deb",
		"foo_1%2Fescape_amd64.deb",
		"foo_1%5cescape_amd64.deb",
		"foo_1%5Cescape_amd64.deb",
		"foo_1%2e%2e_amd64.deb",
		"foo_1%2E%2E_amd64.deb",
		"foo_1%252fescape_amd64.deb",
		"foo_1%00_amd64.deb",
		"foo_1%_amd64.deb",
		"foo_1%3_amd64.deb",
		"foo_1%zz_amd64.deb",
	}
	for _, filename := range rejected {
		if _, err := PoolPath("main", "foo", filename); err == nil {
			t.Errorf("PoolPath accepted ambiguous filename %q", filename)
		}
	}
}

func TestInspectPackageRejectsUnsafeSource(t *testing.T) {
	control := strings.Replace(fixtureControl, "Source: libfoo (1.2.3-1)", "Source: ../libfoo", 1)
	debPath := writeMinimalDeb(t, t.TempDir(), "libfoo-bin_1.2.3-1_amd64.deb", control)
	if _, err := InspectPackage(context.Background(), debPath, "main"); err == nil {
		t.Fatal("InspectPackage accepted an unsafe source package name")
	}
}

func TestInspectPackageFollowsSymlinkInput(t *testing.T) {
	dir := t.TempDir()
	target := writeMinimalDeb(t, dir, "alpha_1.0-1_amd64.deb", fixtureControl)
	link := filepath.Join(t.TempDir(), "alpha_1.0-1_amd64.deb")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	pkg, err := InspectPackage(context.Background(), link, "main")
	if err != nil || pkg.Name != "libfoo-bin" {
		t.Fatalf("InspectPackage symlink failed: pkg=%+v err=%v", pkg, err)
	}
}

func TestInspectCheckedInExternallyBuiltDeb(t *testing.T) {
	encoded, err := os.ReadFile("testdata/libpqtypes0_1.5.1-9.pgdg22.04+1_arm64.deb.b64")
	if err != nil {
		t.Fatalf("read checked-in deb fixture: %v", err)
	}
	payload := make([]byte, base64.StdEncoding.DecodedLen(len(encoded)))
	n, err := base64.StdEncoding.Decode(payload, encoded)
	if err != nil {
		t.Fatalf("decode checked-in deb fixture: %v", err)
	}
	filePath := filepath.Join(t.TempDir(), "libpqtypes0_1.5.1-9.pgdg22.04+1_arm64.deb")
	if err := os.WriteFile(filePath, payload[:n], 0o444); err != nil {
		t.Fatalf("materialize checked-in deb fixture: %v", err)
	}
	pkg, err := InspectPackage(context.Background(), filePath, "main")
	if err != nil {
		t.Fatalf("inspect checked-in externally built deb: %v", err)
	}
	if pkg.Name != "libpqtypes0" || pkg.Architecture != "arm64" || pkg.Version != "1.5.1-9.pgdg22.04+1" {
		t.Fatalf("unexpected checked-in package identity: %+v", pkg)
	}
	if pkg.SHA256 != "61f344ab5a23007088706fab7264aea3eb0ce9650ffbbc5e6f1f76684af7373a" {
		t.Fatalf("checked-in external fixture digest = %s", pkg.SHA256)
	}
}

type coordinateProbeReader struct {
	*bytes.Reader
	read int64
}

func (r *coordinateProbeReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.read += int64(n)
	return n, err
}
func (r *coordinateProbeReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.Reader.ReadAt(p, off)
	r.read += int64(n)
	return n, err
}

func TestUnverifiedCoordinateProbeUsesBoundedControlReads(t *testing.T) {
	filename := writeDebWithDataMember(t, t.TempDir(), "libfoo.deb", fixtureControl, "data.tar.zst", make([]byte, 1<<20))
	data, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	reader := &coordinateProbeReader{Reader: bytes.NewReader(data)}
	hint, err := ProbePackageCoordinateReader(context.Background(), reader, "main", "renamed.deb", int64(len(data)))
	if err != nil || hint.Name != "libfoo-bin" || hint.Source != "libfoo" || hint.Version != "1:1.2.3-1" || hint.Architecture != "amd64" {
		t.Fatalf("hint=%+v err=%v", hint, err)
	}
	if reader.read <= 0 || reader.read >= 64<<10 {
		t.Fatalf("metadata probe read %d bytes of a %d byte package", reader.read, len(data))
	}
	if _, err := hint.WithVerifiedDigest(""); err == nil {
		t.Fatal("accepted an empty digest")
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	before := reader.read
	pkg, err := hint.WithVerifiedDigest(digest)
	if err != nil || pkg.SHA256 != digest || pkg.Name != hint.Name || reader.read != before {
		t.Fatalf("probe projection read=%d package=%+v err=%v", reader.read-before, pkg, err)
	}
	known, err := InspectPackageReaderKnown(context.Background(), reader, "main", "renamed.deb", digest, int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	got, gotErr := MarshalPackageFacts(pkg)
	want, wantErr := MarshalPackageFacts(known)
	if gotErr != nil || wantErr != nil || !bytes.Equal(got, want) {
		t.Fatalf("probe facts differ from verified control: %v, %v", gotErr, wantErr)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ProbePackageCoordinateReader(cancelled, reader, "main", "renamed.deb", int64(len(data))); err == nil {
		t.Fatal("cancelled probe accepted")
	}
	if _, err := InspectPackageReaderKnown(context.Background(), reader, "main", "renamed.deb", "", int64(len(data))); err == nil {
		t.Fatal("unverified coordinate satisfied Known digest contract")
	}
}

func TestInspectPackageRejectsOversizedDecompressedControlTar(t *testing.T) {
	for _, tc := range []struct {
		name    string
		members int
		wantErr bool
	}{
		{"small PAX headers", 2, false},
		// Below the member-count limit, with only a small control file, but
		// more than 132 MiB of PAX metadata hidden from returned tar headers.
		{"oversized PAX headers", 2200, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			debPath := writeDebWithControlPAXHeaders(t, t.TempDir(), "pax_1.0-1_amd64.deb", tc.members)
			_, inspectErr := InspectPackage(context.Background(), debPath, "main")
			data, err := os.ReadFile(debPath)
			if err != nil {
				t.Fatal(err)
			}
			_, probeErr := ProbePackageCoordinateReader(context.Background(), bytes.NewReader(data), "main", filepath.Base(debPath), int64(len(data)))
			for name, err := range map[string]error{"inspect": inspectErr, "probe": probeErr} {
				if tc.wantErr {
					if err == nil || !strings.Contains(err.Error(), "control archive expands beyond") {
						t.Fatalf("%s: expected decompressed stream limit error, got %v", name, err)
					}
				} else if err != nil {
					t.Fatalf("%s rejected a small valid PAX archive: %v", name, err)
				}
			}
		})
	}
}
