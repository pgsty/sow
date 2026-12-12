package plain

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pgsty/sow/internal/workmetrics"
)

func TestTrimPigsty(t *testing.T) {
	dir := t.TempDir()
	for base, fields := range map[string]string{
		"gpg-agent":       "Depends: pinentry-curses | pinentry",
		"pinentry-curses": "Provides: pinentry",
		"pinentry-qt":     "Provides: pinentry\nDepends: gui:any, shared, locked, video",
		"gui":             "Depends: gui-child",
		"gui-child":       "Depends: gui",
		"locked":          "Depends: shared (= 1)",
		"shared":          "",
		"video-lib":       "Provides: video (= 1)",
		"service":         "Pre-Depends: shared",
		"proj-data":       "",
	} {
		writeDEBFixture(t, dir, base+".deb", debControl(base, "1", "amd64")+fields+"\n", base)
	}
	for file, rpm := range map[string]rpmFixture{
		"renamed.rpm":         {Name: "proj-data", Release: "1.el9"},
		"us.rpm":              {Name: "proj-data-us", Release: "2.rhel10.1"},
		"old.rpm":             {Name: "proj-data", Release: "1.el8"},
		"other.rpm":           {Name: "proj-data", Release: "1.fc42"},
		"proj-data-extra.rpm": {Name: "proj-database", Release: "1.el9"},
		"required.rpm":        {Name: "proj-data-geoid", Release: "1.el9_5"},
		"gis.rpm":             {Name: "gis", Release: "1.el9", ExtraTags: []rpmTag{rpmStringTag(1049, "proj-data-geoid"), rpmIntTag(1048, 0), rpmStringTag(1050, "")}},
	} {
		rpm.Arch, rpm.Version = "noarch", "1"
		writeRPMFixture(t, filepath.Join(dir, file), rpm)
	}
	ctx := context.Background()
	opts := Options{Dir: dir, Pigsty: true}
	before, err := Create(ctx, opts)
	if err != nil || len(before.Kept) != 17 || len(before.Removed) != 0 {
		t.Fatalf("normal Pigsty create: %+v err=%v", before, err)
	}
	opts.Trim = true
	metered, meter := workmetrics.Ensure(ctx)
	got, err := Create(metered, opts)
	want := []string{"gui-child.deb", "gui.deb", "pinentry-qt.deb", "renamed.rpm", "us.rpm", "video-lib.deb"}
	if err != nil || !slices.Equal(got.Removed, want) || got.RPM != 5 || got.DEB != 6 {
		t.Fatalf("trim: %+v err=%v", got, err)
	}
	if n := meter.Snapshot().FullPackageReads; n != int64(len(before.Kept)) {
		t.Fatalf("expected one content pass, got %d reads", n)
	}
	var marker strings.Builder
	for _, base := range got.Kept {
		marker.WriteString(fileSHA(filepath.Join(dir, base)) + "  " + base + "\n")
	}
	if string(mustRead(t, filepath.Join(dir, "repo_complete"))) != marker.String() {
		t.Fatal("marker does not describe retained packages")
	}
	index := string(readPrimaryXML(t, filepath.Join(dir, "repodata"))) + string(mustRead(t, filepath.Join(dir, "Packages")))
	for _, base := range want {
		if _, err := os.Lstat(filepath.Join(dir, base)); !errors.Is(err, os.ErrNotExist) || strings.Contains(index, base) {
			t.Errorf("%s remains on disk or in active index", base)
		}
	}
	if repeat, err := Create(ctx, opts); err != nil || !repeat.Noop {
		t.Fatalf("repeat: %+v err=%v", repeat, err)
	}
}

func TestTrimProtect(t *testing.T) {
	for _, tc := range []struct {
		name, dep, protect string
		want               []string
	}{
		{"package", "pinentry-curses | pinentry", "pinentry-qt:amd64=1", nil},
		{"virtual", "pinentry-curses | pinentry", "pinentry", nil},
		{"glob", "pinentry-curses | pinentry", "pinentry-q*", nil},
		{"filename", "pinentry-curses | pinentry", "./renamed*.deb", nil},
		{"plain-asset", "pinentry-curses | pinentry", "./foo-*.txt", []string{"helper.deb", "renamed.deb"}},
		{"unknown-url", "pinentry-curses | pinentry", "./unknown.deb", nil},
		{"other-group", "pinentry-curses | pinentry | other", "other", nil},
		{"versioned-curses", "pinentry-curses (>= 2) | pinentry", "other", nil},
		{"no-fallback", "pinentry", "other", nil},
		{"helper", "pinentry-curses | pinentry", "helper", []string{"renamed.deb"}},
		{"unrelated", "pinentry-curses | pinentry", "other", []string{"helper.deb", "renamed.deb"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "foo-x86_64.txt"), nil, 0644); err != nil {
				t.Fatal(err)
			}
			writeDEBFixture(t, dir, "agent.deb", debControl("gpg-agent", "1", "amd64")+"Depends: "+tc.dep+"\n", "")
			writeDEBFixture(t, dir, "curses.deb", debControl("pinentry-curses", "1", "amd64")+"Provides: pinentry\n", "")
			writeDEBFixture(t, dir, "renamed.deb", debControl("pinentry-qt", "1", "amd64")+"Provides: pinentry\nDepends: helper\n", "")
			writeDEBFixture(t, dir, "helper.deb", debControl("helper", "1", "amd64"), "")
			writeRPMFixture(t, filepath.Join(dir, "data.rpm"), rpmFixture{Name: "proj-data-us", Version: "1", Release: "1.el9", Arch: "noarch"})
			opts := Options{Dir: dir, Pigsty: true, Trim: true, Protect: []string{tc.protect, "proj-data-*"}}
			if got, err := Create(context.Background(), opts); err != nil || !slices.Equal(got.Removed, tc.want) {
				t.Fatalf("trim: %+v err=%v", got, err)
			}
		})
	}
}

func TestTrimKeepsRequiredPinentryProvider(t *testing.T) {
	dir := t.TempDir()
	writeDEBFixture(t, dir, "agent.deb", debControl("gpg-agent", "1", "amd64")+"Depends: pinentry-curses | pinentry\n", "")
	writeDEBFixture(t, dir, "qt.deb", debControl("pinentry-qt", "1", "amd64")+"Provides: pinentry\n", "")
	opts := Options{Dir: dir, Pigsty: true, Trim: true}
	if got, err := Create(context.Background(), opts); err != nil || got.DEB != 2 {
		t.Fatalf("no curses provider: %+v err=%v", got, err)
	}
	writeDEBFixture(t, dir, "foreign.deb", debControl("pinentry-curses", "1", "arm64")+"Provides: pinentry\n", "")
	if got, err := Create(context.Background(), opts); err != nil || got.DEB != 3 {
		t.Errorf("curses only for another architecture: %+v err=%v", got, err)
	}
}

func TestTrimRespectsControlFieldCase(t *testing.T) {
	dir := t.TempDir()
	writeDEBFixture(t, dir, "agent.deb", debControl("gpg-agent", "1", "amd64")+"Depends: pinentry-curses | pinentry\n", "")
	writeDEBFixture(t, dir, "curses.deb", debControl("pinentry-curses", "1", "amd64")+"Provides: pinentry\n", "")
	writeDEBFixture(t, dir, "qt.deb", debControl("pinentry-qt", "1", "amd64")+"Provides: pinentry\n", "")
	writeDEBFixture(t, dir, "client.deb", debControl("client", "1", "amd64")+"Pre-depends: pinentry-qt\n", "")
	opts := Options{Dir: dir, Pigsty: true, Trim: true}
	if got, err := Create(context.Background(), opts); err != nil || got.DEB != 4 {
		t.Fatalf("another consumer needs qt: %+v err=%v", got, err)
	}
}

func TestTrimProjDataRichDependency(t *testing.T) {
	dir := t.TempDir()
	writeRPMFixture(t, filepath.Join(dir, "grid.rpm"), rpmFixture{Name: "proj-data-us", Version: "1", Release: "1.el9", Arch: "noarch"})
	writeRPMFixture(t, filepath.Join(dir, "gis.rpm"), rpmFixture{
		Name: "gis", Version: "1", Release: "1.el9", Arch: "noarch",
		ExtraTags: []rpmTag{rpmStringTag(1049, "(proj-data-us or other-grid)"), rpmIntTag(1048, 0), rpmStringTag(1050, "")},
	})
	got, err := Create(context.Background(), Options{Dir: dir, Pigsty: true, Trim: true})
	if err != nil || got.RPM != 2 {
		t.Fatalf("rich dependency: %+v err=%v", got, err)
	}
}

func TestTrimProjDataClosure(t *testing.T) {
	for _, test := range []struct {
		name, protect string
		removed       []string
	}{
		{"unused group", "other", []string{"group.rpm", "region.rpm"}},
		{"requested group", "proj-data", nil},
		{"requested grid", "proj-data-us", []string{"group.rpm"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			writeRPMFixture(t, filepath.Join(dir, "group.rpm"), rpmFixture{
				Name: "proj-data", Version: "1", Release: "1.el10", Arch: "noarch",
				ExtraTags: []rpmTag{rpmStringTag(1049, "proj-data-us"), rpmIntTag(1048, 0), rpmStringTag(1050, "")},
			})
			writeRPMFixture(t, filepath.Join(dir, "region.rpm"), rpmFixture{Name: "proj-data-us", Version: "1", Release: "1.el10", Arch: "noarch"})
			opts := Options{Dir: dir, Pigsty: true, Trim: true, Protect: []string{test.protect}}
			if got, err := Create(context.Background(), opts); err != nil || !slices.Equal(got.Removed, test.removed) {
				t.Fatalf("first trim %+v err=%v", got, err)
			}
			if got, err := Create(context.Background(), opts); err != nil || !got.Noop {
				t.Fatalf("second trim %+v err=%v", got, err)
			}
		})
	}
}

func TestTrimRequiresPigstyAndWaitsForPublication(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data.rpm")
	writeRPMFixture(t, path, rpmFixture{Name: "proj-data", Version: "1", Release: "1.el9", Arch: "noarch"})
	ctx := context.Background()
	for _, opts := range []Options{{Dir: dir, Trim: true}, {Dir: dir, Pigsty: true, Protect: []string{"proj-data"}}, {Dir: dir, Pigsty: true, Trim: true, Protect: []string{"bad["}}} {
		if _, err := Create(ctx, opts); KindOf(err) != KindUsage {
			t.Fatalf("unexpected error %v", err)
		}
	}
	if _, err := Create(ctx, Options{Dir: dir, Pigsty: true}); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("stop before publishing")
	opts := Options{Dir: dir, Pigsty: true, Trim: true, Fault: func(event Fault) error {
		if event.Point == FaultAfterMarkerWithdrawn {
			return failure
		}
		return nil
	}}
	if _, err := Create(ctx, opts); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "repo_complete")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stale marker")
	}
	opts.Fault = nil
	if result, err := Create(ctx, opts); err != nil || !slices.Equal(result.Removed, []string{"data.rpm"}) {
		t.Fatalf("retry %+v err=%v", result, err)
	}
}
