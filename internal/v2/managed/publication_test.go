package managed

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pgsty/sow/internal/v2/config"
	"github.com/pgsty/sow/internal/v2/state"
)

func TestPublicationGraceMinimumRejectsOverflow(t *testing.T) {
	const padding = 24 * time.Hour
	maximum := time.Duration(1<<63-1) - padding
	if minimum, err := publicationGraceMinimum(maximum); err != nil || minimum != maximum {
		t.Fatalf("boundary grace minimum=%s err=%v", minimum, err)
	}
	if _, err := publicationGraceMinimum(maximum + time.Nanosecond); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("overflowing grace error=%v", err)
	}
}

func filesystemPublishFixture(t *testing.T) (localGCFixture, string, string) {
	t.Helper()
	fixture := newLocalGCFixture(t, false)
	endpoint, err := realDirectory(t.TempDir(), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	prefix := "mirror/repo"
	endpointURL := (&url.URL{Scheme: "file", Path: endpoint}).String()
	publicURL := (&url.URL{Scheme: "file", Path: filepath.Join(endpoint, filepath.FromSlash(prefix)) + string(filepath.Separator)}).String()
	cfg, err := config.Load(filepath.Join(fixture.root, config.ConfigFilename))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Targets = map[string]config.TargetConfig{"local": {
		Repository: "repo", Provider: "filesystem", Endpoint: endpointURL, Prefix: prefix,
		PublicEndpoint: publicURL, MaxCacheTTL: "0s",
		AuthoritativeWorkspace: true, SingleWriter: true, ExclusiveWriteAuthority: true,
	}}
	writeManagedConfig(t, fixture.root, cfg)
	return fixture, endpoint, filepath.Join(endpoint, filepath.FromSlash(prefix))
}

func TestPublicationBackendPreflightFailureLeavesNoBindingOrFilesystemPrefix(t *testing.T) {
	ctx := context.Background()
	fixture, _, targetRoot := filesystemPublishFixture(t)
	cfg, err := config.Load(filepath.Join(fixture.root, config.ConfigFilename))
	if err != nil {
		t.Fatal(err)
	}
	wrongPublicRoot := t.TempDir()
	target := cfg.Targets["local"]
	target.PublicEndpoint = (&url.URL{Scheme: "file", Path: filepath.Join(wrongPublicRoot, "different") + string(filepath.Separator)}).String()
	cfg.Targets["local"] = target
	writeManagedConfig(t, fixture.root, cfg)
	if _, err := os.Lstat(targetRoot); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("target prefix existed before preflight: %v", err)
	}
	_, err = Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local"})
	if err == nil {
		t.Fatal("publish accepted mismatched file public endpoint")
	}
	if _, statErr := os.Lstat(targetRoot); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("failed preflight created target prefix: %v", statErr)
	}
	store, openErr := state.OpenReadOnly(filepath.Join(fixture.root, ".sow", "repo.db"))
	if openErr != nil {
		t.Fatal(openErr)
	}
	var bindings int
	queryErr := store.DB().QueryRowContext(ctx, `SELECT count(*) FROM publication_target_bindings`).Scan(&bindings)
	closeErr := store.Close()
	if err := errors.Join(queryErr, closeErr); err != nil || bindings != 0 {
		t.Fatalf("failed preflight bindings=%d err=%v", bindings, err)
	}
}

func TestFilesystemPublicationPreflightDetectsProspectiveCaseAliasBeforeBind(t *testing.T) {
	ctx := context.Background()
	fixture, endpoint, _ := filesystemPublishFixture(t)
	cfg, err := config.Load(filepath.Join(fixture.root, config.ConfigFilename))
	if err != nil {
		t.Fatal(err)
	}
	baseURL := (&url.URL{Scheme: "file", Path: endpoint}).String()
	common := config.TargetConfig{
		Repository: "repo", Provider: "filesystem", Endpoint: baseURL, PublicEndpoint: "https://cdn.example.test/repo/", MaxCacheTTL: "0s",
		AuthoritativeWorkspace: true, SingleWriter: true, ExclusiveWriteAuthority: true,
	}
	upper, lower := common, common
	upper.Prefix, upper.PublicEndpoint = "Stable/repo", "https://upper.example.test/repo/"
	lower.Prefix, lower.PublicEndpoint = "stable/repo", "https://lower.example.test/repo/"
	cfg.Targets = map[string]config.TargetConfig{"upper": upper, "lower": lower}
	writeManagedConfig(t, fixture.root, cfg)
	caseInsensitive, err := filesystemDirectoryIsCaseInsensitive(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	preflightErr := preflightFilesystemTargetAliases(cfg, "upper")
	if !caseInsensitive {
		if preflightErr != nil {
			t.Fatalf("case-sensitive filesystem globally lowercased targets: %v", preflightErr)
		}
		return
	}
	if !errors.Is(preflightErr, ErrRejected) || !strings.Contains(preflightErr.Error(), "case alias") {
		t.Fatalf("case-insensitive alias preflight error=%v", preflightErr)
	}
	if _, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "upper"}); !errors.Is(err, ErrRejected) {
		t.Fatalf("case alias publish error=%v", err)
	}
	store, err := state.OpenReadOnly(filepath.Join(fixture.root, ".sow", "repo.db"))
	if err != nil {
		t.Fatal(err)
	}
	var count int
	queryErr := store.DB().QueryRowContext(ctx, `SELECT count(*) FROM publication_target_bindings`).Scan(&count)
	closeErr := store.Close()
	if err := errors.Join(queryErr, closeErr); err != nil || count != 0 {
		t.Fatalf("case alias left binding count=%d err=%v", count, err)
	}
	for _, path := range []string{filepath.Join(endpoint, "Stable"), filepath.Join(endpoint, "stable")} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("case alias preflight created %s: %v", path, err)
		}
	}
}

func TestPublicationOperatorRebindRollsForwardCommitIntentAndRejectsStorageChange(t *testing.T) {
	ctx := context.Background()
	fixture, _, _ := filesystemPublishFixture(t)
	cfg, err := config.Load(filepath.Join(fixture.root, config.ConfigFilename))
	if err != nil {
		t.Fatal(err)
	}
	correctPublicEndpoint := cfg.Targets["local"].PublicEndpoint
	target := cfg.Targets["local"]
	target.PublicEndpoint = "https://wrong.example.test/repo/"
	cfg.Targets["local"] = target
	writeManagedConfig(t, fixture.root, cfg)
	injected := errors.New("stop at commit intent")
	stopped, err := Publish(ctx, PublishOptions{
		WorkspaceOptions: fixture.options, Target: "local",
		Fault: func(point string) error {
			if point == "publish.commit_intent" {
				return injected
			}
			return nil
		},
	})
	if !errors.Is(err, injected) || stopped.Attempt == "" {
		t.Fatalf("stopped publication=%#v err=%v", stopped, err)
	}

	cfg, err = config.Load(filepath.Join(fixture.root, config.ConfigFilename))
	if err != nil {
		t.Fatal(err)
	}
	target = cfg.Targets["local"]
	target.PublicEndpoint = correctPublicEndpoint
	cfg.Targets["local"] = target
	writeManagedConfig(t, fixture.root, cfg)
	if _, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local"}); !errors.Is(err, state.ErrConflict) || !strings.Contains(err.Error(), "--rebind") {
		t.Fatalf("ordinary publish conflict=%v", err)
	}
	resumed, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local", Rebind: true})
	if err != nil || resumed.Attempt != stopped.Attempt || resumed.Phase != "grace" {
		t.Fatalf("rebound publication=%#v stopped=%#v err=%v", resumed, stopped, err)
	}

	store, err := state.OpenReadOnly(filepath.Join(fixture.root, ".sow", "repo.db"))
	if err != nil {
		t.Fatal(err)
	}
	bindings, err := cfg.TargetBindings()
	if err != nil {
		t.Fatal(err)
	}
	revisions, revisionErr := store.ListPublicationTargetBindingRevisions(ctx, bindings[0].TargetIdentity)
	closeErr := store.Close()
	if err := errors.Join(revisionErr, closeErr); err != nil || len(revisions) != 2 || !revisions[1].OperatorConfirmed {
		t.Fatalf("managed rebind revisions=%#v err=%v", revisions, err)
	}

	cfg, err = config.Load(filepath.Join(fixture.root, config.ConfigFilename))
	if err != nil {
		t.Fatal(err)
	}
	target = cfg.Targets["local"]
	target.Prefix = "other/repo"
	target.PublicEndpoint = "https://cdn.example.test/other/repo/"
	cfg.Targets["local"] = target
	writeManagedConfig(t, fixture.root, cfg)
	if _, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local", Rebind: true}); !errors.Is(err, state.ErrConflict) || !strings.Contains(err.Error(), "new target") {
		t.Fatalf("storage/prefix rebind error=%v", err)
	}
}

type recordingPublicationBackend struct {
	publicationBackend
	verified []string
}

func (b *recordingPublicationBackend) VerifyPublic(ctx context.Context, file state.GenerationFile) error {
	b.verified = append(b.verified, file.Path)
	return b.publicationBackend.VerifyPublic(ctx, file)
}

func TestFilesystemPublicationInitialPublishNoopAndCrashRollForward(t *testing.T) {
	ctx := context.Background()
	fixture, _, targetRoot := filesystemPublishFixture(t)
	faulted := false
	first, err := Publish(ctx, PublishOptions{
		WorkspaceOptions: fixture.options, Target: "local",
		Fault: func(point string) error {
			if !faulted && strings.HasPrefix(point, "publish.pointer.written.") {
				faulted = true
				return errors.New("crash after public pointer write")
			}
			return nil
		},
	})
	if err == nil || !faulted || first.Target != "local" || first.Repository != "repo" {
		t.Fatalf("faulted publish=%#v err=%v faulted=%t", first, err, faulted)
	}
	resumed, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local"})
	if err != nil || resumed.Phase != "grace" || resumed.Checkpoint == "" || resumed.Attempt == "" || resumed.Noop {
		t.Fatalf("resumed publish=%#v err=%v", resumed, err)
	}
	store, err := state.OpenReadOnly(filepath.Join(fixture.root, ".sow", "repo.db"))
	if err != nil {
		t.Fatal(err)
	}
	manifest, manifestErr := store.GenerationManifest(ctx, resumed.Generation)
	closeErr := store.Close()
	if err := errors.Join(manifestErr, closeErr); err != nil {
		t.Fatal(err)
	}
	physical, err := scanPublicManifest(ctx, targetRoot)
	if err != nil || !sameGenerationManifest(manifest, physical) {
		t.Fatalf("published manifest differs err=%v\nwant=%#v\ngot=%#v", err, manifest, physical)
	}
	noop, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local"})
	if err != nil || !noop.Noop || noop.Checkpoint != resumed.Checkpoint || noop.Generation != resumed.Generation {
		t.Fatalf("noop publish=%#v err=%v", noop, err)
	}
	if err := walkRootedTree(ctx, targetRoot, func(relative string, _ *os.File, _ os.FileInfo) error {
		if strings.Contains(relative, ".sow-publish-") {
			t.Fatalf("publication stage leaked into settled prefix: %s", relative)
		}
		return nil
	}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestFilesystemPublicationIncrementalCrashRollForwardMatrix(t *testing.T) {
	cases := []struct {
		name       string
		point      string
		occurrence int
		prefix     bool
	}{
		{name: "commit-intent", point: "publish.commit_intent", occurrence: 1},
		{name: "before-first-pointer", point: "publish.pointer.before.", occurrence: 1, prefix: true},
		{name: "first-pointer-written", point: "publish.pointer.written.", occurrence: 1, prefix: true},
		{name: "first-pointer-recorded", point: "publish.pointer.recorded.", occurrence: 1, prefix: true},
		{name: "before-second-pointer", point: "publish.pointer.before.", occurrence: 2, prefix: true},
		{name: "second-pointer-written", point: "publish.pointer.written.", occurrence: 2, prefix: true},
		{name: "second-pointer-recorded", point: "publish.pointer.recorded.", occurrence: 2, prefix: true},
		{name: "verified", point: "publish.verified", occurrence: 1},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			fixture, _, _ := filesystemPublishFixture(t)
			first, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local"})
			if err != nil {
				t.Fatal(err)
			}
			maintenanceAt := time.Now().UTC().Add(31 * 24 * time.Hour)
			settled, err := TargetGC(ctx, TargetGCOptions{
				WorkspaceOptions: fixture.options, Target: "local",
				now: func() time.Time { return maintenanceAt },
			})
			if err != nil || settled.CompletedAttempts != 1 {
				t.Fatalf("settle initial publication=%#v err=%v", settled, err)
			}
			added, err := Add(ctx, AddOptions{
				WorkspaceOptions: fixture.options, Repository: "repo", Dists: []string{"el9"},
				Paths: []string{filepath.Join(fixture.root, "inputs", "package.rpm")}, Jobs: 1,
			})
			if err != nil || added.Generation == first.Generation {
				t.Fatalf("incremental source generation=%#v first=%#v err=%v", added, first, err)
			}

			seen, faulted := 0, false
			injected := errors.New("stop incremental publication")
			stopped, err := Publish(ctx, PublishOptions{
				WorkspaceOptions: fixture.options, Target: "local",
				now: func() time.Time { return maintenanceAt.Add(time.Second) },
				Fault: func(point string) error {
					matches := point == test.point
					if test.prefix {
						matches = strings.HasPrefix(point, test.point)
					}
					if !matches {
						return nil
					}
					seen++
					if seen == test.occurrence {
						faulted = true
						return injected
					}
					return nil
				},
			})
			if !errors.Is(err, injected) || !faulted || stopped.Attempt == "" {
				t.Fatalf("stopped publication=%#v err=%v seen=%d faulted=%t", stopped, err, seen, faulted)
			}
			resumed, err := Publish(ctx, PublishOptions{
				WorkspaceOptions: fixture.options, Target: "local",
				now: func() time.Time { return maintenanceAt.Add(2 * time.Second) },
			})
			if err != nil || resumed.Phase != "grace" || resumed.Attempt != stopped.Attempt || resumed.Generation != added.Generation {
				t.Fatalf("resumed publication=%#v stopped=%#v err=%v", resumed, stopped, err)
			}
		})
	}
}

func TestFilesystemPublicationIncrementalRecoveryRejectsThirdPointerIdentity(t *testing.T) {
	ctx := context.Background()
	fixture, _, targetRoot := filesystemPublishFixture(t)
	if _, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local"}); err != nil {
		t.Fatal(err)
	}
	maintenanceAt := time.Now().UTC().Add(31 * 24 * time.Hour)
	if _, err := TargetGC(ctx, TargetGCOptions{
		WorkspaceOptions: fixture.options, Target: "local",
		now: func() time.Time { return maintenanceAt },
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := Add(ctx, AddOptions{
		WorkspaceOptions: fixture.options, Repository: "repo", Dists: []string{"el9"},
		Paths: []string{filepath.Join(fixture.root, "inputs", "package.rpm")}, Jobs: 1,
	}); err != nil {
		t.Fatal(err)
	}
	writtenPath := ""
	_, err := Publish(ctx, PublishOptions{
		WorkspaceOptions: fixture.options, Target: "local",
		now: func() time.Time { return maintenanceAt.Add(time.Second) },
		Fault: func(point string) error {
			if writtenPath == "" && strings.HasPrefix(point, "publish.pointer.written.") {
				writtenPath = strings.TrimPrefix(point, "publish.pointer.written.")
				return errors.New("stop after pointer write")
			}
			return nil
		},
	})
	if err == nil || writtenPath == "" {
		t.Fatalf("incremental publication did not stop after a pointer write: %v", err)
	}
	if err := os.WriteFile(filepath.Join(targetRoot, filepath.FromSlash(writtenPath)), []byte("third pointer identity\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = Publish(ctx, PublishOptions{
		WorkspaceOptions: fixture.options, Target: "local",
		now: func() time.Time { return maintenanceAt.Add(2 * time.Second) },
	})
	if !errors.Is(err, ErrIntegrity) || !strings.Contains(err.Error(), "outside the recoverable old/new closure") {
		t.Fatalf("third pointer identity recovery error=%v", err)
	}
}

func TestPublicationPublicVerificationScalesWithChangeSetAndCheckpointReplay(t *testing.T) {
	ctx := context.Background()
	fixture, _, _ := filesystemPublishFixture(t)
	cfg, err := config.Load(filepath.Join(fixture.root, config.ConfigFilename))
	if err != nil {
		t.Fatal(err)
	}
	storage, err := newFilesystemPublicationBackend(cfg.Targets["local"])
	if err != nil {
		t.Fatal(err)
	}
	initialBackend := &recordingPublicationBackend{publicationBackend: storage}
	first, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local", backend: initialBackend})
	if err != nil || len(initialBackend.verified) == 0 {
		t.Fatalf("initial publication=%#v verified=%d err=%v", first, len(initialBackend.verified), err)
	}
	noopBackend := &recordingPublicationBackend{publicationBackend: storage}
	noop, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local", backend: noopBackend})
	if err != nil || !noop.Noop || len(noopBackend.verified) != 0 {
		t.Fatalf("no-op publication=%#v verified=%v err=%v", noop, noopBackend.verified, err)
	}
	maintenanceAt := time.Now().UTC().Add(31 * 24 * time.Hour)
	gcBackend := &recordingPublicationBackend{publicationBackend: storage}
	if _, err := TargetGC(ctx, TargetGCOptions{
		WorkspaceOptions: fixture.options, Target: "local", backend: gcBackend,
		now: func() time.Time { return maintenanceAt },
	}); err != nil {
		t.Fatal(err)
	}
	if len(gcBackend.verified) == 0 || len(gcBackend.verified) >= len(initialBackend.verified) {
		t.Fatalf("target GC verified=%d initial=%d", len(gcBackend.verified), len(initialBackend.verified))
	}
	for _, path := range gcBackend.verified {
		if publicFilePhase(path) != "pointer" {
			t.Fatalf("target GC streamed non-pointer %q", path)
		}
	}
	added, err := Add(ctx, AddOptions{
		WorkspaceOptions: fixture.options, Repository: "repo", Dists: []string{"el9"},
		Paths: []string{filepath.Join(fixture.root, "inputs", "package.rpm")}, Jobs: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	store, err := state.OpenReadOnly(filepath.Join(fixture.root, ".sow", "repo.db"))
	if err != nil {
		t.Fatal(err)
	}
	manifest, manifestErr := store.GenerationManifest(ctx, added.Generation)
	closeErr := store.Close()
	if err := errors.Join(manifestErr, closeErr); err != nil {
		t.Fatal(err)
	}
	incrementalBackend := &recordingPublicationBackend{publicationBackend: storage}
	injected := errors.New("stop after applied checkpoint")
	_, err = Publish(ctx, PublishOptions{
		WorkspaceOptions: fixture.options, Target: "local", backend: incrementalBackend,
		now: func() time.Time { return maintenanceAt.Add(time.Second) },
		Fault: func(point string) error {
			if point == "publish.checkpoint" {
				return injected
			}
			return nil
		},
	})
	if !errors.Is(err, injected) || len(incrementalBackend.verified) == 0 || len(incrementalBackend.verified) >= len(manifest) {
		t.Fatalf("incremental verified=%d manifest=%d err=%v", len(incrementalBackend.verified), len(manifest), err)
	}
	replayBackend := &recordingPublicationBackend{publicationBackend: storage}
	resumed, err := Publish(ctx, PublishOptions{
		WorkspaceOptions: fixture.options, Target: "local", backend: replayBackend,
		now: func() time.Time { return maintenanceAt.Add(2 * time.Second) },
	})
	if err != nil || resumed.Phase != "grace" || len(replayBackend.verified) != 0 {
		t.Fatalf("applied checkpoint replay=%#v verified=%v err=%v", resumed, replayBackend.verified, err)
	}
}

func TestFilesystemPublicationRejectsNonemptyUnownedPrefix(t *testing.T) {
	ctx := context.Background()
	fixture, _, targetRoot := filesystemPublishFixture(t)
	if err := os.MkdirAll(filepath.Join(targetRoot, "pool", "foreign"), 0o755); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(targetRoot, "pool", "foreign", "object.rpm")
	if err := os.WriteFile(foreign, []byte("foreign"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local"})
	if !errors.Is(err, ErrIntegrity) {
		t.Fatalf("nonempty unowned prefix error=%v", err)
	}
	if body, readErr := os.ReadFile(foreign); readErr != nil || string(body) != "foreign" {
		t.Fatalf("foreign object changed body=%q err=%v", body, readErr)
	}
}

func TestFilesystemPublicationPreCommitAbandonUnfreezesMutationAndReusesOrphans(t *testing.T) {
	ctx := context.Background()
	fixture, _, _ := filesystemPublishFixture(t)
	faulted := false
	stopped, err := Publish(ctx, PublishOptions{
		WorkspaceOptions: fixture.options, Target: "local",
		Fault: func(point string) error {
			if point == "publish.payload" {
				faulted = true
				return errors.New("stop after create-only payload")
			}
			return nil
		},
	})
	if err == nil || !faulted || stopped.Attempt == "" {
		t.Fatalf("stopped=%#v err=%v faulted=%t", stopped, err, faulted)
	}
	abandoned, err := AbandonPublication(ctx, PublicationAbandonOptions{WorkspaceOptions: fixture.options, Target: "local"})
	if err != nil || abandoned.Attempt != stopped.Attempt || abandoned.Phase != "abandoned" || abandoned.Objects == 0 {
		t.Fatalf("abandoned=%#v err=%v", abandoned, err)
	}
	removed, err := RemoveDistResult(ctx, DistRemoveOptions{WorkspaceOptions: fixture.options, Repository: "repo", Name: "el9", Force: true})
	if err != nil || !removed.Removed {
		t.Fatalf("post-abandon mutation=%#v err=%v", removed, err)
	}
	resumed, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local"})
	if err != nil || resumed.Checkpoint == "" {
		t.Fatalf("publish over exact abandoned inventory=%#v err=%v", resumed, err)
	}
}

func TestAbandonWithoutActiveAttemptIsRejected(t *testing.T) {
	fixture, _, _ := filesystemPublishFixture(t)
	if _, err := AbandonPublication(context.Background(), PublicationAbandonOptions{WorkspaceOptions: fixture.options, Target: "local"}); !errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), "no active publication attempt") {
		t.Fatalf("abandon without an attempt err=%v", err)
	}
}

func TestFilesystemPublicationReabandonResurrectedAttempt(t *testing.T) {
	ctx := context.Background()
	fixture, _, _ := filesystemPublishFixture(t)
	stopAtPayload := func(point string) error {
		if point == "publish.payload" {
			return errors.New("stop after payload")
		}
		return nil
	}
	first, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local", Fault: stopAtPayload})
	if err == nil || first.Attempt == "" {
		t.Fatalf("first stopped publication=%#v err=%v", first, err)
	}
	firstAbandon, err := AbandonPublication(ctx, PublicationAbandonOptions{WorkspaceOptions: fixture.options, Target: "local"})
	if err != nil || firstAbandon.Objects == 0 {
		t.Fatalf("first abandon=%#v err=%v", firstAbandon, err)
	}
	second, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local", Fault: stopAtPayload})
	if err == nil || second.Attempt != first.Attempt {
		t.Fatalf("resurrected publication=%#v first=%#v err=%v", second, first, err)
	}
	secondAbandon, err := AbandonPublication(ctx, PublicationAbandonOptions{WorkspaceOptions: fixture.options, Target: "local"})
	if err != nil || secondAbandon.Attempt != first.Attempt || secondAbandon.Phase != "abandoned" || secondAbandon.Objects != firstAbandon.Objects {
		t.Fatalf("second abandon=%#v first=%#v err=%v", secondAbandon, firstAbandon, err)
	}
	removed, err := RemoveDistResult(ctx, DistRemoveOptions{WorkspaceOptions: fixture.options, Repository: "repo", Name: "el9", Force: true})
	if err != nil || !removed.Removed {
		t.Fatalf("post-reabandon mutation=%#v err=%v", removed, err)
	}
}

func TestFilesystemTargetGCRecognizesAbandonedObjectEvidence(t *testing.T) {
	ctx := context.Background()
	fixture, _, targetRoot := filesystemPublishFixture(t)
	first, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local"})
	if err != nil {
		t.Fatal(err)
	}
	secondRPM := secondManagedRPM(t)
	added, err := Add(ctx, AddOptions{
		WorkspaceOptions: fixture.options, Repository: "repo", Dists: []string{"el9"}, Paths: []string{secondRPM}, Jobs: 1,
	})
	if err != nil || len(added.Items) != 1 {
		t.Fatalf("second package add=%#v err=%v", added, err)
	}
	store, err := state.OpenReadOnly(filepath.Join(fixture.root, ".sow", "repo.db"))
	if err != nil {
		t.Fatal(err)
	}
	object, objectErr := store.GetPackageObject(ctx, added.Items[0].SHA256)
	closeErr := store.Close()
	if err := errors.Join(objectErr, closeErr); err != nil {
		t.Fatal(err)
	}
	stopAtPayload := func(point string) error {
		if point == "publish.payload" {
			return errors.New("stop after payload")
		}
		return nil
	}
	if _, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local", Fault: stopAtPayload}); err == nil {
		t.Fatal("incremental publication did not stop after payload")
	}
	abandoned, err := AbandonPublication(ctx, PublicationAbandonOptions{WorkspaceOptions: fixture.options, Target: "local"})
	if err != nil || abandoned.Objects == 0 {
		t.Fatalf("incremental abandon=%#v err=%v", abandoned, err)
	}
	orphanPath := filepath.Join(targetRoot, filepath.FromSlash(object.PoolPath))
	if _, err := os.Stat(orphanPath); err != nil {
		t.Fatalf("abandoned target object is absent: %v", err)
	}
	maintenanceAt := time.Now().UTC().Add(31 * 24 * time.Hour)
	collected, err := TargetGC(ctx, TargetGCOptions{
		WorkspaceOptions: fixture.options, Target: "local", now: func() time.Time { return maintenanceAt },
	})
	if err != nil || collected.CompletedAttempts != 1 {
		t.Fatalf("target GC over abandoned evidence=%#v err=%v", collected, err)
	}
	if _, err := os.Stat(orphanPath); err != nil {
		t.Fatalf("target GC removed abandoned evidence: %v", err)
	}
	resumed, err := Publish(ctx, PublishOptions{
		WorkspaceOptions: fixture.options, Target: "local", now: func() time.Time { return maintenanceAt.Add(time.Second) },
	})
	if err != nil || resumed.Checkpoint == "" || resumed.Checkpoint == first.Checkpoint {
		t.Fatalf("publication over retained abandoned evidence=%#v first=%#v err=%v", resumed, first, err)
	}
}

func TestConfiguredPublishedTargetRejectsPointerWithdrawalBeforeMutation(t *testing.T) {
	ctx := context.Background()
	t.Run("dist removal", func(t *testing.T) {
		fixture, _, _ := filesystemPublishFixture(t)
		if _, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local"}); err != nil {
			t.Fatal(err)
		}
		if _, err := RemoveDistResult(ctx, DistRemoveOptions{WorkspaceOptions: fixture.options, Repository: "repo", Name: "el9", Force: true}); !errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), "withdraw published pointer") {
			t.Fatalf("dist removal error=%v", err)
		}
		cfg, err := config.Load(filepath.Join(fixture.root, config.ConfigFilename))
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := cfg.Repositories["repo"].Dists["el9"]; !ok {
			t.Fatal("rejected removal changed sow.yml")
		}
	})
	t.Run("signing companion removal", func(t *testing.T) {
		root, options, _, _ := prepareRPMLeafExportFixture(t, true)
		endpoint, err := realDirectory(t.TempDir(), false, 0)
		if err != nil {
			t.Fatal(err)
		}
		prefix := "mirror/repo"
		cfg, err := config.Load(filepath.Join(root, config.ConfigFilename))
		if err != nil {
			t.Fatal(err)
		}
		cfg.Targets = map[string]config.TargetConfig{"local": {
			Repository: "repo", Provider: "filesystem", Endpoint: (&url.URL{Scheme: "file", Path: endpoint}).String(), Prefix: prefix,
			PublicEndpoint: (&url.URL{Scheme: "file", Path: filepath.Join(endpoint, filepath.FromSlash(prefix)) + string(filepath.Separator)}).String(), MaxCacheTTL: "0s",
			AuthoritativeWorkspace: true, SingleWriter: true, ExclusiveWriteAuthority: true,
		}}
		writeManagedConfig(t, root, cfg)
		first, err := Publish(ctx, PublishOptions{WorkspaceOptions: options, Target: "local"})
		if err != nil {
			t.Fatal(err)
		}
		cfg, err = config.Load(filepath.Join(root, config.ConfigFilename))
		if err != nil {
			t.Fatal(err)
		}
		repository := cfg.Repositories["repo"]
		repository.Signing.RPM.Metadata.Key = ""
		cfg.Repositories["repo"] = repository
		writeManagedConfig(t, root, cfg)
		if _, err := Build(ctx, BuildOptions{WorkspaceOptions: options, Repository: "repo", Jobs: 1}); !errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), "withdraw published pointer") {
			t.Fatalf("signing companion removal error=%v", err)
		}
		store, err := state.OpenReadOnly(filepath.Join(root, ".sow", "repo.db"))
		if err != nil {
			t.Fatal(err)
		}
		summary, summaryErr := store.Summary(ctx)
		pending, pendingErr := store.PendingOperations(ctx)
		closeErr := store.Close()
		if err := errors.Join(summaryErr, pendingErr, closeErr); err != nil || summary.BuiltGeneration != first.Generation || len(pending) != 0 {
			t.Fatalf("rejected signing change state summary=%#v pending=%#v err=%v", summary, pending, err)
		}
	})
}

// Only the selected target is written. An unmounted unrelated target must not
// block it, while a target that overlaps it must still be rejected.
func TestFilesystemTargetOverlapChecksOnlySelectedTarget(t *testing.T) {
	ctx := context.Background()
	fixture, _, _ := filesystemPublishFixture(t)
	cfg, err := config.Load(filepath.Join(fixture.root, config.ConfigFilename))
	if err != nil {
		t.Fatal(err)
	}
	local := cfg.Targets["local"]
	offline := local
	offline.Endpoint = (&url.URL{Scheme: "file", Path: filepath.Join(t.TempDir(), "unmounted")}).String()
	offline.Prefix = "x"
	offline.PublicEndpoint = "https://example.invalid/x/"
	cfg.Targets["offline"] = offline
	writeManagedConfig(t, fixture.root, cfg)
	stop := errors.New("stop offline-target publication before commit")
	_, err = Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local", Fault: func(point string) error {
		if point == "publish.payload" {
			return stop
		}
		return nil
	}})
	if !errors.Is(err, stop) {
		t.Fatalf("publication interruption: %v", err)
	}
	if _, err := AbandonPublication(ctx, PublicationAbandonOptions{WorkspaceOptions: fixture.options, Target: "local"}); err != nil {
		t.Fatalf("abort with an unmounted unrelated target: %v", err)
	}
	if _, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local"}); err != nil {
		t.Fatalf("publish with an unmounted unrelated target: %v", err)
	}
	if _, err := TargetGC(ctx, TargetGCOptions{WorkspaceOptions: fixture.options, Target: "local"}); err != nil {
		t.Fatalf("target gc with an unmounted unrelated target: %v", err)
	}
	endpoint, err := url.Parse(local.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(filepath.FromSlash(endpoint.Path), alias); err != nil {
		t.Fatal(err)
	}
	nested := local
	nested.Endpoint = (&url.URL{Scheme: "file", Path: alias}).String()
	nested.Prefix = local.Prefix + "/nested"
	nested.PublicEndpoint = "https://example.invalid/nested/"
	cfg.Targets["nested"] = nested
	writeManagedConfig(t, fixture.root, cfg)
	if _, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local"}); !errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), "overlap") {
		t.Fatalf("overlapping target publish error=%v", err)
	}
}

// The last attempt's views cover only changed Dists. Withdrawal protection
// must still see every pointer of the published Generation.
func TestPointerWithdrawalProtectsDistsUnchangedByLastPublish(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	cfg := config.Default()
	cfg.Repositories["repo"] = config.RepositoryConfig{Dists: map[string]config.DistConfig{"el8": {Format: "rpm"}, "el9": {Format: "rpm"}}}
	writeManagedConfig(t, root, cfg)
	if _, err := Init(ctx, InitOptions{Dir: root}); err != nil {
		t.Fatal(err)
	}
	inputs := filepath.Join(root, "inputs")
	if err := os.Mkdir(inputs, 0o755); err != nil {
		t.Fatal(err)
	}
	rpm := decodeManagedFixture(t, filepath.Join("..", "..", "testdata", "pgdg-redhat-nonfree-repo.rpm.b64"), filepath.Join(inputs, "package.rpm"))
	options := WorkspaceOptions{Workdir: root, CWD: root}
	if _, err := Add(ctx, AddOptions{WorkspaceOptions: options, Repository: "repo", Dists: []string{"el8", "el9"}, Paths: []string{rpm}, Jobs: 1}); err != nil {
		t.Fatal(err)
	}
	endpoint, err := realDirectory(t.TempDir(), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	prefix := "mirror/repo"
	cfg, err = config.Load(filepath.Join(root, config.ConfigFilename))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Targets = map[string]config.TargetConfig{"local": {
		Repository: "repo", Provider: "filesystem", Endpoint: (&url.URL{Scheme: "file", Path: endpoint}).String(), Prefix: prefix,
		PublicEndpoint: (&url.URL{Scheme: "file", Path: filepath.Join(endpoint, filepath.FromSlash(prefix)) + string(filepath.Separator)}).String(), MaxCacheTTL: "0s",
		AuthoritativeWorkspace: true, SingleWriter: true, ExclusiveWriteAuthority: true,
	}}
	writeManagedConfig(t, root, cfg)
	if _, err := Publish(ctx, PublishOptions{WorkspaceOptions: options, Target: "local"}); err != nil {
		t.Fatal(err)
	}
	if _, err := Remove(ctx, RemoveOptions{WorkspaceOptions: options, Repository: "repo", Dists: []string{"el8"}, Packages: []string{"pgdg-redhat-nonfree-repo"}, Jobs: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := Publish(ctx, PublishOptions{WorkspaceOptions: options, Target: "local"}); err != nil {
		t.Fatal(err)
	}
	if _, err := RemoveDistResult(ctx, DistRemoveOptions{WorkspaceOptions: options, Repository: "repo", Name: "el9", Force: true}); !errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), "withdraw published pointer") {
		t.Fatalf("unchanged dist removal error=%v", err)
	}
	if published, err := Publish(ctx, PublishOptions{WorkspaceOptions: options, Target: "local"}); err != nil || !published.Noop {
		t.Fatalf("publish after rejected removal=%#v err=%v", published, err)
	}
}

func TestFilesystemTargetGCEvidenceDeletionCrashReplayAndLiveInventory(t *testing.T) {
	ctx := context.Background()
	fixture, _, targetRoot := filesystemPublishFixture(t)
	first, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local"})
	if err != nil {
		t.Fatal(err)
	}
	firstMaintenanceAt := time.Now().UTC()
	firstMaintenanceClock := func() time.Time { return firstMaintenanceAt }
	settled, err := TargetGC(ctx, TargetGCOptions{WorkspaceOptions: fixture.options, Target: "local", now: firstMaintenanceClock})
	if err != nil || settled.CompletedAttempts != 1 || settled.Candidates != 0 {
		t.Fatalf("settle first target grace=%#v err=%v", settled, err)
	}
	collected, err := LocalGC(ctx, LocalGCOptions{WorkspaceOptions: fixture.options, Repository: "repo"})
	if err != nil || collected.Noop || collected.Objects != 1 {
		t.Fatalf("local gc after remote checkpoint=%#v err=%v", collected, err)
	}
	secondPublishAt := firstMaintenanceAt.Add(time.Second)
	secondPublishClock := func() time.Time { return secondPublishAt }
	second, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local", now: secondPublishClock})
	if err != nil || second.Generation == first.Generation || second.Checkpoint == first.Checkpoint {
		t.Fatalf("second publish=%#v first=%#v err=%v", second, first, err)
	}
	stalePayload := filepath.Join(targetRoot, filepath.FromSlash(fixture.object.PoolPath))
	if _, err := os.Stat(stalePayload); err != nil {
		t.Fatalf("old payload disappeared before target grace: %v", err)
	}
	// This target has a zero cache TTL. The very next GC can delete the
	// superseded payload, and must resume from a crash after the unlink.
	faulted := false
	_, err = TargetGC(ctx, TargetGCOptions{
		WorkspaceOptions: fixture.options, Target: "local", now: secondPublishClock,
		Fault: func(point string) error {
			if !faulted && strings.HasPrefix(point, "target_gc.deleted.") {
				faulted = true
				return errors.New("crash after conditional unlink")
			}
			return nil
		},
	})
	if err == nil || !faulted {
		t.Fatalf("target GC did not stop at post-delete seam: %v", err)
	}
	if _, err := os.Lstat(stalePayload); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("conditionally deleted payload remains: %v", err)
	}
	if _, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local", now: secondPublishClock}); !errors.Is(err, ErrNotReady) {
		t.Fatalf("publish crossed an unfinished deletion report: %v", err)
	}
	resumed, err := TargetGC(ctx, TargetGCOptions{WorkspaceOptions: fixture.options, Target: "local", now: secondPublishClock})
	if err != nil || resumed.DeletedObjects != 1 || resumed.CompletedAttempts != 1 {
		t.Fatalf("resumed target gc=%#v err=%v", resumed, err)
	}
	store, err := state.OpenExisting(filepath.Join(fixture.root, ".sow", "repo.db"))
	if err != nil {
		t.Fatal(err)
	}
	live, liveErr := store.PublicationLiveInventory(ctx, second.Checkpoint)
	checkErr := store.Check(ctx)
	closeErr := store.Close()
	if err := errors.Join(liveErr, checkErr, closeErr); err != nil {
		t.Fatal(err)
	}
	for _, object := range live {
		if object.Path == fixture.object.PoolPath {
			t.Fatalf("terminal deletion receipt did not project out %q", object.Path)
		}
	}
	noop, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local", now: secondPublishClock})
	if err != nil || !noop.Noop || noop.Checkpoint != second.Checkpoint {
		t.Fatalf("post-deletion noop publish=%#v err=%v", noop, err)
	}

	// The old checkpoint inventory still contains the deleted object.
	// Publishing the same bytes again must start a fresh local grace window.
	cfg, err := config.Load(filepath.Join(fixture.root, config.ConfigFilename))
	if err != nil {
		t.Fatal(err)
	}
	target := cfg.Targets["local"]
	target.MaxCacheTTL = "1h"
	cfg.Targets["local"] = target
	writeManagedConfig(t, fixture.root, cfg)
	if _, err := Add(ctx, AddOptions{WorkspaceOptions: fixture.options, Repository: "repo", Dists: []string{"el9"},
		Paths: []string{filepath.Join(fixture.root, "inputs", "package.rpm")}, Jobs: 1}); err != nil {
		t.Fatal(err)
	}
	readdedAt := secondPublishAt.Add(time.Minute)
	if _, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local", Rebind: true, now: func() time.Time { return readdedAt }}); err != nil {
		t.Fatal(err)
	}
	store, err = state.OpenReadOnly(filepath.Join(fixture.root, ".sow", "repo.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	roots, err := store.LocalPublicationRoots(ctx, readdedAt.Add(time.Minute), []string{fixture.object.PoolPath})
	if err != nil || !roots.StateComplete || len(roots.MinimumRoots) != 1 || roots.MinimumRoots[0].SHA256 != fixture.object.SHA256 {
		t.Fatalf("republished payload lost its grace window: %+v err=%v", roots, err)
	}
}

func TestPublicationAttemptsAndCheckpointsAreTargetScoped(t *testing.T) {
	ctx := context.Background()
	fixture := newLocalGCFixture(t, false)
	cfg, err := config.Load(filepath.Join(fixture.root, config.ConfigFilename))
	if err != nil {
		t.Fatal(err)
	}
	makeTarget := func(name string) (config.TargetConfig, string) {
		t.Helper()
		endpoint, err := realDirectory(t.TempDir(), false, 0)
		if err != nil {
			t.Fatal(err)
		}
		prefix := "mirror/" + name
		endpointURL := (&url.URL{Scheme: "file", Path: endpoint}).String()
		publicURL := (&url.URL{Scheme: "file", Path: filepath.Join(endpoint, filepath.FromSlash(prefix)) + string(filepath.Separator)}).String()
		return config.TargetConfig{
			Repository: "repo", Provider: "filesystem", Endpoint: endpointURL, Prefix: prefix,
			PublicEndpoint: publicURL, MaxCacheTTL: "0s", AuthoritativeWorkspace: true,
			SingleWriter: true, ExclusiveWriteAuthority: true,
		}, filepath.Join(endpoint, filepath.FromSlash(prefix))
	}
	alpha, alphaRoot := makeTarget("alpha")
	beta, betaRoot := makeTarget("beta")
	cfg.Targets = map[string]config.TargetConfig{"alpha": alpha, "beta": beta}
	writeManagedConfig(t, fixture.root, cfg)
	faulted := false
	alphaFault, err := Publish(ctx, PublishOptions{
		WorkspaceOptions: fixture.options, Target: "alpha",
		Fault: func(point string) error {
			if point == "publish.attempt" {
				faulted = true
				return errors.New("stop alpha after durable attempt")
			}
			return nil
		},
	})
	if err == nil || !faulted || alphaFault.Attempt == "" {
		t.Fatalf("alpha fault=%#v err=%v faulted=%t", alphaFault, err, faulted)
	}
	betaResult, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "beta"})
	if err != nil || betaResult.Checkpoint == "" {
		t.Fatalf("beta publish=%#v err=%v", betaResult, err)
	}
	alphaResult, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "alpha"})
	if err != nil || alphaResult.Checkpoint == "" || alphaResult.Checkpoint == betaResult.Checkpoint || alphaResult.Attempt != alphaFault.Attempt {
		t.Fatalf("alpha resume=%#v beta=%#v fault=%#v err=%v", alphaResult, betaResult, alphaFault, err)
	}
	alphaManifest, err := scanPublicManifest(ctx, alphaRoot)
	if err != nil {
		t.Fatal(err)
	}
	betaManifest, err := scanPublicManifest(ctx, betaRoot)
	if err != nil || !sameGenerationManifest(alphaManifest, betaManifest) {
		t.Fatalf("target manifests differ: alpha=%#v beta=%#v err=%v", alphaManifest, betaManifest, err)
	}
}

// TestTargetGCLegacyInvertedGraceDeadlinesConverge verifies that a repository
// upgraded from v0.7.1 (where lowering max_cache_ttl via --rebind could leave a
// newer checkpoint with an earlier stored not_before than an older active grace)
// neither completes the newer checkpoint prematurely nor leaks superseded
// metadata once both deadlines pass.
func TestTargetGCLegacyInvertedGraceDeadlinesConverge(t *testing.T) {
	ctx := context.Background()
	root, err := realDirectory(t.TempDir(), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	targetRoot, err := realDirectory(t.TempDir(), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Repositories["repo"] = config.RepositoryConfig{Dists: map[string]config.DistConfig{"el9": {Format: "rpm"}}}
	target := config.TargetConfig{
		Repository: "repo", Provider: "filesystem",
		Endpoint:               (&url.URL{Scheme: "file", Path: targetRoot}).String(),
		Prefix:                 "repo",
		PublicEndpoint:         (&url.URL{Scheme: "file", Path: filepath.Join(targetRoot, "repo") + string(filepath.Separator)}).String(),
		MaxCacheTTL:            "1440h0m0s",
		AuthoritativeWorkspace: true, SingleWriter: true, ExclusiveWriteAuthority: true,
	}
	cfg.Targets = map[string]config.TargetConfig{"local": target}
	writeManagedConfig(t, root, cfg)
	if _, err := Init(ctx, InitOptions{Dir: root}); err != nil {
		t.Fatal(err)
	}
	ws := WorkspaceOptions{Workdir: root, CWD: root}
	firstRPM := decodeManagedFixture(t, "../../testdata/pgdg-redhat-nonfree-repo.rpm.b64", filepath.Join(t.TempDir(), "first.rpm"))
	if _, err := Add(ctx, AddOptions{WorkspaceOptions: ws, Repository: "repo", Dists: []string{"el9"}, Paths: []string{firstRPM}, Jobs: 1}); err != nil {
		t.Fatal(err)
	}
	baseNow := time.Now().UTC().Truncate(time.Second).Add(time.Second)
	clockNow := baseNow
	clock := func() time.Time { return clockNow }

	firstPub, err := Publish(ctx, PublishOptions{WorkspaceOptions: ws, Target: "local", now: clock})
	if err != nil || firstPub.Checkpoint == "" {
		t.Fatalf("first publish=%#v err=%v", firstPub, err)
	}

	secondRPM, err := filepath.Abs(filepath.Join("..", "..", "..", "third_party", "cavaliergopher-rpm", "testdata", "epel-release-7-5.noarch.rpm"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Add(ctx, AddOptions{WorkspaceOptions: ws, Repository: "repo", Dists: []string{"el9"}, Paths: []string{secondRPM}, Jobs: 1}); err != nil {
		t.Fatal(err)
	}
	target.MaxCacheTTL = "1h0m0s"
	cfg.Targets["local"] = target
	writeManagedConfig(t, root, cfg)

	// Reproduce a genuine v0.7.1 inverted grace record: stop right after
	// PutAppliedCheckpoint and record C2's unclamped 30-day not_before (earlier
	// than C1's 61-day not_before).
	clockNow = clockNow.Add(time.Second)
	stopAfterCheckpoint := errors.New("inject legacy unclamped grace")
	if _, err := Publish(ctx, PublishOptions{
		WorkspaceOptions: ws, Target: "local", Rebind: true, now: clock,
		Fault: func(point string) error {
			if point == "publish.checkpoint" {
				return stopAfterCheckpoint
			}
			return nil
		},
	}); !errors.Is(err, stopAfterCheckpoint) {
		t.Fatalf("expected checkpoint fault, got %v", err)
	}
	store, err := state.OpenExisting(filepath.Join(root, ".sow", "repo.db"))
	if err != nil {
		t.Fatal(err)
	}
	identity, err := store.RepositoryIdentity(ctx)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	binding, err := publicationTargetBinding(cfg, "local", identity.RepositoryID)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	targetSnap, err := store.GetPublicationTarget(ctx, binding.TargetIdentity)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	secondCheckpoint, err := store.GetAppliedCheckpoint(ctx, targetSnap.Head.CheckpointIdentity)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	oldGrace, err := store.GetGraceRecord(ctx, firstPub.Checkpoint)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	legacySecondGrace := state.GraceRecord{
		TargetIdentity:      binding.TargetIdentity,
		CheckpointIdentity:  secondCheckpoint.CheckpointIdentity,
		VerifiedAt:          secondCheckpoint.AppliedAt.UTC(),
		NotBefore:           secondCheckpoint.AppliedAt.UTC().Add(30 * 24 * time.Hour),
		CachePolicyIdentity: oldGrace.CachePolicyIdentity,
		State:               "grace",
	}
	if !legacySecondGrace.NotBefore.Before(oldGrace.NotBefore) {
		store.Close()
		t.Fatalf("fixture did not invert deadlines: old=%s new=%s", oldGrace.NotBefore, legacySecondGrace.NotBefore)
	}
	if err := store.PutGraceRecord(ctx, &legacySecondGrace); err != nil {
		store.Close()
		t.Fatal(err)
	}
	beforeManifest, err := store.GenerationManifest(ctx, firstPub.Generation)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	afterManifest, err := store.GenerationManifest(ctx, secondCheckpoint.Generation)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	livePaths := map[string]bool{}
	for _, f := range afterManifest {
		livePaths[f.Path] = true
	}
	var superseded []string
	for _, f := range beforeManifest {
		if f.Phase == "metadata" && !livePaths[f.Path] {
			superseded = append(superseded, f.Path)
		}
	}
	if len(superseded) == 0 {
		t.Fatal("expected superseded metadata files between generations")
	}

	// 1. In the intermediate window (past C2's stored deadline, before C1's
	// deadline), C2 must NOT complete prematurely; both checkpoints stay pending.
	clockNow = legacySecondGrace.NotBefore.Add(time.Minute)
	midGC, err := TargetGC(ctx, TargetGCOptions{WorkspaceOptions: ws, Target: "local", now: clock})
	if err != nil || !midGC.Noop || midGC.PendingGrace != 2 || midGC.DeletedObjects != 0 {
		t.Fatalf("intermediate TargetGC=%#v err=%v, want pending_grace=2 noop=true", midGC, err)
	}

	// 2. Past both deadlines, C1 completes first and C2 collects every superseded
	// metadata file, then repeated GC and Publish converge to noop.
	clockNow = oldGrace.NotBefore.Add(time.Minute)
	collected, err := TargetGC(ctx, TargetGCOptions{WorkspaceOptions: ws, Target: "local", now: clock})
	if err != nil || collected.DeletedObjects != len(superseded) || collected.CompletedAttempts != 2 {
		t.Fatalf("final TargetGC=%#v err=%v, want deleted=%d completed=2", collected, err, len(superseded))
	}
	for _, rel := range superseded {
		if _, statErr := os.Stat(filepath.Join(targetRoot, "repo", filepath.FromSlash(rel))); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("superseded metadata survived GC: %s (err=%v)", rel, statErr)
		}
	}
	again, err := TargetGC(ctx, TargetGCOptions{WorkspaceOptions: ws, Target: "local", now: clock})
	if err != nil || !again.Noop {
		t.Fatalf("repeat TargetGC=%#v err=%v, want noop", again, err)
	}
	noopPub, err := Publish(ctx, PublishOptions{WorkspaceOptions: ws, Target: "local", now: clock})
	if err != nil || !noopPub.Noop {
		t.Fatalf("follow-up publish=%#v err=%v, want noop", noopPub, err)
	}
}

func TestPublicationRebindChecksNewRouteBeforeNoop(t *testing.T) {
	ctx := context.Background()
	fixture, _, publicRoot := filesystemPublishFixture(t)
	opts := PublishOptions{WorkspaceOptions: fixture.options, Target: "local"}
	first, err := Publish(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(filepath.Join(fixture.root, config.ConfigFilename))
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	var serve atomic.Bool
	files := http.FileServer(http.Dir(publicRoot))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if !serve.Load() {
			http.NotFound(w, r)
			return
		}
		files.ServeHTTP(w, r)
	}))
	defer server.Close()
	target := cfg.Targets["local"]
	target.PublicEndpoint = server.URL + "/"
	cfg.Targets["local"] = target
	writeManagedConfig(t, fixture.root, cfg)
	opts.Rebind = true
	if _, err := Publish(ctx, opts); err == nil || hits.Load() == 0 {
		t.Fatalf("new route checks=%d err=%v", hits.Load(), err)
	}
	opts.Rebind = false
	if _, err := Publish(ctx, opts); !errors.Is(err, state.ErrConflict) {
		t.Fatalf("failed rebind persisted: %v", err)
	}
	serve.Store(true)
	opts.Rebind = true
	again, err := Publish(ctx, opts)
	if err != nil || !again.Noop || again.Checkpoint != first.Checkpoint {
		t.Fatalf("rebind=%+v err=%v", again, err)
	}
	before := hits.Load()
	opts.Rebind = false
	if result, err := Publish(ctx, opts); err != nil || !result.Noop || hits.Load() != before {
		t.Fatalf("unchanged noop checked new route again: result=%+v err=%v", result, err)
	}
}

func TestLocalGCGraceIsNotRenewedByUnrelatedPublication(t *testing.T) {
	ctx := context.Background()
	fixture, _, remote := filesystemPublishFixture(t)
	cfg, err := config.Load(filepath.Join(fixture.root, config.ConfigFilename))
	if err != nil {
		t.Fatal(err)
	}
	target := cfg.Targets["local"]
	target.MaxCacheTTL = "1h"
	cfg.Targets["local"] = target
	writeManagedConfig(t, fixture.root, cfg)
	start := time.Now().UTC().Add(time.Second)
	now := start
	opts := PublishOptions{WorkspaceOptions: fixture.options, Target: "local", now: func() time.Time { return now }}
	if _, err := Publish(ctx, opts); err != nil {
		t.Fatal(err)
	}
	if _, err := NewDist(ctx, DistNewOptions{WorkspaceOptions: fixture.options, Repository: "repo", Name: "el8", Format: "rpm"}); err != nil {
		t.Fatal(err)
	}
	now = start.Add(30 * time.Minute)
	if _, err := Publish(ctx, opts); err != nil {
		t.Fatal(err)
	}
	store, err := state.OpenReadOnly(filepath.Join(fixture.root, ".sow", "repo.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, tc := range []struct {
		elapsed time.Duration
		want    int
	}{{59 * time.Minute, 1}, {61 * time.Minute, 0}} {
		roots, err := store.LocalPublicationRoots(ctx, start.Add(tc.elapsed), []string{fixture.object.PoolPath})
		if err != nil || !roots.StateComplete || len(roots.MinimumRoots) != tc.want {
			t.Fatalf("after %s roots=%+v err=%v", tc.elapsed, roots, err)
		}
	}
	if _, err := os.Stat(filepath.Join(remote, fixture.object.PoolPath)); err != nil {
		t.Fatal(err)
	}
}

func TestLocalGCWhenPublishedTargetRemoved(t *testing.T) {
	ctx := context.Background()
	fixture, _, remote := filesystemPublishFixture(t)
	if _, err := Publish(ctx, PublishOptions{WorkspaceOptions: fixture.options, Target: "local"}); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(filepath.Join(fixture.root, config.ConfigFilename))
	if err != nil {
		t.Fatal(err)
	}
	delete(cfg.Targets, "local")
	writeManagedConfig(t, fixture.root, cfg)
	result, err := LocalGC(ctx, LocalGCOptions{WorkspaceOptions: fixture.options, Repository: "repo"})
	if err != nil || result.Objects != 1 {
		t.Fatalf("local gc=%+v err=%v", result, err)
	}
	if _, err := os.Stat(filepath.Join(remote, fixture.object.PoolPath)); err != nil {
		t.Fatal(err)
	}
}

func TestPublishRejectsChangedLedgerDigestBeforeNoop(t *testing.T) {
	ctx := context.Background()
	fixture, _, _ := filesystemPublishFixture(t)
	opts := PublishOptions{WorkspaceOptions: fixture.options, Target: "local"}
	first, err := Publish(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	store, err := state.OpenExisting(filepath.Join(fixture.root, ".sow", "repo.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, updateErr := store.DB().ExecContext(ctx, `UPDATE generations SET manifest_sha256=? WHERE generation=?`, strings.Repeat("0", 64), first.Generation)
	if err := errors.Join(updateErr, store.Close()); err != nil {
		t.Fatal(err)
	}
	if result, err := Publish(ctx, opts); !errors.Is(err, ErrIntegrity) || result.Noop {
		t.Fatalf("corrupt generation was accepted: %+v err=%v", result, err)
	}
}
