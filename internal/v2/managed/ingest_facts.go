package managed

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/pgsty/sow/internal/aptrepo"
	"github.com/pgsty/sow/internal/v2/state"
	"github.com/pgsty/sow/internal/workmetrics"
	"github.com/pgsty/sow/internal/yumrepo"
)

type inputFile struct {
	Path    string
	Display string
	Base    string
}

type inspectedInput struct {
	SHA256     string
	Object     state.PackageObject
	FactSchema string
	Facts      []byte
	Err        error
}

type probedInput struct {
	opened *rootedRegularFile
	before rootedRegularIdentity
	rpm    *yumrepo.RPMProbe
	deb    *aptrepo.UnverifiedPackageCoordinate
	object state.PackageObject // Unauthenticated routing fields; no digest/facts.
}

func inputCoordinateKey(object state.PackageObject) string {
	return object.Format + "\x00" + object.Coordinate
}

// inspectInputs skips temporary copies only for coordinates already in the
// repository. New inputs are staged independently; Add resolves batch conflicts
// in input order after inspection, without reopening the external inputs.
func inspectInputs(ctx context.Context, inputsRoot string, files []inputFile, workers int, store *state.Store) ([]inspectedInput, []coordinateLookup) {
	ctx = workmetrics.WithPhase(ctx, "ingest")
	results := make([]inspectedInput, len(files))
	lookups := make([]coordinateLookup, len(files))
	if workers < 1 {
		workers = 1
	}
	queue := make(chan int)
	var group sync.WaitGroup
	for range min(workers, len(files)) {
		group.Go(func() {
			for index := range queue {
				probe, err := openInputProbe(ctx, files[index])
				if err != nil {
					results[index].Err = err
					continue
				}
				existing, err := store.FindPackageByCoordinate(ctx, probe.object.Format, probe.object.Coordinate)
				lookups[index] = coordinateLookup{object: existing, err: err}
				if err != nil && !errors.Is(err, state.ErrNotFound) {
					results[index].Err = errors.Join(err, probe.opened.CloseVerified())
					continue
				}
				snapshot := filepath.Join(inputsRoot, fmt.Sprintf("%08d-%s", index, files[index].Base))
				results[index] = inspectProbedInput(ctx, probe, snapshot, files[index].Base, errors.Is(err, state.ErrNotFound))
			}
		})
	}
	for index := range files {
		queue <- index
	}
	close(queue)
	group.Wait()
	return results, lookups
}

func openInputProbe(ctx context.Context, input inputFile) (*probedInput, error) {
	opened, err := openRootedRegular(filepath.Dir(input.Path), filepath.Base(input.Path))
	if err != nil {
		return nil, fmt.Errorf("managed: package input is not a safely rooted regular file: %w", err)
	}
	before, err := snapshotRootedRegularIdentity(opened)
	if err != nil {
		return nil, errors.Join(err, opened.CloseVerified())
	}
	probe := &probedInput{opened: opened, before: before}
	probe.object, err = probe.coordinate(ctx, input.Base)
	if err != nil {
		return nil, errors.Join(err, opened.CloseVerified())
	}
	return probe, nil
}

func (probe *probedInput) coordinate(ctx context.Context, basename string) (state.PackageObject, error) {
	file, size := probe.opened.file, probe.before.size
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return state.PackageObject{}, err
	}
	if strings.HasSuffix(basename, ".rpm") {
		rpm, err := yumrepo.ProbeRPM(ctx, file)
		if err != nil {
			return state.PackageObject{}, err
		}
		probe.rpm = rpm
		hint := rpm.Coordinate()
		return rpmObjectFromInfo(yumrepo.PackageInfo{Name: hint.Name, Source: hint.Source, SourceRPM: hint.SourceRPM, Version: hint.Version, Release: hint.Release, Arch: hint.Arch, Epoch: hint.Epoch, Size: size}, basename, "")
	}
	hint, err := aptrepo.ProbePackageCoordinateReader(ctx, file, "main", basename, size)
	if err != nil {
		return state.PackageObject{}, err
	}
	probe.deb = &hint
	return debObjectFromInfo(aptrepo.Package{Name: hint.Name, Source: hint.Source, Version: hint.Version, Architecture: hint.Architecture, Size: size}, basename)
}

// inspectProbedInput owns one held source descriptor. A retry discards all
// metadata and digests and starts again before parsing. There are at most two
// whole attempts, never an inner hash retry that could bless older facts.
func inspectProbedInput(ctx context.Context, probe *probedInput, snapshot, basename string, copyPayload bool) (result inspectedInput) {
	defer func() { result.Err = errors.Join(result.Err, probe.opened.CloseVerified()) }()
	before := probe.before
	var previousDigest string
	for attempt := 0; attempt < 2; attempt++ {
		if attempt != 0 {
			hint, err := probe.coordinate(ctx, basename)
			if err != nil {
				return inspectedInput{Err: err}
			}
			if inputCoordinateKey(hint) != inputCoordinateKey(probe.object) || hint.PoolPath != probe.object.PoolPath {
				return inspectedInput{Err: errors.New("managed: package coordinate changed while inspecting")}
			}
		}
		var created *rootedCreatedRegular
		var err error
		if copyPayload {
			created, err = createRootedRegular(filepath.Dir(snapshot), filepath.Base(snapshot), 0o600)
			if err != nil {
				return inspectedInput{Err: err}
			}
		}
		digests, readErr := streamInputContent(ctx, probe.opened.file, created, before.size, probe.rpm)
		var object state.PackageObject
		var schema string
		var facts []byte
		if readErr == nil {
			object, schema, facts, readErr = digests.packageFacts(basename, probe.deb)
		}
		after, identityErr := snapshotRootedRegularIdentity(probe.opened)
		if identityErr == nil && before.sameContentStat(after) {
			if readErr == nil && previousDigest != "" && previousDigest != digests.SHA256 {
				readErr = errors.New("managed: package bytes changed between inspection attempts")
			}
			if readErr == nil && (inputCoordinateKey(object) != inputCoordinateKey(probe.object) || object.PoolPath != probe.object.PoolPath) {
				readErr = errors.New("managed: authenticated package differs from coordinate probe")
			}
			readErr = errors.Join(readErr, ctx.Err())
			if created != nil {
				if readErr == nil {
					readErr = created.Commit()
				} else {
					readErr = errors.Join(readErr, created.Abort())
				}
			}
			return inspectedInput{SHA256: digests.SHA256, Object: object, FactSchema: schema, Facts: facts, Err: readErr}
		}
		var abortErr error
		if created != nil {
			abortErr = created.Abort()
		}
		if identityErr != nil || abortErr != nil || ctx.Err() != nil || attempt != 0 || !before.sameReadTarget(after) {
			return inspectedInput{Err: errors.Join(errors.New("managed: package input changed while inspecting"), readErr, identityErr, abortErr, ctx.Err())}
		}
		before, previousDigest = after, digests.SHA256
	}
	return inspectedInput{Err: errors.New("managed: unstable package input")}
}

func (digests inputContent) packageFacts(basename string, deb *aptrepo.UnverifiedPackageCoordinate) (state.PackageObject, string, []byte, error) {
	switch {
	case strings.HasSuffix(basename, ".rpm"):
		facts, info, err := digests.RPM.ManagedFacts(basename)
		if err != nil {
			return state.PackageObject{}, "", nil, err
		}
		if digests.RPM.NeutralSHA256 == "" {
			return state.PackageObject{}, "", nil, errors.New("managed: missing RPM-neutral input digest")
		}
		object, err := rpmObjectFromInfo(info, basename, digests.RPM.NeutralSHA256)
		if err != nil {
			return state.PackageObject{}, "", nil, err
		}
		blob, err := facts.MarshalBinary()
		return object, yumrepo.PackageFactsSchema, blob, err
	case deb != nil:
		info, err := deb.WithVerifiedDigest(digests.SHA256)
		if err != nil {
			return state.PackageObject{}, "", nil, err
		}
		object, err := debObjectFromInfo(info, basename)
		if err != nil {
			return state.PackageObject{}, "", nil, err
		}
		blob, err := aptrepo.MarshalPackageFacts(info)
		return object, aptrepo.PackageFactsSchema, blob, err
	default:
		return state.PackageObject{}, "", nil, errors.New("managed: unsupported package suffix")
	}
}

func collectInputFiles(ctx context.Context, inputs []string, recursive bool) ([]inputFile, []MutationItem) {
	seen := make(map[string]bool)
	files := []inputFile{}
	failures := []MutationItem{}
	report := func(input string, err error) {
		failures = append(failures, MutationItem{Input: input, Status: "failed", Error: err.Error()})
	}
	add := func(file inputFile) {
		if !seen[file.Path] {
			seen[file.Path] = true
			files = append(files, file)
		}
	}
	for _, input := range inputs {
		if err := ctx.Err(); err != nil {
			report(input, err)
			continue
		}
		path, err := filepath.Abs(input)
		if err == nil {
			path, err = filepath.EvalSymlinks(path)
		}
		if err != nil {
			report(input, err)
			continue
		}
		info, err := os.Lstat(path)
		if err != nil {
			report(input, err)
			continue
		}
		switch {
		case info.Mode().IsRegular():
			if !isInputPackageName(input) {
				report(input, errors.New("input is not an RPM or DEB package"))
				continue
			}
			add(inputFile{Path: path, Display: input, Base: filepath.Base(input)})
		case info.IsDir():
			candidates, err := scanInputDirectory(ctx, path, input, info, recursive, report)
			if err != nil {
				report(input, err)
			} else if len(candidates) == 0 {
				report(input, errors.New("directory contains no package inputs in the selected scan scope"))
			} else {
				for _, candidate := range candidates {
					add(candidate)
				}
			}
		default:
			report(input, errors.New("input is neither a regular file nor a directory"))
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	sort.SliceStable(failures, func(i, j int) bool { return failures[i].Input < failures[j].Input })
	return files, failures
}

func isInputPackageName(name string) bool {
	return strings.HasSuffix(name, ".rpm") || strings.HasSuffix(name, ".deb")
}

// Scan the selected directory through one open handle. Package symlinks may
// point outside it. A regular entry keeps its path for the verified ingest open.
func scanInputDirectory(ctx context.Context, path, display string, selected os.FileInfo, recursive bool, report func(string, error)) ([]inputFile, error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(selected, opened) {
		return nil, errors.Join(errors.New("package input directory changed during scan"), err)
	}
	if recursive {
		display = path
	}
	var files []inputFile
	err = fs.WalkDir(root.FS(), ".", func(rel string, entry fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		label := filepath.Join(display, rel)
		if walkErr != nil {
			if rel == "." {
				return walkErr
			}
			if entry == nil || entry.IsDir() || isInputPackageName(rel) {
				report(label, walkErr)
			}
			return nil
		}
		if entry.IsDir() {
			if !recursive && rel != "." {
				return fs.SkipDir
			}
			return nil
		}
		if !isInputPackageName(entry.Name()) {
			return nil
		}
		filename := filepath.Join(path, rel)
		if entry.Type()&os.ModeSymlink != 0 {
			target, err := root.Readlink(rel)
			if err == nil {
				if !filepath.IsAbs(target) {
					target = filepath.Join(filepath.Dir(filename), target)
				}
				filename, err = filepath.EvalSymlinks(target)
			}
			if err != nil {
				report(label, err)
				return nil
			}
			info, err := os.Lstat(filename)
			if err != nil || !info.Mode().IsRegular() {
				report(label, errors.Join(errors.New("package input is not a regular file"), err))
				return nil
			}
		} else if !entry.Type().IsRegular() {
			report(label, errors.New("package input is not a regular file"))
			return nil
		}
		files = append(files, inputFile{Path: filename, Display: label, Base: entry.Name()})
		return nil
	})
	after, statErr := os.Lstat(path)
	if statErr != nil || !os.SameFile(selected, after) {
		return nil, errors.Join(errors.New("package input directory changed during scan"), statErr)
	}
	return files, err
}

type inputContent struct {
	SHA256 string
	RPM    yumrepo.RPMContent
}

// Existing objects, signed snapshots and new inputs share a single payload pass.
func readInputContent(ctx context.Context, file *os.File, size int64, rpm bool) (inputContent, error) {
	var probe *yumrepo.RPMProbe
	if rpm {
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return inputContent{}, err
		}
		var err error
		probe, err = yumrepo.ProbeRPM(ctx, file)
		if err != nil {
			return inputContent{}, err
		}
	}
	return streamInputContent(ctx, file, nil, size, probe)
}

func streamInputContent(ctx context.Context, file *os.File, created *rootedCreatedRegular, size int64, rpm *yumrepo.RPMProbe) (inputContent, error) {
	var dst io.Writer
	if created != nil {
		dst = created.file
	}
	var result inputContent
	var read int64
	var err error
	if rpm != nil {
		result.RPM, err = rpm.ReadContent(ctx, dst)
		result.SHA256, read = result.RPM.SHA256, result.RPM.Size
	} else {
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return inputContent{}, err
		}
		hasher := sha256.New()
		if dst != nil {
			dst = io.MultiWriter(hasher, dst)
		} else {
			dst = hasher
		}
		read, err = io.Copy(dst, &managedContextReader{ctx: ctx, reader: file})
		workmetrics.RecordFullPackageRead(ctx, read)
		result.SHA256 = hex.EncodeToString(hasher.Sum(nil))
	}
	if err != nil {
		return inputContent{}, err
	}
	if read != size {
		return inputContent{}, fmt.Errorf("managed: package content read %d bytes, expected %d", read, size)
	}
	return result, nil
}

// verifyIngestReuse rebinds the backing body at the point of reuse. A current
// mutation snapshot may prove an immutable public inode by its persisted full
// fingerprint. Pending and other unproven bodies require a complete expected-
// SHA read. Neutral reuse additionally verifies the configured signing policy
// on this same stable descriptor; a header issuer is never authorization.
func verifyIngestReuse(ctx context.Context, source ManagedPackageSource, evidence *payloadEvidenceRegistry, policy rpmSigningPolicy, neutral bool) (reusable bool, resultErr error) {
	opened, err := source.open()
	if err != nil {
		return false, fmt.Errorf("%w: backing package is unsafe: %v", ErrIntegrity, err)
	}
	defer func() { resultErr = errors.Join(resultErr, opened.CloseVerified()) }()
	before, err := snapshotRootedRegularIdentity(opened)
	if err != nil {
		return false, err
	}
	for attempt := 0; attempt < 2; attempt++ {
		key := physicalPayloadIdentityFrom(before)
		evidence.mu.Lock()
		slot := evidence.slots[key]
		evidence.mu.Unlock()
		proven := false
		if attempt == 0 && slot != nil {
			select {
			case <-ctx.Done():
				return false, ctx.Err()
			case <-slot.done:
			}
			proven = slot.err == nil && slot.evidence != nil && slot.evidence.Identity == before && slot.evidence.File.Size == source.Object.Size && slot.evidence.File.SHA256 == source.Object.SHA256
		}
		if !proven {
			digests, err := readInputContent(workmetrics.WithPhase(ctx, "ingest"), opened.file, source.Object.Size, source.Object.Format == "rpm")
			if err != nil || digests.SHA256 != source.Object.SHA256 || source.Object.Format == "rpm" && digests.RPM.NeutralSHA256 != source.Object.PayloadSHA256 {
				return false, errors.Join(fmt.Errorf("%w: backing package content differs from its object", ErrIntegrity), err)
			}
		}
		reusable = !neutral || policy.permitsNeutralReuseReader(ctx, opened.file)
		after, err := snapshotRootedRegularIdentity(opened)
		if err == nil && before == after {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			if slot == nil {
				claimed, owner := evidence.claim(key)
				if owner {
					evidence.complete(key, claimed, &checkPayloadEvidence{Identity: after, File: state.GenerationFile{Path: source.Relative, Size: source.Object.Size, SHA256: source.Object.SHA256}}, nil)
				}
			}
			return reusable, nil
		}
		if err != nil || attempt != 0 || !before.sameReadTarget(after) {
			return false, errors.Join(fmt.Errorf("%w: backing package changed during reuse", ErrIntegrity), err)
		}
		before = after
	}
	return false, fmt.Errorf("%w: unstable backing package", ErrIntegrity)
}

func inspectRPMSnapshot(ctx context.Context, filename, basename string) (result inspectedInput, err error) {
	opened, err := openRootedRegular(filepath.Dir(filename), filepath.Base(filename))
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, opened.CloseVerified()) }()
	size := opened.before.Size()
	content, err := readInputContent(ctx, opened.file, size, true)
	if err != nil {
		return result, err
	}
	result.SHA256 = content.SHA256
	result.Object, result.FactSchema, result.Facts, err = content.packageFacts(basename, nil)
	return result, err
}

func matchesPersistedSnapshotReader(ctx context.Context, file *os.File, expected state.PackageObject) (bool, error) {
	before, err := snapshotRegularDescriptorIdentity(file)
	if err != nil {
		return false, err
	}
	content, err := readInputContent(ctx, file, expected.Size, expected.Format == "rpm")
	if err != nil || content.SHA256 != expected.SHA256 {
		return false, err
	}
	var matched bool
	switch expected.Format {
	case "rpm":
		_, info, err := content.RPM.ManagedFacts(expected.Filename)
		if err != nil {
			return false, err
		}
		matched = matchesPersistedManagedRPMObject(expected, info, content.RPM.NeutralSHA256)
	case "deb":
		info, err := aptrepo.InspectPackageReaderKnown(ctx, file, "main", expected.Filename, content.SHA256, expected.Size)
		if err != nil {
			return false, err
		}
		actual, err := debObjectFromInfo(info, expected.Filename)
		if err != nil {
			return false, err
		}
		matched = sameManagedPackageFacts(expected, actual)
	default:
		return false, fmt.Errorf("unsupported package format %q", expected.Format)
	}
	after, err := snapshotRegularDescriptorIdentity(file)
	if err != nil || !before.sameContentStat(after) {
		return false, errors.Join(errors.New("managed: package changed during migration"), err)
	}
	return matched, nil
}

func rpmObjectFromInfo(info yumrepo.PackageInfo, originalBasename, payloadSHA string) (state.PackageObject, error) {
	canonical, neutral, err := canonicalStateArchitecture("rpm", info.Arch)
	if err != nil {
		return state.PackageObject{}, fmt.Errorf("%w: %v", ErrRejected, err)
	}
	if neutral {
		canonical = "neutral"
	}
	poolPath, err := managedPoolPath(info.Source, originalBasename)
	if err != nil {
		return state.PackageObject{}, err
	}
	warning := ""
	if strings.TrimSpace(info.SourceRPM) == "" {
		warning = "RPM SOURCERPM is absent; source falls back to binary name"
	}
	coordinate := fmt.Sprintf("%s-%d:%s-%s.%s", info.Name, info.Epoch, info.Version, info.Release, info.Arch)
	return state.PackageObject{
		SHA256: info.SHA256, Format: "rpm", Coordinate: coordinate, Architecture: info.Arch,
		CanonicalArch: canonical, PoolPath: poolPath, Filename: originalBasename, Size: info.Size,
		Name: info.Name, Source: info.Source, Version: info.Version, Epoch: strconv.FormatInt(info.Epoch, 10),
		Release: info.Release, Kind: ClassifyPackageKind("rpm", info.Name), PayloadSHA256: payloadSHA,
		Warning: warning, Storage: "pending",
	}, nil
}

func debObjectFromInfo(info aptrepo.Package, originalBasename string) (state.PackageObject, error) {
	canonical, neutral, err := canonicalStateArchitecture("deb", info.Architecture)
	if err != nil {
		return state.PackageObject{}, fmt.Errorf("%w: %v", ErrRejected, err)
	}
	if neutral {
		canonical = "neutral"
	}
	poolPath, err := managedPoolPath(info.Source, originalBasename)
	if err != nil {
		return state.PackageObject{}, err
	}
	coordinate := fmt.Sprintf("%s=%s:%s", info.Name, info.Version, info.Architecture)
	return state.PackageObject{
		SHA256: info.SHA256, Format: "deb", Coordinate: coordinate, Architecture: info.Architecture,
		CanonicalArch: canonical, PoolPath: poolPath, Filename: originalBasename, Size: info.Size,
		Name: info.Name, Source: info.Source, Version: info.Version, Kind: ClassifyPackageKind("deb", info.Name),
		Storage: "pending",
	}, nil
}

func managedPoolPath(source, filename string) (string, error) {
	pool, err := yumrepo.NewManagedPoolPath(source, filename)
	if err != nil {
		return "", fmt.Errorf("managed: unsafe package Pool path: %w", err)
	}
	return pool.String(), nil
}

type managedContextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (reader *managedContextReader) Read(buffer []byte) (int, error) {
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	return reader.reader.Read(buffer)
}

func privateTemporaryDirectory(prefix string) (string, error) {
	base, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		return "", err
	}
	return os.MkdirTemp(base, prefix)
}
