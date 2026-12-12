package managed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/pgsty/sow/internal/v2/state"
	"github.com/pgsty/sow/internal/workmetrics"
	"golang.org/x/sys/unix"
)

const (
	localGCSchema          = "sow/local-gc/v1"
	localGCPlanName        = "plan.json"
	localGCPayloadDir      = "payload"
	maxLocalGCPlanBytes    = 64 << 20
	maxLocalGCBatchObjects = 25000
)

// LocalGCPublicationRootProvider attests a complete exact root set against one
// state-backed publication evidence identity. Without an external provider
// local GC only needs the current recovery and grace roots.
type LocalGCPublicationRootProvider interface {
	LocalGCPayloadRoots(context.Context, LocalGCPublicationRootQuery) (LocalGCPublicationRootAttestation, error)
}

type LocalGCPublicationRootQuery struct {
	Repository       string
	RepositoryID     string
	Generation       state.GenerationID
	EvidenceIdentity string
	StateComplete    bool
	MinimumRoots     []state.GenerationFile
}

type LocalGCPublicationRootAttestation struct {
	EvidenceIdentity string
	Complete         bool
	Roots            []state.GenerationFile
}

type LocalGCOptions struct {
	WorkspaceOptions
	LockOptions
	Repository       string
	PublicationRoots LocalGCPublicationRootProvider
	Fault            func(string) error
}

type LocalGCResult struct {
	Operation      string             `json:"operation,omitempty"`
	Repository     string             `json:"repository"`
	BaseGeneration state.GenerationID `json:"base_generation"`
	Generation     state.GenerationID `json:"generation"`
	Objects        int                `json:"objects"`
	Bytes          int64              `json:"bytes"`
	Noop           bool               `json:"noop"`
}

type localGCEntry struct {
	Path       string `json:"path"`
	ObjectPath string `json:"object_path,omitempty"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256"`
}

type localGCPlan struct {
	Schema             string                 `json:"schema"`
	Repository         string                 `json:"repository"`
	RepositoryID       string                 `json:"repository_id"`
	OperationID        string                 `json:"operation_id"`
	BaseGeneration     state.GenerationID     `json:"base_generation"`
	Generation         state.GenerationID     `json:"generation"`
	BaseManifestSHA256 string                 `json:"base_manifest_sha256"`
	ManifestSHA256     string                 `json:"manifest_sha256"`
	Entries            []localGCEntry         `json:"entries"`
	Objects            []state.PackageObject  `json:"objects"`
	Manifest           []state.GenerationFile `json:"manifest,omitempty"`
	Changes            []state.FileChange     `json:"changes"`
}

type localGCOperationPayload struct {
	Schema       string             `json:"schema"`
	Repository   string             `json:"repository"`
	RepositoryID string             `json:"repository_id"`
	OperationID  string             `json:"operation_id"`
	Base         state.GenerationID `json:"base_generation"`
	Generation   state.GenerationID `json:"generation"`
	PlanSHA256   string             `json:"plan_sha256"`
}

func LocalGC(ctx context.Context, opts LocalGCOptions) (result LocalGCResult, resultErr error) {
	if ctx == nil {
		return result, fmt.Errorf("%w: nil local GC context", ErrRejected)
	}
	ws, _, rootGuard, err := workspace(opts.WorkspaceOptions)
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, rootGuard.Close()) }()
	_, _, repoName, workspaceLock, repoLock, err := acquireSelectedRepositoryLocks(ctx, ws, opts.Repository, opts.LockOptions)
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, workspaceLock.Close(), repoLock.Close()) }()
	result.Repository = repoName
	if err := validateRepositoryLayout(ws.Root, repoName); err != nil {
		return result, err
	}
	store, err := openExistingState(filepath.Join(ws.Root, ".sow", repoName+".db"))
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, store.Close()) }()
	if err := store.RequireTerminalLayout(ctx); err != nil {
		return result, err
	}
	if err := recoverDistOperations(ctx, ws.Root, repoName, store); err != nil {
		return result, err
	}
	inventory, err := store.LocalGCInventory(ctx)
	if err != nil {
		return result, fmt.Errorf("%w: local GC inventory: %v", ErrIntegrity, err)
	}
	snapshot, fingerprints, err := scanCurrentPublicGenerationFast(workmetrics.WithPhase(ctx, "current_public_generation"), filepath.Join(ws.Root, repoName), inventory.Head, store)
	if err != nil {
		return result, fmt.Errorf("%w: current public delivery tree cannot be validated: %v", ErrIntegrity, err)
	}
	if err := store.UpdatePackageFingerprints(ctx, fingerprints); err != nil {
		return result, err
	}
	evidence, err := payloadEvidenceForAuthenticatedSnapshot(snapshot)
	if err != nil {
		return result, err
	}
	if err := cleanupRetainedAddStagesLocked(ctx, ws.Root, repoName, store); err != nil {
		return result, err
	}
	if err := replayRetainedRemovalTombstonesLocked(ctx, ws.Root, repoName, store); err != nil {
		return result, err
	}
	if err := requireLocalGCPrivateRootsSettled(ws.Root, repoName); err != nil {
		return result, err
	}
	result.BaseGeneration, result.Generation = inventory.Generation, inventory.Generation
	objectByPath := inventory.Head.Packages
	protected, err := verifiedRetainedPayloadRootsLocked(ctx, ws.Root, repoName, inventory.RepositoryID, objectByPath, evidence)
	if err != nil {
		return result, err
	}
	// Retained snapshots are always verified above, even for a noop.
	// Publication evidence can only reduce a nonempty candidate set.
	if len(inventory.Candidates) == 0 {
		result.Noop = true
		return result, nil
	}
	var requirement state.PublicationRootRequirement
	if opts.PublicationRoots == nil {
		// A legacy pool directory can have different on-disk capitalization.
		// Publication indexes use the exact paths from the built manifest.
		candidates := make(map[string]struct{}, len(inventory.Candidates))
		for _, object := range inventory.Candidates {
			candidates[object.SHA256] = struct{}{}
		}
		paths := make([]string, 0, len(candidates))
		for _, file := range snapshot.Manifest {
			if _, ok := candidates[file.SHA256]; ok && file.Phase == "payload" {
				paths = append(paths, file.Path)
			}
		}
		requirement, err = store.LocalPublicationRoots(ctx, time.Now().UTC(), paths)
	} else {
		requirement, err = store.PublicationRootRequirement(ctx)
	}
	if err != nil {
		return result, fmt.Errorf("%w: publication root requirement: %v", ErrIntegrity, err)
	}
	if !requirement.StateComplete {
		return result, fmt.Errorf("%w: state-backed publication root attestation is incomplete", ErrIntegrity)
	}
	// Inventory can include remote-only payloads already collected locally.
	// Write-active source generations must still be available in full.
	stateRoots := make([]state.GenerationFile, 0, len(requirement.MinimumRoots))
	for _, root := range requirement.MinimumRoots {
		if _, local := objectByPath[strings.ToLower(root.Path)]; !local {
			if _, generationRoot := requirement.GenerationRootPaths[root.Path]; !generationRoot {
				continue
			}
		}
		stateRoots = append(stateRoots, root)
	}
	if err := mergeLocalGCPayloadRoots(protected, stateRoots, objectByPath, "publication state"); err != nil {
		return result, err
	}
	if opts.PublicationRoots != nil {
		attestation, err := opts.PublicationRoots.LocalGCPayloadRoots(ctx, LocalGCPublicationRootQuery{
			Repository: repoName, RepositoryID: inventory.RepositoryID, Generation: inventory.Generation,
			EvidenceIdentity: requirement.EvidenceIdentity, StateComplete: requirement.StateComplete,
			MinimumRoots: append([]state.GenerationFile(nil), requirement.MinimumRoots...),
		})
		if err != nil {
			return result, fmt.Errorf("%w: publication roots are unavailable: %v", ErrIntegrity, err)
		}
		if !attestation.Complete || attestation.EvidenceIdentity != requirement.EvidenceIdentity {
			return result, fmt.Errorf("%w: publication root attestation is incomplete or bound to stale evidence", ErrIntegrity)
		}
		if err := requireAttestedMinimumRoots(attestation.Roots, requirement.MinimumRoots); err != nil {
			return result, err
		}
		minRootByPath := make(map[string]state.GenerationFile, len(requirement.MinimumRoots))
		for _, root := range requirement.MinimumRoots {
			minRootByPath[root.Path] = root
		}
		attestedRoots := make([]state.GenerationFile, 0, len(attestation.Roots))
		for _, root := range attestation.Roots {
			if _, local := objectByPath[strings.ToLower(root.Path)]; !local {
				if minRoot, isMin := minRootByPath[root.Path]; isMin && minRoot == root {
					if _, generationRoot := requirement.GenerationRootPaths[root.Path]; !generationRoot {
						continue
					}
				}
			}
			attestedRoots = append(attestedRoots, root)
		}
		if err := mergeLocalGCPayloadRoots(protected, attestedRoots, objectByPath, "publication"); err != nil {
			return result, err
		}
	}
	candidates := make([]state.PackageObject, 0, len(inventory.Candidates))
	for _, object := range inventory.Candidates {
		if _, keep := protected[object.PoolPath]; !keep {
			candidates = append(candidates, object)
		}
	}
	if len(candidates) == 0 {
		result.Noop = true
		return result, nil
	}
	baseManifest := snapshot.Manifest
	currentGeneration := inventory.Generation
	remaining := candidates
	for len(remaining) > 0 {
		chunkSize := min(len(remaining), maxLocalGCBatchObjects)
		var (
			plan         localGCPlan
			planBytes    []byte
			nextManifest []state.GenerationFile
			buildErr     error
		)
		for {
			batchInventory := state.LocalGCInventory{
				RepositoryID: inventory.RepositoryID,
				Generation:   currentGeneration,
				Candidates:   remaining[:chunkSize],
			}
			plan, planBytes, nextManifest, buildErr = buildLocalGCPlan(repoName, batchInventory, remaining[:chunkSize], baseManifest)
			if buildErr == nil || !errors.Is(buildErr, ErrRejected) || chunkSize == 1 {
				break
			}
			chunkSize /= 2
		}
		if buildErr != nil {
			return result, buildErr
		}
		for _, entry := range plan.Entries {
			public := filepath.Join(repoName, filepath.FromSlash(entry.Path))
			ok, err := exactLocalGCFile(ctx, ws.Root, public, entry.Size, entry.SHA256, evidence)
			if err != nil {
				return result, err
			}
			if !ok {
				return result, fmt.Errorf("%w: local GC Generation path %q is absent", ErrIntegrity, entry.Path)
			}
		}
		payload := localGCOperationPayload{
			Schema: localGCSchema, Repository: repoName, RepositoryID: inventory.RepositoryID, OperationID: plan.OperationID,
			Base: plan.BaseGeneration, Generation: plan.Generation, PlanSHA256: bytesSHA(planBytes),
		}
		payloadBytes, err := json.Marshal(payload)
		if err != nil {
			return result, err
		}
		if err := store.BeginOperation(ctx, state.Operation{ID: plan.OperationID, Kind: "local.gc", State: state.OperationPlanned, PayloadJSON: string(payloadBytes)}); err != nil || ctx.Err() != nil {
			return result, errors.Join(err, ctx.Err())
		}
		recoveryRoot := localGCRecoveryRoot(ws.Root, repoName, plan.OperationID)
		if err := durableMkdir(recoveryRoot, 0o700); err != nil {
			return result, err
		}
		if err := writeRootedNewRegular(recoveryRoot, localGCPlanName, planBytes, 0o600); err != nil {
			return result, err
		}
		if err := callFault(opts.Fault, "gc.planned"); err != nil {
			return result, err
		}
		if err := store.SetOperationState(ctx, plan.OperationID, state.OperationStaged, ""); err != nil || ctx.Err() != nil {
			return result, errors.Join(err, ctx.Err())
		}
		// Recovery reconstructs the target from the compact journal. A live
		// run already has it, and finalization verifies the same subtraction.
		plan.Manifest = nextManifest
		committed, err := applyLocalGCPlan(ctx, ws.Root, repoName, store, plan, opts.Fault, evidence)
		if committed {
			batchResult := localGCResult(plan)
			result.Operation = batchResult.Operation
			result.Generation = batchResult.Generation
			result.Objects += batchResult.Objects
			result.Bytes += batchResult.Bytes
			result.Noop = false
		}
		if err != nil {
			return result, err
		}
		currentGeneration = plan.Generation
		baseManifest = nextManifest
		remaining = remaining[chunkSize:]
	}
	return result, nil
}

func buildLocalGCPlan(repoName string, inventory state.LocalGCInventory, candidates []state.PackageObject, base []state.GenerationFile) (localGCPlan, []byte, []state.GenerationFile, error) {
	id, err := operationID()
	if err != nil {
		return localGCPlan{}, nil, nil, err
	}
	next, err := inventory.Generation.Next()
	if err != nil {
		return localGCPlan{}, nil, nil, err
	}
	baseSHA, err := state.ManifestDigest(base)
	if err != nil || len(base) == 0 {
		return localGCPlan{}, nil, nil, errors.Join(errors.New("local GC has no canonical base manifest"), err)
	}
	target, removals, err := state.SubtractLocalGCObjects(base, candidates)
	if err != nil {
		return localGCPlan{}, nil, nil, fmt.Errorf("%w: %v", ErrIntegrity, err)
	}
	entries := make([]localGCEntry, 0, len(removals))
	objects := make([]state.PackageObject, 0, len(removals))
	for _, removal := range removals {
		entry := localGCEntry{Path: removal.File.Path, Size: removal.File.Size, SHA256: removal.File.SHA256}
		if removal.File.Path != removal.Object.PoolPath {
			entry.ObjectPath = removal.Object.PoolPath
		}
		entries = append(entries, entry)
		objects = append(objects, removal.Object)
	}
	targetSHA, err := state.ManifestDigest(target)
	if err != nil {
		return localGCPlan{}, nil, nil, err
	}
	plan := localGCPlan{
		Schema: localGCSchema, Repository: repoName, RepositoryID: inventory.RepositoryID, OperationID: id,
		BaseGeneration: inventory.Generation, Generation: next, BaseManifestSHA256: baseSHA, ManifestSHA256: targetSHA,
		Entries: entries, Objects: objects, Changes: state.DiffManifests(base, target),
	}
	planBytes, err := json.Marshal(plan)
	if err != nil || len(planBytes) > maxLocalGCPlanBytes {
		return localGCPlan{}, nil, nil, errors.Join(fmt.Errorf("%w: local GC plan exceeds its bound", ErrRejected), err)
	}
	return plan, planBytes, target, nil
}

func parseLocalGCPlan(data []byte) (localGCPlan, error) {
	if len(data) == 0 || len(data) > maxLocalGCPlanBytes {
		return localGCPlan{}, errors.New("local GC plan is empty or unbounded")
	}
	if err := rejectDuplicateJSONMembers(data); err != nil {
		return localGCPlan{}, err
	}
	var plan localGCPlan
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&plan); err != nil {
		return localGCPlan{}, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return localGCPlan{}, errors.New("local GC plan has trailing content")
	}
	if err := validateLocalGCPlan(plan); err != nil {
		return localGCPlan{}, err
	}
	return plan, nil
}

func validateLocalGCPlan(plan localGCPlan) error {
	if plan.Schema != localGCSchema || configNameInvalid(plan.Repository) || !state.IsCanonicalRepositoryID(plan.RepositoryID) ||
		!validStoredOperationID(plan.OperationID) || plan.BaseGeneration == 0 || plan.Generation == 0 ||
		!lowercaseSHA256.MatchString(plan.BaseManifestSHA256) || !lowercaseSHA256.MatchString(plan.ManifestSHA256) ||
		len(plan.Entries) == 0 || len(plan.Entries) != len(plan.Objects) {
		return errors.New("invalid local GC plan header")
	}
	next, err := plan.BaseGeneration.Next()
	if err != nil || plan.Generation != next {
		return errors.New("invalid local GC plan Generation sequence")
	}
	if len(plan.Manifest) != 0 {
		targetSHA, err := state.ManifestDigest(plan.Manifest)
		if err != nil || targetSHA != plan.ManifestSHA256 {
			return errors.Join(errors.New("local GC target manifest differs from plan"), err)
		}
	}
	entryPaths := make(map[string]struct{}, len(plan.Entries))
	for index, entry := range plan.Entries {
		object := plan.Objects[index]
		objectPath := entry.Path
		if entry.ObjectPath != "" {
			objectPath = entry.ObjectPath
		}
		if entry.Path == "" || filepath.ToSlash(filepath.Clean(filepath.FromSlash(entry.Path))) != entry.Path || !strings.HasPrefix(entry.Path, "pool/") ||
			entry.ObjectPath != "" && (entry.ObjectPath == entry.Path || !strings.EqualFold(entry.ObjectPath, entry.Path) || filepath.ToSlash(filepath.Clean(filepath.FromSlash(entry.ObjectPath))) != entry.ObjectPath || !strings.HasPrefix(entry.ObjectPath, "pool/")) ||
			entry.Size < 0 || !lowercaseSHA256.MatchString(entry.SHA256) || index > 0 && plan.Objects[index-1].PoolPath >= object.PoolPath ||
			object.PoolPath != objectPath || object.Size != entry.Size || object.SHA256 != entry.SHA256 || object.Storage != "pool" {
			return fmt.Errorf("invalid local GC entry %d", index)
		}
		if _, duplicate := entryPaths[entry.Path]; duplicate {
			return fmt.Errorf("invalid local GC entry %d", index)
		}
		entryPaths[entry.Path] = struct{}{}
	}
	return nil
}

func applyLocalGCPlan(ctx context.Context, root, repoName string, store *state.Store, plan localGCPlan, fault func(string) error, evidence *payloadEvidenceRegistry) (terminalCommitted bool, resultErr error) {
	if err := validateLocalGCRecoveryInventory(ctx, root, repoName, plan, evidence); err != nil {
		return false, err
	}
	for _, entry := range plan.Entries {
		public := filepath.Join(repoName, filepath.FromSlash(entry.Path))
		tombstone := filepath.Join(".sow", repoName, "recovery", plan.OperationID, localGCPayloadDir, filepath.FromSlash(entry.Path))
		publicOK, err := exactLocalGCFile(ctx, root, public, entry.Size, entry.SHA256, evidence)
		if err != nil {
			return false, err
		}
		tombstoneOK, err := exactLocalGCFile(ctx, root, tombstone, entry.Size, entry.SHA256, evidence)
		if err != nil {
			return false, err
		}
		switch {
		case publicOK && !tombstoneOK:
			if err := renameRootedRegularWithEvidence(ctx, root, public, tombstone, entry.Size, entry.SHA256, 0o600, 0o700, evidence); err != nil {
				return false, err
			}
		case publicOK && tombstoneOK:
			if err := removeRootedRegularExactWithEvidence(ctx, root, public, entry.Size, entry.SHA256, evidence); err != nil {
				return false, err
			}
		case !publicOK && tombstoneOK:
			// Already detached by an interrupted invocation.
		default:
			return false, fmt.Errorf("%w: local GC payload %q is absent from both public and recovery paths", ErrIntegrity, entry.Path)
		}
		if err := callFault(fault, "gc.detached."+entry.Path); err != nil {
			return false, err
		}
	}
	operation, err := store.GetOperation(ctx, plan.OperationID)
	if err != nil {
		return false, err
	}
	if operation.Operation.State == state.OperationStaged || operation.Operation.State == state.OperationRecovering {
		if err := store.SetOperationState(ctx, plan.OperationID, state.OperationApplied, ""); err != nil || ctx.Err() != nil {
			return false, errors.Join(err, ctx.Err())
		}
	}
	if err := callFault(fault, "gc.applied"); err != nil {
		return false, err
	}
	targetManifest := plan.Manifest
	if len(targetManifest) == 0 && operation.Operation.State != state.OperationDone {
		baseManifest, baseErr := store.GenerationManifest(ctx, plan.BaseGeneration)
		if baseErr != nil {
			return false, baseErr
		}
		baseSHA, shaErr := state.ManifestDigest(baseManifest)
		if shaErr != nil || baseSHA != plan.BaseManifestSHA256 {
			return false, errors.Join(fmt.Errorf("%w: local GC base manifest differs from plan", ErrIntegrity), shaErr)
		}
		subtracted, _, subErr := state.SubtractLocalGCObjects(baseManifest, plan.Objects)
		if subErr != nil {
			return false, fmt.Errorf("%w: %v", ErrIntegrity, subErr)
		}
		targetSHA, targetSHAErr := state.ManifestDigest(subtracted)
		if targetSHAErr != nil || targetSHA != plan.ManifestSHA256 {
			return false, errors.Join(fmt.Errorf("%w: local GC target manifest differs from plan", ErrIntegrity), targetSHAErr)
		}
		targetManifest = subtracted
	}
	finalizeErr := store.FinalizeLocalGC(ctx, state.FinalizeLocalGCInput{
		OperationID: plan.OperationID, RepositoryID: plan.RepositoryID, BaseGeneration: plan.BaseGeneration,
		Generation: plan.Generation, Objects: plan.Objects, Manifest: targetManifest, Changes: plan.Changes,
	})
	if !stateTransactionCommitted(finalizeErr) {
		return false, finalizeErr
	}
	if err := callFault(fault, "gc.committed"); err != nil {
		return true, errors.Join(finalizeErr, err)
	}
	completionCtx, cancel := operationCompletionContext(ctx)
	defer cancel()
	return true, errors.Join(finalizeErr, cleanupLocalGCPlan(completionCtx, root, repoName, plan, fault, evidence))
}

func recoverLocalGCOperation(ctx context.Context, root, repoName string, store *state.Store, operation state.Operation) error {
	payload, err := decodeLocalGCOperationPayload(operation.PayloadJSON)
	if err != nil || payload.Repository != repoName || payload.OperationID != operation.ID {
		return errors.Join(fmt.Errorf("%w: invalid pending local GC payload", ErrIntegrity), err)
	}
	recoveryRoot := localGCRecoveryRoot(root, repoName, operation.ID)
	if info, statErr := os.Lstat(recoveryRoot); errors.Is(statErr, os.ErrNotExist) {
		if operation.State != state.OperationPlanned {
			return fmt.Errorf("%w: pending local GC lacks its recovery directory", ErrIntegrity)
		}
		return store.SetOperationState(ctx, operation.ID, state.OperationRolledBack, "")
	} else if statErr != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.Join(fmt.Errorf("%w: local GC recovery directory is unsafe", ErrIntegrity), statErr)
	}
	planned := operation.State == state.OperationPlanned
	data, readErr := readRootedPrivateRegular(recoveryRoot, localGCPlanName, maxLocalGCPlanBytes, planned)
	if planned && readErr == nil && bytesSHA(data) != payload.PlanSHA256 {
		// The plan is written after the planned journal entry and before any
		// detachment. Roll back an interrupted write only if the directory
		// has no contradictory evidence of work having already started.
		entries, err := listRootedDirectory(recoveryRoot)
		if err != nil || len(entries) != 1 || entries[0].Name != localGCPlanName {
			return errors.Join(fmt.Errorf("%w: incomplete local GC plan has unexpected recovery entries", ErrIntegrity), err)
		}
		if err := removeRootedRegularExact(ctx, recoveryRoot, localGCPlanName, int64(len(data)), bytesSHA(data)); err != nil {
			return fmt.Errorf("%w: discard incomplete local GC plan: %v", ErrIntegrity, err)
		}
		readErr = os.ErrNotExist
	}
	if errors.Is(readErr, os.ErrNotExist) || errors.Is(readErr, unix.ENOENT) {
		if !planned {
			return fmt.Errorf("%w: pending local GC lacks its immutable plan", ErrIntegrity)
		}
		if info, statErr := os.Lstat(recoveryRoot); statErr == nil {
			entries, listErr := os.ReadDir(recoveryRoot)
			if listErr != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || len(entries) != 0 {
				return errors.Join(fmt.Errorf("%w: planless local GC recovery directory is not empty", ErrIntegrity), listErr)
			}
			if err := removeRootedEmptyDirectory(filepath.Join(root, ".sow", repoName, "recovery"), operation.ID); err != nil {
				return err
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}
		return store.SetOperationState(ctx, operation.ID, state.OperationRolledBack, "")
	}
	if readErr != nil {
		return readErr
	}
	plan, err := parseLocalGCPlan(data)
	if err != nil || bytesSHA(data) != payload.PlanSHA256 || plan.Repository != payload.Repository || plan.RepositoryID != payload.RepositoryID ||
		plan.OperationID != payload.OperationID || plan.BaseGeneration != payload.Base || plan.Generation != payload.Generation {
		return errors.Join(fmt.Errorf("%w: local GC plan differs from operation journal", ErrIntegrity), err)
	}
	if planned {
		if err := store.SetOperationState(ctx, operation.ID, state.OperationStaged, ""); err != nil || ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
	}
	_, err = applyLocalGCPlan(ctx, root, repoName, store, plan, nil, newPayloadEvidenceRegistry())
	return err
}

func recoverDoneLocalGCCleanup(ctx context.Context, root, repoName string, operation state.Operation) error {
	payload, err := decodeLocalGCOperationPayload(operation.PayloadJSON)
	if err != nil || payload.Repository != repoName || payload.OperationID != operation.ID {
		return errors.Join(fmt.Errorf("%w: invalid completed local GC payload", ErrIntegrity), err)
	}
	recoveryRoot := localGCRecoveryRoot(root, repoName, operation.ID)
	if info, statErr := os.Lstat(recoveryRoot); errors.Is(statErr, os.ErrNotExist) {
		return nil
	} else if statErr != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.Join(fmt.Errorf("%w: completed local GC recovery directory is unsafe", ErrIntegrity), statErr)
	}
	data, err := readRootedPrivateRegular(recoveryRoot, localGCPlanName, maxLocalGCPlanBytes, false)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENOENT) {
		entries, listErr := listRootedDirectory(recoveryRoot)
		if listErr != nil {
			return fmt.Errorf("%w: inspect planless completed local GC recovery root: %v", ErrIntegrity, listErr)
		}
		if len(entries) != 0 {
			return fmt.Errorf("%w: completed local GC recovery remainder lacks its plan and is not empty", ErrIntegrity)
		}
		return removeRootedEmptyDirectory(filepath.Join(root, ".sow", repoName, "recovery"), operation.ID)
	}
	if err != nil {
		return err
	}
	plan, err := parseLocalGCPlan(data)
	if err != nil || bytesSHA(data) != payload.PlanSHA256 {
		return errors.Join(fmt.Errorf("%w: completed local GC plan differs from journal", ErrIntegrity), err)
	}
	return cleanupLocalGCPlan(ctx, root, repoName, plan, nil, newPayloadEvidenceRegistry())
}

func cleanupLocalGCPlan(ctx context.Context, root, repoName string, plan localGCPlan, fault func(string) error, evidence *payloadEvidenceRegistry) error {
	recoveryRoot := localGCRecoveryRoot(root, repoName, plan.OperationID)
	if err := validateLocalGCRecoveryInventory(ctx, root, repoName, plan, evidence); err != nil {
		return err
	}
	directories := map[string]struct{}{localGCPayloadDir: {}}
	for _, entry := range plan.Entries {
		relative := filepath.Join(localGCPayloadDir, filepath.FromSlash(entry.Path))
		if err := removeRootedRegularExactWithEvidence(ctx, recoveryRoot, relative, entry.Size, entry.SHA256, evidence); err != nil {
			return err
		}
		for parent := filepath.Dir(relative); parent != "."; parent = filepath.Dir(parent) {
			directories[parent] = struct{}{}
		}
	}
	ordered := make([]string, 0, len(directories))
	for directory := range directories {
		ordered = append(ordered, directory)
	}
	sort.Slice(ordered, func(i, j int) bool {
		left, right := strings.Count(ordered[i], string(filepath.Separator)), strings.Count(ordered[j], string(filepath.Separator))
		if left != right {
			return left > right
		}
		return ordered[i] > ordered[j]
	})
	for _, directory := range ordered {
		if err := removeRootedEmptyDirectory(recoveryRoot, directory); err != nil {
			return fmt.Errorf("%w: local GC recovery directory %q is not empty: %v", ErrIntegrity, directory, err)
		}
	}
	planData, err := readRootedPrivateRegular(recoveryRoot, localGCPlanName, maxLocalGCPlanBytes, false)
	if err != nil {
		return err
	}
	if _, err := parseLocalGCPlan(planData); err != nil {
		return err
	}
	if err := removeRootedRegularExact(ctx, recoveryRoot, localGCPlanName, int64(len(planData)), bytesSHA(planData)); err != nil {
		return err
	}
	if err := callFault(fault, "gc.plan_unlinked"); err != nil {
		return err
	}
	return removeRootedEmptyDirectory(filepath.Join(root, ".sow", repoName, "recovery"), plan.OperationID)
}

func validateLocalGCRecoveryInventory(ctx context.Context, root, repoName string, plan localGCPlan, evidence *payloadEvidenceRegistry) error {
	recoveryRoot := localGCRecoveryRoot(root, repoName, plan.OperationID)
	expectedFiles := map[string]localGCEntry{}
	planData, err := readRootedPrivateRegular(recoveryRoot, localGCPlanName, maxLocalGCPlanBytes, false)
	if err != nil {
		return err
	}
	expectedFiles[localGCPlanName] = localGCEntry{Path: localGCPlanName, Size: int64(len(planData)), SHA256: bytesSHA(planData)}
	expectedDirs := map[string]struct{}{localGCPayloadDir: {}}
	for _, entry := range plan.Entries {
		path := filepath.ToSlash(filepath.Join(localGCPayloadDir, filepath.FromSlash(entry.Path)))
		expectedFiles[path] = localGCEntry{Path: path, Size: entry.Size, SHA256: entry.SHA256}
		for parent := filepath.ToSlash(filepath.Dir(filepath.FromSlash(path))); parent != "."; parent = filepath.ToSlash(filepath.Dir(filepath.FromSlash(parent))) {
			expectedDirs[parent] = struct{}{}
		}
	}
	err = walkRootedTree(ctx, recoveryRoot, func(relative string, file *os.File, info os.FileInfo) error {
		path := filepath.ToSlash(relative)
		expected, exists := expectedFiles[path]
		if !exists || info.Size() != expected.Size {
			return fmt.Errorf("%w: unknown or changed local GC recovery file %q", ErrIntegrity, path)
		}
		// Every entry is still walked. Namespace mutations invalidate the
		// old ctime/link-count proof, so tombstones get a fresh stable read.
		var authErr error
		if path == localGCPlanName {
			_, authErr = authenticateRegularDescriptor(ctx, file, expected.Size, expected.SHA256)
		} else {
			_, authErr = evidence.authenticateDescriptor(ctx, file, expected.Size, expected.SHA256)
		}
		if authErr != nil {
			return errors.Join(fmt.Errorf("%w: changed local GC recovery file %q", ErrIntegrity, path), authErr)
		}
		return nil
	}, func(relative string, _ *os.File, _ os.FileInfo) error {
		path := filepath.ToSlash(relative)
		if path == "" {
			return nil
		}
		if _, exists := expectedDirs[path]; !exists {
			return fmt.Errorf("%w: unknown local GC recovery directory %q", ErrIntegrity, path)
		}
		return nil
	})
	return err
}

func verifiedRetainedPayloadRootsLocked(ctx context.Context, root, repoName, repositoryID string, objects state.PackageFiles, evidence *payloadEvidenceRegistry) (map[string]struct{}, error) {
	protected := map[string]struct{}{}
	entries, err := listRootedDirectory(filepath.Join(root, ".sow", repoName, "retained"))
	if err != nil {
		return nil, fmt.Errorf("%w: retained inventory is unavailable: %v", ErrIntegrity, err)
	}
	for _, entry := range entries {
		generation, err := state.ParseGenerationID(entry.Name)
		if err != nil || generation == 0 || uint32(entry.Stat.Mode)&unix.S_IFMT != unix.S_IFDIR {
			return nil, fmt.Errorf("%w: non-canonical retained entry %q", ErrIntegrity, entry.Name)
		}
		if _, err := verifyRetainedGenerationLockedWithEvidence(ctx, root, repoName, generation, repositoryID, evidence); err != nil {
			return nil, err
		}
		data, err := readRootedPrivateRegular(filepath.Join(root, ".sow", repoName, "retained", generation.String()), "manifest.tsv", maxRetainedManifestBytes, true)
		if err != nil {
			return nil, err
		}
		manifest, err := parseRetainedManifest(data)
		if err != nil {
			return nil, err
		}
		if err := mergeLocalGCPayloadRoots(protected, manifest, objects, "retained"); err != nil {
			return nil, err
		}
	}
	return protected, nil
}

func mergeLocalGCPayloadRoots(protected map[string]struct{}, roots []state.GenerationFile, objects state.PackageFiles, source string) error {
	for _, file := range roots {
		if file.Phase != "payload" {
			continue
		}
		object, exists := objects[strings.ToLower(file.Path)]
		if !exists || object.Size != file.Size || object.SHA256 != file.SHA256 {
			return fmt.Errorf("%w: %s payload root %q is unknown or drifted", ErrIntegrity, source, file.Path)
		}
		protected[object.Path] = struct{}{}
	}
	return nil
}

func requireAttestedMinimumRoots(attested, minimum []state.GenerationFile) error {
	byPath := make(map[string]state.GenerationFile, len(attested))
	for _, file := range attested {
		if file.Phase != "payload" {
			return fmt.Errorf("%w: publication attestation contains non-payload root %q", ErrIntegrity, file.Path)
		}
		if prior, duplicate := byPath[file.Path]; duplicate && prior != file {
			return fmt.Errorf("%w: publication attestation conflicts for %q", ErrIntegrity, file.Path)
		}
		byPath[file.Path] = file
	}
	for _, required := range minimum {
		if got, ok := byPath[required.Path]; !ok || got != required {
			return fmt.Errorf("%w: publication attestation omits or drifts required payload %q", ErrIntegrity, required.Path)
		}
	}
	return nil
}

func requireLocalGCPrivateRootsSettled(root, repoName string) error {
	for _, child := range []string{"stage", "pending", "recovery", "transitions"} {
		entries, err := listRootedDirectory(filepath.Join(root, ".sow", repoName, child))
		if err != nil {
			return fmt.Errorf("%w: local GC private root %q is unavailable: %v", ErrIntegrity, child, err)
		}
		if len(entries) != 0 {
			return fmt.Errorf("%w: local GC private root %q is not settled", ErrIntegrity, child)
		}
	}
	return nil
}

func decodeLocalGCOperationPayload(data string) (localGCOperationPayload, error) {
	var payload localGCOperationPayload
	decoder := json.NewDecoder(strings.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil {
		return payload, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return payload, errors.New("local GC payload has trailing content")
	}
	if payload.Schema != localGCSchema || configNameInvalid(payload.Repository) || !state.IsCanonicalRepositoryID(payload.RepositoryID) ||
		!validStoredOperationID(payload.OperationID) || payload.Base == 0 || payload.Generation == 0 || !lowercaseSHA256.MatchString(payload.PlanSHA256) {
		return payload, errors.New("invalid local GC operation payload")
	}
	return payload, nil
}

func exactLocalGCFile(ctx context.Context, root, relative string, size int64, digest string, evidence *payloadEvidenceRegistry) (bool, error) {
	opened, err := openRootedRegular(root, relative)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENOENT) || strings.Contains(errString(err), "no such file or directory") {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("%w: inspect local GC path %q: %v", ErrIntegrity, relative, err)
	}
	_, hashErr := evidence.authenticateDescriptor(ctx, opened.file, size, digest)
	closeErr := opened.CloseVerified()
	if hashErr != nil || closeErr != nil || opened.before.Size() != size {
		return false, errors.Join(fmt.Errorf("%w: local GC path %q differs from its plan", ErrIntegrity, relative), hashErr, closeErr)
	}
	return true, nil
}

func localGCRecoveryRoot(root, repoName, operationID string) string {
	return filepath.Join(root, ".sow", repoName, "recovery", operationID)
}

func localGCResult(plan localGCPlan) LocalGCResult {
	result := LocalGCResult{Operation: plan.OperationID, Repository: plan.Repository, BaseGeneration: plan.BaseGeneration, Generation: plan.Generation, Objects: len(plan.Entries)}
	for _, entry := range plan.Entries {
		result.Bytes += entry.Size
	}
	return result
}

func configNameInvalid(value string) bool {
	return value == "" || filepath.Base(value) != value || value == "." || value == ".." || strings.ContainsAny(value, "/\\\x00")
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
