package managed

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/pgsty/sow/internal/v2/config"
	"github.com/pgsty/sow/internal/v2/state"
	"github.com/pgsty/sow/internal/workmetrics"
)

type PublishOptions struct {
	WorkspaceOptions
	LockOptions
	Target  string
	Rebind  bool
	Fault   func(string) error
	backend publicationBackend
	now     func() time.Time
}

type PublishResult struct {
	Repository string             `json:"repository"`
	Target     string             `json:"target"`
	Provider   string             `json:"provider"`
	Generation state.GenerationID `json:"generation"`
	Attempt    string             `json:"attempt,omitempty"`
	Checkpoint string             `json:"checkpoint,omitempty"`
	Phase      string             `json:"phase"`
	Objects    int                `json:"objects"`
	Noop       bool               `json:"noop"`
}

type PublicationAbandonOptions struct {
	WorkspaceOptions
	LockOptions
	Target  string
	backend publicationBackend
}

type PublicationAbandonResult struct {
	Repository string `json:"repository"`
	Target     string `json:"target"`
	Provider   string `json:"provider"`
	Attempt    string `json:"attempt"`
	Phase      string `json:"phase"`
	Objects    int    `json:"objects"`
}

func Publish(ctx context.Context, opts PublishOptions) (result PublishResult, resultErr error) {
	if ctx == nil || opts.Target == "" {
		return result, fmt.Errorf("%w: publish requires a context and target", ErrRejected)
	}
	var maintenanceErr error
	defer func() { resultErr = errors.Join(maintenanceErr, resultErr) }()
	ws, _, rootGuard, err := workspace(opts.WorkspaceOptions)
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, rootGuard.Close()) }()
	cfg, _, repoName, workspaceLock, repoLock, err := acquirePublicationLocks(ctx, ws, opts.Target, opts.LockOptions)
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, workspaceLock.Close(), repoLock.Close()) }()
	targetConfig, configured := cfg.Targets[opts.Target]
	if !configured || targetConfig.Repository != repoName {
		return result, fmt.Errorf("%w: target %q is not bound to selected repository", ErrRejected, opts.Target)
	}
	result.Repository, result.Target, result.Provider = repoName, opts.Target, targetConfig.Provider
	store, err := openExistingState(filepath.Join(ws.Root, ".sow", repoName+".db"))
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, store.Close()) }()
	if err := store.RequireTerminalLayout(ctx); err != nil {
		return result, fmt.Errorf("%w: publish is unavailable during layout transition: %v", ErrNotReady, err)
	}
	observedAt := publicationObservedTime(opts.now)
	if err := store.ObserveRepositoryTime(ctx, observedAt); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return result, err
		}
		if !stateTransactionCommitted(err) {
			return result, fmt.Errorf("%w: publish clock preflight: %w", ErrIntegrity, err)
		}
		maintenanceErr = errors.Join(maintenanceErr, err)
	}
	if err := recoverDistOperations(ctx, ws.Root, repoName, store); err != nil {
		return result, err
	}
	identity, err := store.RepositoryIdentity(ctx)
	if err != nil {
		return result, err
	}
	binding, err := publicationTargetBinding(cfg, opts.Target, identity.RepositoryID)
	if err != nil {
		return result, err
	}
	backend := opts.backend
	if err := preflightPublicationTarget(targetConfig, filepath.Join(ws.Root, repoName), filepath.Join(ws.Root, ".sow"), backend); err != nil {
		return result, err
	}
	if opts.Rebind {
		// Verify the new public route before committing the binding. A failed
		// check must leave a plain retry unable to report a successful noop.
		previous, getErr := store.GetPublicationTarget(ctx, binding.TargetIdentity)
		if getErr != nil && !errors.Is(getErr, state.ErrNotFound) {
			return result, getErr
		}
		if getErr == nil && previous.Binding.PublicEndpoint != binding.PublicEndpoint && previous.Head.CheckpointIdentity != "" {
			if backend == nil {
				backend, err = newPublicationBackend(targetConfig)
				if err != nil {
					return result, err
				}
			}
			if err := verifyReboundPointers(ctx, backend, store, previous.Head); err != nil {
				return result, fmt.Errorf("verify new public endpoint: %w", err)
			}
		}
		err = store.RebindPublicationTarget(ctx, state.PublicationTargetRebind{Binding: binding, Reason: "operator_rebind", OperatorConfirmed: true})
	} else {
		err = store.BindPublicationTarget(ctx, binding)
	}
	if err != nil {
		return result, fmt.Errorf("bind publication target %q: %w", opts.Target, err)
	}
	pendingMaintenance, err := store.HasPendingPublicationMaintenance(ctx, binding.TargetIdentity)
	if err != nil {
		return result, err
	}
	if pendingMaintenance {
		return result, fmt.Errorf("%w: target %q has an unfinished candidate report; resume with gc %s", ErrNotReady, opts.Target, opts.Target)
	}
	if backend == nil {
		backend, err = newPublicationBackend(targetConfig)
		if err != nil {
			return result, err
		}
	}
	active, activeErr := store.GetActivePublicationAttempt(ctx, binding.TargetIdentity)
	if activeErr == nil && active.Phase == "applied" {
		checkpoint, err := store.GetAppliedCheckpointForAttempt(ctx, active.AttemptIdentity)
		if err != nil {
			return result, err
		}
		if err := verifyAppliedCheckpointInventory(ctx, backend, store, checkpoint); err != nil {
			return result, err
		}
		if err := putPublicationGrace(ctx, store, binding, checkpoint); err != nil {
			return result, err
		}
		if err := callFault(opts.Fault, "publish.grace"); err != nil {
			return result, err
		}
		result.Generation, result.Attempt, result.Checkpoint, result.Phase = checkpoint.Generation, active.AttemptIdentity, checkpoint.CheckpointIdentity, "grace"
		result.Objects = len(checkpoint.Inventory)
		return result, nil
	}
	if activeErr != nil && !errors.Is(activeErr, state.ErrNotFound) {
		return result, activeErr
	}
	targetGeneration, targetManifest, manifestSHA, err := publicationSourceGeneration(ctx, ws.Root, repoName, store, active, activeErr == nil)
	if err != nil {
		return result, err
	}
	result.Generation = targetGeneration
	targetSnapshot, err := store.GetPublicationTarget(ctx, binding.TargetIdentity)
	if err != nil {
		return result, err
	}
	baseManifest := []state.GenerationFile{}
	baseInventory := []state.PublicationInventoryObject{}
	if targetSnapshot.Head.CheckpointIdentity != "" {
		checkpoint, live, err := store.PublicationCheckpointInventory(ctx, targetSnapshot.Head.CheckpointIdentity)
		if err != nil {
			return result, err
		}
		if checkpoint.TargetIdentity != binding.TargetIdentity || checkpoint.RepositoryID != identity.RepositoryID || checkpoint.Generation != targetSnapshot.Head.Generation || checkpoint.ManifestSHA256 != targetSnapshot.Head.ManifestSHA256 {
			return result, fmt.Errorf("%w: target head and checkpoint differ", ErrIntegrity)
		}
		baseInventory = live
		if checkpoint.Generation == targetGeneration {
			if checkpoint.ManifestSHA256 != manifestSHA {
				return result, fmt.Errorf("%w: published generation identity changed", ErrIntegrity)
			}
			baseManifest = targetManifest
		} else {
			baseManifest, err = verifiedGenerationManifest(ctx, store, checkpoint.Generation, checkpoint.ManifestSHA256)
			if err != nil {
				return result, err
			}
		}
	}
	planInput := state.PublicationPlanInput{
		RepositoryID: identity.RepositoryID, TargetIdentity: binding.TargetIdentity,
		BaseCheckpoint: targetSnapshot.Head.CheckpointIdentity, TargetGeneration: targetGeneration,
		BaseManifest: baseManifest, TargetManifest: targetManifest,
	}
	plan, err := state.BuildPublicationPlan(planInput)
	if errors.Is(err, state.ErrPoolPathConflict) && activeErr == nil {
		// A prior binary may already have installed different bytes before
		// recording commit intent. Reconstruct its bound plan to finish only
		// if the remote already has the exact payload; backends never replace
		// immutable payloads, and the attempt identity is checked below.
		plan, err = state.ReconcileLegacyPublicationPlan(planInput)
	}
	if err != nil {
		return result, fmt.Errorf("%w: build target publication plan: %v", ErrIntegrity, err)
	}
	if plan.ManifestSHA256 != manifestSHA {
		return result, fmt.Errorf("%w: publication source differs from generation %d", ErrIntegrity, targetGeneration)
	}
	ignoredStages := publicationStagePaths(plan, active.AttemptIdentity, activeErr == nil)
	orphans, err := store.ListPublicationAbandonedObjects(ctx, binding.TargetIdentity)
	if err != nil {
		return result, err
	}
	if r2Backend, ok := backend.(*r2PublicationBackend); ok {
		r2Backend.setKnownInventory(baseInventory, abandonedObjectsToInventory(orphans))
	}
	remoteBefore, err := backend.List(ctx, ignoredStages)
	if err != nil {
		return result, err
	}
	if activeErr != nil {
		baseInventory, err = recognizePublicationAbandonedObjects(remoteBefore, baseInventory, orphans)
		if err != nil {
			return result, err
		}
		if err := requireExactRemoteInventory(remoteBefore, baseInventory); err != nil {
			return result, err
		}
		caseInsensitiveTarget, err := publicationTargetCaseInsensitive(targetConfig)
		if err != nil {
			return result, err
		}
		if err := rejectPayloadPathConflicts(baseInventory, plan.Payload, caseInsensitiveTarget); err != nil {
			return result, err
		}
		if plan.Empty() {
			result.Checkpoint, result.Phase, result.Objects, result.Noop = targetSnapshot.Head.CheckpointIdentity, "applied", len(remoteBefore), true
			return result, nil
		}
	} else {
		if active.RepositoryID != identity.RepositoryID || active.TargetIdentity != binding.TargetIdentity || active.BaseCheckpoint != plan.BaseCheckpoint || active.TargetGeneration != plan.TargetGeneration || active.ManifestSHA256 != plan.ManifestSHA256 || active.PlanSHA256 != plan.PlanSHA256 {
			return result, fmt.Errorf("%w: active publication attempt differs from the only recoverable plan", ErrIntegrity)
		}
		baseInventory = recognizeRecoverablePublicationAbandonedObjects(remoteBefore, baseInventory, orphans)
		if err := requireRecoverableRemoteInventory(remoteBefore, baseInventory, targetManifest); err != nil {
			return result, err
		}
	}
	attemptViews := publicationAttemptViews(plan, baseInventory)
	if activeErr != nil {
		if err := validateNewAPTPublicationMetadata(ctx, filepath.Join(ws.Root, repoName), store); err != nil {
			return result, err
		}
		active = state.PublicationAttempt{
			RepositoryID: identity.RepositoryID, TargetIdentity: binding.TargetIdentity,
			BaseCheckpoint: plan.BaseCheckpoint, TargetGeneration: targetGeneration,
			ManifestSHA256: manifestSHA, PlanSHA256: plan.PlanSHA256, Phase: "planned", Views: attemptViews,
		}
		if err := store.PutPublicationAttempt(ctx, &active); err != nil {
			return result, err
		}
		result.Attempt = active.AttemptIdentity
		if err := callFault(opts.Fault, "publish.attempt"); err != nil {
			return result, err
		}
	} else if !sameAttemptViewIntent(active.Views, attemptViews) {
		return result, fmt.Errorf("%w: active publication view intent differs from plan", ErrIntegrity)
	}
	result.Attempt = active.AttemptIdentity
	for _, operation := range plan.Payload {
		if _, err := backend.Put(ctx, filepath.Join(ws.Root, repoName), operation, active.AttemptIdentity); err != nil {
			return result, err
		}
	}
	if err := store.AdvancePublicationAttemptPhase(ctx, active.AttemptIdentity, "payload"); err != nil {
		return result, err
	}
	if err := callFault(opts.Fault, "publish.payload"); err != nil {
		return result, err
	}
	for _, operation := range plan.ImmutableMetadata {
		if _, err := backend.Put(ctx, filepath.Join(ws.Root, repoName), operation, active.AttemptIdentity); err != nil {
			return result, err
		}
	}
	if err := store.AdvancePublicationAttemptPhase(ctx, active.AttemptIdentity, "immutable_metadata"); err != nil {
		return result, err
	}
	if err := callFault(opts.Fault, "publish.immutable_metadata"); err != nil {
		return result, err
	}
	if err := store.AdvancePublicationAttemptPhase(ctx, active.AttemptIdentity, "pointer_prepared"); err != nil {
		return result, err
	}
	for _, view := range attemptViews {
		if err := store.SetPublicationAttemptViewState(ctx, active.AttemptIdentity, view.ViewID, view.PointerPath, "prepared"); err != nil {
			return result, err
		}
	}
	if err := callFault(opts.Fault, "publish.pointer_prepared"); err != nil {
		return result, err
	}
	if err := store.SetPublicationCommitIntent(ctx, active.AttemptIdentity); err != nil {
		return result, err
	}
	if err := callFault(opts.Fault, "publish.commit_intent"); err != nil {
		return result, err
	}
	// APT stable compatibility aliases are mutable public names. They belong
	// after durable commit intent even though Release/InRelease remain the
	// protocol commit pointers; otherwise a pre-commit abandon could strand an
	// alias whose bytes no longer match the old Release file.
	for _, operation := range plan.StableAliases {
		if _, err := backend.Put(ctx, filepath.Join(ws.Root, repoName), operation, active.AttemptIdentity); err != nil {
			return result, err
		}
	}
	for _, unit := range plan.CommitUnits {
		for _, operation := range unit.Pointers {
			if err := callFault(opts.Fault, "publish.pointer.before."+operation.Path); err != nil {
				return result, err
			}
			if _, err := backend.Put(ctx, filepath.Join(ws.Root, repoName), operation, active.AttemptIdentity); err != nil {
				return result, err
			}
			if err := callFault(opts.Fault, "publish.pointer.written."+operation.Path); err != nil {
				return result, err
			}
			if err := store.SetPublicationAttemptViewState(ctx, active.AttemptIdentity, unit.ViewID, operation.Path, "applied"); err != nil {
				return result, err
			}
			if err := callFault(opts.Fault, "publish.pointer.recorded."+operation.Path); err != nil {
				return result, err
			}
		}
	}
	if err := store.AdvancePublicationAttemptPhase(ctx, active.AttemptIdentity, "pointer_rollforward"); err != nil {
		return result, err
	}
	remoteAfter, err := backend.List(ctx, nil)
	if err != nil {
		return result, err
	}
	inventory, err := publicationInventory(remoteAfter, targetManifest, baseInventory)
	if err != nil {
		return result, err
	}
	for _, view := range attemptViews {
		if err := store.SetPublicationAttemptViewState(ctx, active.AttemptIdentity, view.ViewID, view.PointerPath, "verified"); err != nil {
			return result, err
		}
	}
	if err := store.AdvancePublicationAttemptPhase(ctx, active.AttemptIdentity, "verified"); err != nil {
		return result, err
	}
	if err := callFault(opts.Fault, "publish.verified"); err != nil {
		return result, err
	}
	checkpointViews, err := publicationCheckpointViews(ctx, backend, attemptViews)
	if err != nil {
		return result, err
	}
	verificationFiles, err := publicationVerificationFiles(plan, targetManifest)
	if err != nil {
		return result, err
	}
	if err := verifyPublishedFiles(ctx, backend, verificationFiles); err != nil {
		return result, err
	}
	appliedAt, err := store.ObserveRepositoryTimeEffective(ctx, publicationObservedTime(opts.now))
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return result, err
		}
		if !stateTransactionCommitted(err) {
			return result, fmt.Errorf("%w: publish checkpoint clock: %w", ErrIntegrity, err)
		}
		maintenanceErr = errors.Join(maintenanceErr, err)
	}
	checkpoint := state.AppliedCheckpoint{
		RepositoryID: identity.RepositoryID, TargetIdentity: binding.TargetIdentity,
		AttemptIdentity: active.AttemptIdentity, Generation: targetGeneration, ManifestSHA256: manifestSHA,
		InventoryComplete: true, Views: checkpointViews, Inventory: inventory, AppliedAt: appliedAt,
	}
	if err := store.PutAppliedCheckpoint(ctx, &checkpoint); err != nil {
		return result, err
	}
	if err := callFault(opts.Fault, "publish.checkpoint"); err != nil {
		return result, err
	}
	if err := putPublicationGrace(ctx, store, binding, checkpoint); err != nil {
		return result, err
	}
	if err := callFault(opts.Fault, "publish.grace"); err != nil {
		return result, err
	}
	result.Checkpoint, result.Phase, result.Objects = checkpoint.CheckpointIdentity, "grace", len(inventory)
	return result, nil
}

func publicationObservedTime(now func() time.Time) time.Time {
	if now != nil {
		return now().UTC()
	}
	return time.Now().UTC()
}

// AbandonPublication abandons only a reconciled pre-commit attempt. Payload
// and checksum-addressed metadata already uploaded as create-only objects are
// retained as exact private inventory evidence; no object is copied or
// deleted, and mutable aliases/pointers are never eligible.
func AbandonPublication(ctx context.Context, opts PublicationAbandonOptions) (result PublicationAbandonResult, resultErr error) {
	if ctx == nil || opts.Target == "" {
		return result, fmt.Errorf("%w: publication abandon requires a context and target", ErrRejected)
	}
	ws, _, rootGuard, err := workspace(opts.WorkspaceOptions)
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, rootGuard.Close()) }()
	cfg, _, repoName, workspaceLock, repoLock, err := acquirePublicationLocks(ctx, ws, opts.Target, opts.LockOptions)
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, workspaceLock.Close(), repoLock.Close()) }()
	targetConfig := cfg.Targets[opts.Target]
	result.Repository, result.Target, result.Provider = repoName, opts.Target, targetConfig.Provider
	store, err := openExistingState(filepath.Join(ws.Root, ".sow", repoName+".db"))
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, store.Close()) }()
	if err := store.RequireTerminalLayout(ctx); err != nil {
		return result, fmt.Errorf("%w: publication abandon requires terminal Repository layout: %v", ErrNotReady, err)
	}
	identity, err := store.RepositoryIdentity(ctx)
	if err != nil {
		return result, err
	}
	binding, err := publicationTargetBinding(cfg, opts.Target, identity.RepositoryID)
	if err != nil {
		return result, err
	}
	active, err := store.GetActivePublicationAttempt(ctx, binding.TargetIdentity)
	if errors.Is(err, state.ErrNotFound) {
		return result, fmt.Errorf("%w: target %q has no active publication attempt to abandon", ErrRejected, opts.Target)
	}
	if err != nil {
		return result, err
	}
	if active.CommitIntent {
		return result, fmt.Errorf("%w: publication attempt %s has commit intent and must roll forward", ErrRejected, active.AttemptIdentity)
	}
	backend := opts.backend
	if backend == nil {
		backend, err = newPublicationBackend(targetConfig)
		if err != nil {
			return result, err
		}
	} else if backend.Provider() != targetConfig.Provider {
		return result, fmt.Errorf("%w: publication backend provider differs from target", ErrRejected)
	}
	targetManifest, err := store.GenerationManifest(ctx, active.TargetGeneration)
	if err != nil {
		return result, err
	}
	baseManifest := []state.GenerationFile{}
	baseInventory := []state.PublicationInventoryObject{}
	if active.BaseCheckpoint != "" {
		checkpoint, live, err := store.PublicationCheckpointInventory(ctx, active.BaseCheckpoint)
		if err != nil {
			return result, err
		}
		baseInventory = live
		baseManifest, err = verifiedGenerationManifest(ctx, store, checkpoint.Generation, checkpoint.ManifestSHA256)
		if err != nil {
			return result, err
		}
	}
	plan, err := state.ReconcileLegacyPublicationPlan(state.PublicationPlanInput{
		RepositoryID: identity.RepositoryID, TargetIdentity: binding.TargetIdentity,
		BaseCheckpoint: active.BaseCheckpoint, TargetGeneration: active.TargetGeneration,
		BaseManifest: baseManifest, TargetManifest: targetManifest,
	})
	if err != nil || plan.PlanSHA256 != active.PlanSHA256 || plan.ManifestSHA256 != active.ManifestSHA256 {
		return result, errors.Join(fmt.Errorf("%w: publication abandon plan differs from active attempt", ErrIntegrity), err)
	}
	preCommit := append(append([]state.PublicationPlanOperation{}, plan.Payload...), plan.ImmutableMetadata...)
	if filesystem, ok := backend.(*filesystemPublicationBackend); ok {
		for _, operation := range preCommit {
			if err := filesystem.removeStageIfPresent(ctx, filesystemStagePath(operation.Path, active.AttemptIdentity)); err != nil {
				return result, err
			}
		}
	}
	orphans, err := store.ListPublicationAbandonedObjects(ctx, binding.TargetIdentity)
	if err != nil {
		return result, err
	}
	if r2Backend, ok := backend.(*r2PublicationBackend); ok {
		r2Backend.setKnownInventory(baseInventory, abandonedObjectsToInventory(orphans))
	}
	remote, err := backend.List(ctx, nil)
	if err != nil {
		return result, err
	}
	baseInventory = recognizeRecoverablePublicationAbandonedObjects(remote, baseInventory, orphans)
	objects, err := reconcileAbandonedPublicationInventory(remote, baseInventory, preCommit)
	if err != nil {
		return result, err
	}
	if err := store.AbandonPublicationAttempt(ctx, active.AttemptIdentity, objects); err != nil {
		return result, err
	}
	result.Attempt, result.Phase, result.Objects = active.AttemptIdentity, "abandoned", len(objects)
	return result, nil
}

func acquirePublicationLocks(ctx context.Context, ws config.Workspace, target string, opts LockOptions) (config.Config, string, string, *fileLock, *fileLock, error) {
	preflight, err := config.LoadWorkspace(ws)
	if err != nil {
		return config.Config{}, "", "", nil, nil, err
	}
	targetConfig, ok := preflight.Targets[target]
	if !ok {
		return config.Config{}, "", "", nil, nil, fmt.Errorf("%w: target %q is not configured", ErrRejected, target)
	}
	cfg, sha, repo, workspaceLock, repoLock, err := acquireSelectedRepositoryLocks(ctx, ws, targetConfig.Repository, opts)
	if err != nil {
		return config.Config{}, "", "", nil, nil, err
	}
	if locked, ok := cfg.Targets[target]; !ok || locked.Repository != repo || locked != targetConfig {
		return config.Config{}, "", "", nil, nil, errors.Join(fmt.Errorf("%w: target configuration changed while acquiring locks", ErrIntegrity), repoLock.Close(), workspaceLock.Close())
	}
	// Only the selected target is written. Compare it with the prospective
	// physical paths of the others, so an unmounted unrelated target cannot
	// block publication, abandonment, or maintenance of a reachable one.
	if err := preflightFilesystemTargetAliases(cfg, target); err != nil {
		return config.Config{}, "", "", nil, nil, errors.Join(err, repoLock.Close(), workspaceLock.Close())
	}
	return cfg, sha, repo, workspaceLock, repoLock, nil
}

func publicationTargetBinding(cfg config.Config, targetName, repositoryID string) (state.PublicationTargetBinding, error) {
	bindings, err := cfg.TargetBindings()
	if err != nil {
		return state.PublicationTargetBinding{}, err
	}
	for _, binding := range bindings {
		if binding.Name != targetName {
			continue
		}
		target := cfg.Targets[targetName]
		ttl, err := time.ParseDuration(target.MaxCacheTTL)
		if err != nil {
			return state.PublicationTargetBinding{}, err
		}
		return state.PublicationTargetBinding{
			TargetIdentity: binding.TargetIdentity, TargetStorageID: binding.StorageIdentity,
			RepositoryID: repositoryID, TargetName: targetName, Provider: binding.Provider,
			Endpoint: binding.Endpoint, Region: binding.Region, Bucket: binding.Bucket, Prefix: binding.Prefix,
			PublicEndpoint: target.PublicEndpoint, MaxCacheTTL: ttl,
			AuthoritativeWorkspace: target.AuthoritativeWorkspace, SingleWriter: target.SingleWriter,
			ExclusiveWriteAuthority: target.ExclusiveWriteAuthority,
		}, nil
	}
	return state.PublicationTargetBinding{}, fmt.Errorf("%w: target %q has no canonical binding", ErrRejected, targetName)
}

func projectedPublicationPointers(cfg config.Config, repoName string, dists []mutationBuildDist) map[string]struct{} {
	result := map[string]struct{}{}
	for _, dist := range dists {
		if cfg.Repositories[repoName].Dists[dist.Name].Format == "deb" {
			root := filepath.ToSlash(filepath.Join("dists", dist.Name))
			result[root+"/Release"] = struct{}{}
			if dist.MetadataSignerFingerprint != "" {
				result[root+"/Release.gpg"] = struct{}{}
				result[root+"/InRelease"] = struct{}{}
			}
			continue
		}
		for _, architecture := range dist.Architectures {
			root := filepath.ToSlash(filepath.Join("dists", dist.Name, architecture.Family, "repodata"))
			result[root+"/repomd.xml"] = struct{}{}
			if dist.MetadataSignerFingerprint != "" {
				result[root+"/repomd.xml.asc"] = struct{}{}
			}
		}
	}
	return result
}

// rejectPublishedPointerWithdrawal prevents an ordinary local mutation from
// creating a Generation that the configured target protocol cannot publish.
// A target can be deliberately retired/unbound in workspace config first;
// while it remains configured, every pointer of its published Generation for
// an affected Dist must remain present in the prospective view. Checkpoint
// views list only the pointers changed by the last attempt, so they are not
// the complete published state that the publication plan protects.
func rejectPublishedPointerWithdrawal(ctx context.Context, cfg config.Config, repoName string, store *state.Store, affectedDists []string, prospective map[string]struct{}) error {
	if len(affectedDists) == 0 {
		return nil
	}
	identity, err := store.RepositoryIdentity(ctx)
	if err != nil {
		return err
	}
	affected := make(map[string]struct{}, len(affectedDists))
	for _, dist := range affectedDists {
		affected[filepath.ToSlash(filepath.Join("dists", dist))] = struct{}{}
	}
	for targetName, targetConfig := range cfg.Targets {
		if targetConfig.Repository != repoName {
			continue
		}
		binding, err := publicationTargetBinding(cfg, targetName, identity.RepositoryID)
		if err != nil {
			return err
		}
		target, err := store.GetPublicationTarget(ctx, binding.TargetIdentity)
		if errors.Is(err, state.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if target.Head.CheckpointIdentity == "" {
			continue
		}
		checkpoint, err := store.GetAppliedCheckpoint(ctx, target.Head.CheckpointIdentity)
		if err != nil {
			return err
		}
		published, err := store.GenerationManifest(ctx, checkpoint.Generation)
		if err != nil {
			return err
		}
		for _, file := range published {
			if file.Phase != "pointer" {
				continue
			}
			touches := false
			for prefix := range affected {
				if strings.HasPrefix(file.Path, prefix+"/") {
					touches = true
					break
				}
			}
			if !touches {
				continue
			}
			if _, kept := prospective[file.Path]; !kept {
				return fmt.Errorf("%w: mutation would withdraw published pointer %q from configured target %q; retire or move that target binding/prefix before removing the view, architecture, or signing companion", ErrRejected, file.Path, targetName)
			}
		}
	}
	return nil
}

func newPublicationBackend(target config.TargetConfig) (publicationBackend, error) {
	switch target.Provider {
	case "filesystem":
		return newFilesystemPublicationBackend(target)
	case "r2":
		return newR2PublicationBackend(target)
	default:
		return nil, fmt.Errorf("%w: unsupported publication provider %q", ErrRejected, target.Provider)
	}
}

func preflightPublicationTarget(target config.TargetConfig, sourceRoot, privateRoot string, backend publicationBackend) error {
	if backend != nil && backend.Provider() != target.Provider {
		return fmt.Errorf("%w: publication backend provider differs from target", ErrRejected)
	}
	switch target.Provider {
	case "filesystem":
		targetRoot, err := preflightFilesystemPublicationBackend(target)
		if err != nil {
			return err
		}
		return rejectPublicationSourceTargetOverlap(sourceRoot, privateRoot, targetRoot)
	case "r2":
		if backend == nil {
			if _, err := resolveR2Credentials(target.Credential, target.Region); err != nil {
				return err
			}
		}
		publicBase, err := url.Parse(target.PublicEndpoint)
		if err != nil || publicBase.Scheme != "https" && publicBase.Scheme != "http" {
			return fmt.Errorf("%w: R2 public endpoint must be HTTP(S)", ErrRejected)
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported publication provider %q", ErrRejected, target.Provider)
	}
}

func publicationSourceGeneration(ctx context.Context, root, repoName string, store *state.Store, active state.PublicationAttempt, recovering bool) (state.GenerationID, []state.GenerationFile, string, error) {
	summary, err := store.Summary(ctx)
	if err != nil {
		return 0, nil, "", err
	}
	generation := summary.BuiltGeneration
	if recovering {
		generation = active.TargetGeneration
	}
	if generation == 0 {
		return 0, nil, "", fmt.Errorf("%w: repository has no Built Generation", ErrNotReady)
	}
	manifest, err := store.GenerationManifest(ctx, generation)
	if err != nil {
		return 0, nil, "", err
	}
	if generation == summary.BuiltGeneration {
		packages, err := store.PackageFiles(ctx)
		if err != nil {
			return 0, nil, "", err
		}
		head := state.GenerationHead{Manifest: manifest, Packages: packages}
		_, fingerprints, fastErr := scanCurrentPublicGenerationFast(workmetrics.WithPhase(ctx, "current_public_generation"), filepath.Join(root, repoName), head, store)
		if fastErr != nil {
			return 0, nil, "", errors.Join(fmt.Errorf("%w: publication source is not the exact target Generation", ErrIntegrity), fastErr)
		}
		if !store.ReadOnly() && len(fingerprints) != 0 {
			if err := store.UpdatePackageFingerprints(ctx, fingerprints); err != nil {
				return 0, nil, "", err
			}
		}
	} else {
		physical, scanErr := scanPublicManifest(ctx, filepath.Join(root, repoName))
		if scanErr != nil || !sameGenerationManifest(manifest, physical) {
			return 0, nil, "", errors.Join(fmt.Errorf("%w: publication source is not the exact target Generation", ErrIntegrity), scanErr)
		}
	}
	// The publication plan hashes the target once. Compare it with the
	// persisted digest, including on the no-change path.
	info, err := store.GetGeneration(ctx, generation)
	return generation, manifest, info.ManifestSHA256, err
}

func abandonedObjectsToInventory(objects []state.PublicationAbandonedObject) []state.PublicationInventoryObject {
	if len(objects) == 0 {
		return nil
	}
	result := make([]state.PublicationInventoryObject, len(objects))
	for index, object := range objects {
		result[index] = state.PublicationInventoryObject(object)
	}
	return result
}

func rejectPublicationSourceTargetOverlap(source, private, target string) error {
	physicalTarget, _, err := prospectiveRealDirectory(target)
	if err != nil || physicalTarget != filepath.Clean(target) {
		return fmt.Errorf("%w: filesystem publish prefix is not a canonical physical path: %v", ErrRejected, err)
	}
	for _, rawProtected := range []string{source, private} {
		protected, _, physicalErr := prospectiveRealDirectory(rawProtected)
		if physicalErr != nil {
			return physicalErr
		}
		rel, err := filepath.Rel(protected, physicalTarget)
		inside := err == nil && (rel == "." || rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
		reverse, reverseErr := filepath.Rel(physicalTarget, protected)
		contains := reverseErr == nil && (reverse == "." || reverse != ".." && !strings.HasPrefix(reverse, ".."+string(filepath.Separator)))
		if inside || contains {
			return fmt.Errorf("%w: filesystem publish prefix overlaps Repository/private state", ErrRejected)
		}
	}
	return nil
}

func pathsOverlap(left, right string) bool {
	rel, leftErr := filepath.Rel(left, right)
	reverse, rightErr := filepath.Rel(right, left)
	return leftErr == nil && (rel == "." || rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) ||
		rightErr == nil && (reverse == "." || reverse != ".." && !strings.HasPrefix(reverse, ".."+string(filepath.Separator)))
}

func publicationStagePaths(plan state.PublicationPlan, attemptIdentity string, active bool) map[string]struct{} {
	result := map[string]struct{}{}
	if !active || len(attemptIdentity) != 64 {
		return result
	}
	appendOperations := func(operations []state.PublicationPlanOperation) {
		for _, operation := range operations {
			if operation.Operation == "add" || operation.Operation == "update" {
				result[filesystemStagePath(operation.Path, attemptIdentity)] = struct{}{}
			}
		}
	}
	appendOperations(plan.Payload)
	appendOperations(plan.ImmutableMetadata)
	appendOperations(plan.StableAliases)
	for _, unit := range plan.CommitUnits {
		appendOperations(unit.Pointers)
	}
	return result
}

func requireExactRemoteInventory(remote []publicationRemoteObject, expected []state.PublicationInventoryObject) error {
	if len(remote) != len(expected) {
		return fmt.Errorf("%w: remote prefix inventory count differs from private checkpoint", ErrIntegrity)
	}
	for index := range remote {
		if remote[index].Path != expected[index].Path || remote[index].Size != expected[index].Size || remote[index].SHA256 != expected[index].SHA256 || remote[index].RemoteIdentity != expected[index].RemoteIdentity {
			return fmt.Errorf("%w: remote prefix differs from private checkpoint at %q", ErrIntegrity, remote[index].Path)
		}
	}
	return nil
}

func recognizePublicationAbandonedObjects(remote []publicationRemoteObject, base []state.PublicationInventoryObject, abandoned []state.PublicationAbandonedObject) ([]state.PublicationInventoryObject, error) {
	baseByPath := make(map[string]state.PublicationInventoryObject, len(base))
	abandonedByPath := make(map[string]state.PublicationAbandonedObject, len(abandoned))
	result := append([]state.PublicationInventoryObject(nil), base...)
	for _, object := range base {
		baseByPath[object.Path] = object
	}
	for _, object := range abandoned {
		abandonedByPath[object.Path] = object
	}
	for _, object := range remote {
		if prior, ok := baseByPath[object.Path]; ok {
			if prior.Size != object.Size || prior.SHA256 != object.SHA256 || prior.RemoteIdentity != object.RemoteIdentity {
				return nil, fmt.Errorf("%w: remote base object %q changed", ErrIntegrity, object.Path)
			}
			continue
		}
		orphan, ok := abandonedByPath[object.Path]
		if !ok || orphan.Size != object.Size || orphan.SHA256 != object.SHA256 || orphan.RemoteIdentity != object.RemoteIdentity {
			continue // The exact-inventory check reports the unknown path.
		}
		result = append(result, state.PublicationInventoryObject(orphan))
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Path < result[j].Path })
	return result, nil
}

// recognizeRecoverablePublicationAbandonedObjects extends the old checkpoint
// closure with exact add-only bytes left by earlier abandoned attempts, but it
// deliberately does not require every base path to retain its old identity.
// Once commit intent is durable, protocol pointers may already contain either
// the old checkpoint bytes or the target Generation bytes; the caller's
// requireRecoverableRemoteInventory check is the single authority for that
// old/new decision and still rejects missing base paths or a third identity.
func recognizeRecoverablePublicationAbandonedObjects(remote []publicationRemoteObject, base []state.PublicationInventoryObject, abandoned []state.PublicationAbandonedObject) []state.PublicationInventoryObject {
	baseByPath := make(map[string]struct{}, len(base))
	abandonedByPath := make(map[string]state.PublicationAbandonedObject, len(abandoned))
	result := append([]state.PublicationInventoryObject(nil), base...)
	for _, object := range base {
		baseByPath[object.Path] = struct{}{}
	}
	for _, object := range abandoned {
		abandonedByPath[object.Path] = object
	}
	for _, object := range remote {
		if _, ok := baseByPath[object.Path]; ok {
			continue
		}
		orphan, ok := abandonedByPath[object.Path]
		if !ok || orphan.Size != object.Size || orphan.SHA256 != object.SHA256 || orphan.RemoteIdentity != object.RemoteIdentity {
			continue
		}
		result = append(result, state.PublicationInventoryObject(orphan))
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Path < result[j].Path })
	return result
}

func reconcileAbandonedPublicationInventory(remote []publicationRemoteObject, base []state.PublicationInventoryObject, eligible []state.PublicationPlanOperation) ([]state.PublicationAbandonedObject, error) {
	baseByPath := make(map[string]state.PublicationInventoryObject, len(base))
	eligibleByPath := make(map[string]state.PublicationPlanOperation, len(eligible))
	seenBase := make(map[string]struct{}, len(base))
	for _, object := range base {
		baseByPath[object.Path] = object
	}
	for _, operation := range eligible {
		if operation.Operation == "add" {
			eligibleByPath[operation.Path] = operation
		}
	}
	result := []state.PublicationAbandonedObject{}
	for _, object := range remote {
		if prior, ok := baseByPath[object.Path]; ok {
			if prior.Size != object.Size || prior.SHA256 != object.SHA256 || prior.RemoteIdentity != object.RemoteIdentity {
				return nil, fmt.Errorf("%w: pre-commit attempt changed existing object %q and cannot be abandoned", ErrRejected, object.Path)
			}
			seenBase[object.Path] = struct{}{}
			continue
		}
		operation, ok := eligibleByPath[object.Path]
		if !ok || operation.Size != object.Size || operation.SHA256 != object.SHA256 {
			return nil, fmt.Errorf("%w: target object %q is outside the reconciled pre-commit add-only closure", ErrIntegrity, object.Path)
		}
		result = append(result, state.PublicationAbandonedObject{Path: object.Path, Phase: operation.Phase, Size: object.Size, SHA256: object.SHA256, RemoteIdentity: object.RemoteIdentity})
	}
	for _, object := range base {
		if _, ok := seenBase[object.Path]; !ok {
			return nil, fmt.Errorf("%w: pre-commit target lost base object %q", ErrIntegrity, object.Path)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Path < result[j].Path })
	return result, nil
}

func requireRecoverableRemoteInventory(remote []publicationRemoteObject, base []state.PublicationInventoryObject, target []state.GenerationFile) error {
	baseMap := make(map[string]state.PublicationInventoryObject, len(base))
	targetMap := make(map[string]state.GenerationFile, len(target))
	seen := make(map[string]struct{}, len(remote))
	for _, object := range base {
		baseMap[object.Path] = object
	}
	for _, file := range target {
		targetMap[file.Path] = file
	}
	for _, object := range remote {
		seen[object.Path] = struct{}{}
		prior, priorOK := baseMap[object.Path]
		next, nextOK := targetMap[object.Path]
		priorMatch := priorOK && object.Size == prior.Size && object.SHA256 == prior.SHA256 && object.RemoteIdentity == prior.RemoteIdentity
		nextMatch := nextOK && object.Size == next.Size && object.SHA256 == next.SHA256
		if !priorMatch && !nextMatch {
			return fmt.Errorf("%w: remote object %q is outside the recoverable old/new closure", ErrIntegrity, object.Path)
		}
	}
	for _, prior := range base {
		if _, ok := seen[prior.Path]; !ok {
			return fmt.Errorf("%w: base checkpoint object %q disappeared during publication", ErrIntegrity, prior.Path)
		}
	}
	return nil
}

func publicationAttemptViews(plan state.PublicationPlan, base []state.PublicationInventoryObject) []state.PublicationAttemptView {
	old := make(map[string]string, len(base))
	for _, object := range base {
		old[object.Path] = object.RemoteIdentity
	}
	views := []state.PublicationAttemptView{}
	for _, unit := range plan.CommitUnits {
		for _, pointer := range unit.Pointers {
			views = append(views, state.PublicationAttemptView{
				ViewID: unit.ViewID, PointerPath: pointer.Path, OldIdentity: old[pointer.Path],
				NewIdentity: pointer.SHA256, State: "pending",
			})
		}
	}
	sort.Slice(views, func(i, j int) bool {
		if views[i].ViewID != views[j].ViewID {
			return views[i].ViewID < views[j].ViewID
		}
		return views[i].PointerPath < views[j].PointerPath
	})
	return views
}

func sameAttemptViewIntent(actual, expected []state.PublicationAttemptView) bool {
	if len(actual) != len(expected) {
		return false
	}
	for index := range actual {
		if actual[index].ViewID != expected[index].ViewID || actual[index].PointerPath != expected[index].PointerPath || actual[index].OldIdentity != expected[index].OldIdentity || actual[index].NewIdentity != expected[index].NewIdentity {
			return false
		}
	}
	return true
}

func publicationInventory(remote []publicationRemoteObject, target []state.GenerationFile, base []state.PublicationInventoryObject) ([]state.PublicationInventoryObject, error) {
	targetMap := make(map[string]state.GenerationFile, len(target))
	baseMap := make(map[string]state.PublicationInventoryObject, len(base))
	for _, file := range target {
		targetMap[file.Path] = file
	}
	for _, object := range base {
		baseMap[object.Path] = object
	}
	inventory := make([]state.PublicationInventoryObject, 0, len(remote))
	seen := make(map[string]struct{}, len(remote))
	for _, object := range remote {
		seen[object.Path] = struct{}{}
		if file, ok := targetMap[object.Path]; ok {
			if object.Size != file.Size || object.SHA256 != file.SHA256 {
				return nil, fmt.Errorf("%w: remote target object %q differs from Generation", ErrIntegrity, object.Path)
			}
			inventory = append(inventory, state.PublicationInventoryObject{Path: object.Path, Phase: file.Phase, Size: object.Size, SHA256: object.SHA256, RemoteIdentity: object.RemoteIdentity})
			continue
		}
		prior, ok := baseMap[object.Path]
		if !ok || object.Size != prior.Size || object.SHA256 != prior.SHA256 || object.RemoteIdentity != prior.RemoteIdentity {
			return nil, fmt.Errorf("%w: remote prefix contains unknown object %q", ErrIntegrity, object.Path)
		}
		inventory = append(inventory, prior)
	}
	for _, file := range target {
		if _, ok := seen[file.Path]; !ok {
			return nil, fmt.Errorf("%w: remote inventory is missing Generation object %q", ErrIntegrity, file.Path)
		}
	}
	sort.Slice(inventory, func(i, j int) bool { return inventory[i].Path < inventory[j].Path })
	return inventory, nil
}

func publicationCheckpointViews(ctx context.Context, backend publicationBackend, views []state.PublicationAttemptView) ([]state.PublicationCheckpointView, error) {
	result := make([]state.PublicationCheckpointView, 0, len(views))
	for _, view := range views {
		object, ok, err := backend.Head(ctx, view.PointerPath)
		if err != nil || !ok || object.SHA256 != view.NewIdentity {
			return nil, errors.Join(fmt.Errorf("%w: publication pointer %q did not verify", ErrIntegrity, view.PointerPath), err)
		}
		result = append(result, state.PublicationCheckpointView{ViewID: view.ViewID, PointerPath: view.PointerPath, RemoteIdentity: object.RemoteIdentity})
	}
	return result, nil
}

func publicationVerificationFiles(plan state.PublicationPlan, manifest []state.GenerationFile) ([]state.GenerationFile, error) {
	byPath := make(map[string]state.GenerationFile, len(manifest))
	for _, file := range manifest {
		byPath[file.Path] = file
	}
	paths := map[string]struct{}{}
	appendOperations := func(operations []state.PublicationPlanOperation) error {
		for _, operation := range operations {
			if operation.Operation != "add" && operation.Operation != "update" {
				continue
			}
			file, ok := byPath[operation.Path]
			if !ok || file.Phase != operation.Phase || file.Size != operation.Size || file.SHA256 != operation.SHA256 {
				return fmt.Errorf("%w: public verification operation %q differs from target manifest", ErrIntegrity, operation.Path)
			}
			paths[operation.Path] = struct{}{}
		}
		return nil
	}
	if err := appendOperations(plan.Payload); err != nil {
		return nil, err
	}
	if err := appendOperations(plan.ImmutableMetadata); err != nil {
		return nil, err
	}
	if err := appendOperations(plan.StableAliases); err != nil {
		return nil, err
	}
	for _, unit := range plan.CommitUnits {
		if err := appendOperations(unit.Pointers); err != nil {
			return nil, err
		}
	}
	result := make([]state.GenerationFile, 0, len(paths))
	for path := range paths {
		result = append(result, byPath[path])
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Path < result[j].Path })
	return result, nil
}

func verifiedGenerationManifest(ctx context.Context, store *state.Store, generation state.GenerationID, manifestSHA string) ([]state.GenerationFile, error) {
	manifest, err := store.GenerationManifest(ctx, generation)
	if err != nil {
		return nil, err
	}
	digest, err := state.ManifestDigest(manifest)
	if err != nil || digest != manifestSHA {
		return nil, errors.Join(fmt.Errorf("%w: checkpoint Generation manifest changed", ErrIntegrity), err)
	}
	return manifest, nil
}

func verifyAppliedCheckpointInventory(ctx context.Context, backend publicationBackend, store *state.Store, checkpoint state.AppliedCheckpoint) error {
	if _, err := verifiedGenerationManifest(ctx, store, checkpoint.Generation, checkpoint.ManifestSHA256); err != nil {
		return err
	}
	expected, err := store.PublicationLiveInventory(ctx, checkpoint.CheckpointIdentity)
	if err != nil {
		return err
	}
	if r2Backend, ok := backend.(*r2PublicationBackend); ok {
		r2Backend.setKnownInventory(expected)
	}
	remote, err := backend.List(ctx, nil)
	if err != nil {
		return err
	}
	return requireExactRemoteInventory(remote, expected)
}

// A roll-forward may already have switched some pointers. These will be
// verified by the resumed publication, so only check unchanged pointers here.
func verifyReboundPointers(ctx context.Context, backend publicationBackend, store *state.Store, head state.PublicationTargetHead) error {
	active, err := store.GetActivePublicationAttempt(ctx, head.TargetIdentity)
	if err != nil && !errors.Is(err, state.ErrNotFound) {
		return err
	}
	pending := make(map[string]bool)
	if active.CommitIntent && active.Phase != "applied" {
		for _, view := range active.Views {
			pending[view.PointerPath] = true
		}
	}
	return verifyPublishedPointersExcept(ctx, backend, store, head.Generation, head.ManifestSHA256, pending)
}

func verifyPublishedPointers(ctx context.Context, backend publicationBackend, store *state.Store, generation state.GenerationID, manifestSHA string) error {
	return verifyPublishedPointersExcept(ctx, backend, store, generation, manifestSHA, nil)
}

func verifyPublishedPointersExcept(ctx context.Context, backend publicationBackend, store *state.Store, generation state.GenerationID, manifestSHA string, pending map[string]bool) error {
	manifest, err := verifiedGenerationManifest(ctx, store, generation, manifestSHA)
	if err != nil {
		return err
	}
	for _, file := range manifest {
		if file.Phase == "pointer" && !pending[file.Path] {
			if err := backend.VerifyPublic(ctx, file); err != nil {
				return err
			}
		}
	}
	return nil
}

func verifyPublishedFiles(ctx context.Context, backend publicationBackend, files []state.GenerationFile) error {
	for _, file := range files {
		if err := backend.VerifyPublic(ctx, file); err != nil {
			return err
		}
	}
	return nil
}

func publicationGraceMinimum(ttl time.Duration) (time.Duration, error) {
	minimum, err := state.PublicationGraceMinimum(ttl)
	if err != nil {
		return 0, fmt.Errorf("%w: publication cache TTL is outside the supported range", ErrIntegrity)
	}
	return minimum, nil
}

func putPublicationGrace(ctx context.Context, store *state.Store, binding state.PublicationTargetBinding, checkpoint state.AppliedCheckpoint) error {
	minimum, err := publicationGraceMinimum(binding.MaxCacheTTL)
	if err != nil {
		return err
	}
	cacheHash := sha256.New()
	cacheHash.Write([]byte("sow/cache-policy/v1"))
	cacheHash.Write([]byte{0})
	cacheHash.Write([]byte(binding.PublicEndpoint))
	cacheHash.Write([]byte{0})
	cacheHash.Write([]byte(binding.MaxCacheTTL.String()))
	notBefore := checkpoint.AppliedAt.UTC().Add(minimum)
	maxExisting, err := store.MaxGraceNotBefore(ctx, binding.TargetIdentity)
	if err != nil {
		return err
	}
	if maxExisting.After(notBefore) {
		notBefore = maxExisting
	}
	grace := state.GraceRecord{
		TargetIdentity: binding.TargetIdentity, CheckpointIdentity: checkpoint.CheckpointIdentity,
		VerifiedAt: checkpoint.AppliedAt.UTC(), NotBefore: notBefore,
		CachePolicyIdentity: hex.EncodeToString(cacheHash.Sum(nil)), State: "grace",
	}
	return store.PutGraceRecord(ctx, &grace)
}

// publicationTargetCaseInsensitive reports whether remote payload spellings that
// differ only by case name one object. Only a filesystem target on a
// case-insensitive volume does; object stores such as R2 use exact keys.
func publicationTargetCaseInsensitive(target config.TargetConfig) (bool, error) {
	if target.Provider != "filesystem" {
		return false, nil
	}
	endpoint, _, err := filesystemConfiguredPublicationRoot(target)
	if err != nil {
		return false, err
	}
	return filesystemDirectoryIsCaseInsensitive(endpoint)
}

// rejectPayloadPathConflicts refuses a new attempt, before any remote write,
// when a planned payload path already holds different bytes. The base includes
// retained payloads and known abandoned uploads, not only the current manifest.
// On a case-insensitive target a spelling that differs only by case, in the
// file name or the source directory, is the same remote entry and is refused.
func rejectPayloadPathConflicts(base []state.PublicationInventoryObject, payload []state.PublicationPlanOperation, caseInsensitive bool) error {
	exact := make(map[string]state.PublicationInventoryObject, len(base))
	folded := make(map[string]string, len(base))
	directories := make(map[string]string)
	remember := func(path string) {
		folded[strings.ToLower(path)] = path
		directory := poolSourceDirectory(path)
		if _, known := directories[strings.ToLower(directory)]; !known {
			directories[strings.ToLower(directory)] = directory
		}
	}
	for _, object := range base {
		if object.Phase == "payload" {
			exact[object.Path] = object
			remember(object.Path)
		}
	}
	for _, operation := range payload {
		if prior, ok := exact[operation.Path]; ok && (prior.SHA256 != operation.SHA256 || prior.Size != operation.Size) {
			return fmt.Errorf("%w: %w: published payload path %q already contains different bytes", ErrRejected, state.ErrPoolPathConflict, operation.Path)
		}
		if !caseInsensitive {
			continue
		}
		if prior, ok := folded[strings.ToLower(operation.Path)]; ok && prior != operation.Path {
			return fmt.Errorf("%w: %w: payload path %q differs only by case from %q, the same file on this case-insensitive filesystem target; publish to a case-sensitive target, or remove one spelling and run sow gc once no Generation or grace checkpoint references it", ErrRejected, state.ErrPoolPathConflict, operation.Path, prior)
		}
		directory := poolSourceDirectory(operation.Path)
		if known, ok := directories[strings.ToLower(directory)]; ok && known != directory {
			return fmt.Errorf("%w: %w: payload directory %q differs only by case from %q, the same directory on this case-insensitive filesystem target; publish to a case-sensitive target, or remove one spelling and run sow gc once no Generation or grace checkpoint references it", ErrRejected, state.ErrPoolPathConflict, strings.TrimSuffix(directory, "/"), strings.TrimSuffix(known, "/"))
		}
		remember(operation.Path)
	}
	return nil
}
