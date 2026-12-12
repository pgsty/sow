package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"
)

// PublicationTargetHead is the private, target-scoped CAS head. Revision is
// monotonic even when two checkpoints happen to carry the same Generation.
type PublicationTargetHead struct {
	TargetIdentity     string       `json:"target_identity"`
	CheckpointIdentity string       `json:"checkpoint_identity,omitempty"`
	Generation         GenerationID `json:"generation"`
	ManifestSHA256     string       `json:"manifest_sha256,omitempty"`
	Revision           int64        `json:"revision"`
}

type PublicationTargetSnapshot struct {
	Binding PublicationTargetBinding `json:"binding"`
	Head    PublicationTargetHead    `json:"head"`
}

type PublicationMaintenance struct {
	AttemptIdentity    string    `json:"attempt_identity"`
	CheckpointIdentity string    `json:"checkpoint_identity"`
	GraceIdentity      string    `json:"grace_identity"`
	AttemptPhase       string    `json:"attempt_phase"`
	GraceState         string    `json:"grace_state"`
	NotBefore          time.Time `json:"not_before"`
}

func (s *Store) ListPublicationTargetBindingRevisions(ctx context.Context, targetIdentity string) ([]PublicationTargetBindingRevision, error) {
	return listPublicationTargetBindingRevisionsOn(ctx, s.db, targetIdentity)
}

func listPublicationTargetBindingRevisionsOn(ctx context.Context, q schemaQuerier, targetIdentity string) ([]PublicationTargetBindingRevision, error) {
	if !validSHA256Text(targetIdentity) {
		return nil, errors.New("invalid publication target identity")
	}
	rows, err := q.QueryContext(ctx, `SELECT revision, target_identity, target_storage_id, repository_id, target_name,
provider, endpoint, region, bucket, prefix, public_endpoint, max_cache_ttl_ns,
authoritative_workspace, single_writer, exclusive_write_authority, config_identity,
reason, operator_confirmed, recorded_at
FROM publication_target_binding_revisions WHERE target_identity = ? ORDER BY revision`, targetIdentity)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []PublicationTargetBindingRevision{}
	for rows.Next() {
		var revision PublicationTargetBindingRevision
		var ttl int64
		var authoritative, singleWriter, exclusive, confirmed int
		var recorded string
		if err := rows.Scan(&revision.Revision, &revision.TargetIdentity, &revision.TargetStorageID, &revision.RepositoryID,
			&revision.TargetName, &revision.Provider, &revision.Endpoint, &revision.Region, &revision.Bucket, &revision.Prefix,
			&revision.PublicEndpoint, &ttl, &authoritative, &singleWriter, &exclusive, &revision.ConfigIdentity,
			&revision.Reason, &confirmed, &recorded); err != nil {
			return nil, err
		}
		revision.MaxCacheTTL = time.Duration(ttl)
		revision.AuthoritativeWorkspace = authoritative == 1
		revision.SingleWriter = singleWriter == 1
		revision.ExclusiveWriteAuthority = exclusive == 1
		revision.OperatorConfirmed = confirmed == 1
		revision.RecordedAt, err = time.Parse(time.RFC3339Nano, recorded)
		if err != nil || revision.Revision != int64(len(result)+1) || revision.RecordedAt.IsZero() ||
			revision.Revision == 1 && (revision.OperatorConfirmed || revision.Reason != "initial_bind" && revision.Reason != "backfill") ||
			revision.Revision > 1 && !revision.OperatorConfirmed ||
			revision.TargetName == "" || revision.Endpoint == "" || revision.PublicEndpoint == "" || revision.MaxCacheTTL < 0 || revision.MaxCacheTTL > maximumPublicationCacheTTL ||
			revision.TargetStorageID != publicationIdentity("sow/target-storage/v1", revision.Provider, revision.Endpoint, revision.Region, revision.Bucket) ||
			revision.TargetIdentity != publicationIdentity("sow/target/v1", revision.TargetStorageID, revision.Prefix) ||
			revision.ConfigIdentity != PublicationTargetConfigIdentity(revision.PublicationTargetBinding) {
			return nil, fmt.Errorf("%w: publication target binding revision is corrupt", ErrConflict)
		}
		result = append(result, revision)
	}
	return result, rows.Err()
}

func validatePublicationTargetBindingRevisions(ctx context.Context, q schemaQuerier) error {
	rows, err := q.QueryContext(ctx, `SELECT target_identity FROM publication_target_bindings ORDER BY target_identity`)
	if err != nil {
		return err
	}
	identities := []string{}
	for rows.Next() {
		var identity string
		if err := rows.Scan(&identity); err != nil {
			rows.Close()
			return err
		}
		identities = append(identities, identity)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, identity := range identities {
		target, err := getPublicationTargetOn(ctx, q, identity)
		if err != nil {
			return err
		}
		revisions, err := listPublicationTargetBindingRevisionsOn(ctx, q, identity)
		if err != nil || len(revisions) == 0 || revisions[len(revisions)-1].PublicationTargetBinding != target.Binding {
			return errors.Join(fmt.Errorf("%w: publication target differs from its append-only binding revisions", ErrConflict), err)
		}
	}
	return nil
}

// GetPublicationTarget returns one binding and head after recomputing every
// persisted semantic identity. Callers must never resume from unchecked rows.
func (s *Store) GetPublicationTarget(ctx context.Context, targetIdentity string) (PublicationTargetSnapshot, error) {
	return getPublicationTargetOn(ctx, s.db, targetIdentity)
}

func getPublicationTargetOn(ctx context.Context, q schemaQuerier, targetIdentity string) (PublicationTargetSnapshot, error) {
	if !validSHA256Text(targetIdentity) {
		return PublicationTargetSnapshot{}, errors.New("invalid publication target identity")
	}
	var out PublicationTargetSnapshot
	var checkpoint, manifest sql.NullString
	var ttl int64
	var authoritative, singleWriter, exclusive int
	err := q.QueryRowContext(ctx, `SELECT
 b.target_identity, b.target_storage_id, b.repository_id, b.target_name, b.provider,
 b.endpoint, b.region, b.bucket, b.prefix, b.public_endpoint, b.max_cache_ttl_ns,
 b.authoritative_workspace, b.single_writer, b.exclusive_write_authority, b.config_identity,
 h.checkpoint_identity, h.generation, h.manifest_sha256, h.revision
FROM publication_target_bindings AS b
JOIN publication_target_heads AS h ON h.target_identity = b.target_identity
WHERE b.target_identity = ?`, targetIdentity).Scan(
		&out.Binding.TargetIdentity, &out.Binding.TargetStorageID, &out.Binding.RepositoryID, &out.Binding.TargetName,
		&out.Binding.Provider, &out.Binding.Endpoint, &out.Binding.Region, &out.Binding.Bucket, &out.Binding.Prefix,
		&out.Binding.PublicEndpoint, &ttl, &authoritative, &singleWriter, &exclusive, &out.Binding.ConfigIdentity,
		&checkpoint, &out.Head.Generation, &manifest, &out.Head.Revision,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return PublicationTargetSnapshot{}, fmt.Errorf("%w: publication target", ErrNotFound)
	}
	if err != nil {
		return PublicationTargetSnapshot{}, err
	}
	out.Binding.MaxCacheTTL = time.Duration(ttl)
	out.Binding.AuthoritativeWorkspace = authoritative == 1
	out.Binding.SingleWriter = singleWriter == 1
	out.Binding.ExclusiveWriteAuthority = exclusive == 1
	out.Head.TargetIdentity = out.Binding.TargetIdentity
	out.Head.CheckpointIdentity = checkpoint.String
	out.Head.ManifestSHA256 = manifest.String
	wantStorage := publicationIdentity("sow/target-storage/v1", out.Binding.Provider, out.Binding.Endpoint, out.Binding.Region, out.Binding.Bucket)
	wantTarget := publicationIdentity("sow/target/v1", wantStorage, out.Binding.Prefix)
	wantConfig := PublicationTargetConfigIdentity(out.Binding)
	if out.Binding.TargetStorageID != wantStorage || out.Binding.TargetIdentity != wantTarget || out.Binding.ConfigIdentity != wantConfig ||
		out.Binding.TargetName == "" || out.Binding.Endpoint == "" || out.Binding.PublicEndpoint == "" || out.Binding.MaxCacheTTL < 0 || out.Binding.MaxCacheTTL > maximumPublicationCacheTTL ||
		!out.Binding.AuthoritativeWorkspace || !out.Binding.SingleWriter || !out.Binding.ExclusiveWriteAuthority ||
		(out.Head.CheckpointIdentity == "") != (out.Head.Generation == 0) ||
		(out.Head.CheckpointIdentity == "") != (out.Head.ManifestSHA256 == "") {
		return PublicationTargetSnapshot{}, fmt.Errorf("%w: publication target semantic identity or head is corrupt", ErrConflict)
	}
	return out, nil
}

func (s *Store) GetPublicationAttempt(ctx context.Context, attemptIdentity string) (PublicationAttempt, error) {
	if !validSHA256Text(attemptIdentity) {
		return PublicationAttempt{}, errors.New("invalid publication attempt identity")
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return PublicationAttempt{}, err
	}
	defer tx.Rollback()
	out, err := getPublicationAttemptTx(ctx, tx, attemptIdentity)
	if err != nil {
		return PublicationAttempt{}, err
	}
	if err := tx.Commit(); err != nil {
		return PublicationAttempt{}, err
	}
	return out, nil
}

func getPublicationAttemptTx(ctx context.Context, tx *sql.Tx, attemptIdentity string) (PublicationAttempt, error) {
	var out PublicationAttempt
	var base sql.NullString
	var commit int
	err := tx.QueryRowContext(ctx, `SELECT attempt_identity, schema_version, repository_id, target_identity,
 base_checkpoint, target_generation, manifest_sha256, plan_sha256, phase, commit_intent
FROM publication_attempts WHERE attempt_identity = ?`, attemptIdentity).Scan(
		&out.AttemptIdentity, &out.SchemaVersion, &out.RepositoryID, &out.TargetIdentity, &base,
		&out.TargetGeneration, &out.ManifestSHA256, &out.PlanSHA256, &out.Phase, &commit,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return PublicationAttempt{}, fmt.Errorf("%w: publication attempt", ErrNotFound)
	}
	if err != nil {
		return PublicationAttempt{}, err
	}
	out.BaseCheckpoint, out.CommitIntent = base.String, commit == 1
	out.Views, err = publicationAttemptViewsTx(ctx, tx, attemptIdentity)
	if err != nil {
		return PublicationAttempt{}, err
	}
	if publicationAttemptSemanticIdentity(out) != out.AttemptIdentity || validatePublicationAttempt(out) != nil {
		return PublicationAttempt{}, fmt.Errorf("%w: publication attempt semantic identity is corrupt", ErrConflict)
	}
	return out, nil
}

func (s *Store) GetActivePublicationAttempt(ctx context.Context, targetIdentity string) (PublicationAttempt, error) {
	if !validSHA256Text(targetIdentity) {
		return PublicationAttempt{}, errors.New("invalid publication target identity")
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return PublicationAttempt{}, err
	}
	defer tx.Rollback()

	var identity string
	err = tx.QueryRowContext(ctx, `SELECT attempt_identity FROM publication_attempts
WHERE target_identity = ? AND phase IN (
 'planned', 'payload', 'immutable_metadata', 'pointer_prepared',
 'commit_intent', 'pointer_rollforward', 'verified', 'applied'
)`, targetIdentity).Scan(&identity)
	if errors.Is(err, sql.ErrNoRows) {
		return PublicationAttempt{}, fmt.Errorf("%w: active publication attempt", ErrNotFound)
	}
	if err != nil {
		return PublicationAttempt{}, err
	}
	out, err := getPublicationAttemptTx(ctx, tx, identity)
	if err != nil {
		return PublicationAttempt{}, err
	}
	if err := tx.Commit(); err != nil {
		return PublicationAttempt{}, err
	}
	return out, nil
}

// ListPublicationAbandonedObjects returns exact, path-deduplicated orphan
// inventory for one target, ignoring historical abandoned rows that have been
// terminally deleted in a later causal epoch. Conflicting live evidence is
// corruption, not a choice for the caller to resolve.
func (s *Store) ListPublicationAbandonedObjects(ctx context.Context, targetIdentity string) ([]PublicationAbandonedObject, error) {
	if !validSHA256Text(targetIdentity) {
		return nil, errors.New("invalid publication target identity")
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT o.path, o.phase, o.size, o.sha256, o.remote_identity, COALESCE(a.base_checkpoint, '')
FROM publication_abandoned_objects AS o
JOIN publication_attempts AS a ON a.attempt_identity = o.attempt_identity
WHERE a.target_identity = ? AND a.phase = 'abandoned'
ORDER BY o.path, o.attempt_identity`, targetIdentity)
	if err != nil {
		return nil, err
	}
	type abandonedRow struct {
		object         PublicationAbandonedObject
		baseCheckpoint string
	}
	raw := []abandonedRow{}
	for rows.Next() {
		var entry abandonedRow
		if err := rows.Scan(&entry.object.Path, &entry.object.Phase, &entry.object.Size, &entry.object.SHA256, &entry.object.RemoteIdentity, &entry.baseCheckpoint); err != nil {
			rows.Close()
			return nil, err
		}
		raw = append(raw, entry)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return []PublicationAbandonedObject{}, nil
	}
	var deletedMaxEpoch map[string]int
	var causalOrder map[string]int
	receiptRows, err := tx.QueryContext(ctx, `SELECT d.path, d.phase, d.size, d.sha256, d.remote_identity, r.checkpoint_identity
FROM publication_deletion_receipts AS d
JOIN publication_candidate_reports AS r ON r.report_identity = d.report_identity
JOIN publication_checkpoints AS c ON c.checkpoint_identity = r.checkpoint_identity
JOIN publication_attempts AS a ON a.attempt_identity = c.attempt_identity
JOIN publication_grace_records AS g ON g.checkpoint_identity = c.checkpoint_identity
WHERE r.target_identity = ? AND r.mode = 'conditional_delete'
  AND g.state = 'deletion_verified' AND a.phase IN ('deletion_verified', 'done')`, targetIdentity)
	if err != nil {
		return nil, err
	}
	type receiptRef struct {
		path, phase, sha, remote, checkpoint string
		size                                 int64
	}
	receipts := []receiptRef{}
	for receiptRows.Next() {
		var rec receiptRef
		if err := receiptRows.Scan(&rec.path, &rec.phase, &rec.size, &rec.sha, &rec.remote, &rec.checkpoint); err != nil {
			receiptRows.Close()
			return nil, err
		}
		receipts = append(receipts, rec)
	}
	if err := errors.Join(receiptRows.Err(), receiptRows.Close()); err != nil {
		return nil, err
	}
	if len(receipts) > 0 {
		causalOrder, _, err = checkpointCausalChainTx(ctx, tx, targetIdentity)
		if err != nil {
			return nil, err
		}
		deletedMaxEpoch = make(map[string]int, len(receipts))
		for _, rec := range receipts {
			reportSeq, ok := causalOrder[rec.checkpoint]
			if !ok {
				continue
			}
			reportEpoch := checkpointCausalEpoch(reportSeq)
			key := publicationObjectEvidenceKey(rec.path, rec.phase, rec.size, rec.sha, rec.remote)
			if prev, exists := deletedMaxEpoch[key]; !exists || reportEpoch > prev {
				deletedMaxEpoch[key] = reportEpoch
			}
		}
	}
	result := []PublicationAbandonedObject{}
	for _, entry := range raw {
		if len(deletedMaxEpoch) > 0 {
			epoch := -1
			if entry.baseCheckpoint != "" {
				if baseSeq, ok := causalOrder[entry.baseCheckpoint]; ok {
					epoch = abandonedCausalEpoch(baseSeq)
				}
			}
			key := publicationObjectEvidenceKey(entry.object.Path, entry.object.Phase, entry.object.Size, entry.object.SHA256, entry.object.RemoteIdentity)
			if reportEpoch, deleted := deletedMaxEpoch[key]; deleted && reportEpoch > epoch {
				continue
			}
		}
		if len(result) != 0 && result[len(result)-1].Path == entry.object.Path {
			if result[len(result)-1] != entry.object {
				return nil, fmt.Errorf("%w: conflicting abandoned object evidence for %q", ErrConflict, entry.object.Path)
			}
			continue
		}
		result = append(result, entry.object)
	}
	if !sortedAbandonedObjects(result) {
		return nil, fmt.Errorf("%w: invalid abandoned object evidence", ErrConflict)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return result, nil
}

// HasWriteActivePublication reports whether public Repository bytes are still
// the only roll-forward source for an in-flight target transaction. Managed
// builds and membership/lifecycle mutations must not replace those bytes until
// publish resumes through applied; grace itself is deliberately not active.
func (s *Store) HasWriteActivePublication(ctx context.Context) (bool, error) {
	return hasWriteActivePublicationOn(ctx, s.db)
}

func hasWriteActivePublicationOn(ctx context.Context, q schemaQuerier) (bool, error) {
	var active bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM publication_attempts WHERE phase IN (
 'planned', 'payload', 'immutable_metadata', 'pointer_prepared',
 'commit_intent', 'pointer_rollforward', 'verified', 'applied'
))`).Scan(&active)
	return active, err
}

// HasPendingPublicationMaintenance prevents a new target write from crossing
// an immutable candidate report whose retention/deletion terminal transition
// has not yet been acknowledged. The explicit target GC command must resume it.
func (s *Store) HasPendingPublicationMaintenance(ctx context.Context, targetIdentity string) (bool, error) {
	if !validSHA256Text(targetIdentity) {
		return false, errors.New("invalid publication target identity")
	}
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT count(*)
FROM publication_candidate_reports AS r
JOIN publication_checkpoints AS c ON c.checkpoint_identity = r.checkpoint_identity
JOIN publication_attempts AS a ON a.attempt_identity = c.attempt_identity
WHERE r.target_identity = ? AND a.phase != 'done'`, targetIdentity).Scan(&count)
	return count != 0, err
}

func (s *Store) ListPublicationMaintenance(ctx context.Context, targetIdentity string, includeRetained bool) ([]PublicationMaintenance, error) {
	if !validSHA256Text(targetIdentity) {
		return nil, errors.New("invalid publication target identity")
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	causalOrder, orderedNodes, err := checkpointCausalChainTx(ctx, tx, targetIdentity)
	if err != nil {
		return nil, err
	}
	causalDeadlines, err := effectiveCausalGraceDeadlinesTx(ctx, tx, targetIdentity, orderedNodes)
	if err != nil {
		return nil, err
	}
	query := `SELECT a.attempt_identity, c.checkpoint_identity, g.grace_identity,
	 a.phase, g.state, g.not_before, c.applied_at, b.max_cache_ttl_ns, COALESCE(r.mode, '')
	FROM publication_grace_records AS g
	JOIN publication_checkpoints AS c ON c.checkpoint_identity = g.checkpoint_identity
	JOIN publication_attempts AS a ON a.attempt_identity = c.attempt_identity
	JOIN publication_target_bindings AS b ON b.target_identity = g.target_identity
	LEFT JOIN publication_candidate_reports AS r ON r.target_identity = g.target_identity AND r.checkpoint_identity = g.checkpoint_identity AND r.inventory_identity = c.inventory_identity
	WHERE g.target_identity = ? AND a.phase != 'done'`
	if includeRetained {
		query = `SELECT a.attempt_identity, c.checkpoint_identity, g.grace_identity,
	 a.phase, g.state, g.not_before, c.applied_at, b.max_cache_ttl_ns, COALESCE(r.mode, '')
	FROM publication_grace_records AS g
	JOIN publication_checkpoints AS c ON c.checkpoint_identity = g.checkpoint_identity
	JOIN publication_attempts AS a ON a.attempt_identity = c.attempt_identity
	JOIN publication_target_bindings AS b ON b.target_identity = g.target_identity
	LEFT JOIN publication_candidate_reports AS r ON r.target_identity = g.target_identity AND r.checkpoint_identity = g.checkpoint_identity AND r.inventory_identity = c.inventory_identity
	WHERE g.target_identity = ? AND (a.phase != 'done' OR (b.provider = 'r2' AND g.state = 'retained_reported' AND r.mode = 'report_only'))`
	}
	rows, err := tx.QueryContext(ctx, query, targetIdentity)
	if err != nil {
		return nil, err
	}
	type maintenanceEntry struct {
		item     PublicationMaintenance
		priority int
	}
	entries := []maintenanceEntry{}
	for rows.Next() {
		var item PublicationMaintenance
		var notBefore, appliedAt, reportMode string
		var ttlNS int64
		if err := rows.Scan(&item.AttemptIdentity, &item.CheckpointIdentity, &item.GraceIdentity, &item.AttemptPhase, &item.GraceState, &notBefore, &appliedAt, &ttlNS, &reportMode); err != nil {
			rows.Close()
			return nil, err
		}
		baseDeadline, err := effectivePublicationGraceDeadline(notBefore, appliedAt, ttlNS)
		if err != nil || !validSHA256Text(item.AttemptIdentity) || !validSHA256Text(item.CheckpointIdentity) || !validSHA256Text(item.GraceIdentity) || publicationPhaseRank(item.AttemptPhase) < publicationPhaseRank("grace") || item.GraceState != "grace" && item.GraceState != "deletion_verified" && item.GraceState != "retained_reported" {
			rows.Close()
			return nil, fmt.Errorf("%w: invalid publication maintenance state", ErrConflict)
		}
		unfinishedConditionalDelete := item.AttemptPhase == "grace" && item.GraceState == "grace" && reportMode == "conditional_delete"
		unfinishedReportOnly := item.AttemptPhase == "grace" && item.GraceState == "grace" && reportMode == "report_only"
		if unfinishedConditionalDelete || unfinishedReportOnly {
			item.NotBefore = baseDeadline
		} else if causalDeadline, ok := causalDeadlines[item.CheckpointIdentity]; ok {
			item.NotBefore = causalDeadline
		} else {
			item.NotBefore = baseDeadline
		}
		priority := 3
		switch {
		case item.AttemptPhase == "deletion_verified" || (item.AttemptPhase == "retained_reported" && !includeRetained):
			priority = 0
		case unfinishedConditionalDelete:
			priority = 1
		case unfinishedReportOnly:
			priority = 2
		}
		entries = append(entries, maintenanceEntry{item: item, priority: priority})
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].priority != entries[j].priority {
			return entries[i].priority < entries[j].priority
		}
		if !entries[i].item.NotBefore.Equal(entries[j].item.NotBefore) {
			return entries[i].item.NotBefore.Before(entries[j].item.NotBefore)
		}
		seqI, okI := causalOrder[entries[i].item.CheckpointIdentity]
		seqJ, okJ := causalOrder[entries[j].item.CheckpointIdentity]
		if okI && okJ && seqI != seqJ {
			return seqI < seqJ
		}
		return entries[i].item.CheckpointIdentity < entries[j].item.CheckpointIdentity
	})
	result := make([]PublicationMaintenance, len(entries))
	for index, entry := range entries {
		result[index] = entry.item
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return result, nil
}

func (s *Store) GetAppliedCheckpoint(ctx context.Context, checkpointIdentity string) (AppliedCheckpoint, error) {
	if !validSHA256Text(checkpointIdentity) {
		return AppliedCheckpoint{}, errors.New("invalid publication checkpoint identity")
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return AppliedCheckpoint{}, err
	}
	defer tx.Rollback()
	out, err := getAppliedCheckpointTx(ctx, tx, checkpointIdentity)
	if err != nil {
		return AppliedCheckpoint{}, err
	}
	if err := tx.Commit(); err != nil {
		return AppliedCheckpoint{}, err
	}
	return out, nil
}

func getAppliedCheckpointTx(ctx context.Context, tx *sql.Tx, checkpointIdentity string) (AppliedCheckpoint, error) {
	var out AppliedCheckpoint
	var complete int
	var applied string
	err := tx.QueryRowContext(ctx, `SELECT checkpoint_identity, schema_version, repository_id, target_identity,
 attempt_identity, generation, manifest_sha256, inventory_identity, inventory_complete, applied_at
FROM publication_checkpoints WHERE checkpoint_identity = ?`, checkpointIdentity).Scan(
		&out.CheckpointIdentity, &out.SchemaVersion, &out.RepositoryID, &out.TargetIdentity, &out.AttemptIdentity,
		&out.Generation, &out.ManifestSHA256, &out.InventoryIdentity, &complete, &applied,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return AppliedCheckpoint{}, fmt.Errorf("%w: publication checkpoint", ErrNotFound)
	}
	if err != nil {
		return AppliedCheckpoint{}, err
	}
	out.InventoryComplete = complete == 1
	out.AppliedAt, err = time.Parse(time.RFC3339Nano, applied)
	if err != nil {
		return AppliedCheckpoint{}, fmt.Errorf("%w: invalid checkpoint timestamp", ErrSchema)
	}
	out.Views, err = publicationCheckpointViewsTx(ctx, tx, checkpointIdentity)
	if err == nil {
		out.Inventory, err = publicationInventoryTx(ctx, tx, checkpointIdentity)
	}
	if err != nil {
		return AppliedCheckpoint{}, err
	}
	if publicationInventoryIdentity(out.Inventory) != out.InventoryIdentity || appliedCheckpointSemanticIdentity(out) != out.CheckpointIdentity || validateAppliedCheckpoint(out) != nil {
		return AppliedCheckpoint{}, fmt.Errorf("%w: publication checkpoint semantic identity is corrupt", ErrConflict)
	}
	return out, nil
}

func (s *Store) GetAppliedCheckpointForAttempt(ctx context.Context, attemptIdentity string) (AppliedCheckpoint, error) {
	if !validSHA256Text(attemptIdentity) {
		return AppliedCheckpoint{}, errors.New("invalid publication attempt identity")
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return AppliedCheckpoint{}, err
	}
	defer tx.Rollback()
	var checkpointIdentity string
	err = tx.QueryRowContext(ctx, `SELECT checkpoint_identity FROM publication_checkpoints WHERE attempt_identity = ?`, attemptIdentity).Scan(&checkpointIdentity)
	if errors.Is(err, sql.ErrNoRows) {
		return AppliedCheckpoint{}, fmt.Errorf("%w: publication checkpoint for attempt", ErrNotFound)
	}
	if err != nil {
		return AppliedCheckpoint{}, err
	}
	out, err := getAppliedCheckpointTx(ctx, tx, checkpointIdentity)
	if err != nil {
		return AppliedCheckpoint{}, err
	}
	if err := tx.Commit(); err != nil {
		return AppliedCheckpoint{}, err
	}
	return out, nil
}

func (s *Store) GetGraceRecord(ctx context.Context, checkpointIdentity string) (GraceRecord, error) {
	return getGraceRecordOn(ctx, s.db, checkpointIdentity)
}

func getGraceRecordOn(ctx context.Context, q schemaQuerier, checkpointIdentity string) (GraceRecord, error) {
	if !validSHA256Text(checkpointIdentity) {
		return GraceRecord{}, errors.New("invalid publication checkpoint identity")
	}
	var out GraceRecord
	var verified, notBefore string
	err := q.QueryRowContext(ctx, `SELECT grace_identity, schema_version, target_identity, checkpoint_identity,
 verified_at, not_before, cache_policy_identity, state
FROM publication_grace_records WHERE checkpoint_identity = ?`, checkpointIdentity).Scan(
		&out.GraceIdentity, &out.SchemaVersion, &out.TargetIdentity, &out.CheckpointIdentity,
		&verified, &notBefore, &out.CachePolicyIdentity, &out.State,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return GraceRecord{}, fmt.Errorf("%w: publication grace", ErrNotFound)
	}
	if err != nil {
		return GraceRecord{}, err
	}
	out.VerifiedAt, err = time.Parse(time.RFC3339Nano, verified)
	if err == nil {
		out.NotBefore, err = time.Parse(time.RFC3339Nano, notBefore)
	}
	if err != nil || graceSemanticIdentity(out) != out.GraceIdentity {
		return GraceRecord{}, fmt.Errorf("%w: publication grace semantic identity is corrupt", ErrConflict)
	}
	return out, nil
}

func (s *Store) GetPublicationCandidateReport(ctx context.Context, checkpointIdentity string) (PublicationCandidateReport, error) {
	if !validSHA256Text(checkpointIdentity) {
		return PublicationCandidateReport{}, errors.New("invalid publication checkpoint identity")
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return PublicationCandidateReport{}, err
	}
	defer tx.Rollback()
	out, err := getPublicationCandidateReportTx(ctx, tx, checkpointIdentity)
	if err != nil {
		return PublicationCandidateReport{}, err
	}
	if err := tx.Commit(); err != nil {
		return PublicationCandidateReport{}, err
	}
	return out, nil
}

func getPublicationCandidateReportTx(ctx context.Context, tx *sql.Tx, checkpointIdentity string) (PublicationCandidateReport, error) {
	var identity string
	err := tx.QueryRowContext(ctx, `SELECT report_identity FROM publication_candidate_reports WHERE checkpoint_identity = ?`, checkpointIdentity).Scan(&identity)
	if errors.Is(err, sql.ErrNoRows) {
		return PublicationCandidateReport{}, fmt.Errorf("%w: publication candidate report", ErrNotFound)
	}
	if err != nil {
		return PublicationCandidateReport{}, err
	}
	out := PublicationCandidateReport{Candidates: []PublicationCandidate{}}
	var created string
	err = tx.QueryRowContext(ctx, `SELECT report_identity, schema_version, target_identity, checkpoint_identity,
 inventory_identity, mode, created_at FROM publication_candidate_reports WHERE report_identity = ?`, identity).Scan(
		&out.ReportIdentity, &out.SchemaVersion, &out.TargetIdentity, &out.CheckpointIdentity,
		&out.InventoryIdentity, &out.Mode, &created,
	)
	if err != nil {
		return PublicationCandidateReport{}, err
	}
	out.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
	if err != nil {
		return PublicationCandidateReport{}, fmt.Errorf("%w: invalid candidate report timestamp", ErrSchema)
	}
	rows, err := tx.QueryContext(ctx, `SELECT path, phase, size, sha256, remote_identity FROM publication_candidates WHERE report_identity = ? ORDER BY path`, identity)
	if err != nil {
		return PublicationCandidateReport{}, err
	}
	for rows.Next() {
		var candidate PublicationCandidate
		if err := rows.Scan(&candidate.Path, &candidate.Phase, &candidate.Size, &candidate.SHA256, &candidate.RemoteIdentity); err != nil {
			rows.Close()
			return PublicationCandidateReport{}, err
		}
		out.Candidates = append(out.Candidates, candidate)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return PublicationCandidateReport{}, err
	}
	if candidateReportSemanticIdentity(out) != out.ReportIdentity || !sortedCandidates(out.Candidates) {
		return PublicationCandidateReport{}, fmt.Errorf("%w: candidate report semantic identity is corrupt", ErrConflict)
	}
	return out, nil
}

// ExactPublicationCandidates returns the target-wide safe difference at one
// expired grace boundary. PutPublicationCandidateReport rechecks the same
// computation transactionally before making the report immutable.
func (s *Store) ExactPublicationCandidates(ctx context.Context, checkpointIdentity string, observedAt time.Time) ([]PublicationCandidate, error) {
	if !validSHA256Text(checkpointIdentity) {
		return nil, errors.New("invalid publication checkpoint identity")
	}
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var targetIdentity, graceState, attemptPhase string
	if err := tx.QueryRowContext(ctx, `SELECT c.target_identity, g.state, a.phase
	FROM publication_checkpoints AS c
	JOIN publication_grace_records AS g ON g.target_identity = c.target_identity AND g.checkpoint_identity = c.checkpoint_identity
	JOIN publication_attempts AS a ON a.attempt_identity = c.attempt_identity
	WHERE c.checkpoint_identity = ?`, checkpointIdentity).Scan(&targetIdentity, &graceState, &attemptPhase); err != nil {
		return nil, err
	}
	deadline, err := effectiveCausalGraceDeadlineTx(ctx, tx, targetIdentity, checkpointIdentity)
	if err != nil {
		return nil, err
	}
	if graceState != "grace" || attemptPhase != "grace" || observedAt.Before(deadline) {
		return nil, fmt.Errorf("%w: publication grace is not ready for maintenance", ErrTransition)
	}
	var active int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM publication_attempts WHERE target_identity = ? AND phase IN (
 'planned', 'payload', 'immutable_metadata', 'pointer_prepared',
 'commit_intent', 'pointer_rollforward', 'verified', 'applied'
)`, targetIdentity).Scan(&active); err != nil {
		return nil, err
	}
	if active != 0 {
		return nil, fmt.Errorf("%w: target has a write-active publication attempt", ErrTransition)
	}
	candidates, err := exactPublicationCandidatesTx(ctx, tx, checkpointIdentity)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return candidates, nil
}

func (s *Store) GetPublicationDeletionReceipt(ctx context.Context, reportIdentity, objectPath string) (PublicationDeletionReceipt, error) {
	if !validSHA256Text(reportIdentity) || !validPublicationPath(objectPath) {
		return PublicationDeletionReceipt{}, errors.New("invalid publication deletion receipt lookup")
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return PublicationDeletionReceipt{}, err
	}
	defer tx.Rollback()
	out, err := getPublicationDeletionReceiptTx(ctx, tx, reportIdentity, objectPath)
	if err != nil {
		return PublicationDeletionReceipt{}, err
	}
	if err := tx.Commit(); err != nil {
		return PublicationDeletionReceipt{}, err
	}
	return out, nil
}

func getPublicationDeletionReceiptTx(ctx context.Context, tx *sql.Tx, reportIdentity, objectPath string) (PublicationDeletionReceipt, error) {
	receipt, found, err := publicationDeletionReceiptByPathTx(ctx, tx, reportIdentity, objectPath)
	if err != nil {
		return PublicationDeletionReceipt{}, err
	}
	if !found {
		return PublicationDeletionReceipt{}, fmt.Errorf("%w: publication deletion receipt", ErrNotFound)
	}
	return receipt, nil
}

// PublicationLiveInventory keeps the historical checkpoint immutable while
// projecting the exact objects that still exist after terminal filesystem
// deletion receipts. A pending partial report is deliberately excluded: publish
// is blocked until that report reaches its terminal phase.
func (s *Store) PublicationLiveInventory(ctx context.Context, checkpointIdentity string) ([]PublicationInventoryObject, error) {
	_, live, err := s.PublicationCheckpointInventory(ctx, checkpointIdentity)
	return live, err
}

// PublicationCheckpointInventory reads and validates the immutable checkpoint
// once, then applies deletion receipts from the same snapshot.
func (s *Store) PublicationCheckpointInventory(ctx context.Context, checkpointIdentity string) (AppliedCheckpoint, []PublicationInventoryObject, error) {
	if !validSHA256Text(checkpointIdentity) {
		return AppliedCheckpoint{}, nil, errors.New("invalid publication checkpoint identity")
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return AppliedCheckpoint{}, nil, err
	}
	defer tx.Rollback()
	checkpoint, err := getAppliedCheckpointTx(ctx, tx, checkpointIdentity)
	if err != nil {
		return AppliedCheckpoint{}, nil, err
	}
	live, err := publicationLiveInventoryTx(ctx, tx, checkpoint)
	if err != nil {
		return AppliedCheckpoint{}, nil, err
	}
	if err := tx.Commit(); err != nil {
		return AppliedCheckpoint{}, nil, err
	}
	return checkpoint, live, nil
}

func publicationLiveInventoryTx(ctx context.Context, tx *sql.Tx, checkpoint AppliedCheckpoint) ([]PublicationInventoryObject, error) {
	checkpointIdentity := checkpoint.CheckpointIdentity
	rows, err := tx.QueryContext(ctx, `SELECT d.receipt_identity, d.report_identity, d.path, d.phase, d.size, d.sha256,
 d.remote_identity, d.storage_absent, d.public_absent, d.observed_at, r.checkpoint_identity
FROM publication_deletion_receipts AS d
JOIN publication_candidate_reports AS r ON r.report_identity = d.report_identity
JOIN publication_checkpoints AS c ON c.checkpoint_identity = r.checkpoint_identity
JOIN publication_attempts AS a ON a.attempt_identity = c.attempt_identity
JOIN publication_grace_records AS g ON g.checkpoint_identity = c.checkpoint_identity
WHERE r.target_identity = ? AND r.mode = 'conditional_delete'
  AND g.state = 'deletion_verified' AND a.phase IN ('deletion_verified', 'done')
ORDER BY d.path, d.report_identity`, checkpoint.TargetIdentity)
	if err != nil {
		return nil, err
	}
	type verifiedReceipt struct {
		receipt    PublicationDeletionReceipt
		checkpoint string
	}
	receipts := []verifiedReceipt{}
	for rows.Next() {
		var entry verifiedReceipt
		var storageAbsent, publicAbsent int
		var observed string
		if err := rows.Scan(
			&entry.receipt.ReceiptIdentity, &entry.receipt.ReportIdentity, &entry.receipt.Path,
			&entry.receipt.Phase, &entry.receipt.Size, &entry.receipt.SHA256, &entry.receipt.RemoteIdentity,
			&storageAbsent, &publicAbsent, &observed, &entry.checkpoint,
		); err != nil {
			rows.Close()
			return nil, err
		}
		entry.receipt.StorageAbsent, entry.receipt.PublicAbsent = storageAbsent == 1, publicAbsent == 1
		entry.receipt.ObservedAt, err = time.Parse(time.RFC3339Nano, observed)
		if err != nil || !entry.receipt.StorageAbsent || !entry.receipt.PublicAbsent || deletionReceiptSemanticIdentity(entry.receipt) != entry.receipt.ReceiptIdentity {
			rows.Close()
			return nil, fmt.Errorf("%w: deletion receipt semantic identity is corrupt", ErrConflict)
		}
		receipts = append(receipts, entry)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	if len(receipts) == 0 {
		return checkpoint.Inventory, nil
	}
	causalOrder, orderedNodes, err := checkpointCausalChainTx(ctx, tx, checkpoint.TargetIdentity)
	if err != nil {
		return nil, err
	}
	targetSeq, hasTargetSeq := causalOrder[checkpointIdentity]
	if !hasTargetSeq {
		return nil, fmt.Errorf("%w: publication checkpoint %s missing from target chain", ErrConflict, checkpointIdentity)
	}
	targetEpoch := checkpointCausalEpoch(targetSeq)
	deletedMaxEpoch := make(map[string]int, len(receipts))
	deletedPaths := make(map[string]struct{}, len(receipts))
	for _, entry := range receipts {
		reportSeq, ok := causalOrder[entry.checkpoint]
		if !ok {
			continue
		}
		reportEpoch := checkpointCausalEpoch(reportSeq)
		if reportEpoch > targetEpoch {
			continue
		}
		deletedPaths[entry.receipt.Path] = struct{}{}
		evidenceKey := publicationObjectEvidenceKey(entry.receipt.Path, entry.receipt.Phase, entry.receipt.Size, entry.receipt.SHA256, entry.receipt.RemoteIdentity)
		if prev, exists := deletedMaxEpoch[evidenceKey]; !exists || reportEpoch > prev {
			deletedMaxEpoch[evidenceKey] = reportEpoch
		}
	}
	matchedPaths := make([]string, 0, len(deletedPaths))
	for _, object := range checkpoint.Inventory {
		if _, hasPath := deletedPaths[object.Path]; !hasPath {
			continue
		}
		evidenceKey := publicationObjectEvidenceKey(object.Path, object.Phase, object.Size, object.SHA256, object.RemoteIdentity)
		if _, hasReceipt := deletedMaxEpoch[evidenceKey]; hasReceipt {
			matchedPaths = append(matchedPaths, object.Path)
		}
	}
	if len(matchedPaths) == 0 {
		return checkpoint.Inventory, nil
	}
	lastAppearanceEpoch, err := lastObjectAppearanceOrderForPathsTx(ctx, tx, checkpoint.TargetIdentity, causalOrder, orderedNodes, targetEpoch, matchedPaths)
	if err != nil {
		return nil, err
	}
	result := make([]PublicationInventoryObject, 0, len(checkpoint.Inventory))
	for _, object := range checkpoint.Inventory {
		if _, hasPath := deletedPaths[object.Path]; !hasPath {
			result = append(result, object)
			continue
		}
		key := publicationObjectEvidenceKey(object.Path, object.Phase, object.Size, object.SHA256, object.RemoteIdentity)
		reportEpoch, hasReceipt := deletedMaxEpoch[key]
		if !hasReceipt {
			result = append(result, object)
			continue
		}
		lastEpoch := -1
		if epoch, ok := lastAppearanceEpoch[publicationManifestKey(object.Path, object.Phase, object.Size, object.SHA256)]; ok {
			lastEpoch = epoch
		}
		if reportEpoch <= lastEpoch {
			result = append(result, object)
		}
	}
	return result, nil
}
