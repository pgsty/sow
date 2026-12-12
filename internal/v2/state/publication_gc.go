package state

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"sort"
	"time"
)

// PublicationRootRequirement is the private state snapshot against which a
// publication subsystem attests completeness before local GC can detach the
// last physical payload copy.
type PublicationRootRequirement struct {
	HasEvidence      bool
	StateComplete    bool
	EvidenceIdentity string
	MinimumRoots     []GenerationFile
	// GenerationRootPaths are the payload roots taken from write-active attempt
	// source Generations; their bytes must exist locally. Post-applied
	// checkpoints and observed checkpoint inventory roots may already be
	// remote-only once locally collected.
	GenerationRootPaths map[string]struct{}
}

// PublicationRootRequirement returns a deterministic identity for all
// publication evidence and the payload roots already provable from SQLite.
// Bindings alone count as evidence: an empty provider response is still an
// assertion which must be explicit and bound to this state snapshot.
func (s *Store) PublicationRootRequirement(ctx context.Context) (PublicationRootRequirement, error) {
	if ctx == nil {
		return PublicationRootRequirement{}, errors.New("nil publication root context")
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return PublicationRootRequirement{}, err
	}
	defer tx.Rollback()
	out, err := publicationRootRequirementTx(ctx, tx)
	if err != nil {
		return PublicationRootRequirement{}, err
	}
	if err := tx.Commit(); err != nil {
		return PublicationRootRequirement{}, err
	}
	return out, nil
}

// LocalPublicationRoots is the local-only projection under the repository
// writer lock. A write in progress may still need its entire source generation.
// Once applied, the target owns an independent copy and enforces cache grace
// on remote deletion. Locally only newly published payloads start a grace
// window. Carrying the same pool file through another release cannot renew it.
func (s *Store) LocalPublicationRoots(ctx context.Context, now time.Time, paths []string) (PublicationRootRequirement, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return PublicationRootRequirement{}, err
	}
	defer tx.Rollback()
	active, err := hasWriteActivePublicationOn(ctx, tx)
	if err != nil {
		return PublicationRootRequirement{}, err
	}
	if active {
		return publicationRootRequirementTx(ctx, tx)
	}
	var invalid bool
	if err := tx.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM publication_target_bindings) != (SELECT count(*) FROM publication_target_heads)
		OR EXISTS(SELECT 1 FROM publication_checkpoints WHERE inventory_complete != 1)
		OR EXISTS(SELECT 1 FROM publication_attempts a
			LEFT JOIN publication_checkpoints c USING(attempt_identity)
			LEFT JOIN publication_grace_records g USING(checkpoint_identity)
			WHERE a.phase = 'grace' AND (g.state IS NULL OR g.state != 'grace'))`).Scan(&invalid); err != nil || invalid {
		return PublicationRootRequirement{}, err
	}
	// Resolve deadlines before looking up any payloads.
	rows, err := tx.QueryContext(ctx, `SELECT g.checkpoint_identity, g.not_before, c.applied_at, b.max_cache_ttl_ns
FROM publication_grace_records g
JOIN publication_checkpoints c USING(checkpoint_identity)
JOIN publication_target_bindings b ON b.target_identity = g.target_identity
WHERE g.state = 'grace'`)
	if err != nil {
		return PublicationRootRequirement{}, err
	}
	var pending []string
	for rows.Next() {
		var checkpoint, deadline, applied string
		var ttl int64
		if err := rows.Scan(&checkpoint, &deadline, &applied, &ttl); err != nil {
			rows.Close()
			return PublicationRootRequirement{}, err
		}
		until, err := effectivePublicationGraceDeadline(deadline, applied, ttl)
		if err != nil {
			rows.Close()
			return PublicationRootRequirement{}, err
		}
		if now.Before(until) {
			pending = append(pending, checkpoint)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return PublicationRootRequirement{}, err
	}
	if len(pending) == 0 {
		return PublicationRootRequirement{StateComplete: true}, tx.Commit()
	}
	encoded, err := json.Marshal(paths)
	if err != nil {
		return PublicationRootRequirement{}, err
	}
	windows, err := json.Marshal(pending)
	if err != nil {
		return PublicationRootRequirement{}, err
	}
	// Protect newly observed inventory, including retained files outside
	// the source generation. A previously removed file can still appear
	// in the old inventory, so reintroduction is determined by manifests.
	rows, err = tx.QueryContext(ctx, `WITH paths(path) AS MATERIALIZED (SELECT value FROM json_each(?))
SELECT i.path, i.size, i.sha256
FROM json_each(?) AS w
JOIN publication_checkpoints c ON c.checkpoint_identity = w.value
JOIN publication_attempts a USING(attempt_identity)
LEFT JOIN publication_checkpoints prev ON prev.checkpoint_identity = a.base_checkpoint
CROSS JOIN paths p CROSS JOIN publication_inventory i
WHERE i.checkpoint_identity = c.checkpoint_identity AND i.path = p.path AND i.phase = 'payload'
AND NOT EXISTS (SELECT 1 FROM generation_files f WHERE f.generation = prev.generation AND f.path = i.path
    AND f.phase = 'payload' AND f.size = i.size AND f.sha256 = i.sha256)
AND (EXISTS (SELECT 1 FROM generation_files f WHERE f.generation = c.generation AND f.path = i.path
    AND f.phase = 'payload' AND f.size = i.size AND f.sha256 = i.sha256)
 OR NOT EXISTS (SELECT 1 FROM publication_inventory f WHERE f.checkpoint_identity = a.base_checkpoint AND f.path = i.path
    AND f.phase = 'payload' AND f.size = i.size AND f.sha256 = i.sha256))`, string(encoded), string(windows))
	if err != nil {
		return PublicationRootRequirement{}, err
	}
	roots := make(map[string]GenerationFile)
	if err := collectInventoryRoots(rows, roots); err != nil {
		return PublicationRootRequirement{}, err
	}
	return PublicationRootRequirement{StateComplete: true, MinimumRoots: sortedPublicationRoots(roots)}, tx.Commit()
}

func publicationRootRequirementTx(ctx context.Context, tx *sql.Tx) (PublicationRootRequirement, error) {
	var evidenceCount int
	if err := tx.QueryRowContext(ctx, `SELECT
	 (SELECT count(*) FROM publication_target_bindings) +
		 (SELECT count(*) FROM publication_target_binding_revisions) +
	 (SELECT count(*) FROM publication_attempts) +
	 (SELECT count(*) FROM publication_checkpoints) +
	 (SELECT count(*) FROM publication_grace_records) +
	 (SELECT count(*) FROM publication_candidate_reports) +
	 (SELECT count(*) FROM publication_abandoned_objects) +
	 (SELECT count(*) FROM publication_deletion_receipts)`).Scan(&evidenceCount); err != nil {
		return PublicationRootRequirement{}, err
	}
	if evidenceCount == 0 {
		return PublicationRootRequirement{StateComplete: true, MinimumRoots: []GenerationFile{}}, nil
	}
	result := PublicationRootRequirement{HasEvidence: true, StateComplete: true, MinimumRoots: []GenerationFile{}, GenerationRootPaths: map[string]struct{}{}}
	h := sha256.New()
	queries := []struct{ label, query string }{
		{"bindings", `SELECT target_identity, target_storage_id, repository_id, target_name, provider, endpoint, region, bucket, prefix, public_endpoint, max_cache_ttl_ns, config_identity FROM publication_target_bindings ORDER BY target_identity`},
		{"binding_revisions", `SELECT target_identity, revision, target_storage_id, repository_id, target_name, provider, endpoint, region, bucket, prefix, public_endpoint, max_cache_ttl_ns, config_identity, reason, operator_confirmed, recorded_at FROM publication_target_binding_revisions ORDER BY target_identity, revision`},
		{"heads", `SELECT target_identity, COALESCE(checkpoint_identity, ''), generation, COALESCE(manifest_sha256, ''), revision FROM publication_target_heads ORDER BY target_identity`},
		{"attempts", `SELECT attempt_identity, repository_id, target_identity, COALESCE(base_checkpoint, ''), target_generation, manifest_sha256, plan_sha256, phase, commit_intent FROM publication_attempts ORDER BY attempt_identity`},
		{"attempt_views", `SELECT attempt_identity, sequence, view_id, pointer_path, COALESCE(old_identity, ''), new_identity, state FROM publication_attempt_views ORDER BY attempt_identity, view_id, pointer_path`},
		{"abandoned_objects", `SELECT attempt_identity, path, phase, size, sha256, remote_identity FROM publication_abandoned_objects ORDER BY attempt_identity, path`},
		{"checkpoints", `SELECT checkpoint_identity, repository_id, target_identity, attempt_identity, generation, manifest_sha256, inventory_identity, inventory_complete, applied_at FROM publication_checkpoints ORDER BY checkpoint_identity`},
		{"checkpoint_views", `SELECT checkpoint_identity, sequence, view_id, pointer_path, remote_identity FROM publication_checkpoint_views ORDER BY checkpoint_identity, view_id, pointer_path`},
		{"inventory", `SELECT checkpoint_identity, path, phase, size, sha256, remote_identity FROM publication_inventory ORDER BY checkpoint_identity, path`},
		{"grace", `SELECT grace_identity, target_identity, checkpoint_identity, verified_at, not_before, cache_policy_identity, state FROM publication_grace_records ORDER BY grace_identity`},
		{"reports", `SELECT report_identity, target_identity, checkpoint_identity, inventory_identity, mode, created_at FROM publication_candidate_reports ORDER BY report_identity`},
		{"candidates", `SELECT report_identity, sequence, path, phase, size, sha256, remote_identity FROM publication_candidates ORDER BY report_identity, path`},
		{"deletion_receipts", `SELECT receipt_identity, report_identity, path, phase, size, sha256, remote_identity, storage_absent, public_absent, observed_at FROM publication_deletion_receipts ORDER BY report_identity, path`},
	}
	for _, query := range queries {
		if err := hashPublicationRows(ctx, h, query.label, tx, query.query); err != nil {
			return PublicationRootRequirement{}, err
		}
	}
	result.EvidenceIdentity = hex.EncodeToString(h.Sum(nil))

	var bindings, heads int
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM publication_target_bindings), (SELECT count(*) FROM publication_target_heads)`).Scan(&bindings, &heads); err != nil {
		return PublicationRootRequirement{}, err
	}
	if bindings != heads {
		result.StateComplete = false
	}
	var incompleteCheckpoints int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM publication_checkpoints WHERE inventory_complete != 1`).Scan(&incompleteCheckpoints); err != nil {
		return PublicationRootRequirement{}, err
	}
	if incompleteCheckpoints != 0 {
		result.StateComplete = false
	}
	if err := validatePublicationEvidenceForGC(ctx, tx); err != nil {
		return PublicationRootRequirement{}, err
	}
	roots := make(map[string]GenerationFile)
	rows, err := tx.QueryContext(ctx, `SELECT target_generation, MAX(CASE WHEN phase IN (
 'planned', 'payload', 'immutable_metadata', 'pointer_prepared',
 'commit_intent', 'pointer_rollforward', 'verified', 'applied'
) THEN 1 ELSE 0 END)
FROM publication_attempts
WHERE phase NOT IN ('done', 'abandoned')
GROUP BY target_generation
ORDER BY target_generation`)
	if err != nil {
		return PublicationRootRequirement{}, err
	}
	type generationRootEntry struct {
		generation  GenerationID
		writeActive bool
	}
	generations := []generationRootEntry{}
	for rows.Next() {
		var entry generationRootEntry
		var writeActive int
		if err := rows.Scan(&entry.generation, &writeActive); err != nil {
			rows.Close()
			return PublicationRootRequirement{}, err
		}
		entry.writeActive = writeActive != 0
		generations = append(generations, entry)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return PublicationRootRequirement{}, err
	}
	for _, entry := range generations {
		manifest, err := generationManifestOn(ctx, tx, entry.generation)
		if errors.Is(err, ErrNotFound) {
			result.StateComplete = false
			continue
		}
		if err != nil {
			return PublicationRootRequirement{}, err
		}
		for _, file := range manifest {
			if file.Phase == "payload" {
				if err := addPublicationRoot(roots, file); err != nil {
					return PublicationRootRequirement{}, err
				}
				if entry.writeActive {
					result.GenerationRootPaths[file.Path] = struct{}{}
				}
			}
		}
	}

	// Until expiry has been acknowledged with terminal retention/deletion
	// evidence, every locally-addressable payload observed in the applied
	// checkpoint inventory remains a GC root. An applied checkpoint is also
	// protected during the small atomicity window before its grace row exists.
	inventoryRows, err := tx.QueryContext(ctx, `SELECT DISTINCT i.path, i.size, i.sha256
FROM publication_inventory AS i
JOIN publication_checkpoints AS c ON c.checkpoint_identity = i.checkpoint_identity
JOIN publication_attempts AS a ON a.attempt_identity = c.attempt_identity
LEFT JOIN publication_grace_records AS g ON g.checkpoint_identity = c.checkpoint_identity
WHERE i.phase = 'payload'
	  AND c.inventory_complete = 1
	  AND ((a.phase = 'applied' AND g.grace_identity IS NULL)
	       OR g.state = 'grace')
	ORDER BY i.path`)
	if err != nil {
		return PublicationRootRequirement{}, err
	}
	if err := collectInventoryRoots(inventoryRows, roots); err != nil {
		return PublicationRootRequirement{}, err
	}
	result.MinimumRoots = sortedPublicationRoots(roots)
	return result, nil
}

func collectInventoryRoots(rows *sql.Rows, roots map[string]GenerationFile) error {
	defer rows.Close()
	for rows.Next() {
		root := GenerationFile{Phase: "payload"}
		if err := rows.Scan(&root.Path, &root.Size, &root.SHA256); err != nil {
			return err
		}
		if err := addPublicationRoot(roots, root); err != nil {
			return err
		}
	}
	return rows.Err()
}

func sortedPublicationRoots(roots map[string]GenerationFile) []GenerationFile {
	result := make([]GenerationFile, 0, len(roots))
	for _, root := range roots {
		result = append(result, root)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Path < result[j].Path })
	return result
}

func validatePublicationEvidenceForGC(ctx context.Context, tx *sql.Tx) error {
	type validationSet struct {
		query string
		check func(string) error
	}
	sets := []validationSet{
		{`SELECT target_identity FROM publication_target_bindings ORDER BY target_identity`, func(identity string) error {
			target, err := getPublicationTargetOn(ctx, tx, identity)
			if err != nil {
				return err
			}
			revisions, err := listPublicationTargetBindingRevisionsOn(ctx, tx, identity)
			if err != nil || len(revisions) == 0 {
				return errors.Join(errors.New("publication target has no binding revisions"), err)
			}
			if revisions[len(revisions)-1].PublicationTargetBinding != target.Binding {
				return errors.New("publication target binding differs from latest revision")
			}
			return nil
		}},
		{`SELECT attempt_identity FROM publication_attempts ORDER BY attempt_identity`, func(identity string) error {
			_, err := getPublicationAttemptTx(ctx, tx, identity)
			return err
		}},
		{`SELECT checkpoint_identity FROM publication_checkpoints WHERE inventory_complete = 1 ORDER BY checkpoint_identity`, func(identity string) error {
			_, err := getAppliedCheckpointTx(ctx, tx, identity)
			return err
		}},
		{`SELECT checkpoint_identity FROM publication_grace_records ORDER BY checkpoint_identity`, func(identity string) error {
			_, err := getGraceRecordOn(ctx, tx, identity)
			return err
		}},
		{`SELECT checkpoint_identity FROM publication_candidate_reports ORDER BY checkpoint_identity`, func(identity string) error {
			_, err := getPublicationCandidateReportTx(ctx, tx, identity)
			return err
		}},
	}
	for _, set := range sets {
		rows, err := tx.QueryContext(ctx, set.query)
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
			if err := set.check(identity); err != nil {
				return fmt.Errorf("%w: publication GC evidence is corrupt: %v", ErrConflict, err)
			}
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT report_identity, path FROM publication_deletion_receipts ORDER BY report_identity, path`)
	if err != nil {
		return err
	}
	type receiptKey struct{ report, path string }
	receipts := []receiptKey{}
	for rows.Next() {
		var key receiptKey
		if err := rows.Scan(&key.report, &key.path); err != nil {
			rows.Close()
			return err
		}
		receipts = append(receipts, key)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, key := range receipts {
		if _, err := getPublicationDeletionReceiptTx(ctx, tx, key.report, key.path); err != nil {
			return fmt.Errorf("%w: publication GC deletion evidence is corrupt: %v", ErrConflict, err)
		}
	}
	return nil
}

func addPublicationRoot(roots map[string]GenerationFile, file GenerationFile) error {
	if !validPublicationPath(file.Path) || file.Phase != "payload" || file.Size < 0 || !validSHA256Text(file.SHA256) {
		return fmt.Errorf("%w: invalid publication payload root", ErrSchema)
	}
	if existing, ok := roots[file.Path]; ok && existing != file {
		return fmt.Errorf("%w: publication evidence conflicts for payload %q", ErrConflict, file.Path)
	}
	roots[file.Path] = file
	return nil
}

func hashPublicationRows(ctx context.Context, h hash.Hash, label string, db schemaQuerier, query string) error {
	writeHashField(h, []byte(label))
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return err
	}
	for rows.Next() {
		values := make([]any, len(columns))
		pointers := make([]any, len(columns))
		for index := range values {
			pointers[index] = &values[index]
		}
		if err := rows.Scan(pointers...); err != nil {
			return err
		}
		for _, value := range values {
			switch typed := value.(type) {
			case nil:
				writeHashField(h, nil)
			case int64:
				var buffer [8]byte
				binary.BigEndian.PutUint64(buffer[:], uint64(typed))
				writeHashField(h, buffer[:])
			case string:
				writeHashField(h, []byte(typed))
			case []byte:
				writeHashField(h, typed)
			default:
				return fmt.Errorf("unsupported publication evidence column %T", value)
			}
		}
	}
	return rows.Err()
}

func writeHashField(h hash.Hash, value []byte) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(value)))
	h.Write(size[:])
	h.Write(value)
}
