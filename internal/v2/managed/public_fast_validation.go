package managed

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/pgsty/sow/internal/v2/state"
	"github.com/pgsty/sow/internal/workmetrics"
)

// scanCurrentPublicGenerationFast keeps the exhaustive namespace traversal
// and metadata hashing of ordinary writes, but accepts an immutable package
// payload from its persisted descriptor fingerprint. A mismatch or missing
// fingerprint is a cache miss: the package SHA-256 authority is checked once
// and the fingerprint repair is returned to the caller. Callers persist those
// repairs only after any remaining validation succeeds. Changed bytes remain
// an integrity failure.
func scanCurrentPublicGenerationFast(ctx context.Context, repositoryRoot string, head state.GenerationHead, store *state.Store) (*publicGenerationSnapshot, []state.PackageFact, error) {
	workmetrics.RecordMetadataTreeHash(ctx)
	retained := head.Manifest
	fingerprints, err := store.ListPackageFingerprints(ctx)
	if err != nil {
		return nil, nil, err
	}
	fingerprintByDigest := make(map[string]state.PackageFingerprintRecord, len(fingerprints))
	for _, fingerprint := range fingerprints {
		fingerprintByDigest[fingerprint.PackageSHA256] = fingerprint
	}
	remaining := make(map[string]state.GenerationFile, len(retained))
	for _, file := range retained {
		if _, duplicate := remaining[file.Path]; duplicate {
			return nil, nil, fmt.Errorf("%w: retained Generation repeats path %s", ErrIntegrity, file.Path)
		}
		remaining[file.Path] = file
		if file.Phase == "payload" {
			object, exists := head.Packages[strings.ToLower(file.Path)]
			if !exists || object.SHA256 != file.SHA256 || object.Size != file.Size {
				return nil, nil, fmt.Errorf("%w: retained payload %s differs from PackageObject", ErrIntegrity, file.Path)
			}
		}
	}
	identities := make(map[string]rootedRegularIdentity, len(retained))
	authenticated := make(map[string]rootedRegularIdentity)
	backfill := []state.PackageFact{}
	err = walkRootedTree(ctx, repositoryRoot, func(relative string, file *os.File, info os.FileInfo) error {
		if !strings.HasPrefix(relative, "pool/") && !strings.HasPrefix(relative, "dists/") {
			return fmt.Errorf("%w: public Repository contains an unmanaged root entry", ErrIntegrity)
		}
		phase := publicFilePhase(relative)
		if phase == "" {
			return fmt.Errorf("%w: dists contains package payload %s", ErrIntegrity, relative)
		}
		want, exists := remaining[relative]
		if !exists || want.Phase != phase || want.Size != info.Size() {
			return fmt.Errorf("%w: current public delivery path differs from retained Generation at %s", ErrIntegrity, relative)
		}
		delete(remaining, relative)
		if phase == "payload" {
			record, factExists := fingerprintByDigest[want.SHA256]
			identity, identityErr := snapshotRegularDescriptorIdentity(file)
			if identityErr != nil {
				return identityErr
			}
			needsHash := false
			if fingerprint := record.Fingerprint; fingerprint != nil {
				contentMatch := identity.device == fingerprint.Device && identity.inode == fingerprint.Inode &&
					identity.size == fingerprint.Size && identity.modUnixNano == fingerprint.MTimeNano
				ctimeMatch := identity.changeUnixNano == fingerprint.CTimeNano
				if contentMatch && ctimeMatch {
					workmetrics.RecordStatHit(ctx)
				} else {
					// A fingerprint is only a fast cache key. Any stat drift falls
					// back to the package SHA-256 authority and self-heals the row.
					workmetrics.RecordStatMiss(ctx)
					needsHash = true
				}
			} else {
				workmetrics.RecordStatMiss(ctx)
				needsHash = true
			}
			if needsHash {
				digest, after, hashErr := digestPayloadDescriptor(ctx, file, identity)
				if hashErr != nil {
					return hashErr
				}
				if digest != want.SHA256 {
					return fmt.Errorf("%w: public payload checksum changed at %s", ErrIntegrity, relative)
				}
				identity = after
				authenticated[relative] = identity
				if factExists {
					backfill = append(backfill, state.PackageFact{PackageSHA256: want.SHA256, Fingerprint: packageFingerprint(identity)})
				}
			}
			identities[relative] = identity
			return nil
		}
		identity, err := snapshotRegularDescriptorIdentity(file)
		if err != nil {
			return err
		}
		digest, identity, err := digestRegularDescriptor(ctx, file, identity, func(read int64) {
			workmetrics.RecordMetadataRead(ctx, read)
		})
		if err != nil {
			return err
		}
		if digest != want.SHA256 {
			return fmt.Errorf("%w: public metadata checksum changed at %s", ErrIntegrity, relative)
		}
		identities[relative] = identity
		return nil
	}, nil)
	if err != nil {
		return nil, nil, err
	}
	if len(remaining) != 0 {
		missing := make([]string, 0, len(remaining))
		for path := range remaining {
			missing = append(missing, path)
		}
		sort.Strings(missing)
		return nil, nil, fmt.Errorf("%w: retained public delivery path is missing: %s", ErrIntegrity, missing[0])
	}
	return &publicGenerationSnapshot{Manifest: retained, Identities: identities, AuthenticatedPayloads: authenticated}, backfill, nil
}

func packageFingerprint(identity rootedRegularIdentity) *state.PackageFingerprint {
	return &state.PackageFingerprint{
		Device: identity.device, Inode: identity.inode, Size: identity.size,
		MTimeNano: identity.modUnixNano, CTimeNano: identity.changeUnixNano,
	}
}

// persistPublicPackageFingerprints reuses the post-normalization descriptor
// snapshot, avoiding a third Pool traversal. Only new or changed fingerprints
// are written; an unchanged warm build performs no package_facts UPDATEs.
func persistPublicPackageFingerprints(ctx context.Context, snapshot *publicGenerationSnapshot, store *state.Store) error {
	if snapshot == nil {
		return errors.New("managed: package fingerprint snapshot is unavailable")
	}
	if store.ReadOnly() {
		return nil
	}
	fingerprints, err := store.ListPackageFingerprints(ctx)
	if err != nil {
		return err
	}
	fingerprintByDigest := make(map[string]state.PackageFingerprintRecord, len(fingerprints))
	for _, fingerprint := range fingerprints {
		fingerprintByDigest[fingerprint.PackageSHA256] = fingerprint
	}
	updates := make([]state.PackageFact, 0)
	for _, file := range snapshot.Manifest {
		if file.Phase != "payload" {
			continue
		}
		stored, exists := fingerprintByDigest[file.SHA256]
		if !exists {
			continue
		}
		identity, exists := snapshot.Identities[file.Path]
		if !exists || !identity.valid(file.Size) {
			return fmt.Errorf("%w: final Pool fingerprint is unavailable for %s", ErrIntegrity, file.Path)
		}
		fingerprint := packageFingerprint(identity)
		if stored.Fingerprint != nil && *stored.Fingerprint == *fingerprint {
			continue
		}
		updates = append(updates, state.PackageFact{PackageSHA256: file.SHA256, Fingerprint: fingerprint})
	}
	return store.UpdatePackageFingerprints(ctx, updates)
}
