// SPDX-License-Identifier: AGPL-3.0-or-later

package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/ihfans/AntTechGuardian/internal/archivehash"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/storage/queries"
)

// metaPackageHashes is the metadata key that says how the tables of package
// hashes were filled. packageHashIndex changes when the same records would
// give other rows; older databases are then filled again when they are opened
// for writing.
const (
	metaPackageHashes = "package_hash_index"
	packageHashIndex  = "1"
)

// hashBatch is the number of digests in one query.
const hashBatch = 500

// putPackageHashes stores the hashes of package files in the original record
// of a malicious package. key is the key of the record.
func putPackageHashes(ctx context.Context, q *queries.Queries, key string, raw []byte) error {
	files, complete := archivehash.Recorded(raw)
	for f, digests := range files {
		for _, d := range digests {
			if err := q.InsertPackageHash(ctx, queries.InsertPackageHashParams{
				Algorithm: d.Algorithm, Digest: d.Hex, AdvisoryID: key,
				Ecosystem: string(f.Ecosystem), Name: f.Package, File: f.Name,
			}); err != nil {
				return err
			}
		}
	}
	if !complete {
		return q.InsertPackageHashUnread(ctx, key)
	}
	return nil
}

// hasPackageHashIndex reports whether the package hashes of every stored
// record are in their tables.
func hasPackageHashIndex(ctx context.Context, q *queries.Queries) (bool, error) {
	v, err := q.GetMetadata(ctx, metaPackageHashes)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return v == packageHashIndex, classify(err)
}

// indexPackageHashes fills the tables of package hashes from the stored
// records, unless that was done.
func (s *Store) indexPackageHashes(ctx context.Context) (retErr error) {
	// Usually there is nothing to do, and no need to wait for the write lock.
	if done, err := hasPackageHashIndex(ctx, queries.New(s.write)); err != nil || done {
		return err
	}
	tx, err := s.write.BeginTx(ctx, nil)
	if err != nil {
		return classify(fmt.Errorf("begin write transaction: %w", err))
	}
	defer func() {
		if retErr != nil {
			_ = tx.Rollback()
		}
	}()
	q := queries.New(tx)
	if done, err := hasPackageHashIndex(ctx, q); err != nil {
		return err
	} else if done {
		return tx.Rollback()
	}
	if err := errors.Join(q.DeletePackageHashes(ctx), q.DeletePackageHashesUnread(ctx)); err != nil {
		return classify(err)
	}
	keys, err := q.ListMaliciousWithPackageHashes(ctx)
	if err != nil {
		return classify(err)
	}
	for _, key := range keys {
		raw, err := q.GetAdvisoryRaw(ctx, key)
		if err != nil {
			return classify(err)
		}
		if err := putPackageHashes(ctx, q, key, raw); err != nil {
			return classify(fmt.Errorf("package hashes of %s: %w", key, err))
		}
	}
	if err := q.SetMetadata(ctx, queries.SetMetadataParams{Key: metaPackageHashes, Value: packageHashIndex}); err != nil {
		return classify(err)
	}
	return classify(tx.Commit())
}

// ArchivesByDigest returns the package files with one of the digests that
// advisories about malicious packages record, whatever the name of the
// package. Withdrawn advisories are left out. The result is ordered by
// algorithm, digest and advisory.
func (s *Store) ArchivesByDigest(ctx context.Context, digests []archivehash.Digest) ([]archivehash.Record, error) {
	byAlgorithm := map[string][]string{}
	for _, d := range digests {
		byAlgorithm[d.Algorithm] = append(byAlgorithm[d.Algorithm], d.Hex)
	}
	var out []archivehash.Record
	err := s.view(ctx, func(q *queries.Queries) error {
		loaded := map[string]*domain.Advisory{}
		for _, algorithm := range archivehash.Algorithms {
			for list := byAlgorithm[algorithm]; len(list) > 0; list = list[min(hashBatch, len(list)):] {
				rows, err := q.ListPackageHashes(ctx, queries.ListPackageHashesParams{
					Algorithm: algorithm, Digests: list[:min(hashBatch, len(list))],
				})
				if err != nil {
					return err
				}
				for _, r := range rows {
					adv := loaded[r.AdvisoryID]
					if adv == nil {
						if adv, err = load(ctx, q, r.AdvisoryID); err != nil {
							return err
						}
						loaded[r.AdvisoryID] = adv
					}
					out = append(out, archivehash.Record{
						File:     archivehash.File{Ecosystem: domain.Ecosystem(r.Ecosystem), Package: r.Name, Name: r.File},
						Digest:   archivehash.Digest{Algorithm: algorithm, Hex: r.Digest},
						Advisory: adv,
					})
				}
			}
		}
		return nil
	})
	return out, err
}

// PackageHashCounts returns how many records that were not withdrawn have
// hashes of malicious package files, and how many have some that could not be
// read.
func (s *Store) PackageHashCounts(ctx context.Context) (records, unread int64, _ error) {
	err := s.view(ctx, func(q *queries.Queries) error {
		var err error
		if records, err = q.CountPackageHashRecords(ctx); err != nil {
			return err
		}
		unread, err = q.CountPackageHashUnread(ctx)
		return err
	})
	return records, unread, err
}
