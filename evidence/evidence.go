// Package evidence implements content-addressed HTTP traffic evidence storage,
// finding-to-traffic binding, archive/export packaging, and reference-counted GC.
package evidence

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wachanga173/wachangasecurity/db"
	"github.com/wachanga173/wachangasecurity/traffic"
)

const unreferencedGracePeriod = 24 * time.Hour

// Store persists and serves traffic evidence snapshots backed by PostgreSQL
// metadata and a content-addressed filesystem blob store.
type Store struct {
	pg      *db.DB
	traffic *traffic.Traffic
	dir     string
}

// New creates an evidence store backed by pg, with optional traffic integration.
func New(pg *db.DB, tr *traffic.Traffic, dir string) *Store {
	return &Store{pg: pg, traffic: tr, dir: dir}
}

func (s *Store) blobPath(dir, hash string) (string, error) {
	hash = strings.ToLower(strings.TrimSpace(hash))
	if !isHexSHA256(hash) {
		return "", fmt.Errorf("invalid evidence blob hash %q", hash)
	}
	return filepath.Join(dir, "blobs", hash[:2], hash+".bin"), nil
}

func writeBlobAtomic(dir, hash string, data []byte) error {
	hash = strings.ToLower(strings.TrimSpace(hash))
	if !isHexSHA256(hash) {
		return fmt.Errorf("invalid evidence blob hash %q", hash)
	}
	dst := filepath.Join(dir, "blobs", hash[:2], hash+".bin")
	if verifyFileHash(dst, hash, int64(len(data))) == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".blob-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func verifyFileHash(path, wantHash string, wantLen int64) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if wantLen >= 0 && st.Size() != wantLen {
		return fmt.Errorf("evidence blob size mismatch: got %d want %d", st.Size(), wantLen)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, wantHash) {
		return fmt.Errorf("evidence blob hash mismatch: got %s want %s", got, wantHash)
	}
	return nil
}

func copyVerifiedBlob(srcDir, dstDir, hash string, wantLen int64) (created bool, dstPath string, err error) {
	hash = strings.ToLower(strings.TrimSpace(hash))
	src, err := (&Store{}).blobPath(srcDir, hash)
	if err != nil {
		return false, "", err
	}
	if err := verifyFileHash(src, hash, wantLen); err != nil {
		return false, "", err
	}
	dst, err := (&Store{}).blobPath(dstDir, hash)
	if err != nil {
		return false, "", err
	}
	if verifyFileHash(dst, hash, wantLen) == nil {
		return false, dst, nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return false, "", err
	}
	in, err := os.Open(src)
	if err != nil {
		return false, "", err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".copy-*")
	if err != nil {
		return false, "", err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return false, "", err
	}
	if err := tmp.Close(); err != nil {
		return false, "", err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return false, "", err
	}
	cleanup = false
	return true, dst, nil
}

func (s *Store) resolveTrafficBody(inline []byte, blobCol string) ([]byte, error) {
	hash := strings.TrimSpace(blobCol)
	if hash == "" {
		if parsed, ok := traffic.ParseBlobMarker(inline); ok {
			hash = parsed
		}
	}
	if hash != "" {
		r, _, err := s.traffic.Blob(hash)
		if err != nil {
			return nil, fmt.Errorf("open traffic blob %s: %w", hash, err)
		}
		defer r.Close()
		return io.ReadAll(r)
	}
	return inline, nil
}

func (s *Store) prepareTrafficEvidence(refs []db.TrafficRef) ([]db.PreparedTrafficEvidence, error) {
	norm, err := db.NormalizeTrafficRefs(refs)
	if err != nil {
		return nil, err
	}
	if len(norm) == 0 {
		return nil, nil
	}
	if s.traffic == nil || s.traffic.DB() == nil {
		return nil, errors.New("traffic store is unavailable")
	}

	prepared := make([]db.PreparedTrafficEvidence, 0, len(norm))
	for _, ref := range norm {
		var ts int64
		var urlStr, method, contentType string
		var status int
		var reqLen, respLen int64
		var reqHead, respHead, reqBlob, respBlob string
		var reqInline, respInline []byte

		err := s.traffic.DB().QueryRow(`
			SELECT e.ts, e.url, e.method, e.status, e.content_type, e.req_len, e.resp_len,
			       COALESCE(b.req_head, ''), COALESCE(b.resp_head, ''),
			       COALESCE(b.req_body, X''), COALESCE(b.resp_body, X''),
			       COALESCE(b.req_blob, ''), COALESCE(b.resp_blob, '')
			FROM exchanges e
			LEFT JOIN exchange_bodies b ON b.id = e.id
			WHERE e.id = ?`, ref.TrafficID).Scan(
			&ts, &urlStr, &method, &status, &contentType, &reqLen, &respLen,
			&reqHead, &respHead, &reqInline, &respInline, &reqBlob, &respBlob,
		)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("traffic exchange %q not found", ref.TrafficID)
		}
		if err != nil {
			return nil, err
		}

		reqBytes, err := s.resolveTrafficBody(reqInline, reqBlob)
		if err != nil {
			return nil, err
		}
		respBytes, err := s.resolveTrafficBody(respInline, respBlob)
		if err != nil {
			return nil, err
		}

		reqSum := sha256.Sum256(reqBytes)
		respSum := sha256.Sum256(respBytes)
		reqHash := hex.EncodeToString(reqSum[:])
		respHash := hex.EncodeToString(respSum[:])

		if err := writeBlobAtomic(s.dir, reqHash, reqBytes); err != nil {
			return nil, err
		}
		if err := writeBlobAtomic(s.dir, respHash, respBytes); err != nil {
			return nil, err
		}

		snap := db.TrafficEvidenceSnapshot{
			SourceTrafficID: ref.TrafficID,
			CapturedAt:      ts,
			URL:             urlStr,
			Method:          method,
			Status:          status,
			ContentType:     contentType,
			ReqHead:         reqHead,
			RespHead:        respHead,
			ReqHash:         reqHash,
			RespHash:        respHash,
			ReqLen:          int64(len(reqBytes)),
			RespLen:         int64(len(respBytes)),
		}.Normalize()
		snap.ID = db.TrafficSnapshotID(snap)

		prepared = append(prepared, db.PreparedTrafficEvidence{
			Ref:      ref,
			Snapshot: snap,
		})
	}
	return prepared, nil
}

// OpenBody validates and opens the stored request or response body blob for snapshot.
// The returned ReadCloser is an *os.File positioned at offset 0 (implementing io.Seeker).
func (s *Store) OpenBody(snapshot db.TrafficEvidenceSnapshot, side string) (io.ReadCloser, int64, error) {
	var hash string
	var wantLen int64
	switch side {
	case "request":
		hash, wantLen = snapshot.ReqHash, snapshot.ReqLen
	case "response":
		hash, wantLen = snapshot.RespHash, snapshot.RespLen
	default:
		return nil, 0, fmt.Errorf("invalid evidence side %q", side)
	}
	p, err := s.blobPath(s.dir, hash)
	if err != nil {
		return nil, 0, err
	}
	if err := verifyFileHash(p, hash, wantLen); err != nil {
		return nil, 0, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, 0, err
	}
	return f, wantLen, nil
}

// Bind snapshots traffic references and attaches them to an existing finding.
func (s *Store) Bind(ctx context.Context, findingID int64, refs []db.TrafficRef) (*db.FindingTraffic, error) {
	prepared, err := s.prepareTrafficEvidence(refs)
	if err != nil {
		return nil, err
	}
	var out *db.FindingTraffic
	err = s.pg.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := db.LockFindingEvidenceTx(tx, findingID, nil); err != nil {
			return err
		}
		if err := db.AddFindingTrafficTx(tx, findingID, prepared); err != nil {
			return err
		}
		var e error
		out, e = db.FindingTrafficTx(tx, findingID)
		return e
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// WithBinding resolves one traffic binding under the evidence lock and invokes fn.
func (s *Store) WithBinding(ctx context.Context, findingID, bindingID int64, fn func(db.FindingTrafficBinding) error) error {
	return s.pg.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		ft, err := db.FindingTrafficTx(tx, findingID)
		if err != nil {
			return err
		}
		for _, b := range ft.Bindings {
			if b.ID == bindingID {
				return fn(b)
			}
		}
		return db.ErrEvidenceNotFound
	})
}

// Binding returns one traffic binding by id under the evidence lock, releasing
// the lock before callers stream body blobs.
func (s *Store) Binding(ctx context.Context, findingID, bindingID int64) (db.FindingTrafficBinding, error) {
	var found db.FindingTrafficBinding
	err := s.WithBinding(ctx, findingID, bindingID, func(b db.FindingTrafficBinding) error {
		found = b
		return nil
	})
	return found, err
}

// Record implements agent.FindingRecorder: atomically creates the finding,
// exploration node, notification event, and any bound traffic snapshots.
func (s *Store) Record(ctx context.Context, in db.RecordFindingInput, refs []db.TrafficRef) (*db.RecordedFinding, error) {
	prepared, err := s.prepareTrafficEvidence(refs)
	if err != nil {
		return nil, err
	}
	var out *db.RecordedFinding
	err = s.pg.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var e error
		out, e = db.RecordFindingTx(ctx, tx, in, prepared)
		return e
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// StageFindingsExport populates TrafficBindings on findings and, when
// includeBlobs is true, verifies and copies snapshot blobs into stageDir.
func (s *Store) StageFindingsExport(ctx context.Context, findings []*db.DBFinding, stageDir string, includeBlobs bool) error {
	if len(findings) == 0 {
		return nil
	}
	if s.pg != nil {
		err := s.pg.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
			for _, f := range findings {
				ft, err := db.FindingTrafficTx(tx, f.ID)
				if errors.Is(err, db.ErrFindingNotFound) {
					continue
				}
				if err != nil {
					return err
				}
				f.TrafficBindings = ft.Bindings
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	if !includeBlobs {
		return nil
	}
	for _, f := range findings {
		for _, b := range f.TrafficBindings {
			for _, pair := range []struct {
				hash string
				len  int64
			}{
				{b.Snapshot.ReqHash, b.Snapshot.ReqLen},
				{b.Snapshot.RespHash, b.Snapshot.RespLen},
			} {
				if _, _, err := copyVerifiedBlob(s.dir, stageDir, pair.hash, pair.len); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// CopySnapshots verifies and copies evidence snapshot blobs into destDir.
func (s *Store) CopySnapshots(ctx context.Context, snapshots []db.TrafficEvidenceSnapshot, destDir string) error {
	for _, snap := range snapshots {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		for _, pair := range []struct {
			hash string
			len  int64
		}{
			{snap.ReqHash, snap.ReqLen},
			{snap.RespHash, snap.RespLen},
		} {
			if _, _, err := copyVerifiedBlob(s.dir, destDir, pair.hash, pair.len); err != nil {
				return err
			}
		}
	}
	return nil
}

// WithInstalledSnapshots verifies and installs archived snapshot blobs into
// s.dir before invoking fn, rolling back newly installed blobs if fn fails.
func (s *Store) WithInstalledSnapshots(ctx context.Context, snapshots []db.TrafficEvidenceSnapshot, srcDir string, fn func() error) error {
	var installed []string
	rollback := func() {
		for _, p := range installed {
			_ = os.Remove(p)
		}
	}
	for _, snap := range snapshots {
		if ctx.Err() != nil {
			rollback()
			return ctx.Err()
		}
		for _, pair := range []struct {
			hash string
			len  int64
		}{
			{snap.ReqHash, snap.ReqLen},
			{snap.RespHash, snap.RespLen},
		} {
			created, dstPath, err := copyVerifiedBlob(srcDir, s.dir, pair.hash, pair.len)
			if err != nil {
				// If the archive omitted a blob that is already validly present in s.dir, accept it.
				if p, pErr := s.blobPath(s.dir, pair.hash); pErr == nil && verifyFileHash(p, pair.hash, pair.len) == nil {
					continue
				}
				rollback()
				return err
			}
			if created {
				installed = append(installed, dstPath)
			}
		}
	}
	if err := fn(); err != nil {
		rollback()
		return err
	}
	return nil
}

// Collect marks unreferenced snapshots, deletes snapshots past the grace period
// relative to now, and removes orphaned blob files under the evidence lock.
func (s *Store) Collect(ctx context.Context, now time.Time) error {
	if s.pg == nil {
		return nil
	}
	cutoff := now.Add(-unreferencedGracePeriod).UTC()
	return s.pg.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			UPDATE traffic_evidence_snapshots s
			SET unreferenced_at = now()
			WHERE s.unreferenced_at IS NULL
			  AND NOT EXISTS (SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id = s.id)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM traffic_evidence_snapshots s
			WHERE s.unreferenced_at IS NOT NULL
			  AND s.unreferenced_at <= $1
			  AND NOT EXISTS (SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id = s.id)`, cutoff); err != nil {
			return err
		}
		keep := map[string]bool{}
		rows, err := tx.QueryContext(ctx, `SELECT req_hash, resp_hash FROM traffic_evidence_snapshots`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var reqHash, respHash string
			if err := rows.Scan(&reqHash, &respHash); err != nil {
				_ = rows.Close()
				return err
			}
			keep[strings.ToLower(reqHash)] = true
			keep[strings.ToLower(respHash)] = true
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		_ = rows.Close()

		blobRoot := filepath.Join(s.dir, "blobs")
		if _, err := os.Stat(blobRoot); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return filepath.Walk(blobRoot, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return nil
			}
			hash := strings.ToLower(strings.TrimSuffix(info.Name(), ".bin"))
			if !keep[hash] {
				_ = os.Remove(path)
			}
			return nil
		})
	})
}

// RunGC periodically collects expired unreferenced evidence snapshots until ctx is done.
func (s *Store) RunGC(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.Collect(ctx, time.Now()); err != nil && !errors.Is(err, context.Canceled) {
				log.Printf("[evidence] gc: %v", err)
			}
		}
	}
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
