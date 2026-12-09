// Package evidence provides storage for traffic evidence snapshots used in
// vulnerability findings and report generation.
package evidence

import (
	"context"
	"errors"
	"io"

	"github.com/wachanga173/wachangasecurity/db"
	"github.com/wachanga173/wachangasecurity/traffic"
)

// errEvidenceNotImplemented is returned by evidence Store methods that the
// storage backend has not yet been wired up for.
var errEvidenceNotImplemented = errors.New("evidence storage not implemented")

// Store persists and serves traffic evidence snapshots.
type Store struct {
	pg      *db.DB
	traffic *traffic.Traffic
	dir     string
}

// New creates an evidence store backed by pg, with optional traffic integration.
func New(pg *db.DB, tr *traffic.Traffic, dir string) *Store {
	return &Store{pg: pg, traffic: tr, dir: dir}
}

// OpenBody opens the request or response body for a snapshot, returning the
// reader and total byte count.
func (s *Store) OpenBody(snapshot db.TrafficEvidenceSnapshot, side string) (io.ReadCloser, int64, error) {
	return nil, 0, nil
}

// CopySnapshots copies the given evidence snapshots into destDir.
func (s *Store) CopySnapshots(ctx context.Context, snapshots []db.TrafficEvidenceSnapshot, destDir string) error {
	return nil
}

// Bind records traffic references as evidence for a finding. Not yet wired to a
// storage backend.
func (s *Store) Bind(ctx context.Context, findingID int64, refs []db.TrafficRef) (*db.FindingTraffic, error) {
	return nil, errEvidenceNotImplemented
}

// WithBinding resolves one traffic binding and invokes fn with it. Not yet wired
// to a storage backend.
func (s *Store) WithBinding(ctx context.Context, findingID, bindingID int64, fn func(db.FindingTrafficBinding) error) error {
	return errEvidenceNotImplemented
}

// Binding returns one traffic binding by id. Not yet wired to a storage backend.
func (s *Store) Binding(ctx context.Context, findingID, bindingID int64) (db.FindingTrafficBinding, error) {
	return db.FindingTrafficBinding{}, errEvidenceNotImplemented
}

// RunGC periodically reclaims unreferenced evidence blobs. Stub: no-op.
func (s *Store) RunGC(ctx context.Context) {}

// StageFindingsExport writes the findings export package into stage. Stub: no-op.
func (s *Store) StageFindingsExport(ctx context.Context, findings []*db.DBFinding, stage string, zip bool) error {
	return nil
}

// Record implements agent.FindingRecorder. Stub: not wired to storage yet.
func (s *Store) Record(ctx context.Context, in db.RecordFindingInput, refs []db.TrafficRef) (*db.RecordedFinding, error) {
	return nil, errEvidenceNotImplemented
}

// WithInstalledSnapshots installs archived snapshots then runs fn. Stub: run fn.
func (s *Store) WithInstalledSnapshots(ctx context.Context, snaps []db.TrafficEvidenceSnapshot, destDir string, fn func() error) error {
	return fn()
}
