package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/wachanga173/wachangasecurity/db"
	"github.com/wachanga173/wachangasecurity/traffic"
)

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestOpenBodyVerifiesIntegrityAndSeek(t *testing.T) {
	dir := t.TempDir()
	store := New(nil, nil, dir)
	req := []byte("hello=world")
	resp := []byte("response-payload")
	snap := db.TrafficEvidenceSnapshot{
		SourceTrafficID: "ex-1",
		URL:             "https://example.test/api",
		Method:          "POST",
		Status:          200,
		ReqHead:         "POST /api HTTP/1.1",
		RespHead:        "HTTP/1.1 200 OK",
		ReqHash:         sha256Hex(req),
		RespHash:        sha256Hex(resp),
		ReqLen:          int64(len(req)),
		RespLen:         int64(len(resp)),
	}
	if err := writeBlobAtomic(dir, snap.ReqHash, req); err != nil {
		t.Fatal(err)
	}
	if err := writeBlobAtomic(dir, snap.RespHash, resp); err != nil {
		t.Fatal(err)
	}

	r, length, err := store.OpenBody(snap, "response")
	if err != nil || length != int64(len(resp)) {
		t.Fatalf("OpenBody(response) = (%d, %v)", length, err)
	}
	if _, ok := r.(io.Seeker); !ok {
		_ = r.Close()
		t.Fatal("OpenBody reader must implement io.Seeker")
	}
	got, _ := io.ReadAll(r)
	_ = r.Close()
	if !bytes.Equal(got, resp) {
		t.Fatalf("got %q, want %q", got, resp)
	}

	// Corrupt blob on disk must be rejected by OpenBody and CopySnapshots.
	corruptPath := filepath.Join(dir, "blobs", snap.RespHash[:2], snap.RespHash+".bin")
	if err := os.WriteFile(corruptPath, []byte("corrupt-payload!"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.OpenBody(snap, "response"); err == nil {
		t.Fatal("expected OpenBody to reject corrupt blob")
	}
	if err := store.CopySnapshots(context.Background(), []db.TrafficEvidenceSnapshot{snap}, t.TempDir()); err == nil {
		t.Fatal("expected CopySnapshots to reject corrupt blob")
	}
}

func TestWithInstalledSnapshotsRollsBackOnlyNewBlobs(t *testing.T) {
	liveDir := t.TempDir()
	archiveDir := t.TempDir()
	store := New(nil, nil, liveDir)

	existingData := []byte("shared-existing-blob")
	newData := []byte("newly-restored-blob")
	existingHash := sha256Hex(existingData)
	newHash := sha256Hex(newData)

	if err := writeBlobAtomic(liveDir, existingHash, existingData); err != nil {
		t.Fatal(err)
	}
	if err := writeBlobAtomic(archiveDir, existingHash, existingData); err != nil {
		t.Fatal(err)
	}
	if err := writeBlobAtomic(archiveDir, newHash, newData); err != nil {
		t.Fatal(err)
	}

	snap := db.TrafficEvidenceSnapshot{
		ReqHash:  existingHash,
		RespHash: newHash,
		ReqLen:   int64(len(existingData)),
		RespLen:  int64(len(newData)),
	}

	wantErr := errors.New("simulated db restore failure")
	err := store.WithInstalledSnapshots(context.Background(), []db.TrafficEvidenceSnapshot{snap}, archiveDir, func() error {
		return wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("got err=%v, want %v", err, wantErr)
	}
	// Pre-existing shared blob must remain intact; newly installed blob must be rolled back.
	if _, err := os.Stat(filepath.Join(liveDir, "blobs", existingHash[:2], existingHash+".bin")); err != nil {
		t.Fatalf("pre-existing shared blob was removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(liveDir, "blobs", newHash[:2], newHash+".bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("newly installed blob was not rolled back: %v", err)
	}

	// Retry succeeds and retains both blobs.
	if err := store.WithInstalledSnapshots(context.Background(), []db.TrafficEvidenceSnapshot{snap}, archiveDir, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(liveDir, "blobs", newHash[:2], newHash+".bin")); err != nil {
		t.Fatalf("restored blob missing after retry: %v", err)
	}
}

func TestPrepareTrafficEvidenceReadsSQLiteAndBlobs(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	reqBody := []byte("req=1")
	respBody := []byte("resp=ok")
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES('tx-1',1234,'example.test','POST','/submit','https://example.test/submit',200,'text/plain',?,?, '')`, len(reqBody), len(respBody)); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body)
VALUES('tx-1','POST /submit HTTP/1.1','HTTP/1.1 200 OK',?,?)`, reqBody, respBody); err != nil {
		t.Fatal(err)
	}

	store := New(nil, tr, t.TempDir())
	prepared, err := store.prepareTrafficEvidence([]db.TrafficRef{{TrafficID: "tx-1", Role: "proof", Note: "poc"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(prepared) != 1 {
		t.Fatalf("got %d prepared items, want 1", len(prepared))
	}
	snap := prepared[0].Snapshot
	if snap.ID == "" || snap.ReqHash != sha256Hex(reqBody) || snap.RespHash != sha256Hex(respBody) {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	r, n, err := store.OpenBody(snap, "request")
	if err != nil || n != int64(len(reqBody)) {
		t.Fatalf("OpenBody(request) = (%d, %v)", n, err)
	}
	got, _ := io.ReadAll(r)
	_ = r.Close()
	if !bytes.Equal(got, reqBody) {
		t.Fatalf("got %q, want %q", got, reqBody)
	}
}
