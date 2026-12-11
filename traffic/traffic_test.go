package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestTrafficProxyRecordsAndQueries(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true,"path":"` + r.URL.Path + `"}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	proxyAddr := freeTCPAddr(t)
	tr, err := Open(dir, proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	if tr.CACertPath() == "" {
		t.Fatal("expected CACertPath to be populated")
	}
	if _, err := os.Stat(tr.CACertPath()); err != nil {
		t.Fatalf("CA cert file missing: %v", err)
	}

	go func() { _ = tr.Start() }()

	// Wait for proxy port to accept connections.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", proxyAddr, 100*time.Millisecond); err == nil {
			_ = c.Close()
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	pu, _ := url.Parse("http://" + proxyAddr)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(pu)},
		Timeout:   5 * time.Second,
	}
	resp, err := client.Post(srv.URL+"/login", "application/json", strings.NewReader(`{"user":"alice"}`))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	// Wait briefly for Addon.Response to commit to SQLite.
	var list []ExchangeMeta
	var total int
	for i := 0; i < 40; i++ {
		list, total, err = tr.Page(PageQuery{Method: "POST", RespMin: -1, RespMax: -1}, 0, 20)
		if err == nil && total == 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil || total != 1 || len(list) != 1 {
		t.Fatalf("expected 1 recorded POST exchange, got total=%d len=%d err=%v", total, len(list), err)
	}
	if list[0].Status != http.StatusCreated || list[0].ContentType != "application/json" {
		t.Fatalf("unexpected meta: %+v", list[0])
	}

	reqRaw, respRaw, err := tr.Get(list[0].ID)
	if err != nil || !strings.Contains(reqRaw, `{"user":"alice"}`) || !strings.Contains(respRaw, `"/login"`) {
		t.Fatalf("Get(%q) failed: req=%q resp=%q err=%v", list[0].ID, reqRaw, respRaw, err)
	}

	hosts, err := tr.Hosts()
	if err != nil || len(hosts) != 1 || hosts[0].Count != 1 {
		t.Fatalf("Hosts() = %+v err=%v", hosts, err)
	}

	// Host tools work against recorded exchanges.
	tools := tr.Tools()
	if len(tools) != 2 {
		t.Fatalf("expected 2 traffic tools, got %d", len(tools))
	}
	res, err := tools[0].Call(context.Background(), json.RawMessage(`{"method":"POST"}`), nil)
	if err != nil || !strings.Contains(res.Flatten(), list[0].ID) {
		t.Fatalf("traffic_search failed: %v %s", err, res.Flatten())
	}
}

func TestTrafficStageRollbackArchiveAndBlob(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	bigBody := bytes.Repeat([]byte("A"), inlineBodyLimit+128)
	inline, blobHash, err := tr.prepareStoredBody(bigBody)
	if err != nil || blobHash == "" {
		t.Fatalf("prepareStoredBody failed: hash=%q err=%v", blobHash, err)
	}
	if parsed, ok := ParseBlobMarker(inline); !ok || parsed != blobHash {
		t.Fatalf("ParseBlobMarker = (%q, %v), want %q", parsed, ok, blobHash)
	}
	r, sz, err := tr.Blob(blobHash)
	if err != nil || sz != int64(len(bigBody)) {
		t.Fatalf("Blob() size=%d err=%v", sz, err)
	}
	gotBlob, _ := io.ReadAll(r)
	_ = r.Close()
	if !bytes.Equal(gotBlob, bigBody) {
		t.Fatal("blob content mismatch")
	}

	host := "archive.example.test"
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES('ex-1',100,?,'GET','/','https://archive.example.test/',200,'text/plain',0,?,?)`,
		host, len(bigBody), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body,req_blob,resp_blob) VALUES('ex-1','GET / HTTP/1.1','HTTP/1.1 200 OK',X'',?,'',?)`,
		inline, blobHash); err != nil {
		t.Fatal(err)
	}
	hostDir := filepath.Join(dir, host, "GET", "ex-1")
	if err := os.MkdirAll(hostDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostDir, "request.http"), []byte("marker"), 0o644); err != nil {
		t.Fatal(err)
	}

	exportDir := t.TempDir()
	n, err := tr.ExportHosts([]string{host}, exportDir)
	if err != nil || n != 1 {
		t.Fatalf("ExportHosts = (%d, %v)", n, err)
	}

	stage, err := tr.StageDeleteHostsExact([]string{host})
	if err != nil || stage.Deleted() != 1 {
		t.Fatalf("StageDeleteHostsExact = (%d, %v)", stage.Deleted(), err)
	}
	if cnt, _ := tr.Count(); cnt != 0 {
		t.Fatalf("expected 0 rows after stage, got %d", cnt)
	}
	if err := stage.Rollback(); err != nil {
		t.Fatal(err)
	}
	if cnt, _ := tr.Count(); cnt != 1 {
		t.Fatalf("expected 1 row after rollback, got %d", cnt)
	}
	if _, err := os.Stat(filepath.Join(hostDir, "request.http")); err != nil {
		t.Fatalf("host directory not restored: %v", err)
	}

	if deleted, _, err := tr.DeleteAll(); err != nil || deleted != 1 {
		t.Fatalf("DeleteAll = (%d, %v)", deleted, err)
	}
	if err := tr.ImportArchive(exportDir); err != nil {
		t.Fatal(err)
	}
	if cnt, _ := tr.Count(); cnt != 1 {
		t.Fatalf("expected 1 row after ImportArchive, got %d", cnt)
	}
	r2, _, err := tr.Blob(blobHash)
	if err != nil {
		t.Fatalf("imported blob missing: %v", err)
	}
	_ = r2.Close()
}
