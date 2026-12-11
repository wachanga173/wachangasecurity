// Package traffic implements the recording HTTP/HTTPS MITM proxy, SQLite
// exchange index, body blob store, host tools, and archive/delete staging.
package traffic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lqqyt2423/go-mitmproxy/proxy"
	_ "modernc.org/sqlite"
	"wachanga/norma/permission"
	actool "wachanga/norma/tool"
)

const inlineBodyLimit = 1 << 20 // 1 MiB inline threshold in SQLite; larger bodies spill to blobs/

var (
	exchangeSeq uint64
	stageSeq    uint64
)

// ExchangeMeta is a lightweight index of one captured HTTP exchange.
type ExchangeMeta struct {
	ID          string `json:"id"`
	TS          int64  `json:"ts"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	RespLen     int    `json:"resp_len"`
}

// HostCount reports one recorded host and its captured exchange count.
type HostCount struct {
	Host  string `json:"host"`
	Count int    `json:"count"`
}

// PageQuery describes a filtered, paginated query over captured exchanges.
type PageQuery struct {
	Host    string
	Method  string
	Query   string
	Body    string
	Path    string
	Status  string
	RespMin int64
	RespMax int64
	Sort    string
	Order   string
}

type stagedExchangeRow struct {
	ID          string `json:"id"`
	TS          int64  `json:"ts"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URLTemplate string `json:"url_template"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	ReqLen      int64  `json:"req_len"`
	RespLen     int64  `json:"resp_len"`
	Path        string `json:"path"`
	ReqHead     string `json:"req_head"`
	RespHead    string `json:"resp_head"`
	ReqBody     []byte `json:"req_body"`
	RespBody    []byte `json:"resp_body"`
	ReqBlob     string `json:"req_blob"`
	RespBlob    string `json:"resp_blob"`
}

type stageMeta struct {
	JobID  int64    `json:"job_id"`
	TaskID int64    `json:"task_id"`
	Hosts  []string `json:"hosts"`
	Count  int64    `json:"count"`
}

// HostDeleteStage is a staged deletion of traffic for one or more hosts,
// committed or rolled back together with the enclosing task operation.
type HostDeleteStage struct {
	traffic  *Traffic
	stageDir string
	meta     stageMeta
	done     bool
}

// Commit finalizes the staged deletion and removes staged backups.
func (s *HostDeleteStage) Commit() error {
	if s == nil || s.traffic == nil || s.done || s.stageDir == "" {
		return nil
	}
	s.done = true
	if err := os.RemoveAll(s.stageDir); err != nil {
		return err
	}
	s.traffic.pruneOrphanBlobs()
	return nil
}

// Rollback restores any staged traffic rows and directory trees.
func (s *HostDeleteStage) Rollback() error {
	if s == nil || s.traffic == nil || s.done || s.stageDir == "" {
		return nil
	}
	s.done = true
	s.traffic.mu.Lock()
	defer s.traffic.mu.Unlock()

	if err := s.traffic.restoreStagedRowsLocked(s.stageDir); err != nil {
		return err
	}
	treesDir := filepath.Join(s.stageDir, "trees")
	if entries, err := os.ReadDir(treesDir); err == nil {
		for _, entry := range entries {
			src := filepath.Join(treesDir, entry.Name())
			dst := filepath.Join(s.traffic.dir, entry.Name())
			if err := movePath(src, dst); err != nil {
				return err
			}
		}
	}
	return os.RemoveAll(s.stageDir)
}

// Deleted reports how many exchanges the staged deletion removed.
func (s *HostDeleteStage) Deleted() int64 {
	if s == nil {
		return 0
	}
	return s.meta.Count
}

// Traffic is the recording MITM proxy and SQLite exchange store.
type Traffic struct {
	dir       string
	proxyAddr string
	caCert    string
	db        *sql.DB
	proxy     *proxy.Proxy

	mu       sync.Mutex
	upstream *url.URL
	closed   bool
}

// Open creates or opens a traffic store at dir and prepares the recording proxy.
func Open(dir, proxyAddr string) (*Traffic, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	for _, sub := range []string{"_ca", "blobs", ".stage"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			return nil, err
		}
	}
	dbPath := filepath.Join(dir, "traffic.db")
	db, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	if err := initTrafficSchema(db); err != nil {
		_ = db.Close()
		return nil, err
	}

	t := &Traffic{
		dir:       dir,
		proxyAddr: proxyAddr,
		db:        db,
	}
	if proxyAddr != "" {
		caDir := filepath.Join(dir, "_ca")
		p, err := proxy.NewProxy(&proxy.Options{
			Addr:              proxyAddr,
			CaRootPath:        caDir,
			StreamLargeBodies: 16 << 20,
			SslInsecure:       true,
		})
		if err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("init mitmproxy: %w", err)
		}
		p.SetUpstreamProxy(func(_ *http.Request) (*url.URL, error) {
			t.mu.Lock()
			u := t.upstream
			t.mu.Unlock()
			return u, nil
		})
		p.AddAddon(&recordingAddon{t: t})
		t.proxy = p
		caPem := filepath.Join(caDir, "mitmproxy-ca-cert.pem")
		if _, err := os.Stat(caPem); err == nil {
			t.caCert = caPem
		}
	}
	return t, nil
}

func initTrafficSchema(db *sql.DB) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS exchanges (
	id TEXT PRIMARY KEY,
	ts INTEGER NOT NULL,
	host TEXT NOT NULL,
	method TEXT NOT NULL,
	url_template TEXT NOT NULL DEFAULT '',
	url TEXT NOT NULL,
	status INTEGER NOT NULL,
	content_type TEXT NOT NULL DEFAULT '',
	req_len INTEGER NOT NULL DEFAULT 0,
	resp_len INTEGER NOT NULL DEFAULT 0,
	path TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_exchanges_host_ts ON exchanges(host, ts DESC);
CREATE INDEX IF NOT EXISTS idx_exchanges_ts ON exchanges(ts DESC);
CREATE TABLE IF NOT EXISTS exchange_bodies (
	id TEXT PRIMARY KEY,
	req_head TEXT NOT NULL DEFAULT '',
	resp_head TEXT NOT NULL DEFAULT '',
	req_body BLOB NOT NULL DEFAULT X'',
	resp_body BLOB NOT NULL DEFAULT X'',
	req_blob TEXT NOT NULL DEFAULT '',
	resp_blob TEXT NOT NULL DEFAULT ''
);`
	_, err := db.Exec(ddl)
	return err
}

// Start begins serving the recording proxy until Close is called.
func (t *Traffic) Start() error {
	if t.proxy == nil {
		return nil
	}
	err := t.proxy.Start()
	if err != nil && errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// ProxyAddr returns the configured proxy listen address.
func (t *Traffic) ProxyAddr() string { return t.proxyAddr }

// CACertPath returns the path to the MITM CA certificate PEM file.
func (t *Traffic) CACertPath() string { return t.caCert }

// ValidateProxyURL validates an upstream proxy URL (empty = direct).
func ValidateProxyURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid proxy URL: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return fmt.Errorf("unsupported proxy scheme %q (expected http, https, socks5, or socks5h)", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("proxy URL missing host")
	}
	return nil
}

// SetUpstreamProxy configures the upstream egress proxy (empty = direct).
func (t *Traffic) SetUpstreamProxy(raw string) error {
	raw = strings.TrimSpace(raw)
	if err := ValidateProxyURL(raw); err != nil {
		return err
	}
	var parsed *url.URL
	if raw != "" {
		u, err := url.Parse(raw)
		if err != nil {
			return err
		}
		parsed = u
	}
	t.mu.Lock()
	t.upstream = parsed
	t.mu.Unlock()
	return nil
}

// Close stops the proxy server and closes the SQLite database.
func (t *Traffic) Close() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	p := t.proxy
	db := t.db
	t.mu.Unlock()

	if p != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = p.Shutdown(ctx)
		cancel()
	}
	if db != nil {
		_ = db.Close()
	}
}

// DB returns the underlying SQLite database handle.
func (t *Traffic) DB() *sql.DB { return t.db }

type recordingAddon struct {
	proxy.BaseAddon
	t *Traffic
}

func (a *recordingAddon) Response(f *proxy.Flow) {
	if f == nil || f.Request == nil || f.Response == nil {
		return
	}
	a.t.recordFlow(f)
}

func (t *Traffic) recordFlow(f *proxy.Flow) {
	req := f.Request
	resp := f.Response
	if req == nil || resp == nil || req.URL == nil {
		return
	}
	now := time.Now().UTC()
	id := fmt.Sprintf("%d-%06d", now.UnixMilli(), atomic.AddUint64(&exchangeSeq, 1))
	host := req.URL.Hostname()
	if host == "" {
		host = req.URL.Host
	}
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	rawURL := req.URL.String()
	urlTemplate := req.URL.Path
	if urlTemplate == "" {
		urlTemplate = "/"
	}
	contentType := resp.Header.Get("Content-Type")
	if i := strings.IndexByte(contentType, ';'); i >= 0 {
		contentType = strings.TrimSpace(contentType[:i])
	}

	reqHead := formatRequestHead(req)
	respHead := formatResponseHead(resp)
	reqBody := req.Body
	respBody := resp.Body
	if len(respBody) == 0 && resp.BodyReader != nil {
		if b, err := io.ReadAll(io.LimitReader(resp.BodyReader, 16<<20)); err == nil {
			respBody = b
		}
	}

	reqInline, reqBlob, err := t.prepareStoredBody(reqBody)
	if err != nil {
		return
	}
	respInline, respBlob, err := t.prepareStoredBody(respBody)
	if err != nil {
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.db == nil {
		return
	}
	tx, err := t.db.Begin()
	if err != nil {
		return
	}
	defer tx.Rollback() //nolint:errcheck

	if _, err := tx.Exec(
		`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		id, now.Unix(), host, method, urlTemplate, rawURL, resp.StatusCode, contentType, len(reqBody), len(respBody), "",
	); err != nil {
		return
	}
	if _, err := tx.Exec(
		`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body,req_blob,resp_blob) VALUES(?,?,?,?,?,?,?)`,
		id, reqHead, respHead, reqInline, respInline, reqBlob, respBlob,
	); err != nil {
		return
	}
	_ = tx.Commit()
}

func (t *Traffic) prepareStoredBody(body []byte) (inline []byte, blobHash string, err error) {
	if len(body) <= inlineBodyLimit {
		return body, "", nil
	}
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	if err := t.writeBlob(hash, body); err != nil {
		return nil, "", err
	}
	preview := body
	if len(preview) > 4096 {
		preview = preview[:4096]
	}
	marker := fmt.Sprintf("%s\n\n@blob sha256:%s (%d bytes)", string(preview), hash, len(body))
	return []byte(marker), hash, nil
}

func (t *Traffic) blobPath(hash string) string {
	return filepath.Join(t.dir, "blobs", hash[:2], hash+".bin")
}

func (t *Traffic) writeBlob(hash string, data []byte) error {
	if !isHexSHA256(hash) {
		return fmt.Errorf("invalid blob hash %q", hash)
	}
	dst := t.blobPath(hash)
	if _, err := os.Stat(dst); err == nil {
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

func formatRequestHead(req *proxy.Request) string {
	var b strings.Builder
	proto := req.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	target := "/"
	if req.URL != nil {
		target = req.URL.RequestURI()
		if target == "" {
			target = "/"
		}
	}
	fmt.Fprintf(&b, "%s %s %s\r\n", req.Method, target, proto)
	if req.URL != nil && req.Header.Get("Host") == "" && req.URL.Host != "" {
		fmt.Fprintf(&b, "Host: %s\r\n", req.URL.Host)
	}
	writeSortedHeaders(&b, req.Header)
	return strings.TrimRight(b.String(), "\r\n")
}

func formatResponseHead(resp *proxy.Response) string {
	var b strings.Builder
	statusText := http.StatusText(resp.StatusCode)
	if statusText != "" {
		fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", resp.StatusCode, statusText)
	} else {
		fmt.Fprintf(&b, "HTTP/1.1 %d\r\n", resp.StatusCode)
	}
	writeSortedHeaders(&b, resp.Header)
	return strings.TrimRight(b.String(), "\r\n")
}

func writeSortedHeaders(b *strings.Builder, h http.Header) {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range h[k] {
			fmt.Fprintf(b, "%s: %s\r\n", k, v)
		}
	}
}

func buildPageWhere(q PageQuery) (string, []any, bool) {
	var conds []string
	var args []any
	joinBody := false
	if s := strings.TrimSpace(q.Host); s != "" {
		conds = append(conds, "LOWER(e.host) LIKE ?")
		args = append(args, "%"+strings.ToLower(s)+"%")
	}
	if s := strings.TrimSpace(q.Method); s != "" {
		conds = append(conds, "UPPER(e.method) = ?")
		args = append(args, strings.ToUpper(s))
	}
	if s := strings.TrimSpace(q.Path); s != "" {
		conds = append(conds, "LOWER(e.url) LIKE ?")
		args = append(args, "%"+strings.ToLower(s)+"%")
	}
	if s := strings.TrimSpace(q.Query); s != "" {
		pat := "%" + strings.ToLower(s) + "%"
		conds = append(conds, "(LOWER(e.url) LIKE ? OR LOWER(e.host) LIKE ? OR LOWER(e.method) LIKE ? OR LOWER(e.content_type) LIKE ?)")
		args = append(args, pat, pat, pat, pat)
	}
	if s := strings.TrimSpace(q.Status); s != "" {
		ls := strings.ToLower(s)
		if len(ls) == 3 && strings.HasSuffix(ls, "xx") && ls[0] >= '1' && ls[0] <= '5' {
			base := int(ls[0]-'0') * 100
			conds = append(conds, "(e.status >= ? AND e.status < ?)")
			args = append(args, base, base+100)
		} else if code, err := strconv.Atoi(ls); err == nil {
			conds = append(conds, "e.status = ?")
			args = append(args, code)
		}
	}
	if q.RespMin >= 0 {
		conds = append(conds, "e.resp_len >= ?")
		args = append(args, q.RespMin)
	}
	if q.RespMax >= 0 {
		conds = append(conds, "e.resp_len <= ?")
		args = append(args, q.RespMax)
	}
	if s := strings.TrimSpace(q.Body); s != "" {
		joinBody = true
		pat := "%" + strings.ToLower(s) + "%"
		conds = append(conds, "(LOWER(b.req_head) LIKE ? OR LOWER(b.resp_head) LIKE ? OR LOWER(CAST(b.req_body AS TEXT)) LIKE ? OR LOWER(CAST(b.resp_body AS TEXT)) LIKE ?)")
		args = append(args, pat, pat, pat, pat)
	}
	if len(conds) == 0 {
		return "", nil, joinBody
	}
	return " WHERE " + strings.Join(conds, " AND "), args, joinBody
}

// Page returns a filtered, paginated list of exchange metadata plus total matches.
func (t *Traffic) Page(q PageQuery, page, size int) ([]ExchangeMeta, int, error) {
	if page < 0 {
		page = 0
	}
	if size <= 0 {
		size = 100
	}
	if size > 500 {
		size = 500
	}
	where, args, joinBody := buildPageWhere(q)
	from := "FROM exchanges e"
	if joinBody {
		from += " LEFT JOIN exchange_bodies b ON b.id = e.id"
	}

	var total int
	if err := t.db.QueryRow("SELECT COUNT(*) "+from+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	sortCol := "e.ts"
	switch strings.ToLower(strings.TrimSpace(q.Sort)) {
	case "status":
		sortCol = "e.status"
	case "resp_len":
		sortCol = "e.resp_len"
	case "method":
		sortCol = "e.method"
	case "host":
		sortCol = "e.host"
	}
	dir := "DESC"
	if strings.EqualFold(strings.TrimSpace(q.Order), "asc") {
		dir = "ASC"
	}

	querySQL := fmt.Sprintf(
		`SELECT e.id, e.ts, e.host, e.method, e.url, e.status, e.content_type, e.resp_len %s%s ORDER BY %s %s, e.id %s LIMIT ? OFFSET ?`,
		from, where, sortCol, dir, dir,
	)
	qArgs := append(append([]any{}, args...), size, page*size)
	rows, err := t.db.Query(querySQL, qArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]ExchangeMeta, 0)
	for rows.Next() {
		var m ExchangeMeta
		if err := rows.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URL, &m.Status, &m.ContentType, &m.RespLen); err != nil {
			return nil, 0, err
		}
		out = append(out, m)
	}
	return out, total, rows.Err()
}

// Count returns the total number of captured exchanges.
func (t *Traffic) Count() (int, error) {
	var n int
	err := t.db.QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&n)
	return n, err
}

// Hosts returns distinct recorded hosts ordered by exchange count descending.
func (t *Traffic) Hosts() ([]HostCount, error) {
	rows, err := t.db.Query(`SELECT host, COUNT(*) FROM exchanges GROUP BY host ORDER BY COUNT(*) DESC, host ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]HostCount, 0)
	for rows.Next() {
		var hc HostCount
		if err := rows.Scan(&hc.Host, &hc.Count); err != nil {
			return nil, err
		}
		out = append(out, hc)
	}
	return out, rows.Err()
}

// Get returns the formatted request and response (head + inline body) for one exchange.
func (t *Traffic) Get(id string) (string, string, error) {
	var reqHead, respHead string
	var reqBody, respBody []byte
	err := t.db.QueryRow(`SELECT req_head, resp_head, req_body, resp_body FROM exchange_bodies WHERE id = ?`, id).
		Scan(&reqHead, &respHead, &reqBody, &respBody)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", fmt.Errorf("exchange %q not found", id)
	}
	if err != nil {
		return "", "", err
	}
	return joinHeadBody(reqHead, reqBody), joinHeadBody(respHead, respBody), nil
}

func joinHeadBody(head string, body []byte) string {
	head = strings.TrimRight(head, "\r\n")
	if len(body) == 0 {
		return head
	}
	return head + "\r\n\r\n" + string(body)
}

// Blob opens an oversized body stored by SHA-256 hash.
func (t *Traffic) Blob(hash string) (io.ReadCloser, int64, error) {
	hash = strings.ToLower(strings.TrimSpace(hash))
	if !isHexSHA256(hash) {
		return nil, 0, fmt.Errorf("invalid blob hash %q", hash)
	}
	p := t.blobPath(hash)
	f, err := os.Open(p)
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	return f, st.Size(), nil
}

// DeleteHost removes all exchanges whose host contains substr and cleans up
// matching host directories and unreferenced blobs.
func (t *Traffic) DeleteHost(substr string) (int64, error) {
	substr = strings.TrimSpace(substr)
	if substr == "" {
		return 0, errors.New("missing host")
	}
	rows, err := t.db.Query(`SELECT DISTINCT host FROM exchanges WHERE LOWER(host) LIKE ?`, "%"+strings.ToLower(substr)+"%")
	if err != nil {
		return 0, err
	}
	var hosts []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			_ = rows.Close()
			return 0, err
		}
		hosts = append(hosts, h)
	}
	_ = rows.Close()
	if len(hosts) == 0 {
		return 0, nil
	}
	return t.DeleteHostsExact(hosts)
}

// DeleteHostsExact removes traffic for the exact host list.
func (t *Traffic) DeleteHostsExact(hosts []string) (int64, error) {
	stage, err := t.StageDeleteHostsExact(hosts)
	if err != nil {
		return 0, err
	}
	n := stage.Deleted()
	if err := stage.Commit(); err != nil {
		return n, err
	}
	return n, nil
}

// DeleteAll removes every recorded exchange, vacumns the index, and returns
// deleted exchange count plus reclaimed index bytes.
func (t *Traffic) DeleteAll() (int64, int64, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	dbPath := filepath.Join(t.dir, "traffic.db")
	var before int64
	if st, err := os.Stat(dbPath); err == nil {
		before = st.Size()
	}
	var count int64
	if err := t.db.QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&count); err != nil {
		return 0, 0, err
	}
	tx, err := t.db.Begin()
	if err != nil {
		return 0, 0, err
	}
	if _, err := tx.Exec(`DELETE FROM exchange_bodies`); err != nil {
		_ = tx.Rollback()
		return 0, 0, err
	}
	if _, err := tx.Exec(`DELETE FROM exchanges`); err != nil {
		_ = tx.Rollback()
		return 0, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	_, _ = t.db.Exec(`VACUUM`)
	_ = os.RemoveAll(filepath.Join(t.dir, "blobs"))
	_ = os.MkdirAll(filepath.Join(t.dir, "blobs"), 0o755)
	if entries, err := os.ReadDir(t.dir); err == nil {
		for _, e := range entries {
			if e.IsDir() && e.Name() != "_ca" && e.Name() != "blobs" && e.Name() != ".stage" {
				_ = os.RemoveAll(filepath.Join(t.dir, e.Name()))
			}
		}
	}
	var after int64
	if st, err := os.Stat(dbPath); err == nil {
		after = st.Size()
	}
	reclaimed := before - after
	if reclaimed < 0 {
		reclaimed = 0
	}
	return count, reclaimed, nil
}

// StageDeleteHostsExact stages deletion of all traffic for the given hosts.
func (t *Traffic) StageDeleteHostsExact(hosts []string) (*HostDeleteStage, error) {
	return t.stageDeleteHosts(hosts, 0, 0)
}

// StageDeleteHostsExactForArchive stages deletion for a task archive job.
func (t *Traffic) StageDeleteHostsExactForArchive(hosts []string, jobID, taskID int64) (*HostDeleteStage, error) {
	return t.stageDeleteHosts(hosts, jobID, taskID)
}

func (t *Traffic) stageDeleteHosts(hosts []string, jobID, taskID int64) (*HostDeleteStage, error) {
	cleanHosts := cleanHostList(hosts)
	if len(cleanHosts) == 0 {
		return &HostDeleteStage{}, nil
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	id := fmt.Sprintf("%d-%d", time.Now().UnixNano(), atomic.AddUint64(&stageSeq, 1))
	stageDir := filepath.Join(t.dir, ".stage", id)
	treesDir := filepath.Join(stageDir, "trees")
	if err := os.MkdirAll(treesDir, 0o755); err != nil {
		return nil, err
	}
	cleanupStage := true
	defer func() {
		if cleanupStage {
			_ = os.RemoveAll(stageDir)
		}
	}()

	rows, err := t.queryRowsForHostsLocked(cleanHosts)
	if err != nil {
		return nil, err
	}
	rowsRaw, err := json.Marshal(rows)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(stageDir, "rows.json"), rowsRaw, 0o600); err != nil {
		return nil, err
	}
	meta := stageMeta{JobID: jobID, TaskID: taskID, Hosts: cleanHosts, Count: int64(len(rows))}
	metaRaw, err := json.Marshal(meta)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(stageDir, "meta.json"), metaRaw, 0o600); err != nil {
		return nil, err
	}

	var movedTrees []struct{ src, dst string }
	for _, h := range cleanHosts {
		if safeHostDir(h) {
			src := filepath.Join(t.dir, h)
			if _, err := os.Stat(src); err == nil {
				dst := filepath.Join(treesDir, h)
				if err := movePath(src, dst); err != nil {
					for _, m := range movedTrees {
						_ = movePath(m.dst, m.src)
					}
					return nil, err
				}
				movedTrees = append(movedTrees, struct{ src, dst string }{src, dst})
			}
		}
	}

	if err := t.deleteRowsForHostsLocked(cleanHosts); err != nil {
		for _, m := range movedTrees {
			_ = movePath(m.dst, m.src)
		}
		return nil, err
	}

	cleanupStage = false
	return &HostDeleteStage{traffic: t, stageDir: stageDir, meta: meta}, nil
}

// RecoverHostDeleteStages recovers unfinished staged deletions on startup.
func (t *Traffic) RecoverHostDeleteStages(shouldCommit func(int64, int64) (bool, error)) error {
	stageRoot := filepath.Join(t.dir, ".stage")
	entries, err := os.ReadDir(stageRoot)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		stageDir := filepath.Join(stageRoot, entry.Name())
		metaRaw, err := os.ReadFile(filepath.Join(stageDir, "meta.json"))
		if err != nil {
			_ = os.RemoveAll(stageDir)
			continue
		}
		var meta stageMeta
		if err := json.Unmarshal(metaRaw, &meta); err != nil {
			return err
		}
		stage := &HostDeleteStage{traffic: t, stageDir: stageDir, meta: meta}
		if meta.TaskID > 0 && shouldCommit != nil {
			commit, err := shouldCommit(meta.JobID, meta.TaskID)
			if err != nil {
				return err
			}
			if commit {
				if err := stage.Commit(); err != nil {
					return err
				}
				continue
			}
		}
		if err := stage.Rollback(); err != nil {
			return err
		}
	}
	return nil
}

// ExportHosts writes exchanges and bodies for hosts into destDir.
func (t *Traffic) ExportHosts(hosts []string, destDir string) (int, error) {
	cleanHosts := cleanHostList(hosts)
	if len(cleanHosts) == 0 {
		return 0, nil
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return 0, err
	}

	t.mu.Lock()
	rows, err := t.queryRowsForHostsLocked(cleanHosts)
	t.mu.Unlock()
	if err != nil {
		return 0, err
	}
	for _, r := range rows {
		for _, h := range []string{r.ReqBlob, r.RespBlob} {
			if isHexSHA256(h) {
				if err := copyFile(t.blobPath(h), filepath.Join(destDir, "blobs", h[:2], h+".bin")); err != nil && !errors.Is(err, os.ErrNotExist) {
					return 0, err
				}
			}
		}
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		return 0, err
	}
	if err := os.WriteFile(filepath.Join(destDir, "traffic.json"), raw, 0o600); err != nil {
		return 0, err
	}
	return len(rows), nil
}

// ImportArchive restores exchanges and blobs from an exported archive dir.
func (t *Traffic) ImportArchive(srcDir string) error {
	raw, err := os.ReadFile(filepath.Join(srcDir, "traffic.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var rows []stagedExchangeRow
	if err := json.Unmarshal(raw, &rows); err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	for _, r := range rows {
		for _, h := range []string{r.ReqBlob, r.RespBlob} {
			if isHexSHA256(h) {
				src := filepath.Join(srcDir, "blobs", h[:2], h+".bin")
				if _, err := os.Stat(src); err == nil {
					if err := copyFile(src, t.blobPath(h)); err != nil {
						return err
					}
				}
			}
		}
	}

	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, r := range rows {
		if _, err := tx.Exec(
			`INSERT OR IGNORE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			r.ID, r.TS, r.Host, r.Method, r.URLTemplate, r.URL, r.Status, r.ContentType, r.ReqLen, r.RespLen, r.Path,
		); err != nil {
			return err
		}
		if _, err := tx.Exec(
			`INSERT OR IGNORE INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body,req_blob,resp_blob) VALUES(?,?,?,?,?,?,?)`,
			r.ID, r.ReqHead, r.RespHead, r.ReqBody, r.RespBody, r.ReqBlob, r.RespBlob,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (t *Traffic) queryRowsForHostsLocked(hosts []string) ([]stagedExchangeRow, error) {
	ph := make([]string, len(hosts))
	args := make([]any, len(hosts))
	for i, h := range hosts {
		ph[i] = "?"
		args[i] = h
	}
	q := `SELECT e.id, e.ts, e.host, e.method, e.url_template, e.url, e.status, e.content_type, e.req_len, e.resp_len, e.path,
		COALESCE(b.req_head,''), COALESCE(b.resp_head,''), COALESCE(b.req_body,X''), COALESCE(b.resp_body,X''), COALESCE(b.req_blob,''), COALESCE(b.resp_blob,'')
		FROM exchanges e LEFT JOIN exchange_bodies b ON b.id = e.id
		WHERE e.host IN (` + strings.Join(ph, ",") + `)`
	rows, err := t.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []stagedExchangeRow
	for rows.Next() {
		var r stagedExchangeRow
		if err := rows.Scan(
			&r.ID, &r.TS, &r.Host, &r.Method, &r.URLTemplate, &r.URL, &r.Status, &r.ContentType, &r.ReqLen, &r.RespLen, &r.Path,
			&r.ReqHead, &r.RespHead, &r.ReqBody, &r.RespBody, &r.ReqBlob, &r.RespBlob,
		); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (t *Traffic) deleteRowsForHostsLocked(hosts []string) error {
	ph := make([]string, len(hosts))
	args := make([]any, len(hosts))
	for i, h := range hosts {
		ph[i] = "?"
		args[i] = h
	}
	inClause := strings.Join(ph, ",")
	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`DELETE FROM exchange_bodies WHERE id IN (SELECT id FROM exchanges WHERE host IN (`+inClause+`))`, args...); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM exchanges WHERE host IN (`+inClause+`)`, args...); err != nil {
		return err
	}
	return tx.Commit()
}

func (t *Traffic) restoreStagedRowsLocked(stageDir string) error {
	raw, err := os.ReadFile(filepath.Join(stageDir, "rows.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var rows []stagedExchangeRow
	if err := json.Unmarshal(raw, &rows); err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}
	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, r := range rows {
		if _, err := tx.Exec(
			`INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			r.ID, r.TS, r.Host, r.Method, r.URLTemplate, r.URL, r.Status, r.ContentType, r.ReqLen, r.RespLen, r.Path,
		); err != nil {
			return err
		}
		if _, err := tx.Exec(
			`INSERT OR REPLACE INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body,req_blob,resp_blob) VALUES(?,?,?,?,?,?,?)`,
			r.ID, r.ReqHead, r.RespHead, r.ReqBody, r.RespBody, r.ReqBlob, r.RespBlob,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (t *Traffic) pruneOrphanBlobs() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.db == nil {
		return
	}
	keep := map[string]bool{}
	rows, err := t.db.Query(`SELECT req_blob, resp_blob FROM exchange_bodies WHERE req_blob <> '' OR resp_blob <> ''`)
	if err != nil {
		return
	}
	for rows.Next() {
		var a, b string
		if rows.Scan(&a, &b) == nil {
			if a != "" {
				keep[a] = true
			}
			if b != "" {
				keep[b] = true
			}
		}
	}
	_ = rows.Close()

	blobRoot := filepath.Join(t.dir, "blobs")
	_ = filepath.Walk(blobRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		name := strings.TrimSuffix(info.Name(), ".bin")
		if !keep[name] {
			_ = os.Remove(path)
		}
		return nil
	})
}

// Tools returns the host-provided traffic query tools for agents.
func (t *Traffic) Tools() []actool.CoreTool {
	return []actool.CoreTool{
		t.toolSearch(),
		t.toolGet(),
	}
}

func readOnlyTrafficTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        name,
		Description: desc,
		Schema:      schema,
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func (t *Traffic) toolSearch() actool.CoreTool {
	return readOnlyTrafficTool("traffic_search", TrafficSearchDescription, trafficSearchSchema,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				Host   string `json:"host"`
				Method string `json:"method"`
				Query  string `json:"q"`
				Status string `json:"status"`
				Limit  int    `json:"limit"`
			}
			if len(raw) > 0 {
				if err := json.Unmarshal(raw, &in); err != nil {
					return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
				}
			}
			if in.Limit <= 0 || in.Limit > 100 {
				in.Limit = 25
			}
			ex, total, err := t.Page(PageQuery{
				Host:    in.Host,
				Method:  in.Method,
				Query:   in.Query,
				Status:  in.Status,
				RespMin: -1,
				RespMax: -1,
			}, 0, in.Limit)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("traffic search failed: %v", err)), nil
			}
			b, _ := json.Marshal(map[string]any{"total": total, "exchanges": ex})
			return actool.Text(string(b)), nil
		})
}

func (t *Traffic) toolGet() actool.CoreTool {
	return readOnlyTrafficTool("traffic_get", "Read the raw HTTP request and response for a captured traffic exchange by ID.", trafficGetSchema,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(raw, &in); err != nil || strings.TrimSpace(in.ID) == "" {
				return actool.Errorf("id is required"), nil
			}
			req, resp, err := t.Get(strings.TrimSpace(in.ID))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			const maxPreview = 16384
			if len(req) > maxPreview {
				req = req[:maxPreview] + "\n...[truncated]"
			}
			if len(resp) > maxPreview {
				resp = resp[:maxPreview] + "\n...[truncated]"
			}
			b, _ := json.Marshal(map[string]any{"id": in.ID, "request": req, "response": resp})
			return actool.Text(string(b)), nil
		})
}

func cleanHostList(hosts []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

func safeHostDir(h string) bool {
	return h != "" && h != "." && h != ".." && !strings.ContainsAny(h, `/\`)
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

func movePath(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	if err := copyDirOrFile(src, dst); err != nil {
		return err
	}
	return os.RemoveAll(src)
}

func copyDirOrFile(src, dst string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return copyFile(src, dst)
	}
	return filepath.Walk(src, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if fi.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		return copyFile(p, target)
	})
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// ParseBlobMarker extracts a sha256 hash when a body was spilled to blobs/.
func ParseBlobMarker(body []byte) (string, bool) {
	idx := bytes.LastIndex(body, []byte("@blob sha256:"))
	if idx < 0 {
		return "", false
	}
	rest := strings.TrimSpace(string(body[idx+len("@blob sha256:"):]))
	fields := strings.Fields(rest)
	if len(fields) == 0 || !isHexSHA256(fields[0]) {
		return "", false
	}
	return strings.ToLower(fields[0]), true
}
