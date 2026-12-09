// Package traffic implements the traffic-recording proxy (MITM + CA watermark)
// used to record all agent HTTP/HTTPS traffic for evidence and replay.
//
// This is a minimal stub so the workspace compiles. The real implementation
// (MITM proxy, CA cert generation, body storage, replay) lives here.
package traffic

import (
	"database/sql"
	"io"
	"strings"

	actool "wachanga/norma/tool"
)

// ExchangeMeta is a lightweight index of one captured HTTP exchange.
type ExchangeMeta struct {
	ID          int64  `json:"id"`
	TS          int64  `json:"ts"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	RespLen     int    `json:"resp_len"`
}

// PageQuery describes a filtered, paginated query over captured exchanges.
type PageQuery struct {
	Host        string
	Method      string
	Query       string
	Body        string
	Path        string
	Status      string
	RespMin     int64
	RespMax     int64
	Sort        string
	Order       string
}

// HostDeleteStage is a staged deletion of traffic for one or more hosts,
// committed or rolled back together with the enclosing task deletion.
type HostDeleteStage struct{}

// Commit finalizes the staged deletion.
func (s *HostDeleteStage) Commit() error { return nil }

// Rollback restores any staged traffic and cancels the deletion.
func (s *HostDeleteStage) Rollback() error { return nil }

// Deleted reports how many exchanges the staged deletion would remove.
func (s *HostDeleteStage) Deleted() int64 { return 0 }

// Traffic is the recording proxy handle.
type Traffic struct {
	dir       string
	proxyAddr string
	db        *sql.DB
}

// Open creates (or opens) a traffic store at dir, routing through proxyAddr.
func Open(dir, proxyAddr string) (*Traffic, error) {
	return &Traffic{dir: dir, proxyAddr: proxyAddr}, nil
}

// Start begins recording. No-op in the stub.
func (t *Traffic) Start() error { return nil }

// ProxyAddr returns the proxy listen address.
func (t *Traffic) ProxyAddr() string { return t.proxyAddr }

// CACertPath returns the path to the MITM CA certificate.
func (t *Traffic) CACertPath() string { return "" }

// SetUpstreamProxy sets the upstream egress proxy.
func (t *Traffic) SetUpstreamProxy(raw string) error { return nil }

// Close stops the proxy and releases resources.
func (t *Traffic) Close() {}

// Tools returns host-provided traffic tools (empty in the stub).
func (t *Traffic) Tools() []actool.CoreTool { return nil }

// DB returns the underlying traffic database handle.
func (t *Traffic) DB() *sql.DB { return t.db }

// DeleteHost removes all traffic for the given host.
func (t *Traffic) DeleteHost(host string) (int64, error) { return 0, nil }

// Page returns a page of exchange metadata matching the query.
func (t *Traffic) Page(q PageQuery, page, size int) ([]ExchangeMeta, int, error) {
	return nil, 0, nil
}

// Count returns the total number of captured exchanges.
func (t *Traffic) Count() (int, error) { return 0, nil }

// StageDeleteHostsExact stages deletion of all traffic for the given hosts.
func (t *Traffic) StageDeleteHostsExact(hosts []string) (*HostDeleteStage, error) {
	return &HostDeleteStage{}, nil
}

// StageDeleteHostsExactForArchive stages deletion for archive purposes.
func (t *Traffic) StageDeleteHostsExactForArchive(hosts []string, jobID, taskID int64) (*HostDeleteStage, error) {
	return &HostDeleteStage{}, nil
}

// ExportHosts copies captured traffic for the given hosts into destDir.
func (t *Traffic) ExportHosts(hosts []string, destDir string) (int, error) { return 0, nil }

// ImportArchive restores traffic from an exported archive directory.
func (t *Traffic) ImportArchive(path string) error { return nil }

// RecoverHostDeleteStages recovers staged host deletions after a restart.
func (t *Traffic) RecoverHostDeleteStages(cb func(int64, int64) (bool, error)) error {
	return nil
}

// ValidateProxyURL validates a proxy URL string.
func ValidateProxyURL(raw string) error { return nil }

// Hosts returns distinct recorded hosts. Stub: empty.
func (t *Traffic) Hosts() ([]string, error) { return nil, nil }

// DeleteHostsExact removes traffic for exactly these hosts. Stub.
func (t *Traffic) DeleteHostsExact(hosts []string) (int64, error) { return 0, nil }

// DeleteAll purges all traffic and reports deleted exchanges plus reclaimed bytes. Stub.
func (t *Traffic) DeleteAll() (int64, int64, error) { return 0, 0, nil }

// Get returns the raw request/response for one exchange id. Stub.
func (t *Traffic) Get(id string) (string, string, error) { return "", "", nil }

// Blob opens an oversized body by sha256. Stub.
func (t *Traffic) Blob(hash string) (io.ReadCloser, int64, error) { return io.NopCloser(strings.NewReader("")), 0, nil }
