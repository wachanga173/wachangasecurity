package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/wachanga173/wachangasecurity/config"
)

// serveFirstRun starts the zero-config WACHANGA setup UI when no PostgreSQL
// DSN/config exists. It writes config.json next to the executable and then
// returns so the caller can start normally (the start script will relaunch).
func serveFirstRun(addr string) int {
	done := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		psql, _ := exec.LookPath("psql")
		pgctl, _ := exec.LookPath("pg_ctl")
		docker := ""
		if _, err := exec.LookPath("docker"); err == nil {
			docker = "found"
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, page, psql != "", pgctl != "", docker != "", version, addr)
	})
	mux.HandleFunc("/save", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", 405)
			return
		}
		_ = r.ParseForm()
		get := func(k string) string { return strings.TrimSpace(r.FormValue(k)) }
		cfg := config.Config{}
		cfg.Database.DSN = get("dsn")
		cfg.Database.Host = get("host")
		if p := get("port"); p != "" {
			if n, err := strconv.Atoi(p); err == nil {
				cfg.Database.Port = n
			}
		}
		cfg.Database.User = get("user")
		cfg.Database.Password = get("password")
		cfg.Database.DBName = get("dbname")
		cfg.Database.SSLMode = get("sslmode")
		if cfg.Database.SSLMode == "" {
			cfg.Database.SSLMode = "disable"
		}
		if cfg.Database.DSN == "" && (cfg.Database.Host == "" || cfg.Database.DBName == "" || cfg.Database.User == "") {
			http.Error(w, "provide either database DSN or host/user/dbname", 400)
			return
		}
		path := filepath.Join(config.BaseDir(), "config.json")
		b, _ := json.MarshalIndent(cfg, "", "  ")
		if err := os.WriteFile(path, b, 0o600); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "Saved %s\nRelaunch WACHANGA now. (pg install dir: %s)\n", path, get("pgdir"))
		select {
		case <-done:
		default:
			close(done)
		}
	})
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Fprintln(os.Stderr, "first-run server:", err)
			os.Exit(1)
		}
	}()

	// Make the setup UI impossible to miss in the console, and try to open a browser.
	url := addr
	if strings.HasPrefix(url, ":") {
		url = "http://127.0.0.1" + url
	} else if !strings.HasPrefix(url, "http") {
		url = "http://" + url
	}
	fmt.Printf("\nWACHANGA first-run setup UI: %s\nOpen it in your browser: download PostgreSQL there, choose the install/data dir, enter DSN or host/port/user/password/dbname, then Save. This process will continue with the new config (or relaunch via start script).\n\n", url)
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("cmd", "/c", "start", url).Start()
	case "darwin":
		_ = exec.Command("open", url).Start()
	default:
		_ = exec.Command("xdg-open", url).Start()
	}
	<-done
	_ = srv.Close()
	return 0
}

const page = `<!doctype html><meta charset=utf-8><title>WACHANGA setup</title>
<style>body{font:14px system-ui;max-width:760px;margin:40px auto;padding:0 16px}input{width:100%%;margin:4px 0 12px;padding:8px}button{padding:10px 16px}</style>
<h1>WACHANGA first run</h1>
<p>Version %s · setup UI on %s</p>
<p>psql found: %v · pg_ctl found: %v · docker found: %v</p>
<p>Download PostgreSQL manually if needed:
<a href="https://www.postgresql.org/download/windows/">Windows</a> ·
<a href="https://www.postgresql.org/download/macosx/">macOS</a> ·
<a href="https://www.postgresql.org/download/linux/">Linux</a> ·
<a href="https://hub.docker.com/_/postgres">Docker image</a></p>
<form method=post action=/save>
<label>PostgreSQL install/data dir (where you downloaded it): <input name=pgdir placeholder="C:\Program Files\PostgreSQL\17 or ./pgdata"></label>
<label>DSN (optional, overrides fields): <input name=dsn placeholder="postgres://user:pass@127.0.0.1:5432/wachanga?sslmode=disable"></label>
<label>host <input name=host value=127.0.0.1></label>
<label>port <input name=port value=5432></label>
<label>user <input name=user value=wachanga></label>
<label>password <input name=password type=password></label>
<label>dbname <input name=dbname value=wachanga></label>
<label>sslmode <input name=sslmode value=disable></label>
<button>Save config and finish</button>
</form>`
