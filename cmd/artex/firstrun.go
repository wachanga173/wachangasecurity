package main

import (
	"archive/zip"
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/wachanga173/wachangasecurity/config"
)

// serveFirstRun is the terminal-only zero-config flow. It lets the user paste an
// existing PostgreSQL bin folder / installer path / install folder, shows a
// progress bar while the package manager runs, waits for a pasted extracted
// folder after a manual download, saves config.json next to the exe (0600), and
// returns so run() can continue normally.
func serveFirstRun(addr string) bool {
	in := bufio.NewReader(os.Stdin)
	ask := func(prompt string) string {
		fmt.Print(prompt)
		s, _ := in.ReadString('\n')
		// Windows Explorer "Copy as path" wraps paths in quotes; strip them so
		// pasting "C:\...\pgsql\bin" works instead of looping on os.Stat.
		return strings.ReplaceAll(strings.TrimSpace(s), "\"", "")
	}
	yes := func(prompt string) bool {
		return strings.EqualFold(ask(prompt+" [y/N]: "), "y")
	}

	fmt.Printf("\nWACHANGA first-run setup (terminal) — no config.json / WACHANGA_PG_DSN found.\n")
	prependCommonPGPaths()
	reportDetection()

	if dsn := ask("Already have PostgreSQL? Paste DSN here to use directly (blank to set up): "); dsn != "" {
		// Ensure PostgreSQL is reachable before saving config.
		host, port := parseDSNHostPort(dsn)
		ensureDBRunning(host, port, "", "", "", "")
		saveConfig(config.Config{Database: config.Database{DSN: dsn}})
		if !pgReady(host, port) {
			ask("PostgreSQL is not reachable yet. Start it manually, then press Enter to exit...")
			return false
		}
		return true
	}

	defDir := filepath.Join(config.BaseDir(), "pg")
	p := ask(fmt.Sprintf("Paste existing PostgreSQL 'bin' folder, installer file, or install folder [default %s]: ", defDir))
	if p == "" {
		p = defDir
	}
	if info, err := os.Stat(p); err == nil {
		if info.IsDir() {
			if d := findPGBin(p); d != "" {
				prependPath(d)
				fmt.Println("using existing PostgreSQL bin folder:", d)
			} else {
				fmt.Println("folder has no psql+pg_ctl; using it as install target:", p)
			}
		} else {
			runInstaller(p)
			ask("Finish the installer, then press Enter.")
			prependCommonPGPaths()
		}
	} else {
		_ = os.MkdirAll(p, 0o755)
		fmt.Println("created install folder:", p)
	}

	if !havePGTools() && yes("Download/install PostgreSQL now") {
		installPG(p)
		prependCommonPGPaths()
		if d := findPGBin(p); d != "" {
			prependPath(d)
		}
		if !havePGTools() {
			waitForPastedPGPath(ask)
		}
		prependCommonPGPaths()
		reportDetection()
	}

	host := ask("database host [127.0.0.1]: ")
	if host == "" {
		host = "127.0.0.1"
	}
	user := ask("database user [wachanga]: ")
	if user == "" {
		user = "wachanga"
	}
	pass := ask("database password (blank = generate random): ")
	if pass == "" {
		pass = randToken(24)
		fmt.Println("generated random DB password (saved to config.json, mode 0600)")
	}
	dbn := ask("database name [wachanga]: ")
	if dbn == "" {
		dbn = "wachanga"
	}
	port, ssl := 5432, "disable"

	// Resolve PG root and start local PostgreSQL before saving config so the
	// running process (and subsequent launches) can connect immediately.
	lastPGDir = resolvePGRoot(p)
	ensureDBRunning(host, port, user, pass, dbn, lastPGDir)

	saveConfig(config.Config{Database: config.Database{
		Host: host, Port: port, User: user, Password: pass, DBName: dbn, SSLMode: ssl,
	}})
	if !pgReady(host, port) {
		fmt.Printf("\nSaved config.json next to the executable, but PostgreSQL is not reachable at %s:%d yet.\n", host, port)
		ask("Fix/start PostgreSQL, then press Enter to exit and relaunch...")
		return false
	}
	fmt.Printf("\nSaved config.json next to the executable. Starting WACHANGA on %s...\n\n", addr)
	return true
}

// resolvePGRoot maps a user-chosen path (bin folder, PG root, or parent dir)
// to the PostgreSQL root directory that holds bin/ and data/.
func resolvePGRoot(p string) string {
	if d := findPGBin(p); d != "" {
		if strings.EqualFold(filepath.Base(d), "bin") {
			return filepath.Dir(d)
		}
		return d
	}
	return p
}

// pgReady reports whether PostgreSQL is accepting connections at host:port.
func pgReady(host string, port int) bool {
	if host == "" {
		host = "127.0.0.1"
	}
	if port <= 0 {
		port = 5432
	}
	if _, err := exec.LookPath("pg_isready"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if exec.CommandContext(ctx, "pg_isready", "-h", host, "-p", strconv.Itoa(port), "-t", "2").Run() == nil {
			return true
		}
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 1*time.Second)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// parseDSNHostPort extracts host and port from a postgres URI or key-value DSN,
// defaulting to 127.0.0.1:5432 when not present.
func parseDSNHostPort(dsn string) (string, int) {
	host, port := "127.0.0.1", 5432
	if strings.Contains(dsn, "://") {
		if u, err := url.Parse(dsn); err == nil && u.Host != "" {
			if h := u.Hostname(); h != "" {
				host = h
			}
			if p := u.Port(); p != "" {
				if n, err := strconv.Atoi(p); err == nil && n > 0 {
					port = n
				}
			}
			return host, port
		}
	}
	for _, part := range strings.Fields(dsn) {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) == 2 {
			switch strings.TrimSpace(kv[0]) {
			case "host":
				if h := strings.TrimSpace(kv[1]); h != "" {
					host = h
				}
			case "port":
				if n, err := strconv.Atoi(strings.TrimSpace(kv[1])); err == nil && n > 0 {
					port = n
				}
			}
		}
	}
	return host, port
}

// hasPGData reports whether dd is an initialized PostgreSQL data directory.
func hasPGData(dd string) bool {
	if dd == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(dd, "PG_VERSION"))
	return err == nil
}

// findPGDataDir returns an existing initialized data dir under pgdir, or the
// default <pgdir>/data path when none has been initialized yet.
func findPGDataDir(pgdir string) string {
	for _, dd := range []string{
		filepath.Join(pgdir, "data"),
		filepath.Join(pgdir, "pgsql", "data"),
	} {
		if hasPGData(dd) {
			return dd
		}
	}
	return filepath.Join(pgdir, "data")
}

// runPGCtlStart runs pg_ctl start with stdout/stderr directed to a log file
// instead of an OS pipe. On Windows, the background postgres.exe process
// inherits stdout/stderr handles; using CombinedOutput() or a pipe causes
// cmd.Wait() to hang indefinitely waiting for EOF while postgres.exe stays up.
func runPGCtlStart(pgctlPath, dd, host string, port int, pgLogPath string) (string, error) {
	ctlLogPath := filepath.Join(dd, "pg_ctl.log")
	f, err := os.OpenFile(ctlLogPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		f = nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(
		ctx,
		pgctlPath,
		"-w", "-t", "20",
		"start",
		"-D", dd,
		"-l", pgLogPath,
		"-o", fmt.Sprintf("-p %d -h %s", port, host),
	)
	if f != nil {
		cmd.Stdout = f
		cmd.Stderr = f
	}
	runErr := cmd.Run()
	if f != nil {
		_ = f.Close()
		if b, readErr := os.ReadFile(ctlLogPath); readErr == nil {
			return strings.TrimSpace(string(b)), runErr
		}
	}
	return "", runErr
}

// ensureDBRunning tries to start PostgreSQL if it is not already reachable.
// It checks known initialized data directories with pg_ctl, then falls back to
// initializing/starting from pgdir. It never blocks indefinitely.
func ensureDBRunning(host string, port int, user, password, dbname, pgdir string) {
	if host == "" {
		host = "127.0.0.1"
	}
	if port <= 0 {
		port = 5432
	}
	if pgdir == "" {
		pgdir = config.Load().PGDir
	}
	if pgReady(host, port) {
		fmt.Println("PostgreSQL is reachable.")
		return
	}

	fmt.Println("PostgreSQL is not running yet — attempting to start it…")

	// Try pg_ctl with initialized data directories only (PG_VERSION must exist).
	if pgctlPath, err := exec.LookPath("pg_ctl"); err == nil {
		var dataDirs []string
		if pgdir != "" {
			dataDirs = append(dataDirs,
				filepath.Join(pgdir, "data"),
				filepath.Join(pgdir, "pgsql", "data"),
			)
		}
		dataDirs = append(dataDirs,
			filepath.Join(config.BaseDir(), "pgdata"),
			filepath.Join(config.BaseDir(), "pg", "data"),
			filepath.Join(config.BaseDir(), "pg", "pgsql", "data"),
			"C:/Program Files/PostgreSQL/17/data",
			"C:/Program Files/PostgreSQL/16/data",
			"C:/Program Files/PostgreSQL/15/data",
			"/usr/local/var/postgres",
			"/var/lib/postgresql/data",
		)
		for _, dd := range dataDirs {
			if !hasPGData(dd) {
				continue
			}
			fmt.Printf("  starting PostgreSQL with pg_ctl -D %s\n", dd)
			logf := filepath.Join(dd, "pg.log")
			if out, err := runPGCtlStart(pgctlPath, dd, host, port, logf); err != nil {
				fmt.Printf("  pg_ctl start failed: %v\n", err)
				if out != "" {
					fmt.Println(" ", out)
				}
				printLogTail(logf, 20)
				continue
			}
			if pgReady(host, port) {
				fmt.Println("  PostgreSQL is now reachable.")
				return
			}
		}
	}

	if pgdir != "" {
		startLocalPG(pgdir, host, port, user, password, dbname)
		if pgReady(host, port) {
			fmt.Println("  PostgreSQL is now reachable.")
			return
		}
	}
	fmt.Printf("  Could not start PostgreSQL automatically. Please start it manually and ensure it is reachable at %s:%d, then relaunch WACHANGA.\n", host, port)
}

func printLogTail(logf string, maxLines int) {
	b, err := os.ReadFile(logf)
	if err != nil {
		return
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	if len(lines) > 0 && lines[0] != "" {
		fmt.Println("  pg.log tail:\n" + strings.Join(lines, "\n"))
	}
}

func initdbName() string {
	if runtime.GOOS == "windows" {
		return "initdb.exe"
	}
	return "initdb"
}

func pgctlName() string {
	if runtime.GOOS == "windows" {
		return "pg_ctl.exe"
	}
	return "pg_ctl"
}

// startLocalPG initializes (if needed) and starts PostgreSQL from pgdir using the
// bin folder found inside it, then creates the target database.
func startLocalPG(pgdir, host string, port int, user, pass, dbn string) {
	if pgdir == "" {
		return
	}
	if host == "" {
		host = "127.0.0.1"
	}
	if port <= 0 {
		port = 5432
	}
	if user == "" {
		user = "postgres"
	}
	bin := findPGBin(pgdir)
	if bin == "" {
		if hasPGCTL(pgdir) {
			bin = pgdir
		} else {
			fmt.Printf("  PostgreSQL binaries (psql/pg_ctl) not found in %s\n", pgdir)
			return
		}
	}
	prependPath(bin)
	data := findPGDataDir(pgdir)
	if !hasPGData(data) {
		fmt.Println("  initializing PostgreSQL data dir:", data)
		args := []string{"-D", data, "-U", user, "--encoding=UTF8", "--locale=C"}
		if pass != "" {
			pwfile := filepath.Join(os.TempDir(), "wachanga-pgpw")
			if err := os.WriteFile(pwfile, []byte(pass+"\n"), 0o600); err == nil {
				defer os.Remove(pwfile)
				args = append(args, "--auth=scram-sha-256", "--pwfile", pwfile)
			}
		} else {
			args = append(args, "--auth=trust")
		}
		if out, err := exec.Command(filepath.Join(bin, initdbName()), args...).CombinedOutput(); err != nil {
			fmt.Printf("  initdb failed: %v\n%s\n", err, out)
			return
		}
	}
	logf := filepath.Join(data, "pg.log")
	fmt.Println("  starting PostgreSQL with pg_ctl -D", data)
	if out, err := runPGCtlStart(filepath.Join(bin, pgctlName()), data, host, port, logf); err != nil {
		fmt.Printf("  pg_ctl start failed: %v\n", err)
		if out != "" {
			fmt.Println(" ", out)
		}
		printLogTail(logf, 20)
		return
	}
	if !pgReady(host, port) {
		printLogTail(logf, 20)
		return
	}
	if dbn != "" && dbn != "postgres" && hasPSQL(bin) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, filepath.Join(bin, psqlName()),
			"-w", "-h", host, "-p", strconv.Itoa(port), "-U", user, "-d", "postgres",
			"-c", fmt.Sprintf(`CREATE DATABASE "%s"`, strings.ReplaceAll(dbn, `"`, `""`)))
		if pass != "" {
			cmd.Env = append(os.Environ(), "PGPASSWORD="+pass)
		}
		_ = cmd.Run()
	}
}

// waitForPastedPGPath keeps asking for the extracted PostgreSQL folder until
// psql+pg_ctl are detectable.
func waitForPastedPGPath(ask func(string) string) {
	for i := 0; i < 10 && !havePGTools(); i++ {
		p := ask("Paste the extracted PostgreSQL folder path (parent or 'bin') after downloading: ")
		if p == "" {
			continue
		}
		if info, err := os.Stat(p); err == nil && info.IsDir() {
			if d := findPGBin(p); d != "" {
				prependPath(d)
				fmt.Println("found psql and pg_ctl in", d)
				break
			}
			fmt.Println("psql and pg_ctl were not found in", p)
		}
	}
}

func runWithProgress(label string, cmd *exec.Cmd) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	start := time.Now()
	for {
		select {
		case err := <-done:
			if err != nil {
				fmt.Printf("\r%s failed: %v\n", label, err)
			} else {
				fmt.Printf("\r%s [####################] 100%% done\n", label)
			}
			return err
		case <-tick.C:
			// Monotonic elapsed-based estimate, capped at 99 until the command exits.
			pct := int(time.Since(start) / (300 * time.Millisecond))
			if pct > 99 {
				pct = 99
			}
			fmt.Printf("\r%s [%s%s] %d%%", label, strings.Repeat("#", pct/5), strings.Repeat("-", 20-pct/5), pct)
		}
	}
}

func installPG(dir string) {
	switch runtime.GOOS {
	case "windows":
		// EDB often 403s winget's automated UA; try the portable zip first with a
		// browser-like UA, then winget, then the manual page.
		if downloadPGWindows(dir) {
			return
		}
		if _, err := exec.LookPath("winget"); err == nil {
			cmd := exec.Command("winget", "install", "-e", "--id", "PostgreSQL.PostgreSQL.17",
				"--accept-source-agreements", "--accept-package-agreements", "--silent", "--location", dir)
			if err := runWithProgress("winget PostgreSQL", cmd); err != nil {
				fmt.Println("\nwinget failed:", err, "— falling back to official page")
			}
			return
		}
		fmt.Println("winget not found; opening official page")
	case "darwin":
		if _, err := exec.LookPath("brew"); err == nil {
			_ = runWithProgress("brew install postgresql@17", exec.Command("brew", "install", "postgresql@17"))
			_ = exec.Command("brew", "services", "start", "postgresql@17").Run()
			return
		}
		fmt.Println("brew not found; opening official page")
	default:
		_ = runWithProgress("apt postgresql-common", exec.Command("sudo", "apt", "update"))
		_ = runWithProgress("apt postgresql-common", exec.Command("sudo", "apt", "install", "-y", "postgresql-common"))
		_ = exec.Command("sudo", "/usr/share/postgresql-common/pgdg/apt.postgresql.org.sh").Run()
		_ = runWithProgress("apt update", exec.Command("sudo", "apt", "update"))
		_ = runWithProgress("apt install postgresql", exec.Command("sudo", "apt", "install", "-y", "postgresql"))
		return
	}
	openURL(pgDownloadURL())
}

func havePSQL() bool { _, err := exec.LookPath("psql"); return err == nil }

func havePGTools() bool {
	_, err1 := exec.LookPath("psql")
	_, err2 := exec.LookPath("pg_ctl")
	return err1 == nil && err2 == nil
}

func hasPGCTL(dir string) bool {
	name := "pg_ctl"
	if runtime.GOOS == "windows" {
		name = "pg_ctl.exe"
	}
	_, err := os.Stat(filepath.Join(dir, name))
	return err == nil
}

// findPGBin walks root and returns a directory containing BOTH psql and pg_ctl so
// we never end up with psql=true pg_ctl=false from a partial/pgAdmin runtime directory.
func findPGBin(root string) string {
	if root == "" {
		return ""
	}
	if _, err := os.Stat(root); err != nil {
		return ""
	}
	best := ""
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() && strings.EqualFold(info.Name(), "bin") && hasPSQL(path) && hasPGCTL(path) {
			best = path
		}
		if !info.IsDir() && strings.EqualFold(info.Name(), psqlName()) && hasPGCTL(filepath.Dir(path)) {
			best = filepath.Dir(path)
		}
		return nil
	})
	return best
}

func hasPSQL(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, psqlName()))
	return err == nil
}

func psqlName() string {
	if runtime.GOOS == "windows" {
		return "psql.exe"
	}
	return "psql"
}

func prependPath(dir string) {
	if runtime.GOOS == "windows" {
		_ = os.Setenv("PATH", dir+";"+os.Getenv("PATH"))
	} else {
		_ = os.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	}
}

func prependCommonPGPaths() {
	if runtime.GOOS != "windows" {
		return
	}
	matches, _ := filepath.Glob(`C:\Program Files\PostgreSQL\*\bin`)
	for _, m := range matches {
		prependPath(m)
	}
}

func reportDetection() {
	psql, _ := exec.LookPath("psql")
	pgctl, _ := exec.LookPath("pg_ctl")
	docker, _ := exec.LookPath("docker")
	fmt.Printf("detected: psql=%v pg_ctl=%v docker=%v\n\n", psql != "", pgctl != "", docker != "")
}

func runInstaller(path string) {
	fmt.Println("running installer:", path)
	if runtime.GOOS == "windows" {
		if strings.ToLower(filepath.Ext(path)) == ".msi" {
			_ = exec.Command("msiexec", "/i", path).Run()
			return
		}
		_ = exec.Command("cmd", "/c", "start", "", path).Run()
		return
	}
	_ = exec.Command("chmod", "+x", path).Run()
	_ = exec.Command(path).Run()
}

func pgDownloadURL() string {
	switch runtime.GOOS {
	case "windows":
		return "https://www.postgresql.org/download/windows/"
	case "darwin":
		return "https://www.postgresql.org/download/macosx/"
	default:
		return "https://www.postgresql.org/download/linux/"
	}
}

func openURL(url string) {
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("cmd", "/c", "start", url).Start()
	case "darwin":
		_ = exec.Command("open", url).Start()
	default:
		_ = exec.Command("xdg-open", url).Start()
	}
}

// downloadPGWindows fetches the portable PostgreSQL zip with a browser UA
// (avoids EDB 403 for winget) and extracts it under dir. Returns true on success.
func downloadPGWindows(dir string) bool {
	url := "https://get.enterprisedb.com/postgresql/postgresql-17.6-1-windows-x64-binaries.zip"
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Printf("\npostgres download failed: %v\n", err)
		return false
	}
	if resp.StatusCode != 200 {
		fmt.Printf("\npostgres download returned HTTP %d\n", resp.StatusCode)
		resp.Body.Close()
		return false
	}
	defer resp.Body.Close()
	tmp := filepath.Join(os.TempDir(), "pg-windows.zip")
	f, err := os.Create(tmp)
	if err != nil {
		return false
	}
	total := resp.ContentLength
	buf := make([]byte, 256*1024)
	var got int64
	start := time.Now()
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := f.Write(buf[:n]); werr != nil {
				f.Close()
				return false
			}
			got += int64(n)
			if total > 0 {
				pct := int(got * 100 / total)
				fmt.Printf("\rpostgres zip [%s%s] %d%%", strings.Repeat("#", pct/5), strings.Repeat("-", 20-pct/5), pct)
			} else {
				fmt.Printf("\rpostgres zip %d MB", got/1024/1024)
			}
		}
		if rerr != nil {
			break
		}
	}
	f.Close()
	fmt.Printf("\rpostgres zip done in %s\n", time.Since(start).Round(time.Second))
	zr, err := zip.OpenReader(tmp)
	if err != nil {
		return false
	}
	defer zr.Close()
	_ = os.MkdirAll(dir, 0o755)
	var totalSize int64
	for _, zf := range zr.File {
		totalSize += int64(zf.UncompressedSize64)
	}
	var doneSize int64
	for _, zf := range zr.File {
		dest := filepath.Join(dir, zf.Name)
		if zf.FileInfo().IsDir() {
			_ = os.MkdirAll(dest, 0o755)
			continue
		}
		_ = os.MkdirAll(filepath.Dir(dest), 0o755)
		rc, err := zf.Open()
		if err != nil {
			continue
		}
		out, err := os.Create(dest)
		if err != nil {
			rc.Close()
			continue
		}
		_, _ = io.Copy(out, rc)
		doneSize += int64(zf.UncompressedSize64)
		if totalSize > 0 {
			pct := int(doneSize * 100 / totalSize)
			fmt.Printf("\rextracting postgres [%s%s] %d%%", strings.Repeat("#", pct/5), strings.Repeat("-", 20-pct/5), pct)
		}
		out.Close()
		rc.Close()
	}
	fmt.Println()
	os.Remove(tmp)
	prependCommonPGPaths()
	if d := findPGBin(dir); d != "" {
		prependPath(d)
	}
	return havePGTools()
}

var lastPGDir string

func saveConfig(c config.Config) {
	c.PGDir = lastPGDir
	path := filepath.Join(config.BaseDir(), "config.json")
	b, _ := json.MarshalIndent(c, "", "  ")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		fmt.Println("failed to write config.json:", err)
		os.Exit(1)
	}
	fmt.Println("wrote", path)
}

func randToken(n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	for i := range b {
		b[i] = letters[int(b[i])%len(letters)]
	}
	return string(b)
}
