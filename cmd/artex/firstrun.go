package main

import (
"archive/zip"
"bufio"
"crypto/rand"
"encoding/json"
"fmt"
"io"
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
reportDetection()

if dsn := ask("Already have PostgreSQL? Paste DSN here to use directly (blank to set up): "); dsn != "" {
// Ensure PostgreSQL is reachable before saving config.
host, port := parseDSNHostPort(dsn)
ensureDBRunning(host, port, "", "", "")
saveConfig(config.Config{Database: config.Database{DSN: dsn}})
return true
}

defDir := filepath.Join(config.BaseDir(), "pg")
p := ask(fmt.Sprintf("Paste existing PostgreSQL 'bin' folder, installer file, or install folder [default %s]: ", defDir))
if p == "" {
p = defDir
}
if info, err := os.Stat(p); err == nil {
if info.IsDir() {
if hasPSQL(p) {
prependPath(p)
fmt.Println("using existing PostgreSQL bin folder:", p)
} else {
fmt.Println("folder has no psql; using it as install target:", p)
}
} else {
runInstaller(p)
ask("Finish the installer, then press Enter.")
}
} else {
_ = os.MkdirAll(p, 0o755)
fmt.Println("created install folder:", p)
}

if !havePSQL() && yes("Download/install PostgreSQL now") {
installPG(p)
if !havePSQL() {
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

// Ensure PostgreSQL is reachable before saving config, so the next launch
// can actually connect instead of failing on a stopped database.
if d := findPGBin(p); d != "" {
	lastPGDir = filepath.Dir(filepath.Dir(d)) // bin -> pgsql -> pg root
} else {
	lastPGDir = p
}
	ensureDBRunning(host, port, user, pass, dbn)

saveConfig(config.Config{Database: config.Database{
Host: host, Port: port, User: user, Password: pass, DBName: dbn, SSLMode: ssl,
}})
fmt.Printf("\nSaved config.json next to the executable. Relaunch via start script, or double-click the exe again to start WACHANGA normally on %s.\n\n", addr)
return true
}

// pgReady reports whether PostgreSQL is accepting connections at host:port.
func pgReady(host string, port int) bool {
return exec.Command("pg_isready", "-h", host, "-p", strconv.Itoa(port)).Run() == nil
}

// parseDSNHostPort extracts host and port from a postgres DSN, defaulting to
// 127.0.0.1:5432 when not present.
func parseDSNHostPort(dsn string) (string, int) {
host, port := "127.0.0.1", 5432
// Very light parse: look for host= and port= or the @host:port part.
for _, part := range strings.Split(dsn, " ") {
kv := strings.SplitN(part, "=", 2)
if len(kv) == 2 {
switch strings.TrimSpace(kv[0]) {
case "host":
host = strings.TrimSpace(kv[1])
case "port":
if n, err := strconv.Atoi(strings.TrimSpace(kv[1])); err == nil {
port = n
}
}
}
}
return host, port
}

// ensureDBRunning tries to start PostgreSQL if it is not already reachable.
// It prefers Docker (most reliable), then pg_ctl with a known data dir, and
// finally prints manual instructions. It never blocks the save: config is
// written regardless so the next launch can use it.
func ensureDBRunning(host string, port int, user, password, dbname string) {
if pgReady(host, port) {
fmt.Println("PostgreSQL is reachable.")
return
}

fmt.Println("PostgreSQL is not running yet — attempting to start it…")

// Try Docker first: simplest, most reliable, works even without a local PG install.
if false { // Docker is documented in README; first-run uses local pg_ctl
name := "wachanga-pg"
_ = exec.Command("docker", "rm", "-f", name).Run()
args := []string{"run", "-d", "--name", name,
"-e", "POSTGRES_PASSWORD=" + password,
"-e", "POSTGRES_USER=" + user,
"-e", "POSTGRES_DB=" + dbname,
"-p", fmt.Sprintf("%d:5432", port), "postgres:16"}
cmd := exec.Command("docker", args...)
cmd.Stdout = os.Stdout
cmd.Stderr = os.Stderr
if err := cmd.Run(); err != nil {
fmt.Printf("  docker start failed: %v\n", err)
}
for i := 0; i < 30; i++ {
if pgReady(host, port) {
fmt.Println("  PostgreSQL (Docker) is now reachable.")
return
}
time.Sleep(1 * time.Second)
}
fmt.Println("  PostgreSQL container started but not yet reachable; it may need more time.")
return
}

// Try pg_ctl with common data directories.
if _, err := exec.LookPath("pg_ctl"); err == nil {
dataDirs := []string{
filepath.Join(config.BaseDir(), "pgdata"),
		filepath.Join(config.Load().PGDir, "data"),
"C:/Program Files/PostgreSQL/17/data",
		filepath.Join(config.BaseDir(), "pg", "data"),
"C:/Program Files/PostgreSQL/16/data",
"C:/Program Files/PostgreSQL/15/data",
"/usr/local/var/postgres",
"/var/lib/postgresql/data",
}
for _, dd := range dataDirs {
if _, err := os.Stat(dd); err != nil {
continue
}
fmt.Printf("  starting PostgreSQL with pg_ctl -D %s\n", dd)
cmd := exec.Command("pg_ctl", "start", "-D", dd, "-o", fmt.Sprintf("-p %d -h %s", port, host), "-l", filepath.Join(dd, "pg.log"))
cmd.Stdout = os.Stdout
cmd.Stderr = os.Stderr
_ = cmd.Run()
for i := 0; i < 30; i++ {
if pgReady(host, port) {
fmt.Println("  PostgreSQL is now reachable.")
return
}
time.Sleep(1 * time.Second)
}
break
}
}

if pgdir := config.Load().PGDir; pgdir != "" {
		startLocalPG(pgdir, host, port, user, password, dbname)
		if pgReady(host, port) {
			fmt.Println("  PostgreSQL is now reachable.")
			return
		}
	}
	fmt.Printf("  Could not start PostgreSQL automatically. Please start it manually and ensure it is reachable at %s:%d, then relaunch WACHANGA.\n", host, port)
}

// waitForPastedPGPath opens the official page, then keeps asking for the
// extracted PostgreSQL folder until psql is detectable.
func initdbName() string { if runtime.GOOS == "windows" { return "initdb.exe" }; return "initdb" }
func pgctlName() string  { if runtime.GOOS == "windows" { return "pg_ctl.exe" }; return "pg_ctl" }

// startLocalPG initializes (if needed) and starts PostgreSQL from pgdir using the
// bin folder found inside it, then creates the target database.
func startLocalPG(pgdir, host string, port int, user, pass, dbn string) {
	bin := findPGBin(pgdir)
	if bin == "" {
		bin = pgdir
	}
	prependPath(bin)
	data := filepath.Join(pgdir, "data") // pgdir is the extracted PG root, not bin
	if _, err := os.Stat(filepath.Join(data, "PG_VERSION")); err != nil {
		pwfile := filepath.Join(os.TempDir(), "wachanga-pgpw")
		_ = os.WriteFile(pwfile, []byte(pass+"\n"), 0o600)
		fmt.Println("  initializing PostgreSQL data dir:", data)
		if out, err := exec.Command(filepath.Join(bin, initdbName()), "-D", data, "-U", user, "--auth=scram-sha-256", "--pwfile", pwfile, "--encoding=UTF8", "--locale=C").CombinedOutput(); err != nil {
		fmt.Printf("  initdb failed: %v\n%s\n", err, out)
	}
	}
	logf := filepath.Join(data, "pg.log")
	fmt.Println("  starting PostgreSQL with pg_ctl -D", data)
	if out, err := exec.Command(filepath.Join(bin, pgctlName()), "-w", "start", "-D", data, "-l", logf, "-o", fmt.Sprintf("-p %d -h %s", port, host)).CombinedOutput(); err != nil {
		fmt.Printf("  pg_ctl start failed: %v\n%s\n", err, out)
	}
	for i := 0; i < 30; i++ {
		if pgReady(host, port) {
			break
		}
		time.Sleep(1 * time.Second)
	}
	if !pgReady(host, port) {
		if b, err := os.ReadFile(logf); err == nil {
			lines := strings.Split(strings.TrimSpace(string(b)), "\n")
			if len(lines) > 20 {
				lines = lines[len(lines)-20:]
			}
			fmt.Println("  pg.log tail:\n" + strings.Join(lines, "\n"))
		}
	}
	_ = exec.Command(filepath.Join(bin, psqlName()), "-h", host, "-p", strconv.Itoa(port), "-U", user, "-d", "postgres",
		"-c", fmt.Sprintf("CREATE DATABASE %s", dbn)).Run()
}

func waitForPastedPGPath(ask func(string) string) {
openURL(pgDownloadURL())
for i := 0; i < 10 && !havePSQL(); i++ {
p := ask("Paste the extracted PostgreSQL folder path (parent or 'bin') after downloading: ")
if p == "" {
continue
}
if info, err := os.Stat(p); err == nil && info.IsDir() {
if d := findPGBin(p); d != "" {
prependPath(d)
fmt.Println("found psql in", d)
break
}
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

func hasPGCTL(dir string) bool {
	name := "pg_ctl"
	if runtime.GOOS == "windows" {
		name = "pg_ctl.exe"
	}
	_, err := os.Stat(filepath.Join(dir, name))
	return err == nil
}

// findPGBin prefers a bin folder containing BOTH psql and pg_ctl so we never end
// up with psql=true pg_ctl=false from a partial/pgAdmin runtime directory.
func findPGBin(root string) string {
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
	if best == "" {
		best = findPGBin(root)
	}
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

// findPSQLDir walks a pasted/extracted PostgreSQL root and returns the folder
// containing psql (handles layouts like pgsql/bin, PostgreSQL/17/bin, ...).
func findPGBin(root string) string {
best := ""
_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
if err != nil {
return nil
}
if info.IsDir() && strings.EqualFold(info.Name(), "bin") && hasPSQL(path) {
best = path
}
if !info.IsDir() && strings.EqualFold(info.Name(), psqlName()) {
best = filepath.Dir(path)
}
return nil
})
return best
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
if err != nil || resp.StatusCode != 200 {
if resp != nil {
resp.Body.Close()
}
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
	for _, zf := range zr.File { totalSize += int64(zf.UncompressedSize64) }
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
os.Remove(tmp)
prependCommonPGPaths()
if d := findPGBin(dir); d != "" {
prependPath(d)
}
return havePSQL()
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
