package main

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/wachanga173/wachangasecurity/config"
)

// serveFirstRun runs the zero-config terminal flow when no PostgreSQL DSN/config
// exists. It guides the user in the console: pick/create the PostgreSQL folder,
// optionally install via the OS package manager, enter connection details, save
// config.json next to the executable, then return so run() can start normally.
func serveFirstRun(addr string) int {
	in := bufio.NewReader(os.Stdin)
	ask := func(prompt string) string {
		fmt.Print(prompt)
		s, _ := in.ReadString('\n')
		return strings.TrimSpace(s)
	}
	yes := func(prompt string) bool {
		return strings.EqualFold(ask(prompt+" [y/N]: "), "y")
	}

	fmt.Printf("\nWACHANGA first-run setup (terminal) — no config.json and no WACHANGA_PG_DSN found.\n")
	psql, _ := exec.LookPath("psql")
	pgctl, _ := exec.LookPath("pg_ctl")
	docker, _ := exec.LookPath("docker")
	fmt.Printf("detected: psql=%v pg_ctl=%v docker=%v\n\n", psql != "", pgctl != "", docker != "")

	if dsn := ask("Already have PostgreSQL? Paste DSN here to use it directly (blank to configure fields): "); dsn != "" {
		saveConfig(config.Config{Database: config.Database{DSN: dsn}})
		return 0
	}

	defDir := filepath.Join(config.BaseDir(), "pg")
	pgdir := ask(fmt.Sprintf("Create/pick the folder where PostgreSQL will live [default %s]: ", defDir))
	if pgdir == "" {
		pgdir = defDir
	}
	if err := os.MkdirAll(pgdir, 0o755); err != nil {
		fmt.Println("could not create folder:", err)
	}
	fmt.Println("Folder:", pgdir)

	if psql == "" && yes("Download/install PostgreSQL now via the OS package manager into that folder") {
		installPG(pgdir)
		psql, _ = exec.LookPath("psql")
		fmt.Printf("after install, psql found: %v\n", psql != "")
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
	// Sensible local defaults; override via DSN if needed.
	port, ssl := 5432, "disable"

	saveConfig(config.Config{Database: config.Database{
		Host: host, Port: port, User: user, Password: pass, DBName: dbn, SSLMode: ssl,
	}})
	fmt.Printf("\nSaved config.json next to the executable. Starting WACHANGA normally on %s (or relaunch via start script).\n\n", addr)
	return 0
}

func saveConfig(c config.Config) {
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

func installPG(dir string) {
	switch runtime.GOOS {
	case "windows":
		if _, err := exec.LookPath("winget"); err == nil {
			fmt.Println("installing PostgreSQL via winget into", dir)
			_ = exec.Command("winget", "install", "--id", "PostgreSQL.PostgreSQL.17", "-e",
				"--accept-source-agreements", "--accept-package-agreements", "--location", dir).Run()
			return
		}
		fmt.Println("winget not found; download manually: https://www.postgresql.org/download/windows/")
	case "darwin":
		if _, err := exec.LookPath("brew"); err == nil {
			fmt.Println("installing PostgreSQL via Homebrew")
			_ = exec.Command("brew", "install", "postgresql@16").Run()
			return
		}
		fmt.Println("brew not found; download manually: https://www.postgresql.org/download/macosx/")
	default:
		fmt.Println("installing PostgreSQL via apt (may ask for sudo)")
		_ = exec.Command("sudo", "apt-get", "install", "-y", "postgresql").Run()
	}
}
