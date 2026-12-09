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

// serveFirstRun is the terminal-only zero-config flow. It lets the user paste an
// existing PostgreSQL bin folder or installer path, or choose a folder and press
// y to install via the OS package manager. It saves config.json next to the exe
// (0600) and returns so run() can continue normally.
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
	waitEnter := func(msg string) { ask(msg + " Press Enter when done.") }

	fmt.Printf("\nWACHANGA first-run setup (terminal) — no config.json / WACHANGA_PG_DSN found.\n")
	reportDetection()

	if dsn := ask("Already have PostgreSQL? Paste DSN here to use directly (blank to set up): "); dsn != "" {
		saveConfig(config.Config{Database: config.Database{DSN: dsn}})
		return 0
	}

	defDir := filepath.Join(config.BaseDir(), "pg")
	p := ask(fmt.Sprintf("Paste existing PostgreSQL 'bin' folder or installer file, or a folder to install into [default %s]: ", defDir))
	if p == "" {
		p = defDir
	}
	if info, err := os.Stat(p); err == nil {
		if info.IsDir() {
			if hasPSQL(p) {
				prependPath(p)
				fmt.Println("using existing PostgreSQL bin folder:", p)
			} else {
				fmt.Println("folder has no psql; will use it as install target:", p)
			}
		} else {
			// A downloaded installer file: run/open it and wait for completion.
			runInstaller(p)
			waitEnter("Finish the PostgreSQL installer")
		}
	} else {
		_ = os.MkdirAll(p, 0o755)
		fmt.Println("created install folder:", p)
	}

	if !havePSQL() && yes("Download/install PostgreSQL now into that folder") {
		installPG(p)
		if !havePSQL() {
			// Fallback: open the official page and let the user install manually.
			openURL(pgDownloadURL())
			waitEnter("Install PostgreSQL from the opened page")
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
	port, ssl := 5432, "disable" // local defaults; DSN overrides

	saveConfig(config.Config{Database: config.Database{
		Host: host, Port: port, User: user, Password: pass, DBName: dbn, SSLMode: ssl,
	}})
	fmt.Printf("\nSaved config.json next to the executable. Starting WACHANGA normally on %s (or relaunch via start script).\n\n", addr)
	return 0
}

func havePSQL() bool { _, err := exec.LookPath("psql"); return err == nil }

func hasPSQL(dir string) bool {
	name := "psql"
	if runtime.GOOS == "windows" {
		name = "psql.exe"
	}
	_, err := os.Stat(filepath.Join(dir, name))
	return err == nil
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
		ext := strings.ToLower(filepath.Ext(path))
		if ext == ".msi" {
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

func installPG(dir string) {
	switch runtime.GOOS {
	case "windows":
		if _, err := exec.LookPath("winget"); err == nil {
			fmt.Println("installing PostgreSQL via winget into", dir)
			cmd := exec.Command("winget", "install", "--id", "PostgreSQL.PostgreSQL.17", "-e",
				"--accept-source-agreements", "--accept-package-agreements", "--silent", "--location", dir)
			if err := cmd.Run(); err != nil {
				fmt.Println("winget failed:", err)
			}
			return
		}
		fmt.Println("winget not found; opening official download page")
	case "darwin":
		if _, err := exec.LookPath("brew"); err == nil {
			fmt.Println("installing PostgreSQL via Homebrew")
			_ = exec.Command("brew", "install", "postgresql@16").Run()
			return
		}
		fmt.Println("brew not found; opening official download page")
	default:
		fmt.Println("installing PostgreSQL via apt (may ask for sudo)")
		_ = exec.Command("sudo", "apt-get", "install", "-y", "postgresql").Run()
		return
	}
	openURL(pgDownloadURL())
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
