package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"
)

func TestFindPGBinNoInfiniteRecursion(t *testing.T) {
	emptyDir := t.TempDir()
	if got := findPGBin(""); got != "" {
		t.Fatalf("findPGBin(\"\") = %q, want empty", got)
	}
	if got := findPGBin(filepath.Join(emptyDir, "missing")); got != "" {
		t.Fatalf("findPGBin(missing) = %q, want empty", got)
	}
	if got := findPGBin(emptyDir); got != "" {
		t.Fatalf("findPGBin(empty) = %q, want empty", got)
	}

	// Partial dir (psql only, no pg_ctl) must return "" instead of recursing or matching.
	partialBin := filepath.Join(emptyDir, "pgAdmin", "runtime")
	if err := os.MkdirAll(partialBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(partialBin, psqlName()), []byte{}, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := findPGBin(emptyDir); got != "" {
		t.Fatalf("findPGBin(partial) = %q, want empty", got)
	}

	// Valid bin dir with both psql and pg_ctl must be found.
	realBin := filepath.Join(emptyDir, "pgsql", "bin")
	if err := os.MkdirAll(realBin, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{psqlName(), pgctlName()} {
		if err := os.WriteFile(filepath.Join(realBin, f), []byte{}, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if got := findPGBin(emptyDir); got != realBin {
		t.Fatalf("findPGBin(valid) = %q, want %q", got, realBin)
	}
	if got := resolvePGRoot(emptyDir); got != filepath.Join(emptyDir, "pgsql") {
		t.Fatalf("resolvePGRoot(parent) = %q, want %q", got, filepath.Join(emptyDir, "pgsql"))
	}
	if got := resolvePGRoot(realBin); got != filepath.Join(emptyDir, "pgsql") {
		t.Fatalf("resolvePGRoot(bin) = %q, want %q", got, filepath.Join(emptyDir, "pgsql"))
	}
}

func TestParseDSNHostPort(t *testing.T) {
	cases := []struct {
		dsn  string
		host string
		port int
	}{
		{"postgres://u:p@db.example.com:5433/app?sslmode=disable", "db.example.com", 5433},
		{"postgresql://localhost/app", "localhost", 5432},
		{"host=10.0.0.5 port=5434 user=wachanga dbname=wachanga", "10.0.0.5", 5434},
		{"user=wachanga", "127.0.0.1", 5432},
	}
	for _, tc := range cases {
		h, p := parseDSNHostPort(tc.dsn)
		if h != tc.host || p != tc.port {
			t.Errorf("parseDSNHostPort(%q) = (%q, %d), want (%q, %d)", tc.dsn, h, p, tc.host, tc.port)
		}
	}
}

func TestFindPGDataDirRequiresPGVersion(t *testing.T) {
	root := t.TempDir()
	// Uninitialized data dir must not be treated as valid PG data.
	emptyData := filepath.Join(root, "data")
	if err := os.MkdirAll(emptyData, 0o755); err != nil {
		t.Fatal(err)
	}
	if hasPGData(emptyData) {
		t.Fatalf("hasPGData(%q) = true without PG_VERSION", emptyData)
	}

	nestedData := filepath.Join(root, "pgsql", "data")
	if err := os.MkdirAll(nestedData, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nestedData, "PG_VERSION"), []byte("17\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := findPGDataDir(root); got != nestedData {
		t.Fatalf("findPGDataDir = %q, want %q", got, nestedData)
	}
}

func TestPGReadyTCPFallback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	// Force PATH to empty so pg_isready is absent and TCP fallback is exercised.
	t.Setenv("PATH", "")
	if !pgReady("127.0.0.1", port) {
		t.Fatalf("pgReady(127.0.0.1, %d) = false on listening socket", port)
	}
	_ = ln.Close()
	if pgReady("127.0.0.1", port) {
		t.Fatalf("pgReady(127.0.0.1, %d) = true on closed socket", port)
	}
}

func TestHelperPGCtlProcess(t *testing.T) {
	mode := os.Getenv("WACHANGA_TEST_PGCTL_MODE")
	if mode == "" {
		return
	}
	switch mode {
	case "parent":
		// Spawn a grandchild that stays alive and inherits stdout/stderr handles.
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperPGCtlProcess$")
		cmd.Env = append(os.Environ(), "WACHANGA_TEST_PGCTL_MODE=child")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			os.Exit(2)
		}
		if pidFile := os.Getenv("WACHANGA_TEST_CHILD_PIDFILE"); pidFile != "" {
			_ = os.WriteFile(pidFile, []byte(strconv.Itoa(cmd.Process.Pid)), 0o600)
		}
		fmt.Println("server starting")
		os.Exit(0)
	case "child":
		time.Sleep(10 * time.Second)
		os.Exit(0)
	}
}

func TestRunPGCtlStartDoesNotHangWithBackgroundChild(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows background child handle-inheritance regression test")
	}
	tmp := t.TempDir()
	pidFile := filepath.Join(tmp, "child.pid")
	script := filepath.Join(tmp, "fake_pg_ctl.bat")
	bat := fmt.Sprintf("@echo off\r\nset WACHANGA_TEST_PGCTL_MODE=parent\r\nset WACHANGA_TEST_CHILD_PIDFILE=%s\r\n\"%s\" -test.run=^TestHelperPGCtlProcess$\r\n", pidFile, os.Args[0])
	if err := os.WriteFile(script, []byte(bat), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if b, err := os.ReadFile(pidFile); err == nil {
			if pid, err := strconv.Atoi(string(b)); err == nil {
				if p, err := os.FindProcess(pid); err == nil {
					_ = p.Kill()
					_, _ = p.Wait()
				}
			}
		}
	})

	start := time.Now()
	done := make(chan error, 1)
	go func() {
		_, err := runPGCtlStart(script, tmp, "127.0.0.1", 5432, filepath.Join(tmp, "pg.log"))
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runPGCtlStart failed: %v", err)
		}
		if elapsed := time.Since(start); elapsed >= 3*time.Second {
			t.Fatalf("runPGCtlStart waited too long (%v) on background child handles", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("runPGCtlStart hung with background child holding inherited handles")
	}
}
