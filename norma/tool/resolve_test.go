package tool

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestResolveExecutableFromRootLayouts(t *testing.T) {
	t.Run("python script in root", func(t *testing.T) {
		dir := t.TempDir()
		pyFile := filepath.Join(dir, "sqlmap.py")
		if err := os.WriteFile(pyFile, []byte("print('sqlmap')"), 0o644); err != nil {
			t.Fatal(err)
		}
		res, err := ResolveExecutable("sqlmap", dir, "python3")
		if err != nil {
			t.Fatalf("ResolveExecutable failed: %v", err)
		}
		if res.ExecutablePath != pyFile {
			t.Fatalf("ExecutablePath = %q, want %q", res.ExecutablePath, pyFile)
		}
		if res.Interpreter != "python3" {
			t.Fatalf("Interpreter = %q, want python3", res.Interpreter)
		}
		if !strings.Contains(res.CommandPrefix, "sqlmap.py") {
			t.Fatalf("CommandPrefix = %q, expected sqlmap.py", res.CommandPrefix)
		}
	})

	t.Run("metasploit bin subdirectory", func(t *testing.T) {
		dir := t.TempDir()
		binDir := filepath.Join(dir, "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		name := "msfconsole"
		if runtime.GOOS == "windows" {
			name = "msfconsole.bat"
		}
		msfFile := filepath.Join(binDir, name)
		if err := os.WriteFile(msfFile, []byte("@echo off\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		res, err := ResolveExecutable("metasploit", dir, "")
		if err != nil {
			t.Fatalf("ResolveExecutable failed: %v", err)
		}
		if res.ExecutablePath != msfFile {
			t.Fatalf("ExecutablePath = %q, want %q", res.ExecutablePath, msfFile)
		}
	})

	t.Run("nested extracted release folder", func(t *testing.T) {
		dir := t.TempDir()
		sub := filepath.Join(dir, "nuclei_3.2.0_release")
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		name := "nuclei"
		if runtime.GOOS == "windows" {
			name = "nuclei.exe"
		}
		bin := filepath.Join(sub, name)
		if err := os.WriteFile(bin, []byte("bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		res, err := ResolveExecutable("nuclei", dir, "")
		if err != nil {
			t.Fatalf("ResolveExecutable failed: %v", err)
		}
		if res.ExecutablePath != bin {
			t.Fatalf("ExecutablePath = %q, want %q", res.ExecutablePath, bin)
		}
	})

	t.Run("single unambiguous runnable fallback", func(t *testing.T) {
		dir := t.TempDir()
		name := "custom_scanner.sh"
		if runtime.GOOS == "windows" {
			name = "custom_scanner.bat"
		}
		bin := filepath.Join(dir, name)
		if err := os.WriteFile(bin, []byte("echo hi\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		res, err := ResolveExecutable("mytool", dir, "")
		if err != nil {
			t.Fatalf("ResolveExecutable failed: %v", err)
		}
		if res.ExecutablePath != bin {
			t.Fatalf("ExecutablePath = %q, want %q", res.ExecutablePath, bin)
		}
	})
}

func TestExploitToolExecutesResolvedScript(t *testing.T) {
	dir := t.TempDir()
	var scriptPath string
	var content string
	if runtime.GOOS == "windows" {
		scriptPath = filepath.Join(dir, "nuclei.bat")
		content = "@echo off\r\necho NUCLEI_ARGS=%*\r\n"
	} else {
		scriptPath = filepath.Join(dir, "nuclei")
		content = "#!/bin/sh\necho \"NUCLEI_ARGS=$*\"\n"
	}
	if err := os.WriteFile(scriptPath, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}

	prev, hadPrev := GetExploitUpdater("nuclei")
	RegisterExploitUpdater("nuclei", NewNucleiUpdater(dir))
	t.Cleanup(func() {
		if hadPrev {
			RegisterExploitUpdater("nuclei", prev)
		}
	})

	tool := NucleiTool("")
	in, _ := json.Marshal(map[string]any{
		"target":   "https://example.com",
		"severity": []string{"high", "critical"},
		"silent":   true,
	})
	res, err := tool.Call(context.Background(), in, &ToolContext{WorkingDir: dir})
	if err != nil {
		t.Fatalf("Call returned transport error: %v", err)
	}
	if res.IsError {
		t.Fatalf("Call returned tool error: %s", res.Flatten())
	}
	out := res.Flatten()
	if !strings.Contains(out, "NUCLEI_ARGS=") || !strings.Contains(out, "https://example.com") || !strings.Contains(out, "-severity") {
		t.Fatalf("unexpected output: %s", out)
	}
}

func TestExploitToolsCheckUpdateSchemaAllowsNoTarget(t *testing.T) {
	tools := []CoreTool{
		NucleiTool(""),
		SQLMapTool(""),
		MetasploitTool(""),
		FFUFTool(""),
		GobusterTool(""),
		WapitiTool(""),
	}
	in := json.RawMessage(`{"action":"check_update"}`)
	for _, tl := range tools {
		if err := ValidateInput(tl.InputSchema(), in); err != nil {
			t.Errorf("%s check_update failed schema validation: %v", tl.Name(), err)
		}
	}
}

func TestResolveExecutableFromManagedToolsDirWithoutPath(t *testing.T) {
	managed := t.TempDir()
	prev := ManagedToolsDir()
	SetManagedToolsDir(managed)
	t.Cleanup(func() { SetManagedToolsDir(prev) })

	toolDir := filepath.Join(managed, "nuclei")
	if err := os.MkdirAll(toolDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binName := "nuclei"
	if runtime.GOOS == "windows" {
		binName = "nuclei.exe"
	}
	want := filepath.Join(toolDir, binName)
	if err := os.WriteFile(want, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}

	res, err := ResolveExecutable("nuclei", "", "")
	if err != nil {
		t.Fatalf("ResolveExecutable failed: %v", err)
	}
	if res.ExecutablePath != want {
		t.Fatalf("ExecutablePath = %q, want %q", res.ExecutablePath, want)
	}
}

func TestExtractSemverSupportsTwoAndThreePartTags(t *testing.T) {
	if got := extractSemver("v3.11.1"); got != "3.11.1" {
		t.Fatalf("got %q, want 3.11.1", got)
	}
	if got := extractSemver("1.10"); got != "1.10" {
		t.Fatalf("got %q, want 1.10", got)
	}
}

type stubExploitUpdater struct {
	curErr error
	cur    string
	latest string
}

func (s stubExploitUpdater) CheckUpdate(ctx context.Context) (string, string, bool, error) {
	l, c, a, _, err := CheckExploitUpdate(ctx, s)
	return l, c, a, err
}
func (s stubExploitUpdater) GetCurrentVersion(context.Context) (string, error) {
	if s.curErr != nil {
		return "", s.curErr
	}
	return s.cur, nil
}
func (s stubExploitUpdater) GetLatestVersion(context.Context) (string, error) { return s.latest, nil }
func (s stubExploitUpdater) GetInstallPath() string                           { return "" }
func (s stubExploitUpdater) GetToolName() string                              { return "nuclei" }

func TestCheckExploitUpdateWhenNotInstalled(t *testing.T) {
	latest, current, available, installed, err := CheckExploitUpdate(context.Background(), stubExploitUpdater{
		curErr: errors.New("not installed"),
		latest: "3.11.1",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if installed || current != "not installed" || latest != "3.11.1" || !available {
		t.Fatalf("got installed=%v current=%q latest=%q available=%v", installed, current, latest, available)
	}
}
