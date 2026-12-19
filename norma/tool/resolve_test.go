package tool

import (
	"context"
	"encoding/json"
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
