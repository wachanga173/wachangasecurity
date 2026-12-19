package tool

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
)

// PTYSupported reports whether interactive PTY shell sessions are supported on
// the current OS (false on Windows, true on Unix).
func PTYSupported() bool { return ptySupported() }

var (
	pythonFinderMu    sync.RWMutex
	pythonFinderFn    func() string
	managedToolsMu    sync.RWMutex
	managedToolsDirFn string
)

// SetManagedToolsDir sets the directory where WACHANGA stores auto-installed
// built-in exploit tools (e.g. <dataDir>/tools).
func SetManagedToolsDir(dir string) {
	managedToolsMu.Lock()
	managedToolsDirFn = strings.TrimSpace(dir)
	managedToolsMu.Unlock()
}

// ManagedToolsDir returns the configured managed tools directory, falling back
// to <os.TempDir>/wachanga-tools when unset.
func ManagedToolsDir() string {
	managedToolsMu.RLock()
	d := managedToolsDirFn
	managedToolsMu.RUnlock()
	if d != "" {
		return d
	}
	return filepath.Join(os.TempDir(), "wachanga-tools")
}

// SetPythonFinder registers a host callback that returns the configured Python
// interpreter path (e.g. from DB settings). Empty return falls back to PATH.
func SetPythonFinder(fn func() string) {
	pythonFinderMu.Lock()
	pythonFinderFn = fn
	pythonFinderMu.Unlock()
}

// FindPython returns the configured Python interpreter or detects one on PATH.
func FindPython() string {
	pythonFinderMu.RLock()
	fn := pythonFinderFn
	pythonFinderMu.RUnlock()
	if fn != nil {
		if p := strings.TrimSpace(fn()); isWorkingPython(p) {
			return p
		}
	}
	candidates := []string{"python3", "python"}
	if runtime.GOOS == "windows" {
		candidates = []string{"python", "python3", "py"}
	}
	for _, c := range candidates {
		if p, err := exec.LookPath(c); err == nil && isWorkingPython(p) {
			return p
		}
	}
	return ""
}

func isWorkingPython(bin string) bool {
	if strings.TrimSpace(bin) == "" {
		return false
	}
	if runtime.GOOS == "windows" && strings.Contains(strings.ToLower(bin), `\microsoft\windowsapps\`) {
		return false
	}
	out, err := exec.Command(bin, "--version").CombinedOutput()
	return err == nil && strings.Contains(strings.ToLower(string(out)), "python")
}

// ResolvedExec describes an external or exploit tool resolved from a root
// installation directory, direct file path, or system PATH.
type ResolvedExec struct {
	RootPath       string   `json:"root_path,omitempty"`
	ExecutablePath string   `json:"executable_path,omitempty"`
	Interpreter    string   `json:"interpreter,omitempty"`
	CommandPrefix  string   `json:"command_prefix,omitempty"`
	Candidates     []string `json:"candidates,omitempty"`
}

// toolAliases maps canonical tool keys to executable base names to search for.
var toolAliases = map[string][]string{
	"metasploit": {"msfconsole"},
	"msfconsole": {"msfconsole"},
	"sqlmap":     {"sqlmap"},
	"nuclei":     {"nuclei"},
	"ffuf":       {"ffuf"},
	"gobuster":   {"gobuster"},
	"wapiti":     {"wapiti"},
	"nmap":       {"nmap"},
	"hydra":      {"hydra"},
	"john":       {"john"},
	"hashcat":    {"hashcat"},
	"burpsuite":  {"BurpSuiteCommunity", "BurpSuitePro", "burpsuite"},
	"zaproxy":    {"zap", "zaproxy"},
}

// ResolveExecutable resolves a tool's executable from rootOrExePath (a root
// directory or direct file path) or PATH when rootOrExePath is empty.
// pythonOverride optionally specifies the Python interpreter for .py scripts.
func ResolveExecutable(toolKey, rootOrExePath, pythonOverride string) (ResolvedExec, error) {
	key := strings.ToLower(strings.TrimSpace(toolKey))
	raw := strings.TrimSpace(rootOrExePath)
	py := strings.TrimSpace(pythonOverride)

	if raw == "" {
		// 1. Check managed built-in tools directory (<dataDir>/tools/<key>).
		if baseDir := ManagedToolsDir(); baseDir != "" {
			for _, candidateDir := range managedDirsForKey(baseDir, key) {
				if info, err := os.Stat(candidateDir); err == nil && info.IsDir() {
					if res, rErr := resolveFromDir(key, candidateDir, py); rErr == nil {
						return res, nil
					}
				}
			}
		}
		// 2. Fallback to PATH lookup for each alias.
		for _, base := range baseNamesForKey(key) {
			for _, name := range pathLookupNames(base) {
				if p, err := exec.LookPath(name); err == nil {
					return finalizeResolved(filepath.Dir(p), p, nil, py), nil
				}
			}
		}
		// 3. Check standard OS install directories (no manual root_path needed).
		for _, dir := range defaultInstallDirs(key) {
			if info, err := os.Stat(dir); err == nil && info.IsDir() {
				if res, rErr := resolveFromDir(key, dir, py); rErr == nil {
					return res, nil
				}
			}
		}
		return ResolvedExec{}, fmt.Errorf("%q is not installed in managed tools, PATH, or standard directories", toolKey)
	}

	cleaned := filepath.Clean(raw)
	info, err := os.Stat(cleaned)
	if err != nil {
		return ResolvedExec{RootPath: cleaned}, fmt.Errorf("path %q does not exist: %w", cleaned, err)
	}

	// Direct file path supplied by user.
	if !info.IsDir() {
		return finalizeResolved(filepath.Dir(cleaned), cleaned, nil, py), nil
	}

	return resolveFromDir(key, cleaned, py)
}

func resolveFromDir(key, cleaned, py string) (ResolvedExec, error) {
	// Directory supplied: search for matching executable/script inside root.
	bases := baseNamesForKey(key)
	wantNames := candidateFileNames(bases)

	// 1. Priority directories: root itself, then common bin/script/venv subdirs.
	priorityDirs := []string{
		cleaned,
		filepath.Join(cleaned, "bin"),
		filepath.Join(cleaned, "Scripts"),
		filepath.Join(cleaned, "scripts"),
		filepath.Join(cleaned, "venv", "Scripts"),
		filepath.Join(cleaned, "venv", "bin"),
		filepath.Join(cleaned, "cmd"),
		filepath.Join(cleaned, "dist"),
		filepath.Join(cleaned, "build"),
	}
	for _, dir := range priorityDirs {
		if match := findExactInDir(dir, wantNames); match != "" {
			return finalizeResolved(cleaned, match, nil, py), nil
		}
	}

	// 2. Bounded walk (max depth 3) handles extracted release zip folders such as
	//    C:\tools\nuclei\nuclei_3.2.0_windows_amd64\nuclei.exe.
	var exactWalkMatch string
	var walkCandidates []string
	seen := map[string]bool{}
	_ = filepath.WalkDir(cleaned, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		rel, relErr := filepath.Rel(cleaned, p)
		if relErr != nil {
			return nil
		}
		depth := 0
		if rel != "." {
			depth = strings.Count(filepath.ToSlash(rel), "/") + 1
		}
		if d.IsDir() {
			name := strings.ToLower(d.Name())
			if rel != "." && (name == ".git" || name == "node_modules" || name == "__pycache__" || depth > 3) {
				return filepath.SkipDir
			}
			return nil
		}
		if depth > 4 {
			return nil
		}
		lowerName := strings.ToLower(d.Name())
		for _, want := range wantNames {
			if lowerName == strings.ToLower(want) {
				if exactWalkMatch == "" {
					exactWalkMatch = p
				}
				return fs.SkipAll
			}
		}
		if isRunnableFile(p, d) && !seen[p] {
			seen[p] = true
			walkCandidates = append(walkCandidates, p)
		}
		return nil
	})
	if exactWalkMatch != "" {
		return finalizeResolved(cleaned, exactWalkMatch, nil, py), nil
	}

	// 3. Fallback: if the folder contains a single unambiguous runnable file in root or bin/.
	sort.Strings(walkCandidates)
	if len(walkCandidates) == 1 {
		return finalizeResolved(cleaned, walkCandidates[0], nil, py), nil
	}
	if len(walkCandidates) > 10 {
		walkCandidates = walkCandidates[:10]
	}
	return ResolvedExec{
		RootPath:   cleaned,
		Candidates: walkCandidates,
	}, fmt.Errorf("could not resolve %q executable under %q", key, cleaned)
}

func managedDirsForKey(baseDir, key string) []string {
	dirs := []string{filepath.Join(baseDir, key)}
	if key == "metasploit" {
		dirs = append(dirs, filepath.Join(baseDir, "msfconsole"))
	}
	return dirs
}

func defaultInstallDirs(key string) []string {
	home, _ := os.UserHomeDir()
	var dirs []string
	if runtime.GOOS == "windows" {
		switch key {
		case "metasploit", "msfconsole":
			dirs = append(dirs, `C:\metasploit-framework`, `C:\metasploit-framework\bin`)
		case "nmap":
			dirs = append(dirs, `C:\Program Files\Nmap`, `C:\Program Files (x86)\Nmap`)
		}
		if home != "" {
			dirs = append(dirs, filepath.Join(home, "go", "bin"))
		}
		dirs = append(dirs, filepath.Join(`C:\tools`, key))
		return dirs
	}
	switch key {
	case "metasploit", "msfconsole":
		dirs = append(dirs, "/opt/metasploit-framework", "/usr/share/metasploit-framework")
	}
	if home != "" {
		dirs = append(dirs, filepath.Join(home, "go", "bin"), filepath.Join(home, ".local", "bin"))
	}
	dirs = append(dirs, filepath.Join("/opt", key), "/usr/local/bin", "/usr/bin")
	return dirs
}

func baseNamesForKey(key string) []string {
	if aliases, ok := toolAliases[key]; ok {
		out := append([]string(nil), aliases...)
		if key != "" && !sliceContains(out, key) {
			out = append(out, key)
		}
		return out
	}
	if key == "" {
		return nil
	}
	return []string{key}
}

func sliceContains(ss []string, target string) bool {
	for _, s := range ss {
		if s == target {
			return true
		}
	}
	return false
}

func candidateFileNames(bases []string) []string {
	var exts []string
	if runtime.GOOS == "windows" {
		exts = []string{".exe", ".bat", ".cmd", ".ps1", ".py", ""}
	} else {
		exts = []string{"", ".py", ".sh"}
	}
	var out []string
	for _, b := range bases {
		for _, ext := range exts {
			if ext != "" && strings.HasSuffix(strings.ToLower(b), ext) {
				out = append(out, b)
				continue
			}
			out = append(out, b+ext)
		}
	}
	return out
}

func pathLookupNames(base string) []string {
	if runtime.GOOS == "windows" {
		return []string{base, base + ".exe", base + ".bat", base + ".cmd", base + ".py"}
	}
	return []string{base, base + ".py", base + ".sh"}
}

func findExactInDir(dir string, wantNames []string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	byLower := make(map[string]string, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		byLower[strings.ToLower(e.Name())] = filepath.Join(dir, e.Name())
	}
	for _, want := range wantNames {
		if p, ok := byLower[strings.ToLower(want)]; ok {
			return p
		}
	}
	return ""
}

func isRunnableFile(path string, d fs.DirEntry) bool {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".exe", ".bat", ".cmd", ".ps1", ".py", ".sh":
		return true
	}
	if runtime.GOOS != "windows" && ext == "" {
		if info, err := d.Info(); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return true
		}
	}
	return false
}

func finalizeResolved(rootPath, exePath string, candidates []string, pythonOverride string) ResolvedExec {
	res := ResolvedExec{
		RootPath:       rootPath,
		ExecutablePath: exePath,
		Candidates:     candidates,
	}
	ext := strings.ToLower(filepath.Ext(exePath))
	if ext == ".py" {
		py := strings.TrimSpace(pythonOverride)
		if py == "" {
			py = FindPython()
		}
		if py == "" {
			py = "python3"
			if runtime.GOOS == "windows" {
				py = "python"
			}
		}
		res.Interpreter = py
		res.CommandPrefix = formatShellInvocation(py, exePath)
		return res
	}
	if ext == ".ps1" && runtime.GOOS == "windows" {
		res.Interpreter = "powershell"
		res.CommandPrefix = fmt.Sprintf("powershell -ExecutionPolicy Bypass -File %s", psQuote(exePath))
		return res
	}
	res.CommandPrefix = formatShellInvocation("", exePath)
	return res
}

func formatShellInvocation(interp, exePath string) string {
	if runtime.GOOS == "windows" {
		if interp != "" {
			return "& " + psQuote(interp) + " " + psQuote(exePath)
		}
		return "& " + psQuote(exePath)
	}
	if interp != "" {
		return shQuote(interp) + " " + shQuote(exePath)
	}
	return shQuote(exePath)
}

func psQuote(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, "`\"") + `"`
}

func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
