package agent

import (
	"log"
	"path/filepath"

	"wachanga/norma/agentcore"
	"wachanga/norma/noaadapter"
)

// noaWarn returns a diagnostics sink tagging non-fatal noa messages with the
// session, routed through the package logger (agents have no per-instance one).
func noaWarn(session string) func(string) {
	return func(msg string) { log.Printf("[noa] %s: %s", session, msg) }
}

// noa is the "model-driven context compression" mechanism introduced by norma v0.4.0, as a platform experimental feature toggled by the user in system settings. It is mutually exclusive with built-in compaction: noaadapter.Enable is the only entry point, mounting a context taker-over (Compactor), Compress tool and three persistent prompt segments in one go; not calling Enable means off (built-in compaction works normally). The switch is parsed by each agent's injected noaEnabledFn, read once per run, so switching only affects subsequently started runs, no need to rebuild the agent.

// enableNoa connects noa to opts when the resolver reports enabled. archiveRoot is the persistent base directory for compression originals (takes the global workDir, all agents uniformly land under <workDir>/noa, not scattered across task/intent directories), sessionID names the archive subdirectory under it (globally unique, so no conflict within the same base directory).
//
// noa is an experimental feature: connection failure must not interrupt real tasks. On error, report via onWarn and fall back to built-in compression. On successful enable, clear opts.Compaction to avoid agentcore warning about "two context managers set simultaneously".
func enableNoa(opts *agentcore.Options, enabled func() bool, archiveRoot, sessionID string, onWarn func(string)) {
	if enabled == nil || !enabled() {
		return
	}
	if opts.OnWarn == nil {
		opts.OnWarn = onWarn
	}
	if err := noaadapter.Enable(opts, noaadapter.Options{
		ArchiveBaseDir: filepath.Join(archiveRoot, "noa"),
		SessionID:      sessionID,
		OnWarn:         onWarn,
	}); err != nil {
		if onWarn != nil {
			onWarn("noa compression enable failed, falling back to built-in compression:" + err.Error())
		}
		return
	}
	// Compactor overrides Compaction, but when both coexist agentcore warns every time; explicitly clear it.
	opts.Compaction = nil
}
