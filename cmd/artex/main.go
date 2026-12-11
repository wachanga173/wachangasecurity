// Command wachanga runs the WACHANGA backend: the dual graph stores (PostgreSQL),
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/wachanga173/wachangasecurity/agent"
	"github.com/wachanga173/wachangasecurity/config"
	"github.com/wachanga173/wachangasecurity/selfupdate"
	"github.com/wachanga173/wachangasecurity/server"
)

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to "dev" for local builds.
var version = "dev"

const banner = `
██╗    ██╗ █████╗  ██████╗██╗  ██╗ █████╗ ███╗   ██╗ ██████╗  █████╗
██║    ██║██╔══██╗██╔════╝██║  ██║██╔══██╗████╗  ██║██╔════╝ ██╔══██╗
██║ █╗ ██║███████║██║     ███████║███████║██╔██╗ ██║██║  ███╗███████║
██║███╗██║██╔══██║██║     ██╔══██║██╔══██║██║╚██╗██║██║   ██║██╔══██║
╚███╔███╔╝██║  ██║╚██████╗██║  ██║██║  ██║██║ ╚████║╚██████╔╝██║  ██║
 ╚══╝╚══╝ ╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝  ╚═╝
`

// printBanner writes the startup banner + version/runtime info to stdout.
func printBanner(addr string) {
	fmt.Print(banner)
	fmt.Println("  Autonomous Penetration Testing System")
	fmt.Printf("  Version %s  -  %s/%s  -  %s  -  listening on %s\n\n",
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

// main only maps run's result onto the process exit code. The exit code is part
// of the update protocol -- the supervising start script reads it to decide
// whether to relaunch us (see selfupdate.ExitRestart) -- so the body has to live
// in a function that can *return* rather than os.Exit past its own defers.
func main() {
	os.Exit(run())
}

func run() int {
	var (
		addr    = flag.String("addr", ":8787", "HTTP listen address")
		dataDir = flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for SQLite stores (default: data/ next to the executable)")
		proxy   = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")
	)
	flag.Parse()

	// hand the build version to the server package so GET /api/health can report it
	// to the frontend top bar.
	server.BuildVersion = version

	printBanner(*addr)

	// capture backend logs into the in-memory sink (still to stderr) so the /logs
	// page can show a live log stream. Do this first, to catch startup logs too.
	server.StartLogCapture()

	// Self-update bootstrap: swap in a staged binary, or count a post-swap boot
	// attempt and roll back if the new build keeps dying. Must run before we open
	// the stores or bind a port -- this may end with "exit and let the start script
	// relaunch me", and there is no point paying for either first.
	action, upState := selfupdate.Bootstrap()
	server.SetBootUpdateState(upState)
	if action == selfupdate.Restart {
		return selfupdate.ExitRestart
	}

	// surface which config file the binary reads (absolute, so `go run`'s relative
	// "config.json" -- resolved against the CWD -- is unambiguous).
	cfgPath := config.Path()
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	if _, e := os.Stat(cfgPath); e == nil {
		log.Printf("[config] config file: %s", cfgPath)
	} else {
		log.Printf("[config] config file: %s (not found -- will only try WACHANGA_PG_DSN env var)", cfgPath)
	}

	// Zero-config first run: if no PostgreSQL DSN/config exists, run the terminal
	// setup flow. It saves config.json next to the exe and returns true; then we
	// continue in this same process (and start.sh/start.bat relaunch also works).
	if _, _, err := config.PostgresDSN(); err != nil {
		log.Printf("[first-run] no database config detected; starting WACHANGA setup on %s", *addr)
		if !serveFirstRun(*addr) {
			return 1
		}
	} else {
		// Saved config exists: make sure local PostgreSQL is running before opening stores.
		cfg := config.Load()
		if cfg.PGDir != "" {
			if d := findPGBin(cfg.PGDir); d != "" {
				prependPath(d)
			}
		}
		host, port := cfg.Database.Host, cfg.Database.Port
		if dsn := os.Getenv("WACHANGA_PG_DSN"); dsn != "" {
			host, port = parseDSNHostPort(dsn)
		} else if cfg.Database.DSN != "" && host == "" {
			host, port = parseDSNHostPort(cfg.Database.DSN)
		}
		ensureDBRunning(host, port, cfg.Database.User, cfg.Database.Password, cfg.Database.DBName, cfg.PGDir)
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		log.Fatalf("open stores: %v", err)
	}
	defer mgr.Close()

	// Surviving this long means a freshly swapped-in build actually works, so drop
	// the upgrade marker and stop counting attempts. Until it fires, every boot
	// increments the count and a build that keeps dying gets rolled back.
	settle := time.AfterFunc(selfupdate.SettleDelay, selfupdate.Settle)
	defer settle.Stop()

	skillDir := config.SkillDir()
	if abs, err := filepath.Abs(skillDir); err == nil {
		skillDir = abs
	}
	log.Printf("[config] skill directory: %s", skillDir)
	srv := server.New(ctx, mgr, skillDir, *dataDir, config.BaseDir())
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("listen %s: %v", *addr, err)
	}
	go func() {
		log.Printf("WACHANGA %s backend listening on %s (data=%s, workers=%d)", version, *addr, *dataDir, mgr.Workers())
		fmt.Printf("\n  Open WACHANGA in your browser: %s\n\n", browserURL(ln.Addr().String()))
		if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()

	// Two ways out: a signal (normal stop -> exit 0, the start script stops looping)
	// or a staged update / rollback (-> exit 75, the script relaunches us and the
	// bootstrap above installs the new build).
	code := 0
	select {
	case <-ctx.Done():
	case <-server.RestartRequested():
		code = selfupdate.ExitRestart
		shutdown(agent.AbortShutdown)
	}

	log.Println("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	return code
}

// browserURL converts a listen address (e.g. ":8787", "0.0.0.0:8787") into a
// local HTTP URL a user can open directly in a browser.
func browserURL(listenAddr string) string {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return "http://" + listenAddr
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port)
}

// shutdownContext deliberately does not derive from signalCtx. If it did, the
// parent's plain context.Canceled could win the race before AbortShutdown was
// attached to the child, losing the diagnostic cause in every running Agent.
func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	return ctx, shutdown
}
