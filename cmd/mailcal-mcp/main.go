// Command mailcal-mcp is a read-only, redacting MCP server for mail and calendar.
package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ftdube/mailcal-mcp/internal/auth"
	"github.com/ftdube/mailcal-mcp/internal/config"
	"github.com/ftdube/mailcal-mcp/internal/metrics"
	"github.com/ftdube/mailcal-mcp/internal/provider"
	"github.com/ftdube/mailcal-mcp/internal/provider/gcal"
	"github.com/ftdube/mailcal-mcp/internal/provider/gmail"
	"github.com/ftdube/mailcal-mcp/internal/provider/outlook"
	"github.com/ftdube/mailcal-mcp/internal/tokenstore"
	"github.com/ftdube/mailcal-mcp/internal/tools"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

// MCPPath is where the MCP endpoint is served.
const MCPPath = "/mcp"

const shutdownGrace = 15 * time.Second

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if err := run(ctx, os.Getenv, log, os.Stdout, nil); err != nil {
		log.Error("stopped", "error", err)
		stop()
		os.Exit(1) //nolint:gocritic // stop has run
	}
}

// run loads the configuration, serves MCP on LISTEN_ADDR and metrics on
// METRICS_ADDR until ctx ends, then shuts both down. Audit lines go to audit.
// When ready is not nil it receives the MCP listener's address.
func run(ctx context.Context, getenv func(string) string, log *slog.Logger, audit io.Writer, ready chan<- string) error {
	cfg, err := config.Load(getenv, log)
	if err != nil {
		return err
	}
	client, err := provider.NewClient(cfg.OIDCJWKSURI)
	if err != nil {
		return err
	}
	m := metrics.New(cfg.Policy, audit)
	lc := new(net.ListenConfig)
	ln, err := lc.Listen(ctx, "tcp", cfg.ListenAddr)
	if err != nil {
		return err
	}
	mln, err := lc.Listen(ctx, "tcp", cfg.MetricsAddr)
	if err != nil {
		_ = ln.Close()
		return err
	}
	servers := []*http.Server{newServer(handler(cfg, client, log, m)), newServer(m.Handler())}
	served := make(chan error, len(servers))
	for i, l := range []net.Listener{ln, mln} {
		go func() { served <- servers[i].Serve(l) }()
	}
	log.Info("listening", "addr", ln.Addr().String(), "metrics_addr", mln.Addr().String())
	if ready != nil {
		ready <- ln.Addr().String()
	}
	var failed error
	pending := len(servers)
	select {
	case failed = <-served:
		pending--
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownGrace)
	defer cancel()
	// Concurrently, so both drain within the one grace period.
	errs := make([]error, len(servers))
	var wg sync.WaitGroup
	for i, s := range servers {
		wg.Go(func() { errs[i] = s.Shutdown(shutdown) })
	}
	wg.Wait()
	if failed == nil {
		failed = errors.Join(errs...)
	}
	for range pending {
		if err := <-served; failed == nil {
			failed = err
		}
	}
	if !errors.Is(failed, http.ErrServerClosed) {
		return failed
	}
	return nil
}

func newServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}
}

// recorder receives what the metrics and the audit line are built from.
type recorder interface {
	provider.Recorder
	tokenstore.Recorder
	tools.Recorder
	auth.Recorder
}

// handler assembles the server: every provider request goes through client,
// the host-allowlisted one in production.
func handler(cfg *config.Config, client *http.Client, log *slog.Logger, rec recorder) http.Handler {
	var grants []tokenstore.Grant
	if ms := cfg.Microsoft; ms != nil {
		grants = append(grants, outlook.Grant(ms.ClientID, ms.RefreshToken))
	}
	if g := cfg.Google; g != nil {
		grants = append(grants, gmail.Grant(g.ClientID, g.ClientSecret, g.RefreshToken))
	}
	store := tokenstore.New(cfg.StatePath, grants, client, rec, log)

	ts := &tools.Server{
		Policy:   cfg.Policy,
		Mail:     map[string]tools.Mailbox{},
		Location: cfg.Location,
		Limiter:  tools.NewLimiter(tools.MaxCalls, tools.MaxWait),
		Recorder: rec,
		Log:      log,
		Now:      time.Now,
	}
	if cfg.Microsoft != nil {
		ts.Mail[tools.Outlook] = outlook.New(client, store.For(outlook.Name), rec)
	}
	if cfg.Google != nil {
		ts.Mail[tools.Gmail] = gmail.New(client, store.For(gmail.TokenName), rec)
		ts.Calendar = gcal.New(client, store.For(gmail.TokenName), rec)
	}

	// Stateless: nothing of a session outlives its request, and no
	// server-to-client request is ever made.
	srv := ts.MCP(version)
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})

	mux := http.NewServeMux()
	mux.Handle(MCPPath, mcpHandler)
	mux.Handle(auth.HealthPath, metrics.Health())
	guard := auth.NewGuard(auth.Settings{
		Issuer:          cfg.OIDCIssuer,
		ClientID:        cfg.MCPClientID,
		BaseURL:         cfg.MCPBaseURL,
		AllowedSubjects: cfg.AllowedSubjects,
	}, auth.NewKeys(cfg.OIDCJWKSURI, client), log)
	guard.SetRecorder(rec)
	return guard.Wrap(mux)
}
