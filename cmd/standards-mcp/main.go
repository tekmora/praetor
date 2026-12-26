package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/cordanaLLM/praetor/internal/buildid"
	"github.com/cordanaLLM/praetor/internal/util"
)

// version is injected with -X main.version by .goreleaser.yaml for releases
// and as dev-<source SHA256> by scripts/dev_mcp.py for development builds.
// Keep the default empty so unstamped binaries use the buildid.Running
// fallback shared with standardsctl and standards-lsp (#666).
var version = ""

// authTokenEnv names the environment variable consulted when -auth-token is empty.
const authTokenEnv = "STANDARDS_MCP_TOKEN"

func main() {
	transport := flag.String("transport", "stdio", "Transport protocol: stdio, http, or sse")
	host := flag.String("host", "127.0.0.1", "Host address for http/sse transport")
	port := flag.Int("port", 8080, "Port for http/sse transport")
	rootDir := flag.String("root", ".", "Repository root directory; every path argument is confined to it")
	allowOutside := flag.Bool("allow-outside-root", false, "Permit path arguments that resolve outside -root (cross-repository adoption, workstation harvests)")
	auditOffline := flag.Bool("audit-offline", false, "Prevent standards_audit forge reads and pinned workflow reads during adoption and dogfooding")
	allowRemote := flag.Bool("allow-remote-benchmarks", false, "Permit standards_dogfood to clone the curated public benchmark repositories")
	authToken := flag.String("auth-token", "", "Bearer token required on every http/sse request (default: $"+authTokenEnv+"); mandatory when -host is not loopback")
	origins := flag.String("allowed-origins", "", "Comma-separated browser origins accepted on http/sse in addition to loopback (e.g. https://ide.example)")
	toolsMode := flag.String("tools", toolsModeFull, "What tools/list serves: full (every tool with its schema) or index (discovery tools and the hot tools; tools/call still accepts every tool)")
	versionFlag := flag.Bool("version", false, "Print server version and exit")
	flag.Parse()

	build := buildid.Running(version)
	serverVersion := build.String()
	if *versionFlag {
		fmt.Printf("standards-mcp %s\n", serverVersion)
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	token := *authToken
	if token == "" {
		token = os.Getenv(authTokenEnv)
	}

	allowedOrigins, err := util.SplitCSV(*origins)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to initialize standards-mcp server: --allowed-origins: %v\n", err)
		os.Exit(1)
	}

	server, err := NewServerWithOptions(ServerOptions{
		RootDir:               *rootDir,
		Version:               serverVersion,
		Build:                 build,
		AllowOutsideRoot:      *allowOutside,
		AllowRemoteBenchmarks: *allowRemote,
		AuditOffline:          *auditOffline,
		AuthToken:             token,
		AllowedOrigins:        allowedOrigins,
		ToolsMode:             *toolsMode,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to initialize standards-mcp server: %v\n", err)
		os.Exit(1)
	}

	if err := runTransport(ctx, server, *transport, *host, *port); err != nil {
		fmt.Fprintf(os.Stderr, "standards-mcp server error: %v\n", err)
		os.Exit(1)
	}
}

// runTransport delegates execution to the selected transport runner.
func runTransport(ctx context.Context, server *Server, transport, host string, port int) error {
	addr := fmt.Sprintf("%s:%d", host, port)

	switch transport {
	case "stdio":
		return server.RunStdio(ctx)

	case "http":
		fmt.Fprintf(os.Stderr, "standards-mcp %s listening on HTTP at http://%s/\n", server.version, addr)
		return server.RunHTTP(ctx, addr)

	case "sse":
		fmt.Fprintf(os.Stderr, "standards-mcp %s listening on SSE at http://%s/sse\n", server.version, addr)
		return server.RunSSE(ctx, addr)

	default:
		return fmt.Errorf("unsupported transport: %s (supported: stdio, http, sse)", transport)
	}
}
