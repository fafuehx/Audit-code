package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/fafuehx/audit-code/internal/model"
	"github.com/fafuehx/audit-code/internal/reporter"
	"github.com/fafuehx/audit-code/internal/rules"
	"github.com/fafuehx/audit-code/internal/scanner"
	"github.com/fafuehx/audit-code/internal/server"
)

const appVersion = "1.2.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(0)
	}

	switch os.Args[1] {
	case "scan":
		os.Exit(runScan(os.Args[2:]))
	case "serve":
		os.Exit(runServe(os.Args[2:]))
	case "rules":
		os.Exit(runRules())
	case "version", "-v", "--version":
		fmt.Printf("Audit Code v%s (%s/%s)\n", appVersion, runtime.GOOS, runtime.GOARCH)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Printf(`Audit Code v%s — Hybrid Secret & Git History Scanner

Usage:
  auditcode scan [flags] <path>   Scan a local directory, file, or Git history for secrets
  auditcode serve [flags]         Start the localhost-only Web Dashboard & REST/SSE API
  auditcode rules                 List all built-in detection rules
  auditcode version               Show version information

Examples:
  auditcode scan .
  auditcode scan --git-history --max-commits 500 ./my-repo
  auditcode scan --format json --output report.json ./my-project
  auditcode scan --format sarif --sensitivity strict ./src
  auditcode serve --port 8080 --open
`, appVersion)
}

func runScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	format := fs.String("format", "table", "Output format: table, json, sarif, csv")
	outputPath := fs.String("output", "", "Write report to file instead of stdout")
	sensitivity := fs.String("sensitivity", "balanced", "Entropy sensitivity: relaxed, balanced, strict")
	includeTests := fs.Bool("include-tests", true, "Include test, fixture, and documentation files")
	maxSizeMB := fs.Int64("max-size-mb", 2, "Maximum individual file size in MB")
	workers := fs.Int("workers", 0, "Number of concurrent worker goroutines (0 = CPU count)")
	noColor := fs.Bool("no-color", false, "Disable ANSI colors in table output")
	failOn := fs.String("fail-on", "low", "Exit with code 1 if findings >= severity (critical, high, medium, low, none)")
	gitHistory := fs.Bool("git-history", false, "Scan Git commit history to detect deleted or historical secrets")
	allBranches := fs.Bool("all-branches", false, "Scan commits across all Git branches (requires --git-history)")
	maxCommits := fs.Int("max-commits", 500, "Maximum commits to inspect in --git-history mode (0 = unlimited)")

	var ignoreList multiFlag
	fs.Var(&ignoreList, "ignore", "Additional gitignore-style ignore pattern (repeatable)")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	target := "."
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error resolving path: %v\n", err)
		return 2
	}
	if _, err := os.Stat(absTarget); err != nil {
		fmt.Fprintf(os.Stderr, "Target path error: %v\n", err)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg := model.ScanConfig{
		Target:           absTarget,
		Sensitivity:      model.ParseSensitivity(*sensitivity),
		IncludeTests:     *includeTests,
		MaxFileSizeBytes: *maxSizeMB * 1024 * 1024,
		IgnorePatterns:   ignoreList,
		Workers:          *workers,
		GitHistory:       *gitHistory,
		GitAllBranches:   *allBranches,
		MaxCommits:       *maxCommits,
	}

	sc := scanner.New()
	var report *model.ScanReport
	if *gitHistory {
		report, err = sc.ScanGitHistory(ctx, "cli_git_scan", absTarget, cfg, nil)
	} else {
		report, err = sc.ScanPath(ctx, "cli_scan", "local", absTarget, cfg, nil)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Scan failed: %v\n", err)
		return 2
	}

	var out io.Writer = os.Stdout
	if *outputPath != "" {
		f, err := os.Create(*outputPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to create output file: %v\n", err)
			return 2
		}
		defer f.Close()
		out = f
	}

	switch strings.ToLower(*format) {
	case "table", "console":
		useColor := !*noColor && *outputPath == ""
		err = reporter.WriteConsole(out, report, useColor)
	case "json":
		err = reporter.WriteJSON(out, report)
	case "sarif":
		err = reporter.WriteSARIF(out, report, appVersion)
	case "csv":
		err = reporter.WriteCSV(out, report)
	default:
		fmt.Fprintf(os.Stderr, "Unsupported format %q (expected table, json, sarif, csv)\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to write report: %v\n", err)
		return 2
	}

	if shouldFail(report.Findings, *failOn) {
		return 1
	}
	return 0
}

func shouldFail(findings []model.Finding, failOn string) bool {
	if len(findings) == 0 {
		return false
	}
	threshold := model.SeverityLow.Rank()
	switch strings.ToLower(strings.TrimSpace(failOn)) {
	case "none":
		return false
	case "critical":
		threshold = model.SeverityCritical.Rank()
	case "high":
		threshold = model.SeverityHigh.Rank()
	case "medium":
		threshold = model.SeverityMedium.Rank()
	default:
		threshold = model.SeverityLow.Rank()
	}
	for _, f := range findings {
		if f.Severity.Rank() >= threshold {
			return true
		}
	}
	return false
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	port := fs.Int("port", 8080, "Local TCP port to bind on 127.0.0.1")
	openBrowser := fs.Bool("open", false, "Open the Web Dashboard in the default browser")
	devOrigin := fs.String("dev-origin", "", "Optional local frontend dev origin (e.g. http://localhost:5173)")
	printToken := fs.Bool("print-token", false, "Print the per-launch session token (useful for Vite dev mode)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *port < 1 || *port > 65535 {
		fmt.Fprintln(os.Stderr, "Invalid port number")
		return 2
	}

	srv, err := server.NewPersistent(*port, appVersion, *devOrigin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Server initialization failed: %v\n", err)
		return 2
	}

	// Strictly bind to IPv4 loopback 127.0.0.1 ONLY (never 0.0.0.0).
	addr := fmt.Sprintf("127.0.0.1:%d", *port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to listen on %s: %v\n", addr, err)
		return 2
	}

	httpServer := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	url := fmt.Sprintf("http://%s", addr)
	fmt.Printf("Audit Code v%s listening strictly on %s\n", appVersion, url)
	fmt.Println("Security: loopback-only binding, Host/Origin validation, and per-launch session token enabled.")
	if *printToken || *devOrigin != "" {
		fmt.Printf("Session Token (%s): %s\n", server.TokenHeader, srv.Token)
	}
	fmt.Println("Press Ctrl+C to stop.")

	if *openBrowser {
		go openURL(url)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		if err := httpServer.Serve(ln); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			fmt.Fprintf(os.Stderr, "Server error: %v\n", err)
			return 2
		}
	case <-ctx.Done():
		fmt.Println("\nShutting down Audit Code server...")
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutCtx)
	}
	return 0
}

func runRules() int {
	reg := rules.DefaultRegistry()
	fmt.Printf("Audit Code Built-In Rules (%d total)\n", len(reg.AllRules))
	fmt.Println(strings.Repeat("=", 76))
	for _, r := range reg.AllRules {
		fmt.Printf("%-11s | %-8s | %-11s | %s\n", r.ID, r.Severity, r.Category, r.Name)
	}
	return 0
}

func openURL(u string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	case "darwin":
		cmd = exec.Command("open", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	_ = cmd.Start()
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(val string) error {
	*m = append(*m, val)
	return nil
}
