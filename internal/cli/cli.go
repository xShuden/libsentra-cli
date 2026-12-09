// Package cli implements the LibSentra command-line interface, configuration loading, and exit-code policy.
package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xShuden/libsentra-cli/internal/api"
	"github.com/xShuden/libsentra-cli/internal/discover"
	"github.com/xShuden/libsentra-cli/internal/output"
	"github.com/xShuden/libsentra-cli/internal/policy"
)

const (
	ExitOK           = 0
	ExitError        = 1
	ExitUsage        = 2
	ExitPolicyFailed = 3
	ExitAuthOrQuota  = 4
)

// BuildInfo carries build-time version metadata.
type BuildInfo struct {
	Version string
	Commit  string
	Date    string
}

type projectConfig struct {
	FailOn       string   `json:"fail_on,omitempty"`
	ExcludePaths []string `json:"exclude_paths,omitempty"`
	IgnorePURLs  []string `json:"ignore_purls,omitempty"`
}

type credentialsFile struct {
	APIKey    string `json:"api_key"`
	APIURL    string `json:"api_url,omitempty"`
	Email     string `json:"email,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

type runtimeOpts struct {
	build      BuildInfo
	apiURL     string
	apiKey     string
	failOn     policy.Threshold
	format     output.Format
	outPath    string
	configPath string
	project    projectConfig
	ignore     policy.IgnoreSet
	client     *api.Client
	stdin      io.Reader
	stdout     io.Writer
	stderr     io.Writer
}

var errUsage = errors.New("usage error")
var errPolicyFailed = errors.New("policy gate failed")

// Run executes the CLI command pipeline and returns a POSIX exit code.
func Run(argv []string, build BuildInfo, stdin io.Reader, stdout, stderr io.Writer) int {
	return runWithFactory(argv, build, stdin, stdout, stderr, nil)
}

type clientFactory func(baseURL, apiKey, version string) (*api.Client, error)

func runWithFactory(argv []string, build BuildInfo, stdin io.Reader, stdout, stderr io.Writer, factory clientFactory) int {
	rootFS := flag.NewFlagSet("libsentra", flag.ContinueOnError)
	rootFS.SetOutput(stderr)
	flagAPI := rootFS.String("api", "", "LibSentra API base URL")
	flagKey := rootFS.String("key", "", "LibSentra API key (ls_live_...)")
	flagFailOn := rootFS.String("fail-on", "", "Policy gate threshold: malicious, suspicious, or none")
	flagFormat := rootFS.String("format", "", "Output format: table, json, sarif, or markdown")
	flagOut := rootFS.String("out", "", "Write rendered output to file")
	flagConfig := rootFS.String("config", ".libsentra.json", "Optional project config JSON path")
	flagHelp := rootFS.Bool("help", false, "Show usage")
	flagH := rootFS.Bool("h", false, "Show usage")

	if err := rootFS.Parse(argv); err != nil {
		return ExitUsage
	}
	if *flagHelp || *flagH {
		printUsage(stdout)
		return ExitOK
	}

	args := rootFS.Args()
	if len(args) == 0 {
		printUsage(stderr)
		return ExitUsage
	}

	sub := strings.ToLower(strings.TrimSpace(args[0]))
	if sub == "help" {
		printUsage(stdout)
		return ExitOK
	}
	if sub == "version" {
		v := build.Version
		if v == "" {
			v = "dev"
		}
		fmt.Fprintf(stdout, "libsentra %s (commit %s, built %s)\n", v, fallbackStr(build.Commit, "none"), fallbackStr(build.Date, "unknown"))
		return ExitOK
	}

	proj, err := loadProjectConfig(*flagConfig)
	if err != nil {
		fmt.Fprintf(stderr, "error: load config %q: %v\n", *flagConfig, err)
		return ExitUsage
	}

	creds, _ := loadCredentials()

	resolvedURL := firstNonEmpty(*flagAPI, os.Getenv("LIBSENTRA_API_URL"), creds.APIURL, api.DefaultBaseURL)
	resolvedKey := firstNonEmpty(*flagKey, os.Getenv("LIBSENTRA_API_KEY"), creds.APIKey)

	failRaw := firstNonEmpty(*flagFailOn, os.Getenv("LIBSENTRA_FAIL_ON"), proj.FailOn, string(policy.ThresholdMalicious))
	threshold, err := policy.ParseThreshold(failRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}

	fmtRaw := firstNonEmpty(*flagFormat, os.Getenv("LIBSENTRA_FORMAT"), string(output.FormatTable))
	format, err := output.ParseFormat(fmtRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}

	if factory == nil {
		factory = func(u, k, ver string) (*api.Client, error) {
			return api.NewClient(u, k, ver)
		}
	}
	client, err := factory(resolvedURL, resolvedKey, build.Version)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}

	opts := &runtimeOpts{
		build:      build,
		apiURL:     resolvedURL,
		apiKey:     resolvedKey,
		failOn:     threshold,
		format:     format,
		outPath:    strings.TrimSpace(*flagOut),
		configPath: *flagConfig,
		project:    proj,
		ignore:     policy.NewIgnoreSet(proj.IgnorePURLs),
		client:     client,
		stdin:      stdin,
		stdout:     stdout,
		stderr:     stderr,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	err = dispatch(ctx, opts, sub, args[1:], factory)
	if err == nil {
		return ExitOK
	}
	if errors.Is(err, errUsage) {
		return ExitUsage
	}
	if errors.Is(err, errPolicyFailed) {
		fmt.Fprintf(stderr, "policy gate failed (-fail-on=%s)\n", opts.failOn)
		return ExitPolicyFailed
	}
	var apiErr *api.APIError
	if errors.As(err, &apiErr) {
		fmt.Fprintf(stderr, "error: %v\n", apiErr)
		if apiErr.RateLimit.Present && apiErr.StatusCode == 429 {
			fmt.Fprintf(stderr, "daily quota reached (%d/%d remaining; resets at unix %d)\n",
				apiErr.RateLimit.Remaining, apiErr.RateLimit.Limit, apiErr.RateLimit.ResetUnix)
		}
		if apiErr.IsAuthOrQuota() {
			return ExitAuthOrQuota
		}
		return ExitError
	}
	fmt.Fprintf(stderr, "error: %v\n", err)
	return ExitError
}

func dispatch(ctx context.Context, opts *runtimeOpts, sub string, args []string, factory clientFactory) error {
	switch sub {
	case "auth":
		return runAuth(ctx, opts, args, factory)
	case "scan":
		return runScan(ctx, opts, args, factory)
	case "manifest":
		return runManifestAlias(ctx, opts, args, factory)
	case "lookup":
		return runLookup(ctx, opts, args, factory)
	case "diff":
		return runDiff(ctx, opts, args, factory)
	case "upload":
		return runUpload(ctx, opts, args, factory)
	case "watchlist":
		return runWatchlist(ctx, opts, args, factory)
	default:
		printUsage(opts.stderr)
		return errUsage
	}
}

func attachCommonFlags(fs *flag.FlagSet, opts *runtimeOpts) (apiFlag, keyFlag, failFlag, fmtFlag, outFlag *string) {
	apiFlag = fs.String("api", opts.apiURL, "LibSentra API base URL")
	keyFlag = fs.String("key", opts.apiKey, "LibSentra API key (ls_live_...)")
	failFlag = fs.String("fail-on", string(opts.failOn), "Policy gate: malicious, suspicious, or none")
	fmtFlag = fs.String("format", string(opts.format), "Output format: table, json, sarif, or markdown")
	outFlag = fs.String("out", opts.outPath, "Write output to file")
	return
}

func applyCommonFlags(opts *runtimeOpts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag *string, factory clientFactory) error {
	newThreshold, err := policy.ParseThreshold(*failFlag)
	if err != nil {
		return fmt.Errorf("%w: %v", errUsage, err)
	}
	newFormat, err := output.ParseFormat(*fmtFlag)
	if err != nil {
		return fmt.Errorf("%w: %v", errUsage, err)
	}
	opts.failOn = newThreshold
	opts.format = newFormat
	opts.outPath = strings.TrimSpace(*outFlag)

	newURL := strings.TrimSpace(*apiFlag)
	newKey := strings.TrimSpace(*keyFlag)
	if newURL != opts.apiURL || newKey != opts.apiKey {
		cli, err := factory(newURL, newKey, opts.build.Version)
		if err != nil {
			return fmt.Errorf("%w: %v", errUsage, err)
		}
		opts.apiURL = newURL
		opts.apiKey = newKey
		opts.client = cli
	}
	return nil
}

func runAuth(ctx context.Context, opts *runtimeOpts, args []string, factory clientFactory) error {
	if len(args) == 0 {
		fmt.Fprintln(opts.stderr, "usage: libsentra auth <login|status|logout>")
		return errUsage
	}
	action := strings.ToLower(strings.TrimSpace(args[0]))
	fs := flag.NewFlagSet("auth "+action, flag.ContinueOnError)
	fs.SetOutput(opts.stderr)
	apiFlag, keyFlag, failFlag, fmtFlag, outFlag := attachCommonFlags(fs, opts)
	keyStdin := fs.Bool("key-stdin", false, "Read API key from stdin")
	if err := fs.Parse(args[1:]); err != nil {
		return errUsage
	}
	if err := applyCommonFlags(opts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag, factory); err != nil {
		return err
	}

	switch action {
	case "login":
		token := strings.TrimSpace(opts.apiKey)
		if *keyStdin && opts.stdin != nil {
			raw, err := io.ReadAll(io.LimitReader(opts.stdin, 1024))
			if err != nil {
				return fmt.Errorf("read API key from stdin: %w", err)
			}
			token = strings.TrimSpace(string(raw))
		} else if token == "" && opts.stdin != nil {
			fmt.Fprint(opts.stderr, "Enter LibSentra API key (ls_live_...): ")
			reader := bufio.NewReader(opts.stdin)
			line, _ := reader.ReadString('\n')
			token = strings.TrimSpace(line)
		}
		if token == "" {
			return fmt.Errorf("%w: API key is required (pass --key or LIBSENTRA_API_KEY)", errUsage)
		}
		verifyClient, err := factory(opts.apiURL, token, opts.build.Version)
		if err != nil {
			return fmt.Errorf("%w: %v", errUsage, err)
		}
		prof, meta, err := verifyClient.Me(ctx)
		if err != nil {
			return err
		}
		path, err := saveCredentials(credentialsFile{
			APIKey:    token,
			APIURL:    opts.apiURL,
			Email:     prof.Email,
			UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		})
		if err != nil {
			return fmt.Errorf("save credentials: %w", err)
		}
		if opts.format == output.FormatJSON {
			return emitToOutput(opts, func(w io.Writer) error {
				return output.WriteRawJSON(w, meta.Body)
			})
		}
		return emitToOutput(opts, func(w io.Writer) error {
			if err := output.RenderAccountProfile(w, prof, opts.format, meta.Body, meta.RateLimit); err != nil {
				return err
			}
			fmt.Fprintf(w, "Saved credentials to %s\n", path)
			return nil
		})
	case "status":
		if err := requireKey(opts); err != nil {
			return err
		}
		prof, meta, err := opts.client.Me(ctx)
		if err != nil {
			return err
		}
		return emitToOutput(opts, func(w io.Writer) error {
			return output.RenderAccountProfile(w, prof, opts.format, meta.Body, meta.RateLimit)
		})
	case "logout":
		p, err := credentialsPath()
		if err != nil {
			return err
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		fmt.Fprintf(opts.stdout, "Removed stored credentials (%s)\n", p)
		return nil
	default:
		fmt.Fprintln(opts.stderr, "usage: libsentra auth <login|status|logout>")
		return errUsage
	}
}

func runLookup(ctx context.Context, opts *runtimeOpts, args []string, factory clientFactory) error {
	fs := flag.NewFlagSet("lookup", flag.ContinueOnError)
	fs.SetOutput(opts.stderr)
	apiFlag, keyFlag, failFlag, fmtFlag, outFlag := attachCommonFlags(fs, opts)
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if err := applyCommonFlags(opts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag, factory); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(opts.stderr, "usage: libsentra lookup [flags] <purl>")
		return errUsage
	}
	if err := requireKey(opts); err != nil {
		return err
	}
	res, meta, err := opts.client.Lookup(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	if err := emitToOutput(opts, func(w io.Writer) error {
		return output.RenderPackageReport(w, res.Status, res.PURL, res.QueuedForBacklog, res.Report, opts.format, meta.Body, meta.RateLimit)
	}); err != nil {
		return err
	}
	if policy.CheckLookup(res, opts.failOn, opts.ignore) {
		return errPolicyFailed
	}
	return nil
}

func runManifestAlias(ctx context.Context, opts *runtimeOpts, args []string, factory clientFactory) error {
	fs := flag.NewFlagSet("manifest", flag.ContinueOnError)
	fs.SetOutput(opts.stderr)
	apiFlag, keyFlag, failFlag, fmtFlag, outFlag := attachCommonFlags(fs, opts)
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if err := applyCommonFlags(opts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag, factory); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(opts.stderr, "usage: libsentra manifest [flags] <manifest-file>")
		return errUsage
	}
	return scanFiles(ctx, opts, "", []string{fs.Arg(0)})
}

func runScan(ctx context.Context, opts *runtimeOpts, args []string, factory clientFactory) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(opts.stderr)
	apiFlag, keyFlag, failFlag, fmtFlag, outFlag := attachCommonFlags(fs, opts)
	dirFlag := fs.String("dir", "", "Scan all supported manifests in directory")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if err := applyCommonFlags(opts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag, factory); err != nil {
		return err
	}
	if err := requireKey(opts); err != nil {
		return err
	}

	target := strings.TrimSpace(*dirFlag)
	if fs.NArg() > 1 {
		fmt.Fprintln(opts.stderr, "usage: libsentra scan [flags] [purl|manifest-file|directory]")
		return errUsage
	}
	if fs.NArg() == 1 {
		target = strings.TrimSpace(fs.Arg(0))
	}
	if target == "" {
		target = "."
	}

	if strings.HasPrefix(strings.ToLower(target), "pkg:") {
		rep, meta, err := opts.client.Scan(ctx, target)
		if err != nil {
			return err
		}
		if rep.PURL == "" {
			rep.PURL = target
		}
		if err := emitToOutput(opts, func(w io.Writer) error {
			return output.RenderPackageReport(w, "analyzed", rep.PURL, false, &rep, opts.format, meta.Body, meta.RateLimit)
		}); err != nil {
			return err
		}
		if policy.CheckPackageReport(&rep, opts.failOn, opts.ignore) {
			return errPolicyFailed
		}
		return nil
	}

	info, err := os.Stat(target)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return scanFiles(ctx, opts, "", []string{target})
	}
	files, err := discover.FindManifests(target, opts.project.ExcludePaths)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("no supported dependency manifests found under %s", target)
	}
	return scanFiles(ctx, opts, target, files)
}

func scanFiles(ctx context.Context, opts *runtimeOpts, baseDir string, files []string) error {
	if err := requireKey(opts); err != nil {
		return err
	}

	var (
		sarifDocs [][]byte
		items     []output.BatchReportItem
		lastRL    api.RateLimit
		violated  bool
	)

	apiFormat := "json"
	if opts.format == output.FormatSARIF {
		apiFormat = "sarif"
	}

	for _, relOrPath := range files {
		fullPath := relOrPath
		displayPath := relOrPath
		if baseDir != "" {
			fullPath = filepath.Join(baseDir, filepath.FromSlash(relOrPath))
		} else {
			displayPath = filepath.Base(relOrPath)
		}

		raw, err := readBoundedFile(fullPath, api.MaxManifestBytes)
		if err != nil {
			return fmt.Errorf("read %s: %w", displayPath, err)
		}
		resp, err := opts.client.ScanManifest(ctx, displayPath, apiFormat, raw)
		if err != nil {
			return err
		}
		if resp.RateLimit.Present {
			lastRL = resp.RateLimit
		}

		if opts.format == output.FormatSARIF {
			sarifDocs = append(sarifDocs, resp.Body)
			if policy.CheckSARIF(resp.Body, opts.failOn, opts.ignore) {
				violated = true
			}
			continue
		}

		var parsed api.BatchScanResult
		if err := json.Unmarshal(resp.Body, &parsed); err != nil {
			return fmt.Errorf("decode batch response for %s: %w", displayPath, err)
		}
		items = append(items, output.BatchReportItem{
			Path:   displayPath,
			Result: parsed,
			Raw:    resp.Body,
		})
		if policy.CheckBatch(parsed, opts.failOn, opts.ignore) {
			violated = true
		}
	}

	if opts.format == output.FormatSARIF {
		merged, err := output.MergeSARIF(sarifDocs)
		if err != nil {
			return err
		}
		if err := emitToOutput(opts, func(w io.Writer) error {
			_, wErr := w.Write(merged)
			return wErr
		}); err != nil {
			return err
		}
	} else {
		if err := emitToOutput(opts, func(w io.Writer) error {
			return output.RenderBatchReports(w, items, opts.format, lastRL)
		}); err != nil {
			return err
		}
	}

	if violated {
		return errPolicyFailed
	}
	return nil
}

func runDiff(ctx context.Context, opts *runtimeOpts, args []string, factory clientFactory) error {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(opts.stderr)
	apiFlag, keyFlag, failFlag, fmtFlag, outFlag := attachCommonFlags(fs, opts)
	failOnEscalation := fs.Bool("fail-on-escalation", false, "Exit non-zero if target version escalated in severity")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if err := applyCommonFlags(opts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag, factory); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(opts.stderr, "usage: libsentra diff [flags] <from-purl> <to-purl>")
		return errUsage
	}
	if err := requireKey(opts); err != nil {
		return err
	}
	res, meta, err := opts.client.Diff(ctx, fs.Arg(0), fs.Arg(1))
	if err != nil {
		return err
	}
	if err := emitToOutput(opts, func(w io.Writer) error {
		return output.RenderDiff(w, res, opts.format, meta.Body, meta.RateLimit)
	}); err != nil {
		return err
	}
	if policy.CheckDiff(res, *failOnEscalation, opts.failOn, opts.ignore) {
		return errPolicyFailed
	}
	return nil
}

func runUpload(ctx context.Context, opts *runtimeOpts, args []string, factory clientFactory) error {
	fs := flag.NewFlagSet("upload", flag.ContinueOnError)
	fs.SetOutput(opts.stderr)
	apiFlag, keyFlag, failFlag, fmtFlag, outFlag := attachCommonFlags(fs, opts)
	nameFlag := fs.String("name", "", "Package name (defaults to private-pkg)")
	verFlag := fs.String("version", "", "Package version (defaults to 0.0.0)")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if err := applyCommonFlags(opts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag, factory); err != nil {
		return err
	}
	if fs.NArg() < 2 || fs.NArg() > 4 {
		fmt.Fprintln(opts.stderr, "usage: libsentra upload [flags] <npm|pypi|maven|gem|golang|nuget|cargo|composer> <archive-file> [name] [version]")
		return errUsage
	}
	if err := requireKey(opts); err != nil {
		return err
	}
	eco, ok := normalizeEcosystem(fs.Arg(0))
	if !ok {
		return fmt.Errorf("%w: ecosystem must be npm, pypi, maven, gem, golang, nuget, cargo, or composer", errUsage)
	}

	pkgName := strings.TrimSpace(*nameFlag)
	if pkgName == "" && fs.NArg() >= 3 {
		pkgName = strings.TrimSpace(fs.Arg(2))
	}
	if pkgName == "" {
		pkgName = "private-pkg"
	}

	pkgVer := strings.TrimSpace(*verFlag)
	if pkgVer == "" && fs.NArg() >= 4 {
		pkgVer = strings.TrimSpace(fs.Arg(3))
	}
	if pkgVer == "" {
		pkgVer = "0.0.0"
	}

	filePath := fs.Arg(1)
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Size() > api.MaxArchiveBytes {
		return fmt.Errorf("archive exceeds %d MiB size limit", api.MaxArchiveBytes>>20)
	}

	rep, meta, err := opts.client.UploadArchive(ctx, eco, pkgName, pkgVer, filepath.Base(filePath), f)
	if err != nil {
		return err
	}
	if rep.PURL == "" {
		rep.PURL = fmt.Sprintf("pkg:%s/%s@%s", eco, pkgName, pkgVer)
	}
	if err := emitToOutput(opts, func(w io.Writer) error {
		return output.RenderPackageReport(w, "analyzed", rep.PURL, false, &rep, opts.format, meta.Body, meta.RateLimit)
	}); err != nil {
		return err
	}
	if policy.CheckPackageReport(&rep, opts.failOn, opts.ignore) {
		return errPolicyFailed
	}
	return nil
}

func runWatchlist(ctx context.Context, opts *runtimeOpts, args []string, factory clientFactory) error {
	if len(args) == 0 {
		fmt.Fprintln(opts.stderr, "usage: libsentra watchlist <list|add|delete|alerts>")
		return errUsage
	}
	action := strings.ToLower(strings.TrimSpace(args[0]))
	fs := flag.NewFlagSet("watchlist "+action, flag.ContinueOnError)
	fs.SetOutput(opts.stderr)
	apiFlag, keyFlag, failFlag, fmtFlag, outFlag := attachCommonFlags(fs, opts)
	if err := fs.Parse(args[1:]); err != nil {
		return errUsage
	}
	if err := applyCommonFlags(opts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag, factory); err != nil {
		return err
	}
	if err := requireKey(opts); err != nil {
		return err
	}

	var (
		resp api.Response
		err  error
	)
	switch action {
	case "list":
		resp, err = opts.client.WatchlistsList(ctx)
	case "add":
		if fs.NArg() != 3 {
			fmt.Fprintln(opts.stderr, "usage: libsentra watchlist add <npm|pypi|maven|gem|golang|nuget|cargo|composer> <package> <https-webhook-url>")
			return errUsage
		}
		eco, ok := normalizeEcosystem(fs.Arg(0))
		if !ok {
			return fmt.Errorf("%w: ecosystem must be npm, pypi, maven, gem, golang, nuget, cargo, or composer", errUsage)
		}
		resp, err = opts.client.WatchlistAdd(ctx, eco, fs.Arg(1), fs.Arg(2))
	case "delete":
		if fs.NArg() != 1 {
			fmt.Fprintln(opts.stderr, "usage: libsentra watchlist delete <watchlist-id>")
			return errUsage
		}
		resp, err = opts.client.WatchlistDelete(ctx, fs.Arg(0))
	case "alerts":
		resp, err = opts.client.WatchlistAlerts(ctx)
	default:
		fmt.Fprintln(opts.stderr, "usage: libsentra watchlist <list|add|delete|alerts>")
		return errUsage
	}
	if err != nil {
		return err
	}
	return emitToOutput(opts, func(w io.Writer) error {
		return output.WriteRawJSON(w, resp.Body)
	})
}

func emitToOutput(opts *runtimeOpts, render func(io.Writer) error) error {
	if opts.outPath == "" {
		return render(opts.stdout)
	}
	var buf strings.Builder
	if err := render(&buf); err != nil {
		return err
	}
	data := []byte(buf.String())
	if err := os.WriteFile(opts.outPath, data, 0o644); err != nil {
		return fmt.Errorf("write output file %s: %w", opts.outPath, err)
	}
	_, err := opts.stdout.Write(data)
	return err
}

func requireKey(opts *runtimeOpts) error {
	if strings.TrimSpace(opts.apiKey) == "" {
		return fmt.Errorf("%w: API key required (run `libsentra auth login --key ...`, set LIBSENTRA_API_KEY, or pass --key)", errUsage)
	}
	return nil
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file size %d exceeds %d byte limit", info.Size(), maxBytes)
	}
	return io.ReadAll(io.LimitReader(f, maxBytes+1))
}

func loadProjectConfig(path string) (projectConfig, error) {
	clean := strings.TrimSpace(path)
	if clean == "" {
		return projectConfig{}, nil
	}
	raw, err := os.ReadFile(clean)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return projectConfig{}, nil
		}
		return projectConfig{}, err
	}
	var cfg projectConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return projectConfig{}, err
	}
	return cfg, nil
}

func credentialsPath() (string, error) {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(cfgDir, "libsentra", "credentials.json"), nil
}

func loadCredentials() (credentialsFile, error) {
	p, err := credentialsPath()
	if err != nil {
		return credentialsFile{}, err
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return credentialsFile{}, err
	}
	var c credentialsFile
	if err := json.Unmarshal(raw, &c); err != nil {
		return credentialsFile{}, err
	}
	return c, nil
}

func saveCredentials(c credentialsFile) (string, error) {
	p, err := credentialsPath()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(p, append(raw, '\n'), 0o600); err != nil {
		return "", err
	}
	return p, nil
}

func normalizeEcosystem(raw string) (string, bool) {
	eco := strings.ToLower(strings.TrimSpace(raw))
	switch eco {
	case "rubygems":
		eco = "gem"
	case "go":
		eco = "golang"
	case "dotnet":
		eco = "nuget"
	case "crates.io", "rust":
		eco = "cargo"
	case "packagist", "php":
		eco = "composer"
	}
	switch eco {
	case "npm", "pypi", "maven", "gem", "golang", "nuget", "cargo", "composer":
		return eco, true
	default:
		return "", false
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func fallbackStr(v, def string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return def
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `libsentra — Explainable package threat analysis across open-source ecosystems

Usage:
  libsentra [global flags] <command> [arguments]

Commands:
  scan [purl|file|dir]              Scan a PURL, manifest file, or directory (default: .)
  manifest <file>                   Scan a dependency manifest or lockfile
  lookup <purl>                     Look up cached verdict & report for a package PURL
  diff <from-purl> <to-purl>        Compare findings between two package versions
  upload <ecosystem> <archive>      Analyze a private package archive
  watchlist <list|add|delete|alerts> Manage package release watchlists
  auth <login|status|logout>        Authenticate and verify API quota/plan
  version                           Print version information

Global Flags:
  --api URL        LibSentra API base URL (default https://libsentra.com)
  --key KEY        LibSentra API key (or LIBSENTRA_API_KEY)
  --fail-on LEVEL  Policy threshold: malicious (default), suspicious, or none
  --format FMT     Output format: table (default), json, sarif, or markdown
  --out FILE       Write rendered output to FILE in addition to stdout
  --config FILE    Project config path (default .libsentra.json)

Exit Codes:
  0  Clean / policy gate passed
  1  Network or server error
  2  Invalid usage or arguments
  3  Policy gate failed (--fail-on / --fail-on-escalation)
  4  Authentication, plan permission, or daily quota error`)
}
