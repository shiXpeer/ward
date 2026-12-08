// shixpeer-ward-agent observes a host and fetches signed vulnerability snapshots.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"shixpeer.com/ward/internal/agent/agent"
	"shixpeer.com/ward/internal/agent/collect"
	"shixpeer.com/ward/internal/agent/database"
	diagnostic "shixpeer.com/ward/internal/agent/diagnostics"
	projects "shixpeer.com/ward/internal/agent/projectscan"
	"shixpeer.com/ward/internal/agent/scan"
	"shixpeer.com/ward/internal/agent/state"
	warningmatcher "shixpeer.com/ward/internal/agent/warninglists"
	"shixpeer.com/ward/internal/compactdb"
	"shixpeer.com/ward/internal/identity"
	"shixpeer.com/ward/internal/netpolicy"
	"shixpeer.com/ward/internal/paths"
	"shixpeer.com/ward/internal/snapshot"
	diagnosticmodel "shixpeer.com/ward/pkg/diagnostics"
	projectrules "shixpeer.com/ward/pkg/projectscan"
	"strings"
	"syscall"
	"time"
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("shixpeer-ward-agent: ")
	if e := run(os.Args[1:]); e != nil && !errors.Is(e, context.Canceled) && !errors.Is(e, flag.ErrHelp) {
		log.Print(e)
		os.Exit(1)
	}
}
func run(args []string) error {
	if len(args) == 0 {
		args = []string{"update"}
	}
	if args[0] == "capture-docker" {
		if len(args) != 1 {
			return errors.New("capture-docker takes no arguments")
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		return (collect.Host{}).CaptureDocker(ctx, os.Stdout)
	}
	if args[0] == "enroll" {
		return enrollAgent(args[1:])
	}
	if args[0] == "probe" {
		return probeTCP(args[1:])
	}
	if args[0] == "migrate-home" {
		return migrateHome(args[1:])
	}
	if args[0] == "version" {
		fmt.Println(collect.Version)
		return nil
	}
	if args[0] == "help" || args[0] == "--help" {
		fmt.Println("Shixpeer Ward — https://shixpeer.com\nCommands: inspect-project (offline project/skill inspection), project-history (last local inspection), enroll (redeem a short-lived server enrollment), setup (save download settings), update (signed database, changed objects only; default), pull (alias), check-update (signed manifest only), scan (offline system report), collect (offline), lookup (offline), threats (signed offline advisory feed), diagnose (read-only local check), diagnostic-history (saved checks), probe (explicit TCP check), run (resident update + scan), migrate-home (copy legacy state into home).\nUse COMMAND -h for options. warning-context: offline IP/domain/hash context; never a safety verdict. No software updates or remote commands.")
		return nil
	}
	cmd := args[0]
	if cmd != "warning-context" && cmd != "project-rules" && cmd != "inspect-project" && cmd != "project-history" && cmd != "diagnose" && cmd != "diagnostic-history" && cmd != "threats" && cmd != "collect" && cmd != "pull" && cmd != "update" && cmd != "check-update" && cmd != "setup" && cmd != "run" && cmd != "lookup" && cmd != "scan" {
		return errors.New("unknown command")
	}
	if paths.Root() == "" {
		return errors.New("HOME must be an absolute directory")
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	warningAttribute := fs.String("attribute", "", "warning-context: ip-src, ip-dst, domain, hostname, url, md5, sha1, sha256 or sha512")
	warningValue := fs.String("value", "", "warning-context: local IOC value, never uploaded")
	configPath := fs.String("config", paths.Config("agent"), "saved agent settings file")
	dir := fs.String("state", paths.State("agent"), "private local state directory")
	raw := fs.String("feed-url", os.Getenv("SHIXPEER_WARD_AGENT_FEED_URL"), "signed manifest HTTPS URL")
	keyfile := fs.String("trusted-key", "", "trusted feed.pub, provisioned out of band")
	cafile := fs.String("ca-file", "", "private Beacon CA certificate; omit for public/GitHub HTTPS")
	allow := fs.String("allow-hosts", "", "additional HTTPS redirect/artifact hostnames, comma-separated")
	refreshNews := fs.Bool("refresh-news", false, "threats: fetch signed news metadata only, without installing database objects")
	progressJSON := fs.Bool("progress-json", false, "emit scan or update progress as JSON lines on stderr")
	formula := fs.String("verify-formula", "", "scan only one installed Homebrew formula and emit JSON")
	verifyIDs := fs.String("verify-advisories", "", "comma-separated advisory IDs for formula verification")
	brewPrefix := fs.String("brew-prefix", "/opt/homebrew", "Homebrew prefix for targeted verification")
	reportDir := fs.String("report-dir", "", "scan report directory; default state directory")
	group := fs.String("group", "p", "lookup: p (package), v (advisory), r (risk)")
	ecosystem := fs.String("ecosystem", "", "lookup package ecosystem, e.g. Debian:bookworm")
	pkg := fs.String("package", "", "lookup source package name")
	diagnosticEvents := fs.Bool("diagnostic-events", false, "diagnose: emit bounded step/result JSON lines on stdout")
	diagnosticSource := fs.String("source", "", "diagnose: original advisory source")
	projectIncremental := fs.Bool("project-incremental", false, "checkpoint and resume bounded project inspection batches")
	projectChanges := fs.String("project-changes", "", "JSON changed relative paths; [] resumes; omitted reconciles metadata")
	projectFolder := fs.String("folder", "", "inspect-project: explicitly selected folder; offline static inspection only")
	diagnosticWorkspace := fs.String("diagnostic-workspace", "", "diagnose: explicitly selected project directory; files are read, never executed")
	id := fs.String("id", "", "lookup advisory/CVE identifier")
	limit := fs.Int("limit", 100, "maximum local lookup rows, 1..10000")
	collectEvery := fs.Duration("collect-interval", 15*time.Minute, "scan/report interval")
	feedEvery := fs.Duration("feed-interval", time.Minute, "signed manifest poll interval")
	upload := fs.String("report-upload-config", "", "opt-in encrypted relay configuration for scan and run")
	if e := fs.Parse(args[1:]); e != nil {
		return e
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}

	saved, e := loadSettings(*configPath)
	if e != nil {
		return e
	}
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	if !explicit["state"] && saved.State != "" {
		*dir = saved.State
	}
	if !explicit["feed-url"] && *raw == "" {
		*raw = saved.URL
	}
	if !explicit["ca-file"] {
		*cafile = saved.CA
	}
	if !explicit["allow-hosts"] {
		*allow = strings.Join(saved.Hosts, ",")
	}
	pub := ed25519.PublicKey(saved.Key)
	if *keyfile != "" {
		pub, e = identity.Public(*keyfile)
		if e != nil {
			return e
		}
	}
	if cmd == "setup" {
		return saveSettings(*configPath, *dir, *raw, pub, *cafile, *allow)
	}
	st, e := state.Open(*dir)
	if e != nil {
		return e
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if cmd == "project-rules" {
		db, e := database.OpenReader(ctx, filepath.Join(*dir, "database"), pub)
		if e != nil {
			return e
		}
		defer db.Close()
		p := db.Manifest.ProjectInspection
		if p == nil {
			return errors.New("this signed Beacon database has no project inspection rules; update the database or choose another Beacon")
		}
		patterns := []string{}
		for _, rule := range p.Rules {
			for _, pattern := range rule.Paths {
				re, err := projectrules.Glob(pattern)
				if err != nil {
					return err
				}
				patterns = append(patterns, re.String())
			}
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"version": p.Version, "revision": p.Revision, "rules": len(p.Rules), "excluded": p.ExcludeDirectories, "path_patterns": patterns})
	}
	if cmd == "project-history" {
		f, e := os.Open(filepath.Join(*dir, "project-inspections", "latest.json"))
		if errors.Is(e, os.ErrNotExist) {
			fmt.Println("null")
			return nil
		}
		if e != nil {
			return e
		}
		defer f.Close()
		_, e = io.CopyN(os.Stdout, f, 2<<20)
		if e == io.EOF {
			return nil
		}
		return e
	}
	if cmd == "inspect-project" {
		db, e := database.OpenReader(ctx, filepath.Join(*dir, "database"), pub)
		if e != nil {
			return e
		}
		defer db.Close()
		var emit func(projects.Event)
		encoder := json.NewEncoder(os.Stdout)
		if *diagnosticEvents {
			emit = func(event projects.Event) { _ = encoder.Encode(event) }
		}
		var result projects.Result
		if *projectIncremental {
			var changes []string
			if *projectChanges != "" {
				if len(*projectChanges) > 128<<10 {
					return errors.New("changed path request exceeds limit")
				}
				if e = json.Unmarshal([]byte(*projectChanges), &changes); e != nil || changes == nil {
					return errors.New("invalid changed path request")
				}
			}
			result, e = projects.Incremental(ctx, *dir, *projectFolder, db.Manifest.ProjectInspection, db.Manifest.Revision, changes)
		} else {
			result, e = projects.Run(ctx, *projectFolder, db.Manifest.ProjectInspection, db.Manifest.Revision, emit)
		}
		if e != nil {
			return e
		}
		if e = projects.Save(*dir, result); e != nil {
			return e
		}
		if *diagnosticEvents {
			return encoder.Encode(projects.Event{Type: "result", Result: &result})
		}
		return encoder.Encode(result)
	}
	if cmd == "warning-context" {
		db, err := database.OpenReader(ctx, filepath.Join(*dir, "database"), pub)
		if err != nil {
			return err
		}
		defer db.Close()
		result, err := warningmatcher.Check(ctx, db.Lookup, *warningAttribute, *warningValue)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	}
	if cmd == "diagnostic-history" {
		results, err := diagnostic.Load(filepath.Join(*dir, "diagnostics"))
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(results)
	}
	if cmd == "diagnose" {
		if !diagnosticmodel.ValidIdentity(*diagnosticSource, *id) {
			return errors.New("diagnose requires a valid -source and -id")
		}
		now := time.Now().UTC()
		attempt := diagnosticmodel.Result{Version: 1, Source: *diagnosticSource, AdvisoryID: *id, StartedAt: now, FinishedAt: now, Status: "failed", Summary: "The check was interrupted. Try again.", Evidence: []diagnosticmodel.Evidence{}, Compromise: "not_checked"}
		if err := diagnostic.Save(ctx, *dir, attempt); err != nil {
			return err
		}
		db, err := database.OpenReader(ctx, filepath.Join(*dir, "database"), pub)
		if err != nil {
			attempt.Summary = "The database could not be verified. Update it and try again."
			if err = diagnostic.Save(ctx, *dir, attempt); err != nil {
				return err
			}
			if *diagnosticEvents {
				return json.NewEncoder(os.Stdout).Encode(diagnosticmodel.Progress{Type: "result", Result: &attempt})
			}
			return json.NewEncoder(os.Stdout).Encode(attempt)
		}
		defer db.Close()
		var emit func(diagnosticmodel.Progress)
		encoder := json.NewEncoder(os.Stdout)
		if *diagnosticEvents {
			emit = func(event diagnosticmodel.Progress) { _ = encoder.Encode(event) }
		}
		home, _ := os.UserHomeDir()
		result, err := diagnostic.RunWithRoots(ctx, db, *diagnosticSource, *id, (collect.Host{DockerSnapshotPath: filepath.Join(*dir, collect.DockerSnapshotFile)}).SoftwareSnapshot, emit, diagnostic.ObservationRoots{Home: home, Workspace: *diagnosticWorkspace})
		result.StartedAt = attempt.StartedAt
		if err != nil {
			result.FinishedAt = time.Now().UTC()
			result.Status = "failed"
			result.Summary = "The check could not be completed. Try again after updating the database."
		}
		if saveErr := diagnostic.Save(ctx, *dir, result); saveErr != nil {
			return saveErr
		}
		if *diagnosticEvents {
			return encoder.Encode(diagnosticmodel.Progress{Type: "result", Result: &result})
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	}

	if cmd == "threats" {
		var manifest snapshot.Manifest
		if *refreshNews {
			if *raw == "" {
				return errors.New("news source is not configured")
			}
			hosts := strings.FieldsFunc(*allow, func(r rune) bool { return r == ',' })
			httpc, err := netpolicy.Client(*cafile, hosts)
			if err != nil {
				return err
			}
			client := database.Client{URL: *raw, HTTP: httpc, TrustedKey: pub, AllowedHosts: hosts, Dir: filepath.Join(*dir, "database")}
			manifest, err = client.NewsManifest(ctx)
			if err != nil {
				return err
			}
			// Only installed diagnostic recipes may be offered for execution.
			manifest.Diagnostics = nil
			manifest.DiagnosticsV2 = nil
			manifest.DiagnosticsV3 = nil
			if db, err := database.OpenReader(ctx, filepath.Join(*dir, "database"), pub); err == nil {
				manifest.Diagnostics = db.Manifest.Diagnostics
				manifest.DiagnosticsV2 = db.Manifest.DiagnosticsV2
				manifest.DiagnosticsV3 = db.Manifest.DiagnosticsV3
				db.Close()
			}
		} else {
			db, err := database.OpenReader(ctx, filepath.Join(*dir, "database"), pub)
			if err != nil {
				return err
			}
			defer db.Close()
			manifest = db.Manifest
		}
		if manifest.DiagnosticsV2 != nil {
			combined := *manifest.DiagnosticsV2
			combined.Recipes = append([]diagnosticmodel.Recipe{}, combined.Recipes...)
			if manifest.Diagnostics != nil {
				combined.Recipes = append(combined.Recipes, manifest.Diagnostics.Recipes...)
			}
			manifest.Diagnostics = &combined
		}
		if manifest.DiagnosticsV3 != nil {
			combined := *manifest.DiagnosticsV3
			combined.Recipes = append([]diagnosticmodel.Recipe{}, combined.Recipes...)
			if manifest.Diagnostics != nil {
				combined.Recipes = append(combined.Recipes, manifest.Diagnostics.Recipes...)
			}
			manifest.Diagnostics = &combined
		}
		return json.NewEncoder(os.Stdout).Encode(struct {
			Revision    int64                   `json:"revision"`
			Created     time.Time               `json:"created_at"`
			Expires     time.Time               `json:"expires_at"`
			Catalog     *snapshot.ThreatCatalog `json:"catalog"`
			Diagnostics *diagnosticmodel.Policy `json:"diagnostics,omitempty"`
		}{manifest.Revision, manifest.CreatedAt, manifest.ExpiresAt, manifest.Threats, manifest.Diagnostics})
	}
	if cmd == "scan" {
		if *formula != "" {
			snapshot, err := collect.HomebrewFormulaSnapshot(*brewPrefix, *formula)
			if err != nil {
				return err
			}
			report := scan.New(snapshot)
			db, err := database.OpenReader(ctx, filepath.Join(*dir, "database"), pub)
			if err != nil {
				return err
			}
			defer db.Close()
			ids := make(map[string]bool)
			for _, id := range strings.Split(*verifyIDs, ",") {
				if id != "" {
					ids[id] = true
				}
			}
			if err = scan.RunForAdvisories(ctx, &report, db, ids); err != nil {
				return err
			}
			return json.NewEncoder(os.Stdout).Encode(report)
		}
		collectSnapshot := (collect.Host{DockerSnapshotPath: filepath.Join(*dir, collect.DockerSnapshotFile)}).SoftwareSnapshot
		var err error
		if *progressJSON {
			err = runScanWithProgress(ctx, *dir, *reportDir, pub, collectSnapshot, os.Stdout, io.Discard, json.NewEncoder(os.Stderr))
		} else {
			err = runScan(ctx, *dir, *reportDir, pub, collectSnapshot)
		}
		if err != nil {
			return err
		}
		return sendReport(ctx, *upload, *dir, *reportDir)
	}
	if cmd == "collect" {
		snap, e := (collect.Host{}).Snapshot(ctx)
		if e != nil {
			return e
		}
		if e = snap.Validate(); e != nil {
			return e
		}
		if e = st.SaveSnapshot(ctx, snap); e != nil {
			return e
		}
		fmt.Println(filepath.Join(*dir, state.SnapshotFile))
		return nil
	}
	if cmd == "lookup" {
		key := *id
		if *group == "p" {
			if *ecosystem == "" || *pkg == "" {
				return errors.New("package lookup requires -ecosystem and -package")
			}
			key = compactdb.PackageKey(*ecosystem, *pkg)
		} else if (*group != "r" && *group != "v") || key == "" {
			return errors.New("lookup requires group p/r/v and a package or -id")
		}
		return database.Lookup(ctx, filepath.Join(*dir, "database"), *group, key, *limit, func(b []byte) error { _, e := fmt.Fprintln(os.Stdout, string(b)); return e })
	}
	var feeds *database.Client
	if *raw != "" {
		if len(pub) != ed25519.PublicKeySize {
			return errors.New("trusted publisher key missing: run setup -feed-url HTTPS_URL -trusted-key feed.pub once")
		}
		hosts := strings.FieldsFunc(*allow, func(r rune) bool { return r == ',' })
		httpc, e := netpolicy.Client(*cafile, hosts)
		if e != nil {
			return e
		}
		feeds = &database.Client{URL: *raw, HTTP: httpc, TrustedKey: pub, AllowedHosts: hosts, Dir: filepath.Join(*dir, "database")}
	}
	if cmd == "pull" || cmd == "update" || cmd == "check-update" {
		if feeds == nil {
			return errors.New("no download source configured: run setup -feed-url HTTPS_URL -trusted-key feed.pub once")
		}
		if *progressJSON {
			encoder := json.NewEncoder(os.Stderr)
			feeds.OnProgress = func(p database.Progress) { _ = encoder.Encode(p) }
		}
		update := feeds.Update
		if cmd == "check-update" {
			update = feeds.Check
		}
		result, e := update(ctx)
		if e == nil && *progressJSON {
			progress := database.Progress{Stage: "updated", Done: result.WireBytes, Total: result.WireBytes}
			if cmd == "check-update" {
				progress.Stage = "current"
				if result.Changed {
					progress.Stage = "available"
				}
			} else if result.NewRevision {
				progress.Component = "new-revision"
			}
			_ = json.NewEncoder(os.Stderr).Encode(progress)
		}
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	}
	logs, err := agent.OpenLog(filepath.Join(paths.Root(), "logs", "agent.log"), 4<<20)
	if err != nil {
		return err
	}
	defer logs.Close()
	logger := log.New(logs, "", log.LstdFlags)
	var update func(context.Context) (bool, error)
	if feeds != nil {
		first := true
		update = func(ctx context.Context) (bool, error) {
			poll := feeds.Poll
			if first {
				poll = feeds.Update
				first = false
			}
			r, err := poll(ctx)
			if err == nil && r.Changed {
				logger.Printf("database: revision=%d downloaded=%d bytes=%d", r.Revision, r.Downloaded, r.WireBytes)
			}
			return r.Changed, err
		}
	}
	fmt.Println("Resident update + scan started; bounded logs:", filepath.Join(paths.Root(), "logs", "agent.log"))
	return agent.Resident(ctx, update, func(ctx context.Context) error {
		if err := runScanTo(ctx, *dir, *reportDir, pub, (collect.Host{DockerSnapshotPath: filepath.Join(*dir, collect.DockerSnapshotFile)}).SoftwareSnapshot, logs, logs); err != nil {
			return err
		}
		if err := sendReport(ctx, *upload, *dir, *reportDir); err != nil {
			logger.Printf("report upload: %v", err)
		}
		return nil
	}, *feedEvery, *collectEvery, logger)
}
