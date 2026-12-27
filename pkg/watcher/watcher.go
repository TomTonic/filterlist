// Package watcher provides fsnotify-based directory watching with debounced
// matcher recompilation. It watches whitelist and blacklist directories and
// rebuilds compiled matchers atomically when files change.
package watcher

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/TomTonic/filterlist/pkg/blockloader"
	"github.com/TomTonic/filterlist/pkg/listparser"
	"github.com/TomTonic/filterlist/pkg/matcher"
)

// Logger is a minimal logging interface.
type Logger interface {
	Debugf(format string, args ...interface{})
	Warnf(format string, args ...interface{})
	Infof(format string, args ...interface{})
	Errorf(format string, args ...interface{})
}

// nopLogger discards all log output when callers leave Logger nil.
type nopLogger struct{}

// Debugf discards watcher debug messages when no logger is configured.
func (nopLogger) Debugf(string, ...interface{}) {}

// Warnf discards watcher warnings when no logger is configured.
func (nopLogger) Warnf(string, ...interface{}) {}

// Infof discards watcher informational messages when no logger is configured.
func (nopLogger) Infof(string, ...interface{}) {}

// Errorf discards watcher errors when no logger is configured.
func (nopLogger) Errorf(string, ...interface{}) {}

// matcherLogger adapts a watcher Logger to the matcher.Logger interface.
// Compile-progress messages from the DFA builder are routed to Debugf because
// they are internal implementation details, not operational events.
type matcherLogger struct {
	inner Logger
}

// Infof routes compile-progress messages from the DFA builder to debug level.
func (a *matcherLogger) Infof(format string, args ...interface{}) {
	a.inner.Debugf(format, args...)
}

// Config configures the watcher.
type Config struct {
	AllowlistDir    string
	DenylistDir     string
	Debounce        time.Duration
	Logger          Logger
	OnUpdate        func(allowlist Snapshot, denylist Snapshot)
	OnCompile       func(label string, duration time.Duration)
	OnError         func(label string, err error)
	MaxCompileTime  time.Duration
	MaxStates       int
	InvertAllowlist bool
	MatcherMode     matcher.Mode
}

// Snapshot describes one compiled filter set state.
type Snapshot struct {
	Matcher    *matcher.Matcher
	RuleCount  int
	StateCount int
	Sources    []string // rule source strings indexed by rule ID
	Patterns   []string // rule pattern strings indexed by rule ID
}

// compileStatus classifies the outcome of one load-and-compile attempt.
type compileStatus string

// Possible compile outcomes.
const (
	compileStatusDisabled     compileStatus = "disabled"
	compileStatusEmpty        compileStatus = "empty"
	compileStatusReady        compileStatus = "ready"
	compileStatusPartial      compileStatus = "partial" // at least one list file failed to load
	compileStatusLoadError    compileStatus = "load_error"
	compileStatusCompileError compileStatus = "compile_error"
)

// compileReport captures metrics and diagnostics for a single compile run.
type compileReport struct {
	Label      string
	Dir        string
	Status     compileStatus
	RuleCount  int
	StateCount int
	// FailedFiles counts list files that could not be loaded and are missing
	// from the compiled rule set.
	FailedFiles int
	Duration    time.Duration
	Err         error
}

// defaults applies operational fallback values when callers leave fields empty.
func (c *Config) defaults() {
	if c.Debounce == 0 {
		c.Debounce = 300 * time.Millisecond
	}
	if c.Debounce < 0 {
		c.Debounce = 300 * time.Millisecond
	}
	if c.Logger == nil {
		c.Logger = nopLogger{}
	}
	if c.MaxCompileTime == 0 {
		c.MaxCompileTime = 30 * time.Second
	}
	if c.MaxStates < 0 {
		c.MaxStates = 200000
	}
}

// Start begins watching the configured directories and returns a stop function.
//
// The cfg parameter supplies watched directories, compile limits, and optional
// callbacks for update and error reporting. Start performs the first load and
// compilation before returning, but it keeps the watcher alive when directories
// are unreadable, empty, or contain only unsupported rules. Those outcomes are
// logged in detail and reported through OnError so callers can continue with
// the last known good snapshot, or with no DFA loaded yet on startup.
//
// On success the returned stop function closes the underlying fsnotify watcher
// and waits for background goroutines to exit. Start is typically used by the
// CoreDNS plugin setup path before the handler is added to the serving chain.
func Start(cfg *Config) (stop func() error, err error) {
	if cfg == nil {
		return nil, errors.New("watcher: nil config")
	}

	cfg.defaults()

	ctx, cancel := context.WithCancel(context.Background())

	w := &dirWatcher{
		cfg:               *cfg,
		ctx:               ctx,
		cancel:            cancel,
		watchTargets:      configuredWatchTargets(cfg.AllowlistDir, cfg.DenylistDir),
		watched:           make(map[string]bool, 2),
		watchedInfo:       make(map[string]os.FileInfo, 2),
		watchPendingError: make(map[string]bool, 2),
	}

	// Set up fsnotify
	fsw, err := fsnotify.NewWatcher()
	if err != nil {
		cancel()
		return nil, fmt.Errorf("watcher: create fsnotify: %w", err)
	}
	w.fsw = fsw

	// Watch directories (non-fatal if missing). Missing paths are retried in
	// the event loop so hot-reload recovers when directories appear later.
	// This precedes the initial compile, which can take seconds, so that files
	// changed in the meantime cause a rebuild.
	for _, dir := range w.watchTargets {
		w.tryAddWatch(dir)
	}

	// Initial compile
	alSnapshot, alReport := w.compileDir(cfg.AllowlistDir, "allowlist")
	if alReport.Err != nil && cfg.OnError != nil {
		cfg.OnError("allowlist", alReport.Err)
	}
	dlSnapshot, dlReport := w.compileDir(cfg.DenylistDir, "denylist")
	if dlReport.Err != nil && cfg.OnError != nil {
		cfg.OnError("denylist", dlReport.Err)
	}
	w.lastAL = alSnapshot
	w.lastDL = dlSnapshot
	if cfg.OnUpdate != nil {
		cfg.OnUpdate(alSnapshot, dlSnapshot)
	}

	w.wg.Add(1)
	go w.loop()

	return w.stop, nil
}

// dirWatcher holds runtime state for one pair of watched directories.
type dirWatcher struct {
	cfg    Config
	ctx    context.Context
	cancel context.CancelFunc
	fsw    *fsnotify.Watcher
	wg     sync.WaitGroup

	watchTargets      []string
	watched           map[string]bool
	watchedInfo       map[string]os.FileInfo // identity of each directory when its watch was added
	watchPendingError map[string]bool

	mu     sync.Mutex // protects compileDir calls
	lastAL Snapshot
	lastDL Snapshot
}

// stop cancels the watcher context, closes fsnotify, and waits for the loop to exit.
func (w *dirWatcher) stop() error {
	w.cancel()
	err := w.fsw.Close()
	w.wg.Wait()
	return err
}

// loop runs the debounced event loop until the context is cancelled.
func (w *dirWatcher) loop() {
	defer w.wg.Done()

	var (
		allowlistTimer *time.Timer
		denylistTimer  *time.Timer
	)
	allowlistCh := make(chan time.Time, 1)
	denylistCh := make(chan time.Time, 1)
	retryTicker := time.NewTicker(w.watchRetryInterval())
	defer retryTicker.Stop()

	for {
		select {
		case <-w.ctx.Done():
			if allowlistTimer != nil {
				allowlistTimer.Stop()
			}
			if denylistTimer != nil {
				denylistTimer.Stop()
			}
			return

		case event, ok := <-w.fsw.Events:
			if !ok {
				return
			}
			w.cfg.Logger.Debugf("watcher: event %s on %s", event.Op, event.Name)
			w.handleWatchEvent(event)

			// Determine which directory changed
			if isUnder(event.Name, w.cfg.AllowlistDir) {
				if allowlistTimer != nil {
					allowlistTimer.Stop()
				}
				allowlistTimer = time.AfterFunc(w.cfg.Debounce, func() {
					select {
					case allowlistCh <- time.Now():
					default:
					}
				})
			}
			if isUnder(event.Name, w.cfg.DenylistDir) {
				if denylistTimer != nil {
					denylistTimer.Stop()
				}
				denylistTimer = time.AfterFunc(w.cfg.Debounce, func() {
					select {
					case denylistCh <- time.Now():
					default:
					}
				})
			}

		case <-allowlistCh:
			w.rebuild("allowlist")

		case <-denylistCh:
			w.rebuild("denylist")

		case <-retryTicker.C:
			w.detectReplacedDirs()
			w.retryMissingWatches()

		case err, ok := <-w.fsw.Errors:
			if !ok {
				return
			}
			w.cfg.Logger.Errorf("watcher: fsnotify error: %v", err)
		}
	}
}

// configuredWatchTargets normalizes and deduplicates configured watch paths.
func configuredWatchTargets(allowlistDir, denylistDir string) []string {
	targets := make([]string, 0, 2)
	seen := make(map[string]struct{}, 2)
	for _, dir := range []string{allowlistDir, denylistDir} {
		if dir == "" {
			continue
		}
		clean := filepath.Clean(dir)
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		targets = append(targets, clean)
	}

	return targets
}

// watchRetryInterval computes how often missing watches are retried.
func (w *dirWatcher) watchRetryInterval() time.Duration {
	interval := w.cfg.Debounce
	if interval < 250*time.Millisecond {
		interval = 250 * time.Millisecond
	}
	if interval > 2*time.Second {
		interval = 2 * time.Second
	}

	return interval
}

// tryAddWatch attempts to add one configured directory to fsnotify.
func (w *dirWatcher) tryAddWatch(dir string) {
	clean := filepath.Clean(dir)
	if w.watched[clean] {
		return
	}
	wasPending := w.watchPendingError[clean]
	// Stat before adding the watch: if the directory is replaced in between,
	// detectReplacedDirs notices the difference on the next tick.
	info, err := os.Stat(clean)
	if err == nil {
		err = w.fsw.Add(clean)
	}
	if err != nil {
		w.cfg.Logger.Warnf("watcher: cannot watch %s: %v (will retry)", clean, err)
		w.watchPendingError[clean] = true
		w.watched[clean] = false
		return
	}

	// Mark the target as watched silently; only failures are logged to avoid
	// noisy output during normal operation.
	w.watchPendingError[clean] = false
	w.watched[clean] = true
	w.watchedInfo[clean] = info

	// If this add succeeds but was previously failing, trigger an async
	// rebuild so any pre-existing files are picked up even if no create
	// event is emitted. We only do this when recovering from a pending
	// error to avoid racing the initial synchronous compile done in Start.
	//
	// The goroutine is tracked in wg and checks the context so that stop()
	// waits for it and it does not publish a stale snapshot after shutdown.
	if wasPending {
		w.wg.Add(1)
		go func() {
			defer w.wg.Done()
			if w.ctx.Err() != nil {
				return
			}
			// Both lists may use the same directory.
			if w.cfg.AllowlistDir != "" && filepath.Clean(w.cfg.AllowlistDir) == clean {
				w.rebuild("allowlist")
			}
			if w.cfg.DenylistDir != "" && filepath.Clean(w.cfg.DenylistDir) == clean {
				w.rebuild("denylist")
			}
		}()
	}
}

// retryMissingWatches retries watch registration for missing directories.
func (w *dirWatcher) retryMissingWatches() {
	for _, dir := range w.watchTargets {
		if !w.watched[dir] {
			w.tryAddWatch(dir)
		}
	}
}

// detectReplacedDirs marks watches as lost whose path no longer refers to the
// directory being watched. The kernel delays the delete event of a directory
// that another process still holds open, so events alone do not reveal that it
// was removed or replaced.
func (w *dirWatcher) detectReplacedDirs() {
	for _, dir := range w.watchTargets {
		if !w.watched[dir] {
			continue
		}
		info, err := os.Stat(dir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			continue // possibly transient, the watch itself may still be fine
		}
		if err == nil && os.SameFile(info, w.watchedInfo[dir]) {
			continue
		}
		// Drop the watch on the old directory so its late events are ignored.
		if err := w.fsw.Remove(dir); err != nil && !errors.Is(err, fsnotify.ErrNonExistentWatch) {
			w.cfg.Logger.Debugf("watcher: remove stale watch on %s: %v", dir, err)
		}
		w.markWatchLost(dir)
	}
}

// handleWatchEvent marks a configured directory watch as lost after the
// directory itself was renamed or removed. Events for files inside it do not
// affect the watch; they only start the debounced rebuild.
func (w *dirWatcher) handleWatchEvent(event fsnotify.Event) {
	if event.Op&(fsnotify.Remove|fsnotify.Rename) == 0 {
		return
	}

	cleanEvent := filepath.Clean(event.Name)
	for _, target := range w.watchTargets {
		if cleanEvent == target {
			w.markWatchLost(target)
		}
	}
}

// markWatchLost records that target needs a new watch, so that the retry logic
// re-establishes it when the directory reappears.
func (w *dirWatcher) markWatchLost(target string) {
	if !w.watched[target] {
		return
	}
	w.watched[target] = false
	w.watchPendingError[target] = true
	w.cfg.Logger.Warnf("watcher: lost watch on %s (will retry)", target)
}

// rebuild recompiles one filter direction and publishes the result.
func (w *dirWatcher) rebuild(which string) {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.cfg.Logger.Infof("watcher: rebuilding %s matcher", which)

	switch which {
	case "allowlist":
		snapshot, report := w.compileDir(w.cfg.AllowlistDir, "allowlist")
		if report.Err != nil {
			w.cfg.Logger.Warnf("watcher: allowlist compile failed, keeping previous DFA")
			if w.cfg.OnError != nil {
				w.cfg.OnError("allowlist", report.Err)
			}
			snapshot = w.lastAL
		} else {
			w.lastAL = snapshot
		}
		if w.cfg.OnUpdate != nil {
			w.cfg.OnUpdate(snapshot, w.lastDL)
		}

	case "denylist":
		snapshot, report := w.compileDir(w.cfg.DenylistDir, "denylist")
		if report.Err != nil {
			w.cfg.Logger.Warnf("watcher: denylist compile failed, keeping previous DFA")
			if w.cfg.OnError != nil {
				w.cfg.OnError("denylist", report.Err)
			}
			snapshot = w.lastDL
		} else {
			w.lastDL = snapshot
		}
		if w.cfg.OnUpdate != nil {
			w.cfg.OnUpdate(w.lastAL, snapshot)
		}
	}
}

// compileDir loads one configured directory and turns it into a snapshot plus report.
func (w *dirWatcher) compileDir(dir, label string) (Snapshot, compileReport) {
	report := compileReport{
		Label:  label,
		Dir:    dir,
		Status: compileStatusDisabled,
	}
	started := time.Now()

	if dir == "" {
		report.Duration = time.Since(started)
		w.logCompileReport(&report)
		return Snapshot{}, report
	}

	logger := filterlistLogger{w.cfg.Logger}
	loaded, err := blockloader.LoadDirectoryResult(dir, &logger)
	if err != nil {
		report.Status = compileStatusLoadError
		report.Duration = time.Since(started)
		report.Err = fmt.Errorf("watcher: load %s dir %s: %w", label, dir, err)
		w.logCompileReport(&report)
		return Snapshot{}, report
	}

	report.FailedFiles = loaded.FailedFiles
	rules := filterRulesForList(loaded.Rules, label, w.cfg.InvertAllowlist)

	if len(rules) == 0 {
		report.Status = completedStatus(compileStatusEmpty, loaded.FailedFiles)
		report.Duration = time.Since(started)
		w.logCompileReport(&report)
		return Snapshot{}, report
	}

	report.RuleCount = len(rules)
	compileStarted := time.Now()
	m, err := matcher.CompileRules(rules, matcher.CompileOptions{
		MaxStates:      w.cfg.MaxStates,
		CompileTimeout: w.cfg.MaxCompileTime,
		Mode:           w.cfg.MatcherMode,
		Exceptions:     label == "denylist",
		Logger:         &matcherLogger{w.cfg.Logger},
	})
	compileElapsed := time.Since(compileStarted)
	report.Duration = time.Since(started)

	if err != nil {
		report.Status = compileStatusCompileError
		report.Err = fmt.Errorf("watcher: compile %s failed after %v: %w", label, compileElapsed, err)
		w.logCompileReport(&report)
		return Snapshot{}, report
	}

	report.Status = completedStatus(compileStatusReady, loaded.FailedFiles)
	report.StateCount = m.StateCount()
	w.logCompileReport(&report)

	if w.cfg.OnCompile != nil {
		w.cfg.OnCompile(label, compileElapsed)
	}

	return Snapshot{Matcher: m, RuleCount: len(rules), StateCount: m.StateCount(), Sources: ruleSources(rules), Patterns: rulePatterns(rules)}, report
}

// completedStatus downgrades a successful status to partial when list files are
// missing from the rule set, so operators do not mistake it for a full load.
func completedStatus(status compileStatus, failedFiles int) compileStatus {
	if failedFiles > 0 {
		return compileStatusPartial
	}
	return status
}

// logCompileReport emits one structured summary line for every compile attempt.
// Incomplete results are logged at warning level, failures at error level.
func (w *dirWatcher) logCompileReport(report *compileReport) {
	msg := "watcher: compile summary label=%s dir=%s status=%s rules=%d states=%d failed_files=%d duration=%v"
	if report.Err != nil {
		w.cfg.Logger.Errorf(
			msg+" error=%v",
			report.Label,
			report.Dir,
			report.Status,
			report.RuleCount,
			report.StateCount,
			report.FailedFiles,
			report.Duration,
			report.Err,
		)
		return
	}

	logf := w.cfg.Logger.Infof
	if report.Status == compileStatusPartial {
		logf = w.cfg.Logger.Warnf
	}
	logf(
		msg,
		report.Label,
		report.Dir,
		report.Status,
		report.RuleCount,
		report.StateCount,
		report.FailedFiles,
		report.Duration,
	)
}

// isUnder checks whether path is dir itself or a descendant of dir.
func isUnder(path, dir string) bool {
	if path == "" || dir == "" {
		return false
	}

	cleanPath := filepath.Clean(path)
	cleanDir := filepath.Clean(dir)
	rel, err := filepath.Rel(cleanDir, cleanPath)
	if err != nil {
		return false
	}

	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// filterRulesForList selects the rules that belong in the compiled DFA for
// the given list label. Denylist directories use all rules, because exception
// rules (@@-prefixed) limit the blocking rules of the same file; without any
// blocking rule there is nothing to compile. Whitelist directories use the @@-prefixed rules by default
// (AdGuard semantics: @@ = allow); when invertWhitelist is true, non-@@
// rules are used instead (simpler ||domain^ syntax).
func filterRulesForList(rules []listparser.Rule, label string, invertAllowlist bool) []listparser.Rule {
	switch label {
	case "denylist":
		if !slices.ContainsFunc(rules, func(r listparser.Rule) bool { return !r.IsAllow }) {
			return nil
		}
		return rules
	case "allowlist":
		if invertAllowlist {
			return keepRules(rules, false)
		}
		return keepRules(rules, true)
	default:
		return rules
	}
}

// keepRules returns the subset of rules whose IsAllow field equals wantAllow.
func keepRules(rules []listparser.Rule, wantAllow bool) []listparser.Rule {
	filtered := make([]listparser.Rule, 0, len(rules))
	for _, r := range rules {
		if r.IsAllow == wantAllow {
			filtered = append(filtered, r)
		}
	}
	return filtered
}

// ruleSources extracts the Source strings from rules so callers can map
// DFA rule IDs back to file and line information for debug output.
func ruleSources(rules []listparser.Rule) []string {
	sources := make([]string, len(rules))
	for i, r := range rules {
		sources[i] = r.Source
	}
	return sources
}

// rulePatterns extracts the Pattern strings from rules so callers can show
// the original filter expression alongside the source location in debug output.
func rulePatterns(rules []listparser.Rule) []string {
	patterns := make([]string, len(rules))
	for i, r := range rules {
		patterns[i] = r.DisplayPattern()
	}
	return patterns
}

// filterlistLogger adapts our Logger to listparser.Logger.
type filterlistLogger struct {
	l Logger
}

// Debugf forwards filterlist debug messages into the watcher logger interface.
func (f *filterlistLogger) Debugf(format string, args ...interface{}) {
	f.l.Debugf(format, args...)
}

// Warnf forwards filterlist warnings into the watcher logger interface.
func (f *filterlistLogger) Warnf(format string, args ...interface{}) {
	f.l.Warnf(format, args...)
}

// Infof forwards filterlist informational messages into the watcher logger interface.
func (f *filterlistLogger) Infof(format string, args ...interface{}) {
	f.l.Infof(format, args...)
}
