package watcher

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type testLogger struct {
	mu   sync.Mutex
	msgs []string
}

func (l *testLogger) Debugf(format string, args ...interface{}) { l.log(fmt.Sprintf(format, args...)) }
func (l *testLogger) Warnf(format string, args ...interface{})  { l.log(fmt.Sprintf(format, args...)) }
func (l *testLogger) Infof(format string, args ...interface{})  { l.log(fmt.Sprintf(format, args...)) }
func (l *testLogger) Errorf(format string, args ...interface{}) { l.log(fmt.Sprintf(format, args...)) }

func (l *testLogger) log(msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.msgs = append(l.msgs, msg)
}

func (l *testLogger) contains(part string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, msg := range l.msgs {
		if strings.Contains(msg, part) {
			return true
		}
	}

	return false
}

func (l *testLogger) count(part string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, msg := range l.msgs {
		if strings.Contains(msg, part) {
			n++
		}
	}
	return n
}

// TestStartAndStop verifies that operators get an initial compiled denylist and
// a clean shutdown path when the watcher starts on readable filter files.
//
// This test covers the watcher package lifecycle around initial compilation and
// stop handling.
//
// It asserts that Start publishes the first snapshot before returning and that
// the resulting DFA matches the seeded denylist rule.
func TestStartAndStop(t *testing.T) {
	wlDir := t.TempDir()
	blDir := t.TempDir()
	logger := &testLogger{}

	// Write a filter file
	if err := os.WriteFile(filepath.Join(blDir, "test.txt"), []byte("||ads.example.com^\n"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}

	var mu sync.Mutex
	var lastWL, lastBL Snapshot
	updateCount := 0

	stop, err := Start(&Config{
		AllowlistDir: wlDir,
		DenylistDir:  blDir,
		Debounce:     50 * time.Millisecond,
		Logger:       logger,
		OnUpdate: func(wl Snapshot, bl Snapshot) {
			mu.Lock()
			defer mu.Unlock()
			lastWL = wl
			lastBL = bl
			updateCount++
		},
	})
	if err != nil {
		t.Fatalf("Start error: %v", err)
	}
	t.Cleanup(func() {
		if stopErr := stop(); stopErr != nil {
			t.Errorf("stop error: %v", stopErr)
		}
	})

	// Initial compile should have been called
	mu.Lock()
	if updateCount < 1 {
		t.Error("expected at least 1 OnUpdate call from initial compile")
	}
	if lastBL.Matcher == nil {
		t.Error("expected denylist DFA after initial compile")
	}
	if lastWL.Matcher != nil {
		t.Error("expected nil allowlist DFA (empty dir)")
	}
	if lastBL.RuleCount != 1 {
		t.Errorf("expected denylist rule count 1, got %d", lastBL.RuleCount)
	}
	mu.Unlock()

	// Verify blacklist match
	if lastBL.Matcher != nil {
		matched, _ := lastBL.Matcher.Match("ads.example.com")
		if !matched {
			t.Error("expected denylist to match ads.example.com")
		}
	}
	if !logger.contains("label=allowlist") || !logger.contains("status=empty") {
		t.Error("expected detailed compile summary for empty allowlist")
	}
	if !logger.contains("label=denylist") || !logger.contains("status=ready") {
		t.Error("expected detailed compile summary for ready denylist")
	}
}

// TestCompileSummaryReportsPartialLoad verifies that operators can see in the
// log when part of their block lists is not active.
//
// This test covers the compile summary of the watcher package.
//
// It asserts that a directory with an unreadable list file is reported as partial
// instead of ready or empty, both with and without remaining valid rules.
func TestCompileSummaryReportsPartialLoad(t *testing.T) {
	tests := []struct {
		name      string
		good      string
		wantRules int
	}{
		{"reports partial when other files provide rules", "||ads.example.com^\n", 1},
		{"reports partial when no rules remain", "! comment only\n", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "good.txt"), []byte(tt.good), 0o600); err != nil {
				t.Fatalf("WriteFile error: %v", err)
			}
			// A link without target cannot be opened.
			if err := os.Symlink(filepath.Join(dir, "missing"), filepath.Join(dir, "bad.txt")); err != nil {
				t.Fatalf("Symlink error: %v", err)
			}

			logger := &testLogger{}
			w := &dirWatcher{cfg: Config{Logger: logger}}
			snapshot, report := w.compileDir(dir, "denylist")

			if report.Err != nil {
				t.Fatalf("compileDir error: %v", report.Err)
			}
			if report.Status != compileStatusPartial || report.FailedFiles != 1 {
				t.Errorf("status = %s, failed files = %d; want partial, 1", report.Status, report.FailedFiles)
			}
			if snapshot.RuleCount != tt.wantRules {
				t.Errorf("RuleCount = %d, want %d", snapshot.RuleCount, tt.wantRules)
			}
			if !logger.contains("status=partial") || !logger.contains("failed_files=1") {
				t.Error("expected compile summary with status=partial and failed_files=1")
			}
		})
	}
}

// TestStartMissingDirs verifies that operators can keep the service running
// even when configured directories are unreadable.
//
// This test covers the watcher package fail-open startup path.
//
// It asserts that Start succeeds, reports startup errors through callbacks, and
// logs a detailed compile summary for missing directories.
func TestStartMissingDirs(t *testing.T) {
	logger := &testLogger{}
	errorCount := 0
	stop, err := Start(&Config{
		AllowlistDir: "/nonexistent/allowlist",
		DenylistDir:  "/nonexistent/denylist",
		Logger:       logger,
		OnUpdate:     func(_ Snapshot, _ Snapshot) {},
		OnError: func(_ string, _ error) {
			errorCount++
		},
	})
	if err != nil {
		t.Fatalf("Start should not fail for unreadable configured directories: %v", err)
	}
	t.Cleanup(func() {
		if stopErr := stop(); stopErr != nil {
			t.Errorf("stop error: %v", stopErr)
		}
	})
	if errorCount != 2 {
		t.Fatalf("OnError calls = %d, want 2", errorCount)
	}
	if !logger.contains("status=load_error") {
		t.Fatal("expected compile summary for missing directories")
	}
}

// TestWatcherRecoversWhenDirectoryAppearsLater verifies that operators still
// get hot-reload behavior when a configured list directory is created after
// startup.
//
// This test covers watcher retry logic for initially missing fsnotify targets.
//
// It asserts that the watcher eventually attaches to the new directory and
// recompiles a matcher that matches a newly written denylist rule.
func TestWatcherRecoversWhenDirectoryAppearsLater(t *testing.T) {
	root := t.TempDir()
	blDir := filepath.Join(root, "late-deny")

	var mu sync.Mutex
	var lastBL Snapshot

	stop, err := Start(&Config{
		DenylistDir: blDir,
		Debounce:    50 * time.Millisecond,
		Logger:      &testLogger{},
		OnUpdate: func(_ Snapshot, bl Snapshot) {
			mu.Lock()
			defer mu.Unlock()
			lastBL = bl
		},
	})
	if err != nil {
		t.Fatalf("Start error: %v", err)
	}
	t.Cleanup(func() {
		if stopErr := stop(); stopErr != nil {
			t.Errorf("stop error: %v", stopErr)
		}
	})

	if err := os.MkdirAll(blDir, 0o700); err != nil {
		t.Fatalf("MkdirAll error: %v", err)
	}

	rulePath := filepath.Join(blDir, "late.txt")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if err := os.WriteFile(rulePath, []byte("||late.example.com^\n"), 0o600); err != nil {
			t.Fatalf("WriteFile error: %v", err)
		}

		time.Sleep(150 * time.Millisecond)

		mu.Lock()
		snapshot := lastBL
		mu.Unlock()

		if snapshot.Matcher == nil {
			continue
		}
		matched, _ := snapshot.Matcher.Match("late.example.com")
		if matched {
			return
		}
	}

	t.Fatal("expected watcher to recover and compile rules from late-created directory")
}

// TestWatcherNoticesChangeDuringInitialCompile verifies that a list which is
// updated while the server starts takes effect without another change.
//
// This test covers the order of watching and compiling in the watcher package.
//
// It writes a list file from the first update callback, which runs before Start
// returns, and asserts that a later snapshot contains its rule.
func TestWatcherNoticesChangeDuringInitialCompile(t *testing.T) {
	dir := t.TempDir()
	loaded := make(chan struct{}, 1)
	first := true
	stop, err := Start(&Config{
		DenylistDir: dir,
		Debounce:    20 * time.Millisecond,
		OnUpdate: func(_ Snapshot, dl Snapshot) {
			if first {
				first = false
				if err := os.WriteFile(filepath.Join(dir, "new.txt"), []byte("||new.example^\n"), 0o600); err != nil {
					t.Errorf("WriteFile error: %v", err)
				}
			}
			if dl.RuleCount == 1 {
				select {
				case loaded <- struct{}{}:
				default:
				}
			}
		},
	})
	if err != nil {
		t.Fatalf("Start error: %v", err)
	}
	t.Cleanup(func() {
		if stopErr := stop(); stopErr != nil {
			t.Errorf("stop error: %v", stopErr)
		}
	})
	select {
	case <-loaded:
	case <-time.After(5 * time.Second):
		t.Fatal("the file written during startup was not loaded")
	}
}

// TestWatcherRecoversSharedDirectory verifies that users who keep both lists in one
// directory get both of them back after the directory was missing.
//
// This test covers the retry logic of the watcher package.
//
// It lets a complete directory appear after the start and asserts that the
// allowlist and the denylist are loaded.
func TestWatcherRecoversSharedDirectory(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "lists")
	loaded := make(chan struct{}, 1)
	stop, err := Start(&Config{
		AllowlistDir: dir,
		DenylistDir:  dir,
		Debounce:     20 * time.Millisecond,
		OnUpdate: func(al Snapshot, dl Snapshot) {
			if al.Matcher != nil && dl.Matcher != nil {
				select {
				case loaded <- struct{}{}:
				default:
				}
			}
		},
	})
	if err != nil {
		t.Fatalf("Start error: %v", err)
	}
	t.Cleanup(func() {
		if stopErr := stop(); stopErr != nil {
			t.Errorf("stop error: %v", stopErr)
		}
	})
	prepared := filepath.Join(root, "prepared")
	if err := os.Mkdir(prepared, 0o700); err != nil {
		t.Fatalf("Mkdir error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(prepared, "list.txt"), []byte("||ads.example^\n@@||ok.example^\n"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}
	if err := os.Rename(prepared, dir); err != nil {
		t.Fatalf("Rename error: %v", err)
	}
	select {
	case <-loaded:
	case <-time.After(5 * time.Second):
		t.Fatal("not both lists were loaded")
	}
}

// TestHotReload verifies that users see newly added denylist rules take effect
// without restarting the process.
//
// This test covers the watcher package fsnotify debounce and rebuild flow.
//
// It asserts that a new file causes the active blacklist snapshot to match the
// freshly added domain.
func TestHotReload(t *testing.T) {
	blDir := t.TempDir()

	if err := os.WriteFile(filepath.Join(blDir, "test.txt"), []byte("||ads.example.com^\n"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}

	var mu sync.Mutex
	var lastBL Snapshot
	updateCount := 0

	stop, err := Start(&Config{
		DenylistDir: blDir,
		Debounce:    50 * time.Millisecond,
		Logger:      &testLogger{},
		OnUpdate: func(_ Snapshot, bl Snapshot) {
			mu.Lock()
			defer mu.Unlock()
			lastBL = bl
			updateCount++
		},
	})
	if err != nil {
		t.Fatalf("Start error: %v", err)
	}
	t.Cleanup(func() {
		if stopErr := stop(); stopErr != nil {
			t.Errorf("stop error: %v", stopErr)
		}
	})

	// Write a new file to trigger reload
	time.Sleep(100 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(blDir, "new.txt"), []byte("||tracker.example.com^\n"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}

	// Wait for debounce + compile
	time.Sleep(500 * time.Millisecond)

	mu.Lock()
	if lastBL.Matcher != nil {
		matched, _ := lastBL.Matcher.Match("tracker.example.com")
		if !matched {
			t.Error("expected denylist to match tracker.example.com after reload")
		}
	}
	mu.Unlock()
}

// TestHotReloadKeepsPreviousDFAOnCompileFailure verifies that users keep the
// last working policy when a reload introduces unsupported rules.
//
// This test covers the watcher package rebuild error-handling path.
//
// It asserts that a failed rebuild preserves the previous compiled denylist.
func TestHotReloadKeepsPreviousDFAOnCompileFailure(t *testing.T) {
	blDir := t.TempDir()
	path := filepath.Join(blDir, "test.txt")
	logger := &testLogger{}

	if err := os.WriteFile(path, []byte("a.b\n"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}

	var mu sync.Mutex
	var lastBL Snapshot

	stop, err := Start(&Config{
		DenylistDir: blDir,
		Debounce:    50 * time.Millisecond,
		MaxStates:   5,
		Logger:      logger,
		OnUpdate: func(_ Snapshot, bl Snapshot) {
			mu.Lock()
			defer mu.Unlock()
			lastBL = bl
		},
	})
	if err != nil {
		t.Fatalf("Start error: %v", err)
	}
	t.Cleanup(func() {
		if stopErr := stop(); stopErr != nil {
			t.Errorf("stop error: %v", stopErr)
		}
	})

	mu.Lock()
	if lastBL.Matcher == nil {
		mu.Unlock()
		t.Fatal("expected initial denylist DFA")
	}
	mu.Unlock()

	time.Sleep(100 * time.Millisecond)
	if err := os.WriteFile(path, []byte("*.*.*.example.com\n"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}

	time.Sleep(500 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if lastBL.Matcher == nil {
		t.Fatal("expected previous denylist DFA to be preserved after failed rebuild")
	}
	matched, _ := lastBL.Matcher.Match("a.b")
	if !matched {
		t.Error("expected preserved denylist DFA to keep matching the original rule")
	}
	if !logger.contains("status=compile_error") {
		t.Error("expected detailed compile summary for failed rebuild")
	}
}

// TestHotReloadClearsDFAOnEmptyLists verifies that administrators can remove
// all blacklist rules and have the active snapshot clear on the next reload.
//
// This test covers the watcher package distinction between empty successful
// reloads and failed reloads.
//
// It asserts that an empty filter file clears the denylist DFA instead of
// keeping stale rules alive.
func TestHotReloadClearsDFAOnEmptyLists(t *testing.T) {
	blDir := t.TempDir()
	path := filepath.Join(blDir, "test.txt")

	if err := os.WriteFile(path, []byte("||ads.example.com^\n"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}

	var mu sync.Mutex
	var lastBL Snapshot

	stop, err := Start(&Config{
		DenylistDir: blDir,
		Debounce:    50 * time.Millisecond,
		Logger:      &testLogger{},
		OnUpdate: func(_ Snapshot, bl Snapshot) {
			mu.Lock()
			defer mu.Unlock()
			lastBL = bl
		},
	})
	if err != nil {
		t.Fatalf("Start error: %v", err)
	}
	t.Cleanup(func() {
		if stopErr := stop(); stopErr != nil {
			t.Errorf("stop error: %v", stopErr)
		}
	})

	time.Sleep(100 * time.Millisecond)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}

	time.Sleep(500 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if lastBL.Matcher != nil {
		t.Fatal("expected denylist DFA to clear after successful empty reload")
	}
	if lastBL.RuleCount != 0 {
		t.Fatalf("expected zero rules after empty reload, got %d", lastBL.RuleCount)
	}
}

// TestIsUnder verifies that file events are attributed to the correct watched
// directory instead of neighboring paths that only share a string prefix.
//
// This test covers the watcher package path classification helper.
//
// It asserts that descendants match while sibling prefix collisions do not.
func TestIsUnder(t *testing.T) {
	tests := []struct {
		path, dir string
		want      bool
	}{
		{"/a/b/c.txt", "/a/b", true},
		{"/a/bad/c.txt", "/a/b", false},
		{"/a/b/c.txt", "/a/x", false},
		{"/a/b/c.txt", "", false},
		{"", "/a", false},
	}
	for _, tt := range tests {
		got := isUnder(tt.path, tt.dir)
		if got != tt.want {
			t.Errorf("isUnder(%q, %q) = %v, want %v", tt.path, tt.dir, got, tt.want)
		}
	}
}

// TestOnCompileCallback verifies that operators receive compile timing data for
// successful rebuilds.
//
// This test covers the watcher package observability callback path.
//
// It asserts that Start triggers OnCompile during the initial denylist build
// and reports a positive duration.
func TestOnCompileCallback(t *testing.T) {
	blDir := t.TempDir()

	if err := os.WriteFile(filepath.Join(blDir, "test.txt"), []byte("||ads.example.com^\n"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}

	var mu sync.Mutex
	var compileCalls int
	var lastDuration time.Duration

	stop, err := Start(&Config{
		DenylistDir: blDir,
		Debounce:    50 * time.Millisecond,
		Logger:      &testLogger{},
		OnUpdate:    func(_ Snapshot, _ Snapshot) {},
		OnCompile: func(label string, duration time.Duration) {
			mu.Lock()
			defer mu.Unlock()
			compileCalls++
			lastDuration = duration
			if label != "denylist" {
				t.Errorf("expected label 'denylist', got %q", label)
			}
		},
	})
	if err != nil {
		t.Fatalf("Start error: %v", err)
	}
	t.Cleanup(func() {
		if stopErr := stop(); stopErr != nil {
			t.Errorf("stop error: %v", stopErr)
		}
	})

	mu.Lock()
	if compileCalls < 1 {
		t.Error("expected at least 1 OnCompile call from initial compile")
	}
	if lastDuration <= 0 {
		t.Errorf("expected positive compile duration, got %v", lastDuration)
	}
	mu.Unlock()
}

// TestDenylistAppliesExceptionsPerFile verifies that operators can use downloaded
// lists as their authors intended: exceptions unblock names of the same list, but
// not what another list blocks.
//
// This test covers the path from the denylist directory to the published snapshot
// in the watcher package.
//
// It writes two list files, of which one contains exceptions for names that both
// or only itself block, and asserts the lookups in the initial snapshot.
func TestDenylistAppliesExceptionsPerFile(t *testing.T) {
	blDir := t.TempDir()
	for name, content := range map[string]string{
		"a.txt": "||example.com^\n@@||safe.example.com^\n@@||both.example.com^\n",
		"b.txt": "||both.example.com^\n",
	} {
		if err := os.WriteFile(filepath.Join(blDir, name), []byte(content), 0o600); err != nil {
			t.Fatalf("WriteFile error: %v", err)
		}
	}

	var lastBL Snapshot
	stop, err := Start(&Config{
		DenylistDir: blDir,
		Debounce:    50 * time.Millisecond,
		Logger:      &testLogger{},
		OnUpdate:    func(_ Snapshot, bl Snapshot) { lastBL = bl },
	})
	if err != nil {
		t.Fatalf("Start error: %v", err)
	}
	t.Cleanup(func() { _ = stop() })

	if lastBL.Matcher == nil {
		t.Fatal("expected denylist matcher")
	}
	for name, want := range map[string]bool{
		"ads.example.com":  true,
		"safe.example.com": false,
		"both.example.com": true,
	} {
		matched, ids := lastBL.Matcher.Match(name)
		if matched != want {
			t.Errorf("%s blocked = %v, want %v", name, matched, want)
		}
		if want && lastBL.Sources[ids[0]] == "" {
			t.Errorf("%s: matching rule has no source", name)
		}
	}
}

// TestDenylistWithOnlyExceptionsIsEmpty verifies that operators see an empty
// denylist reported as such, even if its files contain exceptions.
//
// This test covers the rule selection for denylist directories in the watcher
// package.
//
// It asserts that no matcher is published for a file with only an exception.
func TestDenylistWithOnlyExceptionsIsEmpty(t *testing.T) {
	blDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(blDir, "a.txt"), []byte("@@||example.com^\n"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}
	var lastBL Snapshot
	stop, err := Start(&Config{
		DenylistDir: blDir,
		Debounce:    50 * time.Millisecond,
		Logger:      &testLogger{},
		OnUpdate:    func(_ Snapshot, bl Snapshot) { lastBL = bl },
	})
	if err != nil {
		t.Fatalf("Start error: %v", err)
	}
	t.Cleanup(func() { _ = stop() })
	if lastBL.Matcher != nil || lastBL.RuleCount != 0 {
		t.Errorf("got matcher %v with %d rules, want none", lastBL.Matcher, lastBL.RuleCount)
	}
}

// TestWhitelistDefaultKeepsExceptionRules verifies that the default whitelist
// mode compiles only @@ (exception/allow) rules into the whitelist DFA,
// following AdGuard semantics.
//
// This test covers the watcher rule filtering for whitelist directories with
// InvertWhitelist=false.
//
// It writes a whitelist file with @@ rules and asserts those are compiled.
func TestAllowlistDefaultKeepsExceptionRules(t *testing.T) {
	wlDir := t.TempDir()
	content := "@@||safe.example.com^\n||other.example.com^\n"
	if err := os.WriteFile(filepath.Join(wlDir, "allow.txt"), []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}

	var lastWL Snapshot
	stop, err := Start(&Config{
		AllowlistDir: wlDir,
		Debounce:     50 * time.Millisecond,
		Logger:       &testLogger{},
		OnUpdate: func(wl Snapshot, _ Snapshot) {
			lastWL = wl
		},
	})
	if err != nil {
		t.Fatalf("Start error: %v", err)
	}
	t.Cleanup(func() { _ = stop() })

	if lastWL.Matcher == nil {
		t.Fatal("expected allowlist DFA")
	}
	if lastWL.RuleCount != 1 {
		t.Errorf("RuleCount = %d, want 1 (only @@-rule)", lastWL.RuleCount)
	}
	matched, _ := lastWL.Matcher.Match("safe.example.com")
	if !matched {
		t.Error("expected allowlist to match safe.example.com")
	}
	matched, _ = lastWL.Matcher.Match("other.example.com")
	if matched {
		t.Error("expected allowlist NOT to match other.example.com (non-@@ filtered out)")
	}
}

// TestWhitelistInvertedKeepsNonExceptionRules verifies that the invert_whitelist
// mode compiles ||domain^ rules (non-@@) into the whitelist DFA.
//
// This test covers the watcher rule filtering for whitelist directories with
// InvertWhitelist=true.
//
// It writes a whitelist file with both @@ and || rules and asserts that only
// the non-@@ rules are compiled.
func TestAllowlistInvertedKeepsNonExceptionRules(t *testing.T) {
	wlDir := t.TempDir()
	content := "||safe.example.com^\n@@||ignored.example.com^\n"
	if err := os.WriteFile(filepath.Join(wlDir, "allow.txt"), []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}

	var lastWL Snapshot
	stop, err := Start(&Config{
		AllowlistDir:    wlDir,
		Debounce:        50 * time.Millisecond,
		Logger:          &testLogger{},
		InvertAllowlist: true,
		OnUpdate: func(wl Snapshot, _ Snapshot) {
			lastWL = wl
		},
	})
	if err != nil {
		t.Fatalf("Start error: %v", err)
	}
	t.Cleanup(func() { _ = stop() })

	if lastWL.Matcher == nil {
		t.Fatal("expected allowlist DFA")
	}
	if lastWL.RuleCount != 1 {
		t.Errorf("RuleCount = %d, want 1 (only non-@@ rule)", lastWL.RuleCount)
	}
	matched, _ := lastWL.Matcher.Match("safe.example.com")
	if !matched {
		t.Error("expected inverted allowlist to match safe.example.com")
	}
	matched, _ = lastWL.Matcher.Match("ignored.example.com")
	if matched {
		t.Error("expected inverted allowlist NOT to match ignored.example.com (@@-filtered)")
	}
}

// TestWatcherRecoversOnDeleteAndRecreate verifies watcher recovers when a
// watched directory is deleted and later recreated. After recreation, new
// rules should be compiled and applied.
func TestWatcherRecoversOnDeleteAndRecreate(t *testing.T) {
	root := t.TempDir()
	blDir := filepath.Join(root, "bl-delete-recreate")

	// Create directory with initial rule
	if err := os.MkdirAll(blDir, 0o700); err != nil {
		t.Fatalf("MkdirAll error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(blDir, "initial.txt"), []byte("||ads.example.com^\n"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}

	var mu sync.Mutex
	var lastBL Snapshot

	// Use the testLogger to capture watcher logs for later inspection.
	logger := &testLogger{}

	stop, err := Start(&Config{
		DenylistDir: blDir,
		Debounce:    50 * time.Millisecond,
		Logger:      logger,
		OnUpdate: func(_ Snapshot, bl Snapshot) {
			mu.Lock()
			lastBL = bl
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("Start error: %v", err)
	}
	t.Cleanup(func() {
		if stopErr := stop(); stopErr != nil {
			t.Errorf("stop error: %v", stopErr)
		}
	})

	// Wait for initial compile to succeed
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		snapshot := lastBL
		mu.Unlock()
		if snapshot.Matcher != nil {
			if matched, _ := snapshot.Matcher.Match("ads.example.com"); matched {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	mu.Lock()
	if lastBL.Matcher == nil {
		mu.Unlock()
		t.Fatal("expected initial denylist DFA")
	}
	mu.Unlock()

	// Delete the directory to simulate lost watch
	if err := os.RemoveAll(blDir); err != nil {
		t.Fatalf("RemoveAll error: %v", err)
	}

	// Wait a short while for watcher to observe removal and mark retry pending
	time.Sleep(500 * time.Millisecond)
	// Log any watcher events observed so far for debugging and record the
	// current message index so we only consider subsequent logs for the
	// re-establishment check.
	logger.mu.Lock()
	for _, msg := range logger.msgs {
		t.Logf("watcher-log: %s", msg)
	}
	logger.mu.Unlock()

	// Recreate directory and write the new rule file. The watcher will retry
	// attaching and will perform an immediate rebuild when the watch is
	// re-established; writing the file now ensures the rule exists for that
	// rebuild or will be observed by the fsnotify event when the watcher is
	// active.
	if err := os.MkdirAll(blDir, 0o700); err != nil {
		t.Fatalf("MkdirAll error: %v", err)
	}

	if err := os.WriteFile(filepath.Join(blDir, "new.txt"), []byte("||late.example.com^\n"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}

	// Wait for watcher to recover and compile the new rule
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		snapshot := lastBL
		mu.Unlock()
		if snapshot.Matcher != nil {
			if matched, _ := snapshot.Matcher.Match("late.example.com"); matched {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Dump any remaining watcher logs to help debugging the failure.
	logger.mu.Lock()
	for _, msg := range logger.msgs {
		t.Logf("watcher-log: %s", msg)
	}
	logger.mu.Unlock()
	t.Fatal("expected watcher to recover and compile new rules after delete+recreate")
}

// TestFileChangeInWatchedDirRebuildsOnce verifies that updating a block list
// costs a single reload and does not alarm the operator with a warning.
//
// This test covers how the watcher package tells file events inside a watched
// directory from the loss of the directory itself.
//
// It asserts that replacing a list by rename, as atomic writers do, and
// removing a list each cause exactly one rebuild and no lost-watch message.
func TestFileChangeInWatchedDirRebuildsOnce(t *testing.T) {
	// The events of one change must arrive within this time to count as one, even
	// if a busy machine delays them.
	const debounce = 500 * time.Millisecond
	tests := []struct {
		name   string
		change func(dir string) error
		want   string // log line of the compile that must follow
	}{
		{"rebuilds once when a list is replaced by rename", func(dir string) error {
			tmp := filepath.Join(dir, ".websyncd-123")
			if err := os.WriteFile(tmp, []byte("||b.example^\n||c.example^\n||d.example^\n"), 0o600); err != nil {
				return err
			}
			return os.Rename(tmp, filepath.Join(dir, "list.txt"))
		}, "rules=4"},
		{"rebuilds once when a list is removed", func(dir string) error {
			return os.Remove(filepath.Join(dir, "list.txt"))
		}, "rules=1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			for name, rules := range map[string]string{
				"list.txt":  "||a.example^\n",
				"other.txt": "||other.example^\n",
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(rules), 0o600); err != nil {
					t.Fatalf("WriteFile error: %v", err)
				}
			}
			logger := &testLogger{}
			startDenylistWatcher(t, dir, debounce, logger)

			if err := tt.change(dir); err != nil {
				t.Fatalf("change error: %v", err)
			}
			waitForLog(t, logger, tt.want)
			// Longer than the debounce and the watch retry interval, so that a
			// superfluous second rebuild would be seen.
			time.Sleep(3 * debounce)

			if got := logger.count("rebuilding denylist"); got != 1 {
				t.Errorf("got %d rebuilds, want 1", got)
			}
			if logger.contains("lost watch") {
				t.Error("unexpected lost-watch message")
			}
		})
	}
}

// TestWatcherRecoversWhenDirectoryIsReplaced verifies that block list updates
// keep working after an operator replaces the whole list directory.
//
// This test covers lost-watch detection and recovery in the watcher package.
//
// It asserts that the watcher picks up the new directory after the old one was
// renamed, or was removed while another process (such as a shell) was still
// using it, and that later file changes are noticed as well.
func TestWatcherRecoversWhenDirectoryIsReplaced(t *testing.T) {
	tests := []struct {
		name     string
		holdOpen bool
		discard  func(dir string) error
	}{
		{"recovers after rename", false, func(dir string) error { return os.Rename(dir, dir+".old") }},
		{"recovers after removal of a directory in use", true, os.RemoveAll},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.holdOpen && runtime.GOOS == "windows" {
				t.Skip("directories in use cannot be removed on Windows")
			}
			dir := filepath.Join(t.TempDir(), "denylist")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatalf("Mkdir error: %v", err)
			}
			if err := os.WriteFile(filepath.Join(dir, "old.txt"), []byte("||a.example^\n"), 0o600); err != nil {
				t.Fatalf("WriteFile error: %v", err)
			}
			logger := &testLogger{}
			startDenylistWatcher(t, dir, 50*time.Millisecond, logger)

			if tt.holdOpen {
				held, err := os.Open(filepath.Clean(dir))
				if err != nil {
					t.Fatalf("Open error: %v", err)
				}
				defer func() { _ = held.Close() }()
			}
			if err := tt.discard(dir); err != nil {
				t.Fatalf("discard error: %v", err)
			}
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatalf("Mkdir error: %v", err)
			}
			if err := os.WriteFile(filepath.Join(dir, "new.txt"), []byte("||b.example^\n||c.example^\n"), 0o600); err != nil {
				t.Fatalf("WriteFile error: %v", err)
			}
			waitForLog(t, logger, "lost watch")
			waitForLog(t, logger, "rules=2")

			// The new directory must be watched, not just loaded once.
			if err := os.WriteFile(filepath.Join(dir, "more.txt"), []byte("||d.example^\n"), 0o600); err != nil {
				t.Fatalf("WriteFile error: %v", err)
			}
			waitForLog(t, logger, "rules=3")
		})
	}
}

// startDenylistWatcher runs a watcher on dir for the duration of the test.
func startDenylistWatcher(t *testing.T, dir string, debounce time.Duration, logger Logger) {
	t.Helper()
	stop, err := Start(&Config{DenylistDir: dir, Debounce: debounce, Logger: logger})
	if err != nil {
		t.Fatalf("Start error: %v", err)
	}
	t.Cleanup(func() {
		if stopErr := stop(); stopErr != nil {
			t.Errorf("stop error: %v", stopErr)
		}
	})
}

// waitForLog fails the test if no message containing part is logged in time.
func waitForLog(t *testing.T, logger *testLogger, part string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if logger.contains(part) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("log message %q not seen", part)
}
