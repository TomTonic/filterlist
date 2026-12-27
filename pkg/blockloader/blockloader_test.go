package blockloader

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type testLogger struct {
	warnings []string
	infos    []string
}

func (l *testLogger) Warnf(format string, _ ...interface{}) {
	l.warnings = append(l.warnings, format)
}

func (*testLogger) Debugf(string, ...interface{}) {}

func (l *testLogger) Infof(format string, _ ...interface{}) {
	l.infos = append(l.infos, format)
}

// TestLoadDirectory verifies that users get one combined rule set when a filter
// directory contains multiple supported files.
//
// This test covers the blockloader package directory aggregation path.
//
// It asserts that supported files are loaded, subdirectories are ignored, and
// unsupported extensions do not contribute rules.
func TestLoadDirectory(t *testing.T) {
	dir := t.TempDir()

	// Create two filter files
	file1 := `! list 1
||ads.example.com^
||tracker.example.com^
`
	file2 := `0.0.0.0 malware.example.com
0.0.0.0 bad.example.com
`
	if err := os.WriteFile(filepath.Join(dir, "list1.txt"), []byte(file1), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "list2.hosts"), []byte(file2), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}
	// Create a subdir that should be skipped
	if err := os.Mkdir(filepath.Join(dir, "subdir"), 0o700); err != nil {
		t.Fatalf("Mkdir error: %v", err)
	}
	// Create an unsupported extension file
	if err := os.WriteFile(filepath.Join(dir, "notes.md"), []byte("not a filter"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}

	logger := &testLogger{}
	rules, err := LoadDirectory(dir, logger)
	if err != nil {
		t.Fatalf("LoadDirectory error: %v", err)
	}

	if len(rules) != 4 {
		t.Errorf("got %d rules, want 4", len(rules))
		for _, r := range rules {
			t.Logf("  rule: %+v", r)
		}
	}
}

// TestLoadDirectoryMissing verifies that callers see a clear error when they
// point block loading at a directory that does not exist.
//
// This test covers the blockloader package IO failure path.
//
// It asserts that LoadDirectory returns an error for a missing directory.
func TestLoadDirectoryMissing(t *testing.T) {
	_, err := LoadDirectory("/nonexistent/dir", nil)
	if err == nil {
		t.Error("expected error for missing directory")
	}
}

// TestLoadDirectoryResultReportsFailedFiles verifies that operators can tell an
// incomplete block list load from a complete one.
//
// This test covers the blockloader package handling of rejected list files.
//
// It asserts that a file violating a parser limit is counted as failed while
// the rules of the remaining file are still returned.
func TestLoadDirectoryResultReportsFailedFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "good.txt"), []byte("||ads.example.com^\n"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}
	// One line above the 8192 byte limit makes the parser reject the file.
	if err := os.WriteFile(filepath.Join(dir, "bad.txt"), bytes.Repeat([]byte("a"), 10_000), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}

	result, err := LoadDirectoryResult(dir, nil)
	if err != nil {
		t.Fatalf("LoadDirectoryResult error: %v", err)
	}
	if len(result.Rules) != 1 || result.LoadedFiles != 1 || result.FailedFiles != 1 {
		t.Errorf("got %d rules, %d loaded, %d failed; want 1, 1, 1",
			len(result.Rules), result.LoadedFiles, result.FailedFiles)
	}
}

// TestLoadDirectoryResultAppliesBadfilter verifies that users can reach a domain
// after a list author, or a file of their own, disabled the rule that blocks it.
//
// This test covers how the blockloader package combines the files of a directory.
//
// It asserts that a $badfilter rule disables every identical rule of the
// directory for both file orders and within one file, leaves other rules
// alone, and has no effect if its file is rejected.
func TestLoadDirectoryResultAppliesBadfilter(t *testing.T) {
	const rules = "||example.com^\n||ads.example.com^\n@@||example.com^\n"
	const badfilter = "||example.com^$badfilter\n"
	remaining := []string{"||ads.example.com^", "@@||example.com^"}
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"disables rule of a later file", map[string]string{"a.txt": badfilter, "b.txt": rules}, remaining},
		{"disables rule of an earlier file", map[string]string{"a.txt": rules, "b.txt": badfilter}, remaining},
		{"disables rule of the same file", map[string]string{"a.txt": rules + badfilter}, remaining},
		{"disables duplicates", map[string]string{"a.txt": rules, "b.txt": badfilter, "c.txt": "||example.com^\n"}, remaining},
		{"ignores rejected file", map[string]string{
			"a.txt": rules,
			"b.txt": badfilter + strings.Repeat("a", 10_000),
		}, []string{"||example.com^", "||ads.example.com^", "@@||example.com^"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			total := 0
			for name, content := range tt.files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
					t.Fatalf("WriteFile error: %v", err)
				}
				total += strings.Count(content, "^\n")
			}
			result, err := LoadDirectoryResult(dir, &testLogger{})
			if err != nil {
				t.Fatalf("LoadDirectoryResult error: %v", err)
			}
			var got []string
			for _, r := range result.Rules {
				got = append(got, r.Identity)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got rules %q, want %q", got, tt.want)
			}
			if want := total - len(tt.want); result.DisabledRules != want {
				t.Errorf("DisabledRules = %d, want %d", result.DisabledRules, want)
			}
		})
	}
}

// TestLoadDirectoryEmpty verifies that users can keep an empty directory
// without producing synthetic rules.
//
// This test covers the blockloader package empty-directory path.
//
// It asserts that LoadDirectory returns an empty rule slice without error.
func TestLoadDirectoryEmpty(t *testing.T) {
	dir := t.TempDir()
	logger := &testLogger{}
	rules, err := LoadDirectory(dir, logger)
	if err != nil {
		t.Fatalf("LoadDirectory error: %v", err)
	}
	if len(rules) != 0 {
		t.Errorf("got %d rules, want 0", len(rules))
	}
}

// TestIsFilterFile verifies that operators can mix common filter list filename
// conventions without manually enumerating every extension.
//
// This test covers the blockloader package file selection helper.
//
// It asserts that supported filter extensions are accepted and unrelated files
// are skipped.
func TestIsFilterFile(t *testing.T) {
	yes := []string{"list.txt", "block.list", "hosts.hosts", "rules.conf", "noext", "filters.block"}
	no := []string{"readme.md", "config.json", "data.csv"}
	for _, name := range yes {
		if !isFilterFile(name) {
			t.Errorf("isFilterFile(%q) = false, want true", name)
		}
	}
	for _, name := range no {
		if isFilterFile(name) {
			t.Errorf("isFilterFile(%q) = true, want false", name)
		}
	}
}
