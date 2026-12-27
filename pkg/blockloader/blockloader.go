// Package blockloader reads all filter list files from a directory and
// aggregates them into a unified slice of listparser.Rule objects.
package blockloader

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/TomTonic/filterlist/pkg/listparser"
)

// Result describes the outcome of loading one filter list directory.
type Result struct {
	// Rules holds the combined rules of all files that loaded successfully,
	// without the rules that a $badfilter rule in one of these files disables.
	Rules []listparser.Rule
	// LoadedFiles counts the files whose rules are part of Rules.
	LoadedFiles int
	// DisabledRules counts the rules that were removed because of $badfilter.
	DisabledRules int
	// FailedFiles counts supported files that were rejected as a whole, for
	// example because they are unreadable or exceed a parser limit. A value
	// above zero means that Rules is incomplete.
	FailedFiles int
}

// LoadDirectory loads supported filter list files from dir and aggregates them.
//
// The dir parameter must point at a single directory and is scanned
// non-recursively. The logger parameter may be nil and receives warnings for
// unreadable files and one summary per file with skipped rules. LoadDirectory returns the combined
// rule slice for all supported files, or an error when the directory itself
// cannot be read. Files that fail to load are only logged; callers that need to
// know whether the rule set is complete use LoadDirectoryResult instead.
func LoadDirectory(dir string, logger listparser.Logger) ([]listparser.Rule, error) {
	result, err := LoadDirectoryResult(dir, logger)
	return result.Rules, err
}

// LoadDirectoryResult loads filter list files from dir like LoadDirectory and
// additionally reports how many files were loaded and how many failed.
//
// The dir parameter must point at a single directory and is scanned
// non-recursively. The logger parameter may be nil and receives warnings for
// unreadable files or skipped parse issues. A file that cannot be loaded does
// not cause an error: it is logged, counted in Result.FailedFiles, and the
// remaining files are still loaded. An error is returned only when the
// directory itself cannot be read; the Result is then empty.
//
// $badfilter rules disable the identical rules of all files in dir, regardless
// of the file order. They have no effect on other directories, and those of a
// file that cannot be loaded are not applied. The watcher uses
// it during startup and hot reloads to make partial loads visible to operators.
func LoadDirectoryResult(dir string, logger listparser.Logger) (Result, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return Result{}, fmt.Errorf("blockloader: read directory %s: %w", dir, err)
	}

	var (
		result      Result
		badfilters  []listparser.Badfilter
		skippedExts int
	)

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		name := entry.Name()
		if !isFilterFile(name) {
			skippedExts++
			if logger != nil {
				logger.Infof("blockloader: %s: skipped, unsupported extension %q",
					filepath.Join(dir, name), filepath.Ext(name))
			}
			continue
		}

		fullPath := filepath.Join(dir, name)

		parsed, err := listparser.ParseFileResult(fullPath, logger)
		if err != nil {
			result.FailedFiles++
			if logger != nil {
				logger.Warnf("blockloader: error reading %s: %v", fullPath, err)
			}
			continue
		}

		result.LoadedFiles++
		if logger != nil {
			logger.Infof("blockloader: %s: %d rules", fullPath, len(parsed.Rules))
		}
		result.Rules = append(result.Rules, parsed.Rules...)
		badfilters = append(badfilters, parsed.Badfilters...)
	}

	total := len(result.Rules)
	result.Rules = listparser.DisableRules(result.Rules, badfilters, logger)
	result.DisabledRules = total - len(result.Rules)
	if logger != nil && len(badfilters) > 0 {
		logger.Infof("blockloader: %s: %d $badfilter rules disabled %d rules",
			dir, len(badfilters), result.DisabledRules)
	}

	if logger != nil {
		logger.Infof("blockloader: %s: %d rules from %d files (%d skipped, %d failed)",
			dir, len(result.Rules), result.LoadedFiles, skippedExts, result.FailedFiles)
	}

	return result, nil
}

// isFilterFile returns true if the file name looks like a filter list file.
// We accept common extensions and extensionless files.
func isFilterFile(name string) bool {
	ext := filepath.Ext(name)
	switch ext {
	case ".txt", ".list", ".hosts", ".conf", ".block", "":
		return true
	}
	return false
}
