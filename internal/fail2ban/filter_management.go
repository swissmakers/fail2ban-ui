// Fail2ban UI - A Swiss made, management interface for Fail2ban.
//
// Copyright (C) 2026 Swissmakers GmbH (https://swissmakers.ch)
//
// Licensed under the GNU Affero General Public License, Version 3 (AGPL-3.0)
// You may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.gnu.org/licenses/agpl-3.0.en.html
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package fail2ban

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

func ensureFilterLocalFile(filterName, configPath string) error {
	return ensureLocalConfigFile(filterKind, filterName, configPath)
}

func RemoveComments(content string) string {
	lines := strings.Split(content, "\n")
	var result []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "#") {
			result = append(result, line)
		}
	}

	for len(result) > 0 && strings.TrimSpace(result[0]) == "" {
		result = result[1:]
	}

	for len(result) > 0 && strings.TrimSpace(result[len(result)-1]) == "" {
		result = result[:len(result)-1]
	}

	return strings.Join(result, "\n")
}

// Reads filter config from .local first, then falls back to .conf
func readFilterConfigWithFallback(filterName, configPath string) (string, string, error) {
	content, path, found, err := readLocalConfigWithFallback(filterKind, filterName, configPath)
	if err != nil {
		return "", "", err
	}
	if !found {
		return "", path, fmt.Errorf("filter config not found for %s in %s", filterName, FilterDir(configPath))
	}
	return content, path, nil
}

func SetFilterConfigLocal(jail, newContent, configPath string) error {
	if err := ensureFilterLocalFile(jail, configPath); err != nil {
		return err
	}
	localPath, err := resolveWithinDir(FilterDir(configPath), jail, ".local")
	if err != nil {
		return err
	}
	if err := writeConfigAtomic(localPath, []byte(newContent), 0644); err != nil {
		return fmt.Errorf("failed to write filter .local file for %s: %w", jail, err)
	}
	debugf("Successfully wrote filter config to .local file: %s", localPath)
	return nil
}

// Validates a filter name format.
func ValidateFilterName(name string) error {
	return validateConfigName(name, "filter name")
}

// Returned by filter listing when the filter.d directory does not exist.
var ErrFilterDirMissing = errors.New("filter directory does not exist")

// Returns all filters from the filesystem at the given config path.
func DiscoverFiltersFromFiles(configPath string) ([]string, error) {
	filterDPath := FilterDir(configPath)

	if _, err := os.Stat(filterDPath); os.IsNotExist(err) {
		return []string{}, ErrFilterDirMissing
	}

	files, err := listConfigFiles(filterKind, filterDPath)
	if err != nil {
		return nil, err
	}

	var localFiles, confFiles []string
	for _, filePath := range files {
		switch {
		case strings.HasSuffix(filePath, ".local"):
			localFiles = append(localFiles, filePath)
		case strings.HasSuffix(filePath, ".conf"):
			confFiles = append(confFiles, filePath)
		}
	}
	return dedupeConfigBaseNames(localFiles, confFiles), nil
}

// Creates a new filter at the given config path.
func CreateFilter(filterName, content, configPath string) error {
	if err := ValidateFilterName(filterName); err != nil {
		return err
	}
	// Filters carry no [name] section header, unlike jails.
	return createLocalConfigFile(filterKind, filterName, content, configPath)
}

// Deletes a filter's .local and .conf files from filter.d/ if they exist.
func DeleteFilter(filterName, configPath string) error {
	if err := ValidateFilterName(filterName); err != nil {
		return err
	}
	return deleteLocalConfigFiles(filterKind, filterName, configPath)
}

func normalizeLogLines(logLines []string) []string {
	var cleaned []string
	for _, line := range logLines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		cleaned = append(cleaned, line)
	}
	return cleaned
}

// Extracts variable names from [DEFAULT] section of filter content.
func extractVariablesFromContent(content string) map[string]bool {
	variables := make(map[string]bool)
	lines := strings.Split(content, "\n")
	inDefaultSection := false

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[DEFAULT]") {
			inDefaultSection = true
			continue
		}
		// Check for end of [DEFAULT] section (next section starts)
		if inDefaultSection && strings.HasPrefix(trimmed, "[") {
			inDefaultSection = false
			continue
		}
		if inDefaultSection && !strings.HasPrefix(trimmed, "#") && strings.Contains(trimmed, "=") {
			parts := strings.SplitN(trimmed, "=", 2)
			if len(parts) == 2 {
				varName := strings.TrimSpace(parts[0])
				if varName != "" {
					variables[varName] = true
				}
			}
		}
	}
	return variables
}

func removeDuplicateVariables(includedContent string, mainVariables map[string]bool) string {
	lines := strings.Split(includedContent, "\n")
	var result strings.Builder
	inDefaultSection := false
	removedCount := 0

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		originalLine := line

		if strings.HasPrefix(trimmed, "[DEFAULT]") {
			inDefaultSection = true
			result.WriteString(originalLine)
			result.WriteString("\n")
			continue
		}

		// Check for end of [DEFAULT] section
		if inDefaultSection && strings.HasPrefix(trimmed, "[") {
			inDefaultSection = false
			result.WriteString(originalLine)
			result.WriteString("\n")
			continue
		}

		if inDefaultSection && !strings.HasPrefix(trimmed, "#") && strings.Contains(trimmed, "=") {
			parts := strings.SplitN(trimmed, "=", 2)
			if len(parts) == 2 {
				varName := strings.TrimSpace(parts[0])
				if mainVariables[varName] {
					removedCount++
					debugf("Removing variable '%s' from included file (will be overridden by main filter)", varName)
					continue
				}
			}
		}

		result.WriteString(originalLine)
		result.WriteString("\n")
	}

	if removedCount > 0 {
		debugf("Removed %d variable definitions from included file (overridden by main filter)", removedCount)
	}

	return result.String()
}

// Reads an included filter by base name, preferring .local over .conf.
type filterIncludeReader func(baseName string) (content string, path string, err error)

func localFilterIncludeReader(filterDPath string) filterIncludeReader {
	return func(baseName string) (string, string, error) {
		localPath, err := resolveWithinDir(filterDPath, baseName, ".local")
		if err != nil {
			return "", "", fmt.Errorf("invalid include filter name %q: %w", baseName, err)
		}
		confPath, err := resolveWithinDir(filterDPath, baseName, ".conf")
		if err != nil {
			return "", "", fmt.Errorf("invalid include filter name %q: %w", baseName, err)
		}
		if content, err := os.ReadFile(localPath); err == nil {
			return string(content), localPath, nil
		}
		content, err := os.ReadFile(confPath)
		if err != nil {
			return "", "", fmt.Errorf("could not load included filter file '%s' or '%s': %w", localPath, confPath, err)
		}
		return string(content), confPath, nil
	}
}

// Strips a .local/.conf extension to get the include's base name
func filterIncludeBaseName(fileName string) string {
	if base, ok := strings.CutSuffix(fileName, ".local"); ok {
		return base
	}
	if base, ok := strings.CutSuffix(fileName, ".conf"); ok {
		return base
	}
	return fileName
}

func resolveFilterIncludes(filterContent string, filterDPath string, currentFilterName string) string {
	return resolveFilterIncludesWith(filterContent, currentFilterName, localFilterIncludeReader(filterDPath))
}

func resolveFilterIncludesWith(filterContent string, currentFilterName string, readInclude filterIncludeReader) string {
	lines := strings.Split(filterContent, "\n")
	var beforeFiles []string
	var afterFiles []string
	var inIncludesSection bool
	var mainContent strings.Builder

	// Parse the filter content to find [INCLUDES] section
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)

		if strings.HasPrefix(trimmed, "[INCLUDES]") {
			inIncludesSection = true
			continue
		}

		if inIncludesSection && strings.HasPrefix(trimmed, "[") {
			inIncludesSection = false
		}

		if inIncludesSection {
			if strings.HasPrefix(strings.ToLower(trimmed), "before") {
				parts := strings.SplitN(trimmed, "=", 2)
				if len(parts) == 2 {
					file := strings.TrimSpace(parts[1])
					if file != "" {
						beforeFiles = append(beforeFiles, file)
					}
				}
				continue
			}
			if strings.HasPrefix(strings.ToLower(trimmed), "after") {
				parts := strings.SplitN(trimmed, "=", 2)
				if len(parts) == 2 {
					file := strings.TrimSpace(parts[1])
					if file != "" {
						afterFiles = append(afterFiles, file)
					}
				}
				continue
			}
		}

		if !inIncludesSection {
			if i > 0 {
				mainContent.WriteString("\n")
			}
			mainContent.WriteString(line)
		}
	}

	// Extract variables from main filter content first
	mainContentStr := mainContent.String()
	mainVariables := extractVariablesFromContent(mainContentStr)

	var combined strings.Builder

	for _, fileName := range beforeFiles {
		baseName := filterIncludeBaseName(fileName)
		if baseName == currentFilterName {
			debugf("Skipping self-inclusion of filter '%s' in before files", baseName)
			continue
		}

		contentStr, path, err := readInclude(baseName)
		if err != nil {
			debugf("Warning: %v", err)
			continue
		}
		debugf("Loading included filter file: %s", path)

		// Remove variables from included file that are defined in main filter.
		cleanedContent := removeDuplicateVariables(contentStr, mainVariables)
		combined.WriteString(cleanedContent)
		if !strings.HasSuffix(cleanedContent, "\n") {
			combined.WriteString("\n")
		}
		combined.WriteString("\n")
	}

	combined.WriteString(mainContentStr)
	if !strings.HasSuffix(mainContentStr, "\n") {
		combined.WriteString("\n")
	}

	for _, fileName := range afterFiles {
		baseName := filterIncludeBaseName(fileName)

		contentStr, path, err := readInclude(baseName)
		if err != nil {
			debugf("Warning: %v", err)
			continue
		}
		debugf("Loading included filter file: %s", path)

		cleanedContent := removeDuplicateVariables(contentStr, mainVariables)
		combined.WriteString("\n")
		combined.WriteString(cleanedContent)
		if !strings.HasSuffix(cleanedContent, "\n") {
			combined.WriteString("\n")
		}
	}

	return combined.String()
}

// =========================================================================
//  Filter Testing
// =========================================================================

type FilterTestResult struct {
	Output     string
	FilterPath string
	// Whether the output lists the IP and time of every match. Stays false on agents that do not know the option.
	Verbose bool
}

// Makes fail2ban-regex list the IP and time of every match
const filterTestVerboseFlag = "-v"

func TestFilterLocal(ctx context.Context, filterName string, logLines []string, filterContent string, configPath string, verbose bool) (string, string, error) {
	cleaned := normalizeLogLines(logLines)
	if len(cleaned) == 0 {
		return "No log lines provided.\n", "", nil
	}

	var filterPath string
	var tempFilterFile *os.File
	var err error

	// If custom filter content is provided, create a temporary filter file
	if filterContent != "" {
		tempFilterFile, err = os.CreateTemp("", "fail2ban-filter-*.conf")
		if err != nil {
			return "", "", fmt.Errorf("failed to create temporary filter file: %w", err)
		}
		defer os.Remove(tempFilterFile.Name())
		defer tempFilterFile.Close()

		filterDPath := FilterDir(configPath)
		contentToWrite := resolveFilterIncludes(filterContent, filterDPath, filterName)

		if !strings.HasSuffix(contentToWrite, "\n") {
			contentToWrite += "\n"
		}

		if _, err := tempFilterFile.WriteString(contentToWrite); err != nil {
			return "", "", fmt.Errorf("failed to write temporary filter file: %w", err)
		}

		if err := tempFilterFile.Sync(); err != nil {
			return "", "", fmt.Errorf("failed to sync temporary filter file: %w", err)
		}

		tempFilterFile.Close()
		filterPath = tempFilterFile.Name()
		debugf("TestFilterLocal: using custom filter content from temporary file: %s (size: %d bytes)", filterPath, len(contentToWrite))
	} else {
		filterDPath := FilterDir(configPath)
		localPath, err := resolveWithinDir(filterDPath, filterName, ".local")
		if err != nil {
			return "", "", err
		}
		confPath, err := resolveWithinDir(filterDPath, filterName, ".conf")
		if err != nil {
			return "", "", err
		}

		if _, err := os.Stat(localPath); err == nil {
			filterPath = localPath
			debugf("TestFilterLocal: using .local file: %s", filterPath)
		} else if _, err := os.Stat(confPath); err == nil {
			filterPath = confPath
			debugf("TestFilterLocal: using .conf file: %s", filterPath)
		} else {
			return "", "", fmt.Errorf("filter %s not found (checked both .local and .conf): %w", filterName, err)
		}
	}

	// Create a temporary log file with all log lines
	tmpFile, err := os.CreateTemp("", "fail2ban-test-*.log")
	if err != nil {
		return "", filterPath, fmt.Errorf("failed to create temporary log file: %w", err)
	}
	defer os.Remove(tmpFile.Name())

	for _, logLine := range cleaned {
		if _, err := tmpFile.WriteString(logLine + "\n"); err != nil {
			tmpFile.Close()
			return "", filterPath, fmt.Errorf("failed to write to temporary log file: %w", err)
		}
	}
	if err := tmpFile.Close(); err != nil {
		return "", filterPath, fmt.Errorf("failed to write to temporary log file: %w", err)
	}

	args := []string{tmpFile.Name(), filterPath}
	if verbose {
		args = append([]string{filterTestVerboseFlag}, args...)
	}
	cmd := exec.CommandContext(ctx, "fail2ban-regex", args...)
	out, err := cmd.CombinedOutput()
	output := string(out)

	if err != nil {
		if ctx.Err() != nil {
			return "", filterPath, ctx.Err()
		}
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			return "", filterPath, fmt.Errorf("failed to run fail2ban-regex: %w", err)
		}
		if !exitErr.Exited() {
			return "", filterPath, fmt.Errorf("fail2ban-regex terminated abnormally: %w", err)
		}
		debugf("TestFilterLocal: fail2ban-regex exited with %d for filter %s", exitErr.ExitCode(), filterPath)
	}

	return output, filterPath, nil
}
