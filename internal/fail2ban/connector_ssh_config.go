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

// Remote Fail2ban configuration management: jails, filters, logpath and
// filter testing, and the managed jail.local structure.
package fail2ban

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
)

func (sc *SSHConnector) GetFilterConfig(ctx context.Context, filterName string) (string, string, error) {
	filterName = strings.TrimSpace(filterName)
	if err := ValidateFilterName(filterName); err != nil {
		return "", "", err
	}

	fail2banPath := sc.getFail2banPath(ctx)
	content, path, err := sc.readRemoteWithLocalFallback(ctx, FilterDir(fail2banPath), filterName)
	if err != nil {
		return "", "", fmt.Errorf("failed to read remote filter config (tried .local and .conf): %w", err)
	}
	return content, path, nil
}

// Writes dir/name.local, creating dir first if needed
func (sc *SSHConnector) writeConfigOverride(ctx context.Context, dir, name, content, kind string) error {
	if _, err := sc.runRemoteCommand(ctx, []string{shellJoin("mkdir", "-p", dir)}); err != nil {
		return fmt.Errorf("failed to create %s directory: %w", filepath.Base(dir), err)
	}
	if err := sc.writeRemoteFile(ctx, filepath.Join(dir, name+".local"), content); err != nil {
		return fmt.Errorf("failed to write %s config: %w", kind, err)
	}
	return nil
}

func (sc *SSHConnector) SetFilterConfig(ctx context.Context, filterName, content string) error {
	filterName = strings.TrimSpace(filterName)
	if err := ValidateFilterName(filterName); err != nil {
		return err
	}
	return sc.writeConfigOverride(ctx, FilterDir(sc.getFail2banPath(ctx)), filterName, content, "filter")
}

// =========================================================================
//  Jail Operations
// =========================================================================

// Accumulates jails parsed from jail.d file contents, letting .local definitions override .conf ones (and same-type re-definitions win).
type jailAccumulator struct {
	jails          []JailInfo
	index          map[string]int
	source         map[string]string
	defaultEnabled bool
	defaultSource  string
}

func newJailAccumulator() *jailAccumulator {
	return &jailAccumulator{index: make(map[string]int), source: make(map[string]string), defaultEnabled: true}
}

// Only explicit enabled values override an earlier layer. A partial .local
// section must not reset a .conf value or drop other sections from that file.
func (a *jailAccumulator) add(content, fileType string) {
	enabled := jailEnabledOptions(content)
	if value, ok := enabled["DEFAULT"]; ok && (a.defaultSource != "local" || fileType == "local") {
		a.defaultEnabled, a.defaultSource = value, fileType
		for i := range a.jails {
			if a.source[a.jails[i].JailName] == "" {
				a.jails[i].Enabled = value
			}
		}
	}
	for _, name := range jailSectionNames(content) {
		idx, seen := a.index[name]
		if !seen {
			idx = len(a.jails)
			a.index[name] = idx
			a.jails = append(a.jails, JailInfo{JailName: name, Enabled: a.defaultEnabled})
		}
		if value, ok := enabled[name]; ok && (a.source[name] != "local" || fileType == "local") {
			a.jails[idx].Enabled = value
			a.source[name] = fileType
		}
	}
}

func jailEnabledOptions(content string) map[string]bool {
	values := make(map[string]bool)
	section := ""
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "enabled") {
			continue
		}
		value, _, _ = strings.Cut(value, " #")
		value, _, _ = strings.Cut(value, " ;")
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "true", "yes", "on", "1":
			values[section] = true
		case "false", "no", "off", "0":
			values[section] = false
		}
	}
	return values
}

func buildJailDirDumpScript(jailDPath string) string {
	return fmt.Sprintf(`set -e
for f in %[1]s/*.conf %[1]s/*.local; do
	if [ -f "$f" ]; then
		printf '%%s\n' "%[2]s$f"
		cat "$f"
		printf '\n%%s\n' "%[3]s"
	fi
done
`, shellQuote(jailDPath), batchFileBegin, batchFileEnd)
}

// Classifies a dumped jail.d file by extension for the .local-wins
func jailFileType(path string) string {
	if strings.HasSuffix(path, ".local") {
		return "local"
	}
	return "conf"
}

func (sc *SSHConnector) GetAllJails(ctx context.Context) ([]JailInfo, error) {
	jailDPath := JailDir(sc.getFail2banPath(ctx))
	output, err := sc.runRemoteCommand(ctx, []string{buildJailDirDumpScript(jailDPath)})
	if err != nil {
		return nil, fmt.Errorf("failed to read jail definitions from %s on %s: %w", jailDPath, sc.server.Name, err)
	}

	acc := newJailAccumulator()
	for _, file := range parseRemoteFileDump(output) {
		acc.add(file.content, jailFileType(file.path))
	}
	return acc.jails, nil
}

func (sc *SSHConnector) UpdateJailEnabledStates(ctx context.Context, updates map[string]bool) error {
	fail2banPath := sc.getFail2banPath(ctx)
	jailDPath := JailDir(fail2banPath)

	for jailName, enabled := range updates {
		jailName = strings.TrimSpace(jailName)
		if jailName == "" {
			debugf("Skipping empty jail name in updates map")
			continue
		}
		if err := ValidateJailName(jailName); err != nil {
			return fmt.Errorf("invalid jail name in updates map: %w", err)
		}

		localPath := filepath.Join(jailDPath, jailName+".local")
		confPath := filepath.Join(jailDPath, jailName+".conf")
		header := shellQuote("[" + jailName + "]")
		local, conf := shellQuote(localPath), shellQuote(confPath)
		findScript := fmt.Sprintf(`
			files=$(grep -lxF %[1]s %[2]s/*.local 2>/dev/null || true)
			if [ -z "$files" ]; then
				if [ -f %[3]s ]; then
					cp %[3]s %[4]s
				else
					printf '%%s\n' %[1]s > %[4]s
				fi
				files=%[4]s
			fi
			for f in $files; do
				echo "%[5]s$f"
				cat "$f"
				echo "%[6]s"
			done
		`, header, shellQuote(jailDPath), conf, local, batchFileBegin, batchFileEnd)

		dump, err := sc.runRemoteCommand(ctx, []string{findScript})
		if err != nil {
			return fmt.Errorf("failed to locate .local files for jail %s: %w", jailName, err)
		}

		for _, rf := range parseRemoteFileDump(dump) {
			jailFilePath := rf.path
			if !strings.HasPrefix(jailFilePath, jailDPath+"/") || !strings.HasSuffix(jailFilePath, ".local") {
				debugf("Skipping unexpected jail file path from remote: %s", jailFilePath)
				continue
			}
			content := rf.content
			if !containsJailSection(content, jailName) {
				return fmt.Errorf("refusing to rewrite %s: section [%s] not found in remote file content", jailFilePath, jailName)
			}
			newContent := rewriteJailEnabled(content, jailName, enabled)
			if err := sc.writeRemoteFile(ctx, jailFilePath, newContent); err != nil {
				return fmt.Errorf("failed to write jail .local file %s: %w", jailFilePath, err)
			}
			debugf("Updated jail %s: enabled = %t (file: %s)", jailName, enabled, jailFilePath)
		}
	}
	return nil
}

func (sc *SSHConnector) GetFilters(ctx context.Context) ([]string, error) {
	filterDPath := FilterDir(sc.getFail2banPath(ctx))

	localFiles, err := sc.listRemoteFiles(ctx, filterDPath, ".local")
	if err != nil {
		debugf("Failed to list .local filters on server %s: %v", sc.server.Name, err)
	}
	confFiles, err := sc.listRemoteFiles(ctx, filterDPath, ".conf")
	if err != nil {
		debugf("Failed to list .conf filters on server %s: %v", sc.server.Name, err)
	}
	return dedupeConfigBaseNames(localFiles, confFiles), nil
}

// =========================================================================
//  Filter Include Resolution
// =========================================================================

func (sc *SSHConnector) remoteFilterIncludeReader(ctx context.Context, filterDPath string) filterIncludeReader {
	return func(baseName string) (string, string, error) {
		if _, err := resolveWithinDir(filterDPath, baseName, ".local"); err != nil {
			return "", "", fmt.Errorf("invalid include filter name %q: %w", baseName, err)
		}
		content, path, err := sc.readRemoteWithLocalFallback(ctx, filterDPath, baseName)
		if err != nil {
			return "", "", fmt.Errorf("could not load included filter file: %w", err)
		}
		return content, path, nil
	}
}

func (sc *SSHConnector) TestFilter(ctx context.Context, filterName string, logLines []string, filterContent string, verbose bool) (FilterTestResult, error) {
	cleaned := normalizeLogLines(logLines)
	if len(cleaned) == 0 {
		return FilterTestResult{Output: "No log lines provided.\n", Verbose: verbose}, nil
	}
	filterName = strings.TrimSpace(filterName)
	if err := ValidateFilterName(filterName); err != nil {
		return FilterTestResult{}, err
	}
	fail2banPath := sc.getFail2banPath(ctx)
	localPath := filepath.Join(FilterDir(fail2banPath), filterName+".local")
	confPath := filepath.Join(FilterDir(fail2banPath), filterName+".conf")

	// fail2ban-regex skips a final line that lacks its newline.
	logContent := strings.Join(cleaned, "\n") + "\n"
	var prologue string
	if filterContent != "" {
		resolvedContent := resolveFilterIncludesWith(filterContent, filterName, sc.remoteFilterIncludeReader(ctx, FilterDir(fail2banPath)))
		if !strings.HasSuffix(resolvedContent, "\n") {
			resolvedContent += "\n"
		}
		prologue = fmt.Sprintf(`FILTER_PATH="$TEST_DIR/filter.conf"
echo '%s' | base64 -d > "$FILTER_PATH"`, base64.StdEncoding.EncodeToString([]byte(resolvedContent)))
	} else {
		prologue = fmt.Sprintf(`LOCAL_PATH=%[1]s
CONF_PATH=%[2]s
if [ -f "$LOCAL_PATH" ]; then
  FILTER_PATH="$LOCAL_PATH"
elif [ -f "$CONF_PATH" ]; then
  FILTER_PATH="$CONF_PATH"
else
  echo "Filter not found: checked both $LOCAL_PATH and $CONF_PATH" >&2
  exit 1
fi`, shellQuote(localPath), shellQuote(confPath))
	}

	regexCommand := "fail2ban-regex"
	if verbose {
		regexCommand += " " + filterTestVerboseFlag
	}
	// BusyBox mktemp (Alpine) only accepts names that end with the X, so the files get their endings inside a directory.
	script := fmt.Sprintf(`set -e
TEST_DIR=$(mktemp -d /tmp/fail2ban-test-XXXXXX)
trap 'rm -rf "$TEST_DIR"' EXIT
%[1]s
echo "%[2]s$FILTER_PATH"
printf '%%s' '%[3]s' | base64 -d > "$TEST_DIR/test.log"
%[4]s "$TEST_DIR/test.log" "$FILTER_PATH" || true
`, prologue, filterPathMarker, base64.StdEncoding.EncodeToString([]byte(logContent)), regexCommand)

	out, err := sc.runRemoteCommand(ctx, []string{script})
	if err != nil {
		return FilterTestResult{}, err
	}

	output, filterPath := splitFilterTestOutput(out)
	if filterPath == "" {
		filterPath = confPath
	}
	return FilterTestResult{Output: output, FilterPath: filterPath, Verbose: verbose}, nil
}

// Splits the marker line carrying the resolved filter path from the fail2ban-regex output
func splitFilterTestOutput(out string) (output, filterPath string) {
	var outputLines []string
	for line := range strings.SplitSeq(out, "\n") {
		if rest, ok := strings.CutPrefix(line, filterPathMarker); ok {
			filterPath = strings.TrimSpace(rest)
			continue
		}
		outputLines = append(outputLines, line)
	}
	return strings.Join(outputLines, "\n"), filterPath
}

func (sc *SSHConnector) GetJailConfig(ctx context.Context, jail string) (string, string, error) {
	jail = strings.TrimSpace(jail)
	if err := ValidateJailName(jail); err != nil {
		return "", "", err
	}

	fail2banPath := sc.getFail2banPath(ctx)
	jailDPath := JailDir(fail2banPath)
	content, path, err := sc.readRemoteWithLocalFallback(ctx, jailDPath, jail)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Sprintf("[%s]\n", jail), filepath.Join(jailDPath, jail+".local"), nil
	}
	return content, path, err
}

func (sc *SSHConnector) SetJailConfig(ctx context.Context, jail, content string) error {
	jail = strings.TrimSpace(jail)
	if err := ValidateJailName(jail); err != nil {
		return err
	}
	return sc.writeConfigOverride(ctx, JailDir(sc.getFail2banPath(ctx)), jail, content, "jail")
}

const (
	logpathMarkerNoAccess = "F2BUI_NOACCESS"
	logpathMarkerNoDir    = "F2BUI_NODIR"
)

func parseLogpathProbe(out string) ([]string, error) {
	var matches []string
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		switch line {
		case logpathMarkerNoAccess:
			return nil, ErrLogpathInaccessible
		case logpathMarkerNoDir:
			return []string{}, nil
		default:
			matches = append(matches, line)
		}
	}
	return matches, nil
}

func (sc *SSHConnector) TestLogpath(ctx context.Context, logpath string) ([]string, error) {
	logpath, err := sanitizeLogpath(logpath)
	if err != nil {
		return nil, err
	}
	if logpath == "" {
		return []string{}, nil
	}
	hasWildcard := strings.ContainsAny(logpath, "*?[")

	var script string
	if hasWildcard {
		script = fmt.Sprintf(`
LOGPATH=%s
DIR=$(dirname "$LOGPATH")
if [ ! -d "$DIR" ]; then echo %s; exit 0; fi
if [ ! -r "$DIR" ] || [ ! -x "$DIR" ]; then echo %s; exit 0; fi
find "$DIR" -maxdepth 1 -path "$LOGPATH" -type f 2>/dev/null | sort
`, shellQuote(logpath), logpathMarkerNoDir, logpathMarkerNoAccess)
	} else {
		script = fmt.Sprintf(`
LOGPATH=%s
if [ -f "$LOGPATH" ]; then echo "$LOGPATH"; exit 0; fi
if [ -d "$LOGPATH" ]; then
  if [ ! -r "$LOGPATH" ] || [ ! -x "$LOGPATH" ]; then echo %s; exit 0; fi
  find "$LOGPATH" -maxdepth 1 -type f 2>/dev/null | sort
  exit 0
fi
DIR=$(dirname "$LOGPATH")
if [ -d "$DIR" ] && { [ ! -r "$DIR" ] || [ ! -x "$DIR" ]; }; then echo %s; exit 0; fi
echo %s
`, shellQuote(logpath), logpathMarkerNoAccess, logpathMarkerNoAccess, logpathMarkerNoDir)
	}

	out, err := sc.runRemoteCommand(ctx, []string{script})
	if err != nil {
		return nil, fmt.Errorf("failed to probe logpath on %s: %w", sc.server.Name, err)
	}

	return parseLogpathProbe(out)
}

func (sc *SSHConnector) TestLogpathWithResolution(ctx context.Context, logpath string) (originalPath, resolvedPath string, files []string, err error) {
	originalPath = strings.TrimSpace(logpath)
	if originalPath == "" {
		return originalPath, "", []string{}, nil
	}

	if len(extractVariablesFromString(originalPath)) == 0 {
		files, err = sc.TestLogpath(ctx, originalPath)
		if err != nil {
			return originalPath, originalPath, nil, fmt.Errorf("failed to test logpath: %w", err)
		}
		return originalPath, originalPath, files, nil
	}

	configFiles, dumpErr := sc.dumpConfigTree(ctx)
	if dumpErr != nil {
		return originalPath, "", nil, fmt.Errorf("failed to read remote fail2ban configuration: %w", dumpErr)
	}
	resolvedPath, err = resolveLogpathVariablesFrom(originalPath, snapshotVariableSource{files: configFiles})
	if err != nil {
		return originalPath, "", nil, fmt.Errorf("failed to resolve variables: %w", err)
	}

	files, err = sc.TestLogpath(ctx, resolvedPath)
	if err != nil {
		return originalPath, resolvedPath, nil, fmt.Errorf("failed to test logpath: %w", err)
	}

	return originalPath, resolvedPath, files, nil
}

func (sc *SSHConnector) CheckJailLocalIntegrity(ctx context.Context) (bool, bool, error) {
	jailLocalPath := JailLocal(sc.getFail2banPath(ctx))
	output, err := sc.readRemoteFile(ctx, jailLocalPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, false, nil
		}
		return false, false, fmt.Errorf("failed to read jail.local on %s: %w", sc.server.Name, err)
	}
	if !jailLocalHasContent(output) {
		return false, false, nil
	}
	hasUIAction := strings.Contains(output, managedJailLocalMarker)
	return true, hasUIAction, nil
}

func (sc *SSHConnector) EnsureJailLocalStructure(ctx context.Context) error {
	jailLocalPath := JailLocal(sc.getFail2banPath(ctx))

	exists, hasUI, chkErr := sc.CheckJailLocalIntegrity(ctx)
	if chkErr != nil {
		return chkErr
	}
	if exists && !hasUI {
		debugf("jail.local on server %s exists but is not managed by Fail2ban-UI - skipping overwrite", sc.server.Name)
		return nil
	}

	content := mustProvider().BuildJailLocalContent()
	return sc.writeRemoteFile(ctx, jailLocalPath, content)
}

// Removes both dir/name.local and dir/name.conf, plus their backups
func (sc *SSHConnector) deleteConfigFiles(ctx context.Context, dir, name, kind string) error {
	localPath := filepath.Join(dir, name+".local")
	confPath := filepath.Join(dir, name+".conf")
	if _, err := sc.runRemoteCommand(ctx, []string{shellJoin("rm", "-f", localPath, confPath, localPath+backupSuffix, confPath+backupSuffix)}); err != nil {
		return fmt.Errorf("failed to delete %s files %s or %s: %w", kind, localPath, confPath, err)
	}
	return nil
}

func (sc *SSHConnector) CreateJail(ctx context.Context, jailName, content string) error {
	if err := ValidateJailName(jailName); err != nil {
		return err
	}
	return sc.writeConfigOverride(ctx, JailDir(sc.getFail2banPath(ctx)), jailName, content, "jail")
}

func (sc *SSHConnector) DeleteJail(ctx context.Context, jailName string) error {
	if err := ValidateJailName(jailName); err != nil {
		return err
	}
	return sc.deleteConfigFiles(ctx, JailDir(sc.getFail2banPath(ctx)), jailName, "jail")
}

func (sc *SSHConnector) CreateFilter(ctx context.Context, filterName, content string) error {
	if err := ValidateFilterName(filterName); err != nil {
		return err
	}
	return sc.writeConfigOverride(ctx, FilterDir(sc.getFail2banPath(ctx)), filterName, content, "filter")
}

func (sc *SSHConnector) DeleteFilter(ctx context.Context, filterName string) error {
	if err := ValidateFilterName(filterName); err != nil {
		return err
	}
	return sc.deleteConfigFiles(ctx, FilterDir(sc.getFail2banPath(ctx)), filterName, "filter")
}
