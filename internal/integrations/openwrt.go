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

// OpenWrt banIP integration, modelled on mikrotik.go from `dev`.
//
// Permanent blocks are pushed to an OpenWrt router running banIP over SSH:
//   - the address is appended to the persistent local blocklist
//     (/etc/banip/banip.blocklist), so it survives banIP reloads and reboots;
//   - it is also added to the live nftables set, so it takes effect immediately.

package integrations

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/swissmakers/fail2ban-ui/internal/config"
	"github.com/swissmakers/fail2ban-ui/internal/shared"
)

const (
	openwrtBlocklistFile = "/etc/banip/banip.blocklist"
	openwrtDefaultSetV4  = "blocklist.v4"
	openwrtDefaultSetV6  = "blocklist.v6"
	openwrtNFTTable      = "inet banIP"
	openwrtMaxLogOutput  = 1024
)

type openwrtIntegration struct{}

func init() {
	Register(&openwrtIntegration{})
}

// =========================================================================
//  Interface Implementation
// =========================================================================

func (b *openwrtIntegration) ID() string {
	return "openwrt"
}

func (b *openwrtIntegration) Validate(cfg config.AdvancedActionsConfig) error {
	c := cfg.OpenWrt
	if c.Host == "" {
		return fmt.Errorf("openwrt host is required")
	}
	if c.Username == "" {
		return fmt.Errorf("openwrt username is required")
	}
	if c.Password == "" && c.SSHKeyPath == "" {
		return fmt.Errorf("openwrt password or SSH key path is required")
	}
	// Stricter than mikrotik.go on purpose: no unverified host keys.
	if strings.TrimSpace(c.HostKeyFingerprint) == "" {
		return fmt.Errorf("openwrt SSH host key fingerprint is required")
	}
	if c.NFTSetV4 != "" {
		if err := ValidateIdentifier(c.NFTSetV4, "openwrt nft set (IPv4)"); err != nil {
			return err
		}
	}
	if c.NFTSetV6 != "" {
		if err := ValidateIdentifier(c.NFTSetV6, "openwrt nft set (IPv6)"); err != nil {
			return err
		}
	}
	return nil
}

// =========================================================================
//  Block/Unblock
// =========================================================================

func safeOpenWrtArg(ip string) (string, error) {
	if err := shared.ValidateIP(ip); err != nil {
		return "", err
	}
	// Defense-in-depth: unreachable while ValidateIP holds.
	if strings.ContainsAny(ip, " \t\r\n\"';|&$`<>()[]{}\\") {
		return "", fmt.Errorf("openwrt argument contains unsafe characters")
	}
	return ip, nil
}

// Picks the nft set matching the address family.
func openwrtSetFor(ip string, cfg config.OpenWrtIntegrationSettings) string {
	isV6 := false
	if addr, err := netip.ParseAddr(ip); err == nil {
		isV6 = addr.Is6()
	} else if prefix, err := netip.ParsePrefix(ip); err == nil {
		isV6 = prefix.Addr().Is6()
	}
	if isV6 {
		if cfg.NFTSetV6 != "" {
			return cfg.NFTSetV6
		}
		return openwrtDefaultSetV6
	}
	if cfg.NFTSetV4 != "" {
		return cfg.NFTSetV4
	}
	return openwrtDefaultSetV4
}

// Escapes dots so the address can be used as a literal in an ERE pattern.
func openwrtRegexLiteral(ip string) string {
	return strings.ReplaceAll(ip, ".", `\.`)
}

func posixSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

func truncateOutput(b []byte, maxLen int) string {
	s := strings.TrimSpace(string(b))
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "...(truncated)"
}

// Appends to the persistent blocklist with a trailing newline check,
// fails on write/missing-file errors, verifies the nft set exists,
// and reports nft add errors (except already-present entries).
func openwrtBlockCommand(ip, set, comment string) string {
	pattern := fmt.Sprintf(`^%s([[:space:]]|#|$)`, openwrtRegexLiteral(ip))
	entry := fmt.Sprintf("%s # %s", ip, comment)
	blocklist := posixSingleQuote(openwrtBlocklistFile)
	table := openwrtNFTTable
	setQ := posixSingleQuote(set)

	return fmt.Sprintf(
		`oom_persisted=0; set -e; `+
			`if [ ! -f %[1]s ]; then echo "openwrt blocklist missing: %[1]s" >&2; exit 1; fi; `+
			`set +e; `+
			`out=$(nft add element %[4]s %[5]s { %[6]s } 2>&1); rc=$?; `+
			`set -e; `+
			`if [ "$rc" -ne 0 ]; then `+
			`  case "$out" in *"File exists"*|*"already exists"*) ;; `+
			`  *) if [ "$rc" -eq 137 ]; then `+
			`       if ! grep -qE %[2]s %[1]s; then `+
			`         if [ -s %[1]s ] && [ "$(tail -c 1 %[1]s | wc -l)" -eq 0 ]; then printf '\n' >> %[1]s; fi; `+
			`         printf '%%s\n' %[3]s >> %[1]s; `+
			`       fi; `+
			`       oom_persisted=1; echo "WARN openwrt nft OOM (rc=137), persisted to blocklist: $out" >&2; `+
			`     else `+
			`       echo "openwrt nft add failed (rc=$rc): $out" >&2; exit "$rc"; `+
			`     fi; esac; `+
			`fi; `+
			`if [ "$oom_persisted" -eq 0 ] && ! grep -qE %[2]s %[1]s; then `+
			`  if [ -s %[1]s ] && [ "$(tail -c 1 %[1]s | wc -l)" -eq 0 ]; then printf '\n' >> %[1]s; fi; `+
			`  printf '%%s\n' %[3]s >> %[1]s; `+
			`fi`,
		blocklist,
		posixSingleQuote(pattern),
		posixSingleQuote(entry),
		table,
		setQ,
		ip,
	)
}

func openwrtUnblockCommand(ip, set string) string {
	pattern := fmt.Sprintf(`^%s([[:space:]]|#|$)`, openwrtRegexLiteral(ip))
	script := "/" + strings.ReplaceAll(pattern, "/", `\/`) + "/d"
	return fmt.Sprintf(
		`out=$(sed -i -E %s %s 2>&1); rc=$?; if [ "$rc" -ne 0 ]; then echo "openwrt sed warning (rc=$rc): $out" >&2; grep -qE %s %s 2>/dev/null && exit "$rc"; fi; out=$(nft delete element %s %s { %s } 2>&1); rc=$?; if [ "$rc" -eq 0 ]; then :; else case "$out" in *"No such file or directory"*|*"does not exist"*) ;; *) echo "openwrt nft delete failed (rc=$rc): $out" >&2; exit "$rc"; esac; fi`,
		posixSingleQuote(script),
		posixSingleQuote(openwrtBlocklistFile),
		posixSingleQuote(pattern),
		posixSingleQuote(openwrtBlocklistFile),
		openwrtNFTTable,
		posixSingleQuote(set),
		ip,
	)
}

func (b *openwrtIntegration) BlockIP(req Request) error {
	if err := b.Validate(req.Config); err != nil {
		return err
	}
	ip, err := safeOpenWrtArg(req.IP)
	if err != nil {
		return fmt.Errorf("openwrt block: %w", err)
	}
	set := openwrtSetFor(ip, req.Config.OpenWrt)
	comment := fmt.Sprintf("fail2ban-ui permanent block %s", time.Now().Format("2006-01-02 15:04:05"))
	return b.runCommand(req, openwrtBlockCommand(ip, set, comment))
}

func (b *openwrtIntegration) UnblockIP(req Request) error {
	if err := b.Validate(req.Config); err != nil {
		return err
	}
	ip, err := safeOpenWrtArg(req.IP)
	if err != nil {
		return fmt.Errorf("openwrt unblock: %w", err)
	}
	set := openwrtSetFor(ip, req.Config.OpenWrt)
	return b.runCommand(req, openwrtUnblockCommand(ip, set))
}

// =========================================================================
//  SSH Communication
// =========================================================================

func (b *openwrtIntegration) runCommand(req Request, command string) error {
	cfg := req.Config.OpenWrt

	authMethods := []ssh.AuthMethod{}
	if cfg.Password != "" {
		authMethods = append(authMethods, ssh.Password(cfg.Password))
	}
	if cfg.SSHKeyPath != "" {
		if err := shared.ValidateAbsolutePath(cfg.SSHKeyPath, "openwrt ssh key path"); err != nil {
			return err
		}
		key, err := os.ReadFile(filepath.Clean(cfg.SSHKeyPath))
		if err != nil {
			return fmt.Errorf("failed to read openwrt ssh key: %w", err)
		}
		signer, err := ssh.ParsePrivateKey(key)
		if err != nil {
			return fmt.Errorf("failed to parse openwrt ssh key: %w", err)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	}
	if len(authMethods) == 0 {
		return fmt.Errorf("no authentication method available for banip")
	}

	port := cfg.Port
	if port == 0 {
		port = 22
	}

	hostKeyCallback, err := pinnedHostKeyCallback("openwrt", cfg.HostKeyFingerprint, false)
	if err != nil {
		return err
	}
	clientCfg := &ssh.ClientConfig{
		User:            cfg.Username,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCallback,
		Timeout:         10 * time.Second,
	}

	address := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", port))
	client, err := ssh.Dial("tcp", address, clientCfg)
	if err != nil {
		return fmt.Errorf("failed to connect to openwrt router at %s: %w (check host, port %d, username, credentials and host key fingerprint)", address, err, port)
	}
	defer func() {
		if closeErr := client.Close(); closeErr != nil && req.Logger != nil {
			req.Logger("OpenWrt ssh close warning: %v", closeErr)
		}
	}()

	session, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("failed to create openwrt ssh session: %w", err)
	}
	defer func() {
		_ = session.Close()
	}()

	if req.Logger != nil {
		req.Logger("Running OpenWrt command: %s", command)
	}

	output, err := session.CombinedOutput(command)
	if err != nil {
		return fmt.Errorf("openwrt command failed: %w (output: %s)", err, truncateOutput(output, openwrtMaxLogOutput))
	}
	if req.Logger != nil {
		req.Logger("OpenWrt command output: %s", truncateOutput(output, openwrtMaxLogOutput))
	}
	return nil
}
