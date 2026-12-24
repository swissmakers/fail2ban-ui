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
//
// Settings to add in internal/config/settings.go, next to MikrotikIntegrationSettings:
//
//	type BanIPIntegrationSettings struct {
//		Host               string `json:"host"`
//		Port               int    `json:"port"` // default 22
//		Username           string `json:"username"`
//		Password           string `json:"password"`
//		SSHKeyPath         string `json:"sshKeyPath"`
//		HostKeyFingerprint string `json:"hostKeyFingerprint"` // "SHA256:..." or full public-key line
//		NFTSetV4           string `json:"nftSetV4"`           // optional, default "blocklist.v4"
//		NFTSetV6           string `json:"nftSetV6"`           // optional, default "blocklist.v6"
//	}
//
// ...and a `BanIP BanIPIntegrationSettings` field in AdvancedActionsConfig
// (+ port default 22 in normalizeAdvancedActionsConfig).

package integrations

import (
	"crypto/subtle"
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
	banipBlocklistFile = "/etc/banip/banip.blocklist"
	banipDefaultSetV4  = "blocklist.v4"
	banipDefaultSetV6  = "blocklist.v6"
	banipNFTTable      = "inet banIP"
	banipMaxLogOutput  = 1024
)

type banipIntegration struct{}

func init() {
	Register(&banipIntegration{})
}

// =========================================================================
//  Interface Implementation
// =========================================================================

func (b *banipIntegration) ID() string {
	return "banip"
}

func (b *banipIntegration) Validate(cfg config.AdvancedActionsConfig) error {
	c := cfg.BanIP
	if c.Host == "" {
		return fmt.Errorf("banip host is required")
	}
	if c.Username == "" {
		return fmt.Errorf("banip username is required")
	}
	if c.Password == "" && c.SSHKeyPath == "" {
		return fmt.Errorf("banip password or SSH key path is required")
	}
	// Stricter than mikrotik.go on purpose: no unverified host keys.
	if strings.TrimSpace(c.HostKeyFingerprint) == "" {
		return fmt.Errorf("banip SSH host key fingerprint is required")
	}
	if c.NFTSetV4 != "" {
		if err := ValidateIdentifier(c.NFTSetV4, "banip nft set (IPv4)"); err != nil {
			return err
		}
	}
	if c.NFTSetV6 != "" {
		if err := ValidateIdentifier(c.NFTSetV6, "banip nft set (IPv6)"); err != nil {
			return err
		}
	}
	return nil
}

// =========================================================================
//  Block/Unblock
// =========================================================================

func safeBanIPArg(ip string) (string, error) {
	if err := shared.ValidateIP(ip); err != nil {
		return "", err
	}
	// Defense-in-depth: unreachable while ValidateIP holds.
	if strings.ContainsAny(ip, " \t\r\n\"';|&$`<>()[]{}\\") {
		return "", fmt.Errorf("banip argument contains unsafe characters")
	}
	return ip, nil
}

// Picks the nft set matching the address family.
func banipSetFor(ip string, cfg config.BanIPIntegrationSettings) string {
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
		return banipDefaultSetV6
	}
	if cfg.NFTSetV4 != "" {
		return cfg.NFTSetV4
	}
	return banipDefaultSetV4
}

// Escapes dots so the address can be used as a literal in an ERE pattern.
func banipRegexLiteral(ip string) string {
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

// Idempotent: appends to the persistent blocklist only if missing, and always
// adds the element to the live set (errors there are ignored, e.g. banIP not
// running yet or element already present).
func banipBlockCommand(ip, set, comment string) string {
	pattern := fmt.Sprintf(`^%s([[:space:]]|#|$)`, banipRegexLiteral(ip))
	entry := fmt.Sprintf("%s # %s", ip, comment)
	return fmt.Sprintf(
		`grep -qE %s %s || echo %s >> %s; out=$(nft add element %s %s { %s } 2>&1); rc=$?; if [ "$rc" -eq 0 ]; then :; else case "$out" in *"File exists"*|*"already exists"*) ;; *) echo "banip nft add failed (rc=$rc): $out" >&2; exit "$rc"; esac; fi`,
		posixSingleQuote(pattern),
		posixSingleQuote(banipBlocklistFile),
		posixSingleQuote(entry),
		posixSingleQuote(banipBlocklistFile),
		banipNFTTable,
		posixSingleQuote(set),
		ip,
	)
}

func banipUnblockCommand(ip, set string) string {
	pattern := fmt.Sprintf(`^%s([[:space:]]|#|$)`, banipRegexLiteral(ip))
	script := "/" + strings.ReplaceAll(pattern, "/", `\/`) + "/d"
	return fmt.Sprintf(
		`out=$(sed -i -E %s %s 2>&1); rc=$?; if [ "$rc" -ne 0 ]; then echo "banip sed warning (rc=$rc): $out" >&2; grep -qE %s %s 2>/dev/null && exit "$rc"; fi; out=$(nft delete element %s %s { %s } 2>&1); rc=$?; if [ "$rc" -eq 0 ]; then :; else case "$out" in *"No such file or directory"*|*"does not exist"*) ;; *) echo "banip nft delete failed (rc=$rc): $out" >&2; exit "$rc"; esac; fi`,
		posixSingleQuote(script),
		posixSingleQuote(banipBlocklistFile),
		posixSingleQuote(pattern),
		posixSingleQuote(banipBlocklistFile),
		banipNFTTable,
		posixSingleQuote(set),
		ip,
	)
}

func (b *banipIntegration) BlockIP(req Request) error {
	if err := b.Validate(req.Config); err != nil {
		return err
	}
	ip, err := safeBanIPArg(req.IP)
	if err != nil {
		return fmt.Errorf("banip block: %w", err)
	}
	set := banipSetFor(ip, req.Config.BanIP)
	comment := fmt.Sprintf("fail2ban-ui permanent block %s", time.Now().Format("2006-01-02 15:04:05"))
	return b.runCommand(req, banipBlockCommand(ip, set, comment))
}

func (b *banipIntegration) UnblockIP(req Request) error {
	if err := b.Validate(req.Config); err != nil {
		return err
	}
	ip, err := safeBanIPArg(req.IP)
	if err != nil {
		return fmt.Errorf("banip unblock: %w", err)
	}
	set := banipSetFor(ip, req.Config.BanIP)
	return b.runCommand(req, banipUnblockCommand(ip, set))
}

// =========================================================================
//  SSH Communication
// =========================================================================

func (b *banipIntegration) runCommand(req Request, command string) error {
	cfg := req.Config.BanIP

	authMethods := []ssh.AuthMethod{}
	if cfg.Password != "" {
		authMethods = append(authMethods, ssh.Password(cfg.Password))
	}
	if cfg.SSHKeyPath != "" {
		if err := shared.ValidateAbsolutePath(cfg.SSHKeyPath, "banip ssh key path"); err != nil {
			return err
		}
		key, err := os.ReadFile(filepath.Clean(cfg.SSHKeyPath))
		if err != nil {
			return fmt.Errorf("failed to read banip ssh key: %w", err)
		}
		signer, err := ssh.ParsePrivateKey(key)
		if err != nil {
			return fmt.Errorf("failed to parse banip ssh key: %w", err)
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

	hostKeyCallback, err := banipHostKeyCallback(cfg.HostKeyFingerprint)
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
		return fmt.Errorf("failed to connect to banip router at %s: %w (check host, port %d, username, credentials and host key fingerprint)", address, err, port)
	}
	defer func() {
		if closeErr := client.Close(); closeErr != nil && req.Logger != nil {
			req.Logger("banIP ssh close warning: %v", closeErr)
		}
	}()

	session, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("failed to create banip ssh session: %w", err)
	}
	defer func() {
		_ = session.Close()
	}()

	if req.Logger != nil {
		req.Logger("Running banIP command: %s", command)
	}

	output, err := session.CombinedOutput(command)
	if err != nil {
		return fmt.Errorf("banip command failed: %w (output: %s)", err, truncateOutput(output, banipMaxLogOutput))
	}
	if req.Logger != nil {
		req.Logger("banIP command output: %s", truncateOutput(output, banipMaxLogOutput))
	}
	return nil
}

// Same logic as mikrotikHostKeyCallback, but with banip-specific messages and
// no "skip verification" fallback. In the PR, consider extracting one shared
// helper (e.g. sshHostKeyCallback(label, fingerprint)) used by both.
func banipHostKeyCallback(fingerprint string) (ssh.HostKeyCallback, error) {
	trimmed := strings.TrimSpace(fingerprint)
	if trimmed == "" {
		return nil, fmt.Errorf("banip SSH host key fingerprint is required")
	}

	// Full authorized-keys / known_hosts public-key line.
	if pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(trimmed)); err == nil {
		want := pubKey.Marshal()
		return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			if subtle.ConstantTimeCompare(key.Marshal(), want) == 1 {
				return nil
			}
			return fmt.Errorf("banip host key mismatch for %s (presented %s)", hostname, ssh.FingerprintSHA256(key))
		}, nil
	}

	// SHA256 fingerprint form, with or without the "SHA256:" prefix.
	wantFP := strings.TrimPrefix(trimmed, "SHA256:")
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		gotFP := strings.TrimPrefix(ssh.FingerprintSHA256(key), "SHA256:")
		if subtle.ConstantTimeCompare([]byte(gotFP), []byte(wantFP)) == 1 {
			return nil
		}
		return fmt.Errorf("banip host key fingerprint mismatch for %s: presented SHA256:%s", hostname, gotFP)
	}, nil
}
