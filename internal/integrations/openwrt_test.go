package integrations

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/swissmakers/fail2ban-ui/internal/config"
)

func validOpenWrtConfig() config.AdvancedActionsConfig {
	return config.AdvancedActionsConfig{
		OpenWrt: config.OpenWrtIntegrationSettings{
			Host:               "192.168.1.1",
			Port:               22,
			Username:           "root",
			Password:           "secret",
			HostKeyFingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		},
	}
}

func TestOpenWrtSetFor(t *testing.T) {
	tests := []struct {
		name string
		ip   string
		cfg  config.OpenWrtIntegrationSettings
		want string
	}{
		{name: "ipv4 default", ip: "203.0.113.10", cfg: config.OpenWrtIntegrationSettings{}, want: openwrtDefaultSetV4},
		{name: "ipv4 custom set", ip: "203.0.113.10", cfg: config.OpenWrtIntegrationSettings{NFTSetV4: "custom_v4"}, want: "custom_v4"},
		{name: "ipv6 default", ip: "2001:db8::1", cfg: config.OpenWrtIntegrationSettings{}, want: openwrtDefaultSetV6},
		{name: "ipv6 cidr custom set", ip: "2001:db8:abcd::/48", cfg: config.OpenWrtIntegrationSettings{NFTSetV6: "custom_v6"}, want: "custom_v6"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := openwrtSetFor(tc.ip, tc.cfg)
			if got != tc.want {
				t.Fatalf("openwrtSetFor(%q) = %q, want %q", tc.ip, got, tc.want)
			}
		})
	}
}

func TestOpenWrtBlockCommand(t *testing.T) {
	cmd := openwrtBlockCommand("203.0.113.10", "blocklist.v4", "test block")
	if !strings.Contains(cmd, "nft add element") {
		t.Fatalf("expected nft add element in command: %s", cmd)
	}
	if !strings.Contains(cmd, "blocklist.v4") {
		t.Fatalf("expected set name in command: %s", cmd)
	}
	if strings.Contains(cmd, "|| true") {
		t.Fatalf("command must not swallow nft errors with || true: %s", cmd)
	}
}

func TestOpenWrtValidate(t *testing.T) {
	b := &openwrtIntegration{}
	if err := b.Validate(validOpenWrtConfig()); err != nil {
		t.Fatalf("expected valid config, got error: %v", err)
	}

	cases := []struct {
		name string
		mut  func(*config.AdvancedActionsConfig)
	}{
		{name: "empty host key fingerprint", mut: func(c *config.AdvancedActionsConfig) { c.OpenWrt.HostKeyFingerprint = "" }},
		{name: "whitespace host key fingerprint", mut: func(c *config.AdvancedActionsConfig) { c.OpenWrt.HostKeyFingerprint = "   " }},
		{name: "missing host", mut: func(c *config.AdvancedActionsConfig) { c.OpenWrt.Host = "" }},
		{name: "missing username", mut: func(c *config.AdvancedActionsConfig) { c.OpenWrt.Username = "" }},
		{name: "missing auth", mut: func(c *config.AdvancedActionsConfig) { c.OpenWrt.Password = ""; c.OpenWrt.SSHKeyPath = "" }},
		{name: "invalid nft set v4", mut: func(c *config.AdvancedActionsConfig) { c.OpenWrt.NFTSetV4 = "bad set; rm -rf /" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validOpenWrtConfig()
			tc.mut(&cfg)
			if err := b.Validate(cfg); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestOpenWrtHostKeyCallback(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer from key: %v", err)
	}
	pubKey := signer.PublicKey()
	fp := ssh.FingerprintSHA256(pubKey)
	authLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pubKey)))

	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate second key: %v", err)
	}
	otherSigner, err := ssh.NewSignerFromKey(otherPriv)
	if err != nil {
		t.Fatalf("other signer: %v", err)
	}
	otherKey := otherSigner.PublicKey()
	addr := &net.TCPAddr{IP: net.ParseIP("192.168.1.1"), Port: 22}

	t.Run("empty fingerprint rejected", func(t *testing.T) {
		if _, err := pinnedHostKeyCallback("openwrt", "   ", false); err == nil {
			t.Fatal("expected error for empty fingerprint")
		}
	})

	t.Run("sha256 with prefix matches", func(t *testing.T) {
		cb, err := pinnedHostKeyCallback("openwrt", fp, false)
		if err != nil {
			t.Fatalf("callback error: %v", err)
		}
		if err := cb("router.local", addr, pubKey); err != nil {
			t.Fatalf("expected match, got: %v", err)
		}
	})

	t.Run("sha256 without prefix matches", func(t *testing.T) {
		cb, err := pinnedHostKeyCallback("openwrt", strings.TrimPrefix(fp, "SHA256:"), false)
		if err != nil {
			t.Fatalf("callback error: %v", err)
		}
		if err := cb("router.local", addr, pubKey); err != nil {
			t.Fatalf("expected match, got: %v", err)
		}
	})

	t.Run("authorized key line matches", func(t *testing.T) {
		cb, err := pinnedHostKeyCallback("openwrt", authLine, false)
		if err != nil {
			t.Fatalf("callback error: %v", err)
		}
		if err := cb("router.local", addr, pubKey); err != nil {
			t.Fatalf("expected match, got: %v", err)
		}
	})

	t.Run("mismatch rejected", func(t *testing.T) {
		cb, err := pinnedHostKeyCallback("openwrt", fp, false)
		if err != nil {
			t.Fatalf("callback error: %v", err)
		}
		if err := cb("router.local", addr, otherKey); err == nil {
			t.Fatal("expected mismatch error for different key")
		}
	})
}

func TestOpenWrtBlockCommandChecksAndNewline(t *testing.T) {
	cmd := openwrtBlockCommand("2001:db8::1", "blocklist.v6", "test block")
	for _, want := range []string{
		"set -e;",
		"'/etc/banip/banip.blocklist'",
		"grep -qE",
		"tail -c 1",
		"wc -l",
		"nft list set inet banIP 'blocklist.v6' >/dev/null 2>&1",
		"nft add element inet banIP 'blocklist.v6' { 2001:db8::1 }",
		"already exists",
	} {
		if !strings.Contains(cmd, want) {
			t.Fatalf("expected %q in cmd:\n%s", want, cmd)
		}
	}
	if !(strings.Index(cmd, "nft list set") < strings.Index(cmd, "nft add element") && strings.Index(cmd, "nft add element") < strings.Index(cmd, "tail -c 1")) {
		t.Fatalf("unexpected ordering in cmd:\n%s", cmd)
	}
}

func TestOpenWRTBlockCommand_OrderAndIdempotency(t *testing.T) {
	cmd := openwrtBlockCommand("203.0.113.10", "banIP_v4", "ssh")
	listIdx := strings.Index(cmd, "nft list set ")
	addIdx := strings.Index(cmd, "nft add element ")
	setEOffIdx := strings.Index(cmd, "set +e;")
	writeIdx := strings.Index(cmd, ">> ")
	if listIdx == -1 || addIdx == -1 || writeIdx == -1 {
		t.Fatalf("missing expected command segments in: %s", cmd)
	}
	if !(listIdx < addIdx && addIdx < writeIdx) {
		t.Fatalf("expected order list < add < write, got list=%d add=%d write=%d", listIdx, addIdx, writeIdx)
	}
	relOn := strings.Index(cmd[addIdx:], "set -e;")
	if setEOffIdx == -1 || relOn == -1 || !(setEOffIdx < addIdx && relOn > 0) {
		t.Fatalf("expected nft add wrapped in set +e / set -e, got off=%d add=%d relOn=%d", setEOffIdx, addIdx, relOn)
	}
}
