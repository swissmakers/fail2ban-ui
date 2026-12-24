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

func validBanIPConfig() config.AdvancedActionsConfig {
	return config.AdvancedActionsConfig{
		BanIP: config.BanIPIntegrationSettings{
			Host:               "192.168.1.1",
			Port:               22,
			Username:           "root",
			Password:           "secret",
			HostKeyFingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		},
	}
}

func TestBanIPSetFor(t *testing.T) {
	tests := []struct {
		name string
		ip   string
		cfg  config.BanIPIntegrationSettings
		want string
	}{
		{name: "ipv4 default", ip: "203.0.113.10", cfg: config.BanIPIntegrationSettings{}, want: banipDefaultSetV4},
		{name: "ipv4 custom set", ip: "203.0.113.10", cfg: config.BanIPIntegrationSettings{NFTSetV4: "custom_v4"}, want: "custom_v4"},
		{name: "ipv6 default", ip: "2001:db8::1", cfg: config.BanIPIntegrationSettings{}, want: banipDefaultSetV6},
		{name: "ipv6 cidr custom set", ip: "2001:db8:abcd::/48", cfg: config.BanIPIntegrationSettings{NFTSetV6: "custom_v6"}, want: "custom_v6"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := banipSetFor(tc.ip, tc.cfg)
			if got != tc.want {
				t.Fatalf("banipSetFor(%q) = %q, want %q", tc.ip, got, tc.want)
			}
		})
	}
}

func TestBanIPBlockCommand(t *testing.T) {
	cmd := banipBlockCommand("203.0.113.10", "blocklist.v4", "test block")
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

func TestBanIPValidate(t *testing.T) {
	b := &banipIntegration{}
	if err := b.Validate(validBanIPConfig()); err != nil {
		t.Fatalf("expected valid config, got error: %v", err)
	}

	cases := []struct {
		name string
		mut  func(*config.AdvancedActionsConfig)
	}{
		{name: "empty host key fingerprint", mut: func(c *config.AdvancedActionsConfig) { c.BanIP.HostKeyFingerprint = "" }},
		{name: "whitespace host key fingerprint", mut: func(c *config.AdvancedActionsConfig) { c.BanIP.HostKeyFingerprint = "   " }},
		{name: "missing host", mut: func(c *config.AdvancedActionsConfig) { c.BanIP.Host = "" }},
		{name: "missing username", mut: func(c *config.AdvancedActionsConfig) { c.BanIP.Username = "" }},
		{name: "missing auth", mut: func(c *config.AdvancedActionsConfig) { c.BanIP.Password = ""; c.BanIP.SSHKeyPath = "" }},
		{name: "invalid nft set v4", mut: func(c *config.AdvancedActionsConfig) { c.BanIP.NFTSetV4 = "bad set; rm -rf /" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validBanIPConfig()
			tc.mut(&cfg)
			if err := b.Validate(cfg); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestBanIPHostKeyCallback(t *testing.T) {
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
		if _, err := banipHostKeyCallback("   "); err == nil {
			t.Fatal("expected error for empty fingerprint")
		}
	})

	t.Run("sha256 with prefix matches", func(t *testing.T) {
		cb, err := banipHostKeyCallback(fp)
		if err != nil {
			t.Fatalf("callback error: %v", err)
		}
		if err := cb("router.local", addr, pubKey); err != nil {
			t.Fatalf("expected match, got: %v", err)
		}
	})

	t.Run("sha256 without prefix matches", func(t *testing.T) {
		cb, err := banipHostKeyCallback(strings.TrimPrefix(fp, "SHA256:"))
		if err != nil {
			t.Fatalf("callback error: %v", err)
		}
		if err := cb("router.local", addr, pubKey); err != nil {
			t.Fatalf("expected match, got: %v", err)
		}
	})

	t.Run("authorized key line matches", func(t *testing.T) {
		cb, err := banipHostKeyCallback(authLine)
		if err != nil {
			t.Fatalf("callback error: %v", err)
		}
		if err := cb("router.local", addr, pubKey); err != nil {
			t.Fatalf("expected match, got: %v", err)
		}
	})

	t.Run("mismatch rejected", func(t *testing.T) {
		cb, err := banipHostKeyCallback(fp)
		if err != nil {
			t.Fatalf("callback error: %v", err)
		}
		if err := cb("router.local", addr, otherKey); err == nil {
			t.Fatal("expected mismatch error for different key")
		}
	})
}
