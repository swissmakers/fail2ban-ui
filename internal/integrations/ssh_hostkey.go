package integrations

import (
	"crypto/subtle"
	"fmt"
	"net"
	"strings"

	"golang.org/x/crypto/ssh"
)

// pinnedHostKeyCallback verifies a remote SSH host key against a SHA256
// fingerprint (with or without the "SHA256:" prefix) or an authorized_keys
// public-key line. When allowInsecure is true, an empty fingerprint falls back
// to ssh.InsecureIgnoreHostKey(); otherwise an error is returned.
func pinnedHostKeyCallback(label, fingerprint string, allowInsecure bool) (ssh.HostKeyCallback, error) {
	trimmed := strings.TrimSpace(fingerprint)
	if trimmed == "" {
		if allowInsecure {
			return ssh.InsecureIgnoreHostKey(), nil
		}
		return nil, fmt.Errorf("%s SSH host key fingerprint is required", label)
	}

	// Full authorized-keys / known_hosts public-key line.
	if pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(trimmed)); err == nil {
		want := pubKey.Marshal()
		return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			if subtle.ConstantTimeCompare(key.Marshal(), want) == 1 {
				return nil
			}
			return fmt.Errorf("%s host key mismatch for %s (presented %s)", label, hostname, ssh.FingerprintSHA256(key))
		}, nil
	}

	// SHA256 fingerprint form, with or without the "SHA256:" prefix.
	wantFP := strings.TrimPrefix(trimmed, "SHA256:")
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		gotFP := strings.TrimPrefix(ssh.FingerprintSHA256(key), "SHA256:")
		if subtle.ConstantTimeCompare([]byte(gotFP), []byte(wantFP)) == 1 {
			return nil
		}
		return fmt.Errorf("%s host key fingerprint mismatch for %s: presented SHA256:%s", label, hostname, gotFP)
	}, nil
}
