// Fail2ban UI - A Swiss made, management interface for Fail2ban.
//
// Copyright (C) 2026 Swissmakers GmbH (https://swissmakers.ch)
//
// Licensed under the GNU Affero General Public License, Version 3 (AGPL-3.0)
// You may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	https://www.gnu.org/licenses/agpl-3.0.en.html
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/swissmakers/fail2ban-ui/internal/config"
)

func TestWebhookChatText(t *testing.T) {
	tests := []struct {
		name                                               string
		alertType, hostname, failures, country, lang, want string
	}{
		{"ban", "ban", "web01", "5", "DE", "en",
			"Fail2ban banned 203.0.113.9 in the sshd jail on web01.\nCountry: DE, Failed attempts: 5"},
		{"unban has no failures", "unban", "web01", "5", "DE", "en",
			"Fail2ban unbanned 203.0.113.9 in the sshd jail on web01.\nCountry: DE"},
		{"a manual ban reports no failed attempts", "ban", "web01", "0", "DE", "en",
			"Fail2ban banned 203.0.113.9 in the sshd jail on web01.\nCountry: DE"},
		{"no details, no second line", "ban", "web01", "", "", "en",
			"Fail2ban banned 203.0.113.9 in the sshd jail on web01."},
		{"language of the UI", "ban", "web01", "", "CH", "de",
			"Fail2ban hat 203.0.113.9 im Jail sshd auf web01 gesperrt.\nLand: CH"},
		{"unknown language falls back to English", "unban", "web01", "", "", "xx",
			"Fail2ban unbanned 203.0.113.9 in the sshd jail on web01."},
		{"test message", "test", "fail2ban-ui", "0", "XX", "en",
			"This is a test message from Fail2ban-UI."},
		{"long host name is cut", "ban", strings.Repeat("h", 300), "", "", "en",
			"Fail2ban banned 203.0.113.9 in the sshd jail on " + truncateRunes(strings.Repeat("h", 300), 100) + "."},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := webhookChatText(tc.alertType, "203.0.113.9", "sshd", tc.hostname, tc.failures, tc.country, tc.lang)
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSendWebhookAlertPayloadFormat(t *testing.T) {
	var body []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("Content-Type = %q", got)
		}
	}))
	defer server.Close()

	send := func(format string) map[string]any {
		t.Helper()
		settings := config.AppSettings{Language: "en", Webhook: config.WebhookSettings{URL: server.URL, Method: "POST", Format: format}}
		if err := sendWebhookAlert("ban", "203.0.113.9", "sshd", "web01", "5", "whois text", "log line @channel", "DE", settings); err != nil {
			t.Fatalf("format %q: %v", format, err)
		}
		var payload map[string]any
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatalf("format %q sent no JSON object: %v (%s)", format, err, body)
		}
		return payload
	}

	// Settings stored before the format existed have none.
	for _, format := range []string{"", config.WebhookFormatJSON} {
		payload := send(format)
		for _, field := range []string{"event", "ip", "jail", "hostname", "country", "failures", "whois", "logs", "timestamp"} {
			if _, ok := payload[field]; !ok {
				t.Errorf("format %q: generic payload misses %q", format, field)
			}
		}
		if _, ok := payload["text"]; ok {
			t.Errorf("format %q: generic payload must stay as it was, without a text field", format)
		}
	}

	payload := send(config.WebhookFormatText)
	want := "Fail2ban banned 203.0.113.9 in the sshd jail on web01.\nCountry: DE, Failed attempts: 5"
	if len(payload) != 1 || payload["text"] != want {
		t.Errorf("chat payload = %v, want only text %q", payload, want)
	}
}
