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

package web

import (
	"bytes"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/swissmakers/fail2ban-ui/internal/config"
)

const emailTestWhois = `# ARIN WHOIS data and services are subject to the Terms of Use

NetRange:       203.0.113.0 - 203.0.113.255
CIDR:           203.0.113.0/24
NetName:        TEST-NET-3
OriginAS:       AS64500
OrgName:        Example Networks
Country:        US
OrgAbuseEmail:  abuse@example.com
`

var emailTestTime = time.Date(2026, 11, 27, 14, 2, 52, 0, time.FixedZone("CET", 3600))

func TestFillEmailTemplate(t *testing.T) {
	tests := []struct {
		name, tpl string
		values    map[string]string
		want      string
	}{
		{name: "tokens", tpl: "Banned {ip} in {jail}", values: map[string]string{"ip": "203.0.113.9", "jail": "sshd"}, want: "Banned 203.0.113.9 in sshd"},
		{name: "unknown token kept", tpl: "{ip} {other}", values: map[string]string{"ip": "x"}, want: "x {other}"},
		{name: "value is not expanded again", tpl: "{jail} on {host}", values: map[string]string{"jail": "{host}", "host": "web01"}, want: "{host} on web01"},
		{name: "unclosed brace", tpl: "a {ip", values: map[string]string{"ip": "x"}, want: "a {ip"},
		{name: "no tokens", tpl: "plain", values: nil, want: "plain"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := fillEmailTemplate(tt.tpl, tt.values); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestEmailSubject(t *testing.T) {
	long := strings.Repeat("j", 200)
	tests := []struct {
		name, tpl, ip, jail, host, want string
	}{
		{name: "ban", tpl: "Banned {ip} in {jail} on {host}", ip: "203.0.113.9", jail: "sshd", host: "web01.example.com", want: "[Fail2ban-UI] Banned 203.0.113.9 in sshd on web01.example.com"},
		{name: "ipv6", tpl: "Unbanned {ip} in {jail} on {host}", ip: "2001:db8::1", jail: "sshd", host: "web01", want: "[Fail2ban-UI] Unbanned 2001:db8::1 in sshd on web01"},
		{name: "test", tpl: "Test email from {host}", host: "fail2ban.example.com", want: "[Fail2ban-UI] Test email from fail2ban.example.com"},
		{name: "long jail is shortened", tpl: "{jail}", jail: long, want: "[Fail2ban-UI] " + strings.Repeat("j", 63) + "…"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := emailSubject(tt.tpl, tt.ip, tt.jail, tt.host); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFormatEmailTime(t *testing.T) {
	tests := []struct {
		in   time.Time
		want string
	}{
		{in: emailTestTime, want: "2026-11-27 14:02:52 CET (UTC+01:00)"},
		{in: emailTestTime.UTC(), want: "2026-11-27 13:02:52 UTC"},
		{in: time.Date(2026, 7, 1, 8, 0, 0, 0, time.FixedZone("", -4*3600)), want: "2026-07-01 08:00:00 (UTC-04:00)"},
		{in: time.Date(2026, 7, 1, 8, 0, 0, 0, time.FixedZone("+04", 4*3600)), want: "2026-07-01 08:00:00 (UTC+04:00)"},
	}
	for _, tt := range tests {
		if got := formatEmailTime(tt.in); got != tt.want {
			t.Errorf("formatEmailTime(%v) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestEmailLangTag(t *testing.T) {
	for in, want := range map[string]string{"en": "en", "de_ch": "de-CH", "zh": "zh", "": "en"} {
		if got := emailLangTag(in); got != want {
			t.Errorf("emailLangTag(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIPTokenSpans(t *testing.T) {
	tests := []struct {
		name, line, ip string
		want           [][2]int
	}{
		{name: "whole address", line: "from 203.0.113.9 port 22", ip: "203.0.113.9", want: [][2]int{{5, 16}}},
		{name: "longer address is not a match", line: "from 203.0.113.95 port 22", ip: "203.0.113.9"},
		{name: "prefix digit is not a match", line: "from 1203.0.113.9 port 22", ip: "203.0.113.9"},
		{name: "after equals sign", line: "rhost=203.0.113.9", ip: "203.0.113.9", want: [][2]int{{6, 17}}},
		{name: "sentence end", line: "banned 203.0.113.9.", ip: "203.0.113.9", want: [][2]int{{7, 18}}},
		{name: "ipv6", line: "client: 2001:db8::1, server", ip: "2001:db8::1", want: [][2]int{{8, 19}}},
		{name: "ipv6 longer address", line: "client: 2001:db8::10", ip: "2001:db8::1"},
		{name: "two hits", line: "203.0.113.9 -> 203.0.113.9", ip: "203.0.113.9", want: [][2]int{{0, 11}, {15, 26}}},
		{name: "empty ip", line: "anything", ip: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ipTokenSpans(tt.line, tt.ip); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestMarkIPInLogLine(t *testing.T) {
	got := markIPInLogLine(`<script>x</script> from 203.0.113.9 "a&b"`, "203.0.113.9")
	want := `&lt;script&gt;x&lt;/script&gt; from <b>203.0.113.9</b> &#34;a&amp;b&#34;`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got := markIPInLogLine("<b>", "203.0.113.9"); got != "&lt;b&gt;" {
		t.Fatalf("line without the address must only be escaped, got %q", got)
	}
}

func TestCleanWhoisForEmail(t *testing.T) {
	in := "% RIPE comment\n#\n\nnetname: X\r\n\n\n\ncountry: CH  \n# trailing\n"
	if got, want := cleanWhoisForEmail(in), "netname: X\n\ncountry: CH"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got := cleanWhoisForEmail("# only comments\n% more"); got != "" {
		t.Fatalf("got %q, want empty", got)
	}
}

func TestWhoisKeyFacts(t *testing.T) {
	ripe := "% Abuse contact for '192.0.2.0 - 192.0.2.255' is 'abuse@example.net'\n\ninetnum: 192.0.2.0 - 192.0.2.255\nnetname: EXAMPLE-NET\norg-name: Example AG\ncountry: CH\n"
	tests := []struct {
		name, whois string
		want        []string
	}{
		{name: "arin", whois: emailTestWhois, want: []string{"203.0.113.0/24", "TEST-NET-3", "Example Networks", "US", "AS64500", "abuse@example.com"}},
		{name: "ripe", whois: ripe, want: []string{"192.0.2.0 - 192.0.2.255", "EXAMPLE-NET", "Example AG", "CH", "abuse@example.net"}},
		{name: "empty", whois: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, f := range whoisKeyFacts(tt.whois, "en") {
				got = append(got, f.Value)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestResolveEmailInstance(t *testing.T) {
	tests := []struct {
		callback string
		want     emailInstance
	}{
		{callback: "https://fail2ban.example.com/ui", want: emailInstance{URL: "https://fail2ban.example.com/ui", Host: "fail2ban.example.com"}},
		{callback: "http://192.0.2.5:8080", want: emailInstance{URL: "http://192.0.2.5:8080", Host: "192.0.2.5"}},
		{callback: "http://127.0.0.1:8080", want: emailInstance{Host: "web01"}},
		{callback: "http://[::1]:8080", want: emailInstance{Host: "web01"}},
		{callback: "http://localhost:8080", want: emailInstance{Host: "web01"}},
		{callback: "javascript:alert(1)", want: emailInstance{Host: "web01"}},
		{callback: "", want: emailInstance{Host: "web01"}},
	}
	for _, tt := range tests {
		if got := resolveEmailInstance(tt.callback, "web01"); got != tt.want {
			t.Errorf("resolveEmailInstance(%q) = %+v, want %+v", tt.callback, got, tt.want)
		}
	}
}

func TestSMTPSecurityFacts(t *testing.T) {
	base := config.SMTPSettings{Host: "smtp.example.com", Port: 587, Username: "u", Password: "p", UseTLS: true, AuthMethod: "auto"}
	tests := []struct {
		name           string
		mod            func(*config.SMTPSettings)
		encryption, au string
	}{
		{name: "starttls auto", mod: func(*config.SMTPSettings) {}, encryption: "STARTTLS", au: "LOGIN"},
		{name: "implicit tls", mod: func(s *config.SMTPSettings) { s.Port = 465; s.AuthMethod = "plain" }, encryption: "TLS (SMTPS)", au: "PLAIN"},
		{name: "unverified", mod: func(s *config.SMTPSettings) { s.InsecureSkipVerify = true }, encryption: "STARTTLS, certificate not verified", au: "LOGIN"},
		{name: "plain relay", mod: func(s *config.SMTPSettings) { s.Port = 25; s.UseTLS = false; s.AuthMethod = "none" }, encryption: "None", au: "None"},
		{name: "no credentials", mod: func(s *config.SMTPSettings) { s.Password = "" }, encryption: "STARTTLS", au: "None"},
		{name: "cram-md5", mod: func(s *config.SMTPSettings) { s.AuthMethod = "cram-md5" }, encryption: "STARTTLS", au: "CRAM-MD5"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := base
			tt.mod(&s)
			enc, auth := smtpSecurityFacts(s, "en")
			if enc != tt.encryption || auth != tt.au {
				t.Fatalf("got (%q, %q), want (%q, %q)", enc, auth, tt.encryption, tt.au)
			}
		})
	}
}

// Every field of the three emails can carry text from log files, callbacks or WHOIS servers.
func TestComposeEmailsEscapeHostileInput(t *testing.T) {
	p := `"><img src=x onerror=alert(1)><a href="https://attacker.example/">x</a>`
	inst := emailInstance{URL: "https://fail2ban.example.com", Host: "web01"}
	smtpSettings := config.SMTPSettings{Host: p, Port: 587, From: p, Username: "secret-user", Password: "secret-pass", UseTLS: true}
	emails := map[string]alertEmail{
		"ban":   composeBanEmail("en", p, p, p, p, "NetName: "+p, p+"\n"+p, p, emailTestTime, inst),
		"unban": composeUnbanEmail("en", p, p, p, "NetName: "+p, p, emailTestTime, inst),
		"test":  composeTestEmail("en", p, smtpSettings, emailTestTime, emailInstance{Host: p}),
	}
	for kind, e := range emails {
		t.Run(kind, func(t *testing.T) {
			if strings.Contains(e.HTML, "<img") || strings.Contains(e.HTML, `href="https://attacker`) {
				t.Fatal("untrusted content was rendered as HTML")
			}
			if !strings.Contains(e.HTML, html.EscapeString(p)) {
				t.Fatal("escaped content must stay visible")
			}
			if !strings.Contains(e.Text, p) {
				t.Fatal("plain text part must carry the value unchanged")
			}
			for _, secret := range []string{"secret-user", "secret-pass"} {
				if strings.Contains(e.HTML, secret) || strings.Contains(e.Text, secret) {
					t.Fatalf("email reveals %q", secret)
				}
			}
		})
	}
}

func TestComposeEmailsLayout(t *testing.T) {
	inst := emailInstance{URL: "https://fail2ban.example.com", Host: "fail2ban.example.com"}
	logs := "Nov 27 sshd: Failed password for root from 203.0.113.9 port 22\nNov 27 sshd: Accepted publickey for deploy from 192.0.2.40\n" + strings.Repeat("x", 3000)
	ban := composeBanEmail("en", "203.0.113.9", "sshd", "web01.example.com", "5", emailTestWhois, logs, "US", emailTestTime, inst)
	unban := composeUnbanEmail("de", "2001:db8::1", "nginx-http-auth", "web01.example.com", "", "", emailTestTime, emailInstance{Host: "web01"})
	test := composeTestEmail("en", "ops@example.com", config.SMTPSettings{Host: "smtp.example.com", Port: 587, From: "f2b@example.com", UseTLS: true}, emailTestTime, inst)

	tests := []struct {
		name     string
		got      string
		contains []string
		absent   []string
	}{
		{name: "ban subject", got: ban.Subject, contains: []string{"[Fail2ban-UI] Banned 203.0.113.9 in sshd on web01.example.com"}},
		{name: "ban html", got: ban.HTML, contains: []string{
			`lang="en"`, `border-top:3px solid ` + emailAccentBan,
			"Fail2ban banned 203.0.113.9 in the sshd jail on web01.example.com.",
			"2026-11-27 14:02:52 CET (UTC+01:00)", "<b>203.0.113.9</b>", "AS64500", "Full WHOIS record",
			`href="https://fail2ban.example.com"`,
		}, absent: []string{"border-radius", "box-shadow", "gradient", "<img", "@import", "display:flex", "display:grid"}},
		{name: "ban text", got: ban.Text, contains: []string{
			"Fail2ban banned 203.0.113.9 in the sshd jail on web01.example.com.\n\nIP address ",
			"\n* Nov 27 sshd: Failed password for root from 203.0.113.9 port 22\n",
			"\n  Nov 27 sshd: Accepted publickey",
			"\n-- \nSent by Fail2ban-UI at https://fail2ban.example.com.\n",
		}},
		{name: "unban subject", got: unban.Subject, contains: []string{"[Fail2ban-UI] Entsperrt: 2001:db8::1 in nginx-http-auth auf web01.example.com"}},
		{name: "unban html", got: unban.HTML, contains: []string{`lang="de"`, emailAccentUnban, "WHOIS-Daten wurden", "Fail2ban-UI</span> auf web01"},
			absent: []string{"Land", "Relevante Logs", "<a href"}},
		{name: "test subject", got: test.Subject, contains: []string{"[Fail2ban-UI] Test email from fail2ban.example.com"}},
		{name: "test html", got: test.HTML, contains: []string{emailAccentTest, "smtp.example.com:587", "STARTTLS", "f2b@example.com"},
			absent: []string{"WHOIS", "log excerpts"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, want := range tt.contains {
				if !strings.Contains(tt.got, want) {
					t.Errorf("missing %q", want)
				}
			}
			for _, bad := range tt.absent {
				if strings.Contains(tt.got, bad) {
					t.Errorf("unexpected %q", bad)
				}
			}
		})
	}
}

func TestFormatFromHeader(t *testing.T) {
	tests := map[string]string{
		"alerts@example.com":               `"Fail2ban-UI" <alerts@example.com>`,
		"Ops Team <alerts@example.com>":    `"Ops Team" <alerts@example.com>`,
		"not an address\r\nBcc: x@example": "not an addressBcc: x@example",
	}
	for in, want := range tests {
		if got := formatFromHeader(in); got != want {
			t.Errorf("formatFromHeader(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNewMessageID(t *testing.T) {
	for from, domain := range map[string]string{"alerts@example.com": "@example.com>", "broken": "@fail2ban-ui.invalid>"} {
		id := newMessageID(from, emailTestTime)
		if strings.Count(id, "@") != 1 || !strings.HasPrefix(id, "<") || !strings.HasSuffix(id, domain) {
			t.Errorf("newMessageID(%q) = %q", from, id)
		}
	}
	first := newMessageID("a@example.com", emailTestTime)
	second := newMessageID("a@example.com", emailTestTime)
	if first == second {
		t.Error("message IDs must be unique")
	}
}

func TestBuildMIMEMessage(t *testing.T) {
	longLine := strings.Repeat("A", 3000)
	email := alertEmail{
		Subject: "[Fail2ban-UI] Banned 203.0.113.9 in sshd\r\nBcc: attacker@example.com",
		HTML:    "<p>Grüezi " + longLine + "</p>",
		Text:    "Grüezi\n" + longLine + "\n.\n",
		Event:   "ban",
	}
	raw, err := buildMIMEMessage("alerts@example.com", []string{"a@example.com", "b@example.com"}, email, emailTestTime)
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(string(raw), "\r\n") {
		if len(line) > 998 {
			t.Fatalf("line %d has %d characters", i, len(line))
		}
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := msg.Header["Bcc"]; ok {
		t.Fatal("subject injected a header")
	}
	for name, want := range map[string]string{
		"From":                     `"Fail2ban-UI" <alerts@example.com>`,
		"To":                       "a@example.com, b@example.com",
		"Auto-Submitted":           "auto-generated",
		"X-Auto-Response-Suppress": "All",
		"X-Fail2ban-UI-Event":      "ban",
		"Date":                     "Fri, 27 Nov 2026 14:02:52 +0100",
	} {
		if got := msg.Header.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	mediaType, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/alternative" {
		t.Fatalf("Content-Type = %q (%v)", msg.Header.Get("Content-Type"), err)
	}
	reader := multipart.NewReader(msg.Body, params["boundary"])
	var parts []string
	for {
		part, err := reader.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if part.Header.Get("Content-Transfer-Encoding") != "quoted-printable" {
			t.Fatalf("part %q is not quoted-printable", part.Header.Get("Content-Type"))
		}
		body, err := io.ReadAll(quotedprintable.NewReader(part))
		if err != nil {
			t.Fatal(err)
		}
		parts = append(parts, part.Header.Get("Content-Type")+"|"+strings.ReplaceAll(string(body), "\r\n", "\n"))
	}
	want := []string{`text/plain; charset="UTF-8"|` + email.Text, `text/html; charset="UTF-8"|` + email.HTML}
	if !reflect.DeepEqual(parts, want) {
		t.Fatalf("parts differ:\n got %.200q\nwant %.200q", parts, want)
	}

	htmlOnly, err := buildMIMEMessage("alerts@example.com", []string{"a@example.com"}, alertEmail{Subject: "s", HTML: "<p>x</p>"}, emailTestTime)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(htmlOnly, []byte("Content-Type: text/html; charset=\"UTF-8\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n<p>x</p>")) {
		t.Fatalf("HTML-only message has an unexpected layout:\n%s", htmlOnly)
	}
}

func TestGetEmailStyle(t *testing.T) {
	for value, want := range map[string]string{
		"":        "modern",
		"modern":  "modern",
		"classic": "classic",
		"minimal": "minimal",
		"Minimal": "modern",
		"unknown": "modern",
	} {
		t.Setenv("emailStyle", value)
		if got := getEmailStyle(); got != want {
			t.Errorf("emailStyle=%q: got %q, want %q", value, got, want)
		}
	}
}
