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
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"log"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/swissmakers/fail2ban-ui/internal/config"
	"github.com/swissmakers/fail2ban-ui/internal/enrichment"
	"github.com/swissmakers/fail2ban-ui/internal/shared"
)

var (
	httpQuotedStatusPattern = regexp.MustCompile(`"[^"]*"\s+(\d{3})\b`)
	httpPlainStatusPattern  = regexp.MustCompile(`\s(\d{3})\s+(?:\d+|-)`)
	messageIDDomainPattern  = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)
	suspiciousLogIndicators = []string{
		"select ",
		"union ",
		"/etc/passwd",
		"/xmlrpc.php",
		"/wp-admin",
		"/cgi-bin",
		"cmd=",
		"wget",
		"curl ",
		"nslookup",
		"content-length: 0",
		"${",
	}
	localeCache     = make(map[string]map[string]string)
	localeCacheLock sync.RWMutex
)

type emailDetail struct {
	Label string
	Value string
	Mono  bool
}

// Filters relevant logs for the email alert to show relevant lines.
func filterRelevantLogs(logs, ip string, maxLines int) string {
	if logs == "" {
		return ""
	}
	if maxLines <= 0 {
		maxLines = 50
	}
	lines := strings.Split(logs, "\n")
	if len(lines) <= maxLines {
		return logs
	}
	// Priority patterns to identify relevant log lines
	priorityPatterns := []string{
		"denied", "deny", "forbidden", "unauthorized", "failed", "failure",
		"error", "403", "404", "401", "500", "502", "503",
		"invalid", "rejected", "blocked", "ban",
	}
	type scoredLine struct {
		line  string
		score int
		index int
	}
	scored := make([]scoredLine, len(lines))
	for i, line := range lines {
		lineLower := strings.ToLower(line)
		score := 0

		if strings.Contains(line, ip) {
			score += 10
		}
		for _, pattern := range priorityPatterns {
			if strings.Contains(lineLower, pattern) {
				score += 5
			}
		}
		score += (len(lines) - i) / 10
		scored[i] = scoredLine{
			line:  line,
			score: score,
			index: i,
		}
	}
	sort.SliceStable(scored, func(i, j int) bool {
		return scored[i].score > scored[j].score
	})
	selected := scored[:maxLines]
	sort.SliceStable(selected, func(i, j int) bool {
		return selected[i].index < selected[j].index
	})
	result := make([]string, len(selected))
	for i, s := range selected {
		result[i] = s.line
	}
	filtered := []string{}
	lastLine := ""
	for _, line := range result {
		if line != lastLine {
			filtered = append(filtered, line)
			lastLine = line
		}
	}
	return strings.Join(filtered, "\n")
}

// =========================================================================
//  Email Alerts and SMTP
// =========================================================================

// loadLocale returns cached translations for the given language, loading from disk if needed.
func loadLocale(lang string) (map[string]string, error) {
	localeCacheLock.RLock()
	if cached, ok := localeCache[lang]; ok {
		localeCacheLock.RUnlock()
		return cached, nil
	}
	localeCacheLock.RUnlock()

	data, err := fs.ReadFile(LocalesFS, lang+".json")
	if err != nil {
		// Falls back to English if the locale file is not found
		if lang != "en" {
			return loadLocale("en")
		}
		return nil, fmt.Errorf("failed to read locale file: %w", err)
	}

	var translations map[string]string
	if err := json.Unmarshal(data, &translations); err != nil {
		return nil, fmt.Errorf("failed to parse locale file: %w", err)
	}

	localeCacheLock.Lock()
	localeCache[lang] = translations
	localeCacheLock.Unlock()

	return translations, nil
}

// Resolves a translation key, falling back to English.
func getEmailTranslation(lang, key string) string {
	translations, err := loadLocale(lang)
	if err != nil {
		if lang != "en" {
			translations, err = loadLocale("en")
			if err != nil {
				return key
			}
		} else {
			return key
		}
	}

	if translation, ok := translations[key]; ok {
		return translation
	}

	if lang != "en" {
		enTranslations, err := loadLocale("en")
		if err == nil {
			if enTranslation, ok := enTranslations[key]; ok {
				return enTranslation
			}
		}
	}
	return key
}

// Reads the email template style from environment variable (default: "modern").
func getEmailStyle() string {
	switch os.Getenv("emailStyle") {
	case "classic":
		return "classic"
	case "minimal":
		return "minimal"
	}
	return "modern"
}

// Formats the From header and adds the product name as display name when the address has none.
func formatFromHeader(from string) string {
	addr, err := mail.ParseAddress(from)
	if err != nil {
		return sanitizeHeaderValue(from)
	}
	if addr.Name == "" {
		addr.Name = "Fail2ban-UI"
	}
	return sanitizeHeaderValue(addr.String())
}

// Builds a Message-ID with one "@" as RFC 5322 requires, using the sender's domain.
func newMessageID(from string, now time.Time) string {
	domain := "fail2ban-ui.invalid"
	if addr, err := mail.ParseAddress(from); err == nil {
		if _, d, ok := strings.Cut(addr.Address, "@"); ok && messageIDDomainPattern.MatchString(d) {
			domain = d
		}
	}
	random := make([]byte, 8)
	_, _ = rand.Read(random)
	return fmt.Sprintf("<%d.%s@%s>", now.UnixNano(), hex.EncodeToString(random), domain)
}

// Writes body as quoted-printable, which keeps every line under the SMTP limit of 998 characters.
func writeQuotedPrintable(w io.Writer, body string) error {
	qp := quotedprintable.NewWriter(w)
	if _, err := qp.Write([]byte(body)); err != nil {
		return err
	}
	return qp.Close()
}

// Writes the parts one after another, without joining them into one string first.
func writeStrings(w io.StringWriter, parts ...string) {
	for _, part := range parts {
		w.WriteString(part)
	}
}

// Builds the complete message: headers plus an HTML part, or a text and an HTML alternative.
func buildMIMEMessage(from string, recipients []string, msg alertEmail, now time.Time) ([]byte, error) {
	var b bytes.Buffer
	header := func(name, value string) {
		writeStrings(&b, name, ": ", value, "\r\n")
	}
	header("From", formatFromHeader(from))
	// Build the To header with all recipients, comma-space separated
	header("To", sanitizeHeaderValue(strings.Join(recipients, ", ")))
	header("Subject", mime.QEncoding.Encode("UTF-8", msg.Subject))
	header("Date", now.Format(time.RFC1123Z))
	header("Message-ID", newMessageID(from, now))
	header("MIME-Version", "1.0")
	// Tells auto-responders (RFC 3834) and Exchange not to answer the alert.
	header("Auto-Submitted", "auto-generated")
	header("X-Auto-Response-Suppress", "All")
	if msg.Event != "" {
		header("X-Fail2ban-UI-Event", sanitizeHeaderValue(msg.Event))
	}
	if msg.Text == "" {
		header("Content-Type", `text/html; charset="UTF-8"`)
		header("Content-Transfer-Encoding", "quoted-printable")
		b.WriteString("\r\n")
		if err := writeQuotedPrintable(&b, msg.HTML); err != nil {
			return nil, err
		}
		return b.Bytes(), nil
	}
	mw := multipart.NewWriter(&b)
	header("Content-Type", `multipart/alternative; boundary="`+mw.Boundary()+`"`)
	b.WriteString("\r\n")
	for _, part := range []struct{ contentType, body string }{
		{`text/plain; charset="UTF-8"`, msg.Text},
		{`text/html; charset="UTF-8"`, msg.HTML},
	} {
		w, err := mw.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {part.contentType},
			"Content-Transfer-Encoding": {"quoted-printable"},
		})
		if err != nil {
			return nil, err
		}
		if err := writeQuotedPrintable(w, part.body); err != nil {
			return nil, err
		}
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Connects to the SMTP server and delivers a single message.
func sendEmail(to string, email alertEmail, settings config.AppSettings) error {
	recipients := shared.SplitCommaList(to)
	if len(recipients) == 0 {
		return errors.New("no recipients configured")
	}

	needsAuth := settings.SMTP.AuthMethod != "none"
	if settings.SMTP.Host == "" || settings.SMTP.From == "" || (needsAuth && (settings.SMTP.Username == "" || settings.SMTP.Password == "")) {
		err := errors.New("SMTP settings are incomplete. Please configure all required fields")
		log.Printf("ERROR: sendEmail validation failed: %v (Host: %q, Username: %q, From: %q)", err, settings.SMTP.Host, settings.SMTP.Username, settings.SMTP.From)
		return err
	}

	if settings.SMTP.Port <= 0 || settings.SMTP.Port > 65535 {
		err := errors.New("SMTP port must be between 1 and 65535")
		log.Printf("ERROR: sendEmail validation failed: %v (Port: %d)", err, settings.SMTP.Port)
		return err
	}

	msg, err := buildMIMEMessage(settings.SMTP.From, recipients, email, time.Now())
	if err != nil {
		return fmt.Errorf("failed to build message: %w", err)
	}

	smtpHost := settings.SMTP.Host
	smtpPort := settings.SMTP.Port
	smtpAddr := net.JoinHostPort(smtpHost, fmt.Sprintf("%d", smtpPort))

	tlsConfig := &tls.Config{
		ServerName:         smtpHost,
		InsecureSkipVerify: settings.SMTP.InsecureSkipVerify,
	}

	authMethod := settings.SMTP.AuthMethod
	if authMethod == "" {
		authMethod = "auto"
	}
	auth, err := getSMTPAuth(settings.SMTP.Username, settings.SMTP.Password, authMethod, smtpHost)
	if err != nil {
		log.Printf("ERROR: sendEmail: failed to create SMTP auth (method: %q): %v", authMethod, err)
		return fmt.Errorf("failed to create SMTP auth: %w", err)
	}
	log.Printf("sendEmail: Using SMTP auth method: %q, host: %s, port: %d, useTLS: %v, insecureSkipVerify: %v", authMethod, smtpHost, smtpPort, settings.SMTP.UseTLS, settings.SMTP.InsecureSkipVerify)

	// Port 465 uses implicit TLS (SMTPS); all other ports use plain SMTP with optional STARTTLS.
	useImplicitTLS, useSTARTTLS := smtpTLSMode(smtpPort, settings.SMTP.UseTLS)
	if smtpPlaintextAuth(settings.SMTP) {
		log.Printf("WARNING: sendEmail: SMTP credentials for %s are sent over an unencrypted connection; enable TLS", smtpHost)
	}

	var client *smtp.Client

	if useImplicitTLS {
		conn, err := tls.Dial("tcp", smtpAddr, tlsConfig)
		if err != nil {
			return fmt.Errorf("failed to connect via TLS: %w", err)
		}
		defer conn.Close()

		client, err = smtp.NewClient(conn, smtpHost)
		if err != nil {
			return fmt.Errorf("failed to create SMTP client: %w", err)
		}
	} else {
		conn, err := net.DialTimeout("tcp", smtpAddr, 30*time.Second)
		if err != nil {
			return fmt.Errorf("failed to connect to SMTP server: %w", err)
		}
		defer conn.Close()

		client, err = smtp.NewClient(conn, smtpHost)
		if err != nil {
			return fmt.Errorf("failed to create SMTP client: %w", err)
		}

		if useSTARTTLS {
			if err := client.StartTLS(tlsConfig); err != nil {
				return fmt.Errorf("failed to start TLS: %w", err)
			}
		}
	}

	defer client.Close()

	if auth != nil {
		if err := client.Auth(auth); err != nil {
			log.Printf("ERROR: sendEmail: SMTP authentication failed: %v", err)
			return fmt.Errorf("SMTP authentication failed: %w", err)
		}
		log.Printf("sendEmail: SMTP authentication successful")
	}

	err = sendSMTPMessage(client, settings.SMTP.From, recipients, msg)
	if err != nil {
		log.Printf("ERROR: sendEmail: Failed to send message: %v", err)
		return err
	}
	if err := client.Quit(); err != nil {
		log.Printf("WARNING: sendEmail: QUIT after accepted message failed: %v", err)
	}
	log.Printf("sendEmail: Successfully sent email to %s", strings.Join(recipients, ", "))
	return nil
}

// Sends the actual message
// Performs the MAIL/RCPT/DATA sequence on an open SMTP connection.
func sendSMTPMessage(client *smtp.Client, from string, recipients []string, msg []byte) error {
	if err := client.Mail(from); err != nil {
		return fmt.Errorf("failed to set sender: %w", err)
	}
	for _, r := range recipients {
		if err := client.Rcpt(r); err != nil {
			return fmt.Errorf("failed to set recipient %q: %w", r, err)
		}
	}
	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("failed to start data command: %w", err)
	}
	if _, err = wc.Write(msg); err != nil {
		wc.Close()
		return fmt.Errorf("failed to write email content: %w", err)
	}
	// Close sends the final dot and returns the server's verdict on the message.
	if err := wc.Close(); err != nil {
		return fmt.Errorf("server rejected message: %w", err)
	}
	return nil
}

// Reports whether configured credentials would travel over an unencrypted connection to a remote relay.
func smtpPlaintextAuth(s config.SMTPSettings) bool {
	method := strings.ToLower(strings.TrimSpace(s.AuthMethod))
	// CRAM-MD5 sends only a keyed digest, never the password.
	if method == "none" || method == "cram-md5" || s.Username == "" || s.Password == "" {
		return false
	}
	implicitTLS, startTLS := smtpTLSMode(s.Port, s.UseTLS)
	if implicitTLS || startTLS {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(s.Host))
	if host == "localhost" {
		return false
	}
	ip := net.ParseIP(host)
	return ip == nil || !ip.IsLoopback()
}

// Reports whether the email provider has the fields needed to deliver a message.
func emailConfigured(s config.AppSettings) bool {
	return strings.TrimSpace(s.Destemail) != "" && strings.TrimSpace(s.SMTP.Host) != "" && strings.TrimSpace(s.SMTP.From) != ""
}

// Builds paragraph-based details for the classic email template.
func renderClassicEmailDetails(details []emailDetail) string {
	return renderDetailRows(details, "label", `<p>No metadata available.</p>`)
}

// Renders the original email template layout.
func buildClassicEmailBody(title, intro string, details []emailDetail, whoisHTML, logsHTML, whoisTitle, logsTitle, footerText, supportEmail string) string {
	detailRows := renderClassicEmailDetails(details)
	year := time.Now().Year()
	return fmt.Sprintf(`<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%s</title>
<style>
    body { font-family: Arial, sans-serif; background-color: #f4f4f4; margin: 0; padding: 0; }
    .container { max-width: 600px; margin: 20px auto; background: #ffffff; padding: 20px; border-radius: 8px; box-shadow: 0px 2px 4px rgba(0,0,0,0.1); }
    .header { text-align: center; padding-bottom: 10px; border-bottom: 2px solid #005DE0; }
    .header img { max-width: 150px; }
    .header h2 { color: #005DE0; margin: 10px 0; font-size: 24px; }
    .content { padding: 15px; }
    .details { background: #f9f9f9; padding: 15px; border-left: 4px solid #5579f8; margin-bottom: 10px; }
    .footer { text-align: center; color: #888; font-size: 12px; padding-top: 10px; border-top: 1px solid #ddd; margin-top: 15px; }
    .footer a { color: #005DE0; text-decoration: none; }
    .footer a:hover { color: #0044b3; text-decoration: underline; }
    .label { font-weight: bold; color: #333; }
    a { color: #005DE0; text-decoration: none; }
    a:hover { color: #0044b3; text-decoration: underline; }
    pre {
        background: #222;
        color: #ddd;
        font-family: "Courier New", Courier, monospace;
        font-size: 12px;
        padding: 10px;
        border-radius: 5px;
        overflow-x: auto;
        white-space: pre-wrap;
    }
    @media screen and (max-width: 600px) {
        .container { width: 90%%; padding: 10px; }
        .header h2 { font-size: 20px; }
        .details p { font-size: 14px; }
        .footer { font-size: 10px; }
    }
</style>
</head>
<body>
    <div class="container">
        <div class="header">
            <img src="https://swissmakers.ch/wp-content/uploads/2023/09/cyber.png" alt="Swissmakers GmbH" width="150" />
            <h2>ALERT: %s</h2>
        </div>
        <div class="content">
            <p>%s</p>
            <div class="details">
                %s
            </div>
            <h3>%s</h3>
            %s
            <h3>%s</h3>
            %s
        </div>
        <div class="footer">
            <p>%s</p>
            <p>For security inquiries, contact <a href="mailto:%s">%s</a></p>
            <p>&copy; %d Swissmakers GmbH. All rights reserved.</p>
        </div>
    </div>
</body>
</html>`, html.EscapeString(title), html.EscapeString(title), html.EscapeString(intro), detailRows, html.EscapeString(whoisTitle), whoisHTML, html.EscapeString(logsTitle), logsHTML, html.EscapeString(footerText), html.EscapeString(supportEmail), html.EscapeString(supportEmail), year)
}

// Renders the LOTR-themed email template.
func buildLOTREmailBody(title, headline, intro string, details []emailDetail, whoisHTML, logsHTML, whoisTitle, logsTitle, footerText string) string {
	detailRows := renderEmailDetails(details)
	year := strconv.Itoa(time.Now().Year())
	return fmt.Sprintf(`<!DOCTYPE html>
<html>
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta http-equiv="X-UA-Compatible" content="IE=edge">
  <meta name="color-scheme" content="dark">
  <meta name="supported-color-schemes" content="dark">
  <title>%s</title>
  <style>
    body { margin:0; padding:0; background-color:#0b0c09; color:#ece2c6; font-family:Georgia, "Times New Roman", serif; line-height:1.6; -webkit-font-smoothing:antialiased; }
    .email-wrapper { width:100%%; padding:24px 10px; background-color:#0b0c09; }
    .email-container { max-width:640px; margin:0 auto; background-color:#14160f; border:1px solid #6b5a2e; border-radius:6px; overflow:hidden; text-align:left; }
    .email-header { background-color:#110f09; background-image:linear-gradient(180deg, #221c0f 0%%, #0f0d08 100%%); padding:34px 28px 28px; text-align:center; border-bottom:1px solid #3d3420; }
    .email-header-brand { margin:0 0 14px; font-size:11px; letter-spacing:0.45em; text-transform:uppercase; color:#c9a24d; font-family:Cinzel, "Trajan Pro", Georgia, serif; }
    .email-ornament { margin:0; font-size:14px; letter-spacing:0.3em; color:#8a6a24; font-family:Georgia, serif; }
    .email-header-title { margin:14px 0; font-size:34px; font-weight:700; line-height:1.15; letter-spacing:0.12em; color:#e6c779; text-shadow:0 0 18px rgba(230,199,121,0.35); font-family:Cinzel, "Trajan Pro", Georgia, serif; }
    .email-body { padding:34px 28px; background-color:#14160f; color:#ece2c6; }
    .email-intro { margin:0 0 26px; font-size:17px; line-height:1.75; font-style:italic; text-align:center; color:#ece2c6; }
    .email-details-wrapper { background-color:#0f110c; border:1px solid #3d3420; border-left:3px solid #c9a24d; border-radius:4px; padding:20px 22px; margin:0 0 30px; }
    .email-details-wrapper p { margin:10px 0; font-size:15px; line-height:1.6; color:#ece2c6; }
    .email-details-wrapper p:first-child { margin-top:0; }
    .email-details-wrapper p:last-child { margin-bottom:0; }
    .email-detail-label { font-weight:700; color:#e6c779; margin-right:6px; font-family:Cinzel, "Trajan Pro", Georgia, serif; }
    .email-section { margin:30px 0 0; }
    .email-section-title { margin:0 0 14px; padding-bottom:8px; font-size:13px; font-weight:700; letter-spacing:0.22em; text-transform:uppercase; color:#c9a24d; border-bottom:1px solid #3d3420; font-family:Cinzel, "Trajan Pro", Georgia, serif; }
    .email-terminal { margin:0; padding:16px 18px; background-color:#080907; color:#e3d9bd; border:1px solid #3d3420; border-radius:4px; font-family:"Courier New", Courier, monospace; font-size:12px; line-height:1.65; white-space:pre-wrap; word-break:break-word; overflow-x:auto; }
    .email-log-stack { padding:12px; background-color:#080907; border:1px solid #3d3420; border-radius:4px; }
    .email-log-line { margin:0 0 6px; padding:7px 10px; background-color:#11130e; color:#d9cfb2; border-left:2px solid #6b5a2e; border-radius:3px; font-family:"Courier New", Courier, monospace; font-size:12px; line-height:1.55; word-break:break-word; }
    .email-log-line:last-child { margin-bottom:0; }
    .email-log-line-alert { background-color:#2a110c; color:#ffb08a; border-left-color:#d9481f; }
    .email-muted { margin:0; color:#a99d82; font-size:14px; line-height:1.6; font-style:italic; }
    .email-footer { padding:24px 28px; background-color:#0f110c; border-top:1px solid #3d3420; text-align:center; }
    .email-footer-text { margin:0 0 8px; font-size:13px; font-weight:600; letter-spacing:0.06em; color:#c9a24d; font-family:Cinzel, "Trajan Pro", Georgia, serif; }
    .email-footer-copyright { margin:0; font-size:11px; color:#7c7461; }
    a { color:#e6c779; text-decoration:underline; }
    @media only screen and (max-width:600px) {
      .email-wrapper { padding:12px 6px; }
      .email-header { padding:28px 18px 22px; }
      .email-header-title { font-size:26px; letter-spacing:0.08em; }
      .email-body { padding:26px 18px; }
      .email-intro { font-size:16px; }
      .email-details-wrapper { padding:16px; }
      .email-footer { padding:20px 16px; }
    }
  </style>
</head>
<body bgcolor="#0b0c09">
  <table role="presentation" width="100%%" cellpadding="0" cellspacing="0" border="0" bgcolor="#0b0c09">
    <tr>
      <td align="center" bgcolor="#0b0c09">
        <div class="email-wrapper">
          <div class="email-container">
            <div class="email-header">
              <p class="email-header-brand">Middle-earth Security</p>
              <p class="email-ornament">&#10022; &#9472;&#9472;&#9472; &#10070; &#9472;&#9472;&#9472; &#10022;</p>
              <h1 class="email-header-title">%s</h1>
              <p class="email-ornament">&#10022; &#9472;&#9472;&#9472; &#10070; &#9472;&#9472;&#9472; &#10022;</p>
            </div>
            <div class="email-body">
              <p class="email-intro">%s</p>
              <div class="email-details-wrapper">
                %s
              </div>
              <div class="email-section">
                <p class="email-section-title">%s</p>
                %s
              </div>
              <div class="email-section">
                <p class="email-section-title">%s</p>
                %s
              </div>
            </div>
            <div class="email-footer">
              <p class="email-footer-text">%s</p>
              <p class="email-footer-copyright">&copy; %s Swissmakers GmbH. All rights reserved.</p>
            </div>
          </div>
        </div>
      </td>
    </tr>
  </table>
</body>
</html>`, html.EscapeString(title), html.EscapeString(headline), html.EscapeString(intro), detailRows, html.EscapeString(whoisTitle), whoisHTML, html.EscapeString(logsTitle), logsHTML, html.EscapeString(footerText), year)
}

// Colours, fonts and fixed strings of the minimal template; the accent colour marks the kind of event.
const (
	emailAccentBan   = "#b42318"
	emailAccentUnban = "#1a7f37"
	emailAccentTest  = "#6e7781"
	emailTextColor   = "#1f2328"
	emailMutedColor  = "#59636e"
	emailRuleColor   = "#d1d9e0"
	emailCodeBg      = "#f6f8fa"
	emailFontStack   = "'Segoe UI',Helvetica,Arial,sans-serif"
	emailMonoStack   = "Consolas,Menlo,'Liberation Mono','Courier New',monospace"
	emailSubjectTag  = "[Fail2ban-UI] "
	emailLogMarker   = "*"
)

// Content of one email in the minimal template, rendered as HTML and as plain text.
type emailContent struct {
	Lang           string
	Accent         string
	Summary        string
	Facts          []emailDetail
	IP             string
	LogsTitle      string
	LogsNote       string
	Logs           string
	NoLogs         string
	WhoisTitle     string
	WhoisFacts     []emailDetail
	WhoisFullTitle string
	WhoisFull      string
	NoWhois        string
	SentBy         string
	URL            string
	Reason         string
}

// Subject, bodies and event name of one outgoing email.
type alertEmail struct {
	Subject string
	HTML    string
	Text    string
	Event   string
}

// Where the sending Fail2ban-UI instance can be reached, for the footer and the test subject.
type emailInstance struct {
	URL  string
	Host string
}

// Resolves the sending instance from the settings and the host name of this machine.
func currentEmailInstance(settings config.AppSettings) emailInstance {
	hostname, _ := os.Hostname()
	return resolveEmailInstance(settings.CallbackURL, hostname)
}

// Uses the callback URL as link when recipients can reach it, else names the host the UI runs on.
func resolveEmailInstance(callbackURL, osHostname string) emailInstance {
	inst := emailInstance{Host: osHostname}
	u, err := url.Parse(strings.TrimSpace(callbackURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return inst
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); (ip != nil && ip.IsLoopback()) || strings.EqualFold(host, "localhost") {
		return inst
	}
	return emailInstance{URL: u.String(), Host: host}
}

// Replaces {name} tokens in a translation in one pass, so values cannot inject further tokens.
func fillEmailTemplate(tpl string, values map[string]string) string {
	var b strings.Builder
	for {
		start := strings.IndexByte(tpl, '{')
		if start < 0 {
			b.WriteString(tpl)
			return b.String()
		}
		end := strings.IndexByte(tpl[start:], '}')
		if end < 0 {
			b.WriteString(tpl)
			return b.String()
		}
		name := tpl[start+1 : start+end]
		b.WriteString(tpl[:start])
		if v, ok := values[name]; ok {
			b.WriteString(v)
		} else {
			b.WriteString(tpl[start : start+end+1])
		}
		tpl = tpl[start+end+1:]
	}
}

// Shortens s to max runes so a hostile value cannot stretch the subject header.
func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}

// Builds a subject such as "[Fail2ban-UI] Banned 203.0.113.9 in sshd on web01".
func emailSubject(tpl, ip, jail, host string) string {
	return emailSubjectTag + fillEmailTemplate(tpl, map[string]string{
		"ip":   truncateRunes(ip, 64),
		"jail": truncateRunes(jail, 64),
		"host": truncateRunes(host, 100),
	})
}

// Formats the event time with its zone, for example "2026-11-27 14:02:52 CET (UTC+01:00)".
func formatEmailTime(t time.Time) string {
	name, offset := t.Zone()
	if offset == 0 {
		return t.UTC().Format("2006-01-02 15:04:05") + " UTC"
	}
	// Zones without an abbreviation report their offset as name, which would appear twice.
	if name == "" || name[0] == '+' || name[0] == '-' {
		return t.Format("2006-01-02 15:04:05 (UTC-07:00)")
	}
	return t.Format("2006-01-02 15:04:05 MST (UTC-07:00)")
}

// Converts a locale name such as "de_ch" to an HTML language tag.
func emailLangTag(lang string) string {
	tag := strings.ReplaceAll(lang, "_", "-")
	if base, region, ok := strings.Cut(tag, "-"); ok {
		return strings.ToLower(base) + "-" + strings.ToUpper(region)
	}
	if tag == "" {
		return "en"
	}
	return strings.ToLower(tag)
}

// Reports whether c may belong to an IP address, used to find the address as a whole token.
func isIPTokenByte(c byte) bool {
	return c == '.' || c == ':' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// Returns the byte offsets of every whole-token occurrence of ip in line.
func ipTokenSpans(line, ip string) [][2]int {
	if ip == "" {
		return nil
	}
	var spans [][2]int
	for from := 0; from < len(line); {
		i := strings.Index(line[from:], ip)
		if i < 0 {
			break
		}
		start, end := from+i, from+i+len(ip)
		before := start == 0 || !isIPTokenByte(line[start-1])
		after := end == len(line) || !isIPTokenByte(line[end])
		// A trailing dot ends a sentence, not an address.
		if !after && line[end] == '.' && (end+1 == len(line) || !isIPTokenByte(line[end+1])) {
			after = true
		}
		if before && after {
			spans = append(spans, [2]int{start, end})
		}
		from = start + 1
	}
	return spans
}

// Escapes a log line and sets every occurrence of ip in bold.
func markIPInLogLine(line, ip string) string {
	spans := ipTokenSpans(line, ip)
	if len(spans) == 0 {
		return html.EscapeString(line)
	}
	var b strings.Builder
	last := 0
	for _, s := range spans {
		b.WriteString(html.EscapeString(line[last:s[0]]))
		b.WriteString("<b>")
		b.WriteString(html.EscapeString(line[s[0]:s[1]]))
		b.WriteString("</b>")
		last = s[1]
	}
	b.WriteString(html.EscapeString(line[last:]))
	return b.String()
}

// Splits captured log text into non-empty lines.
func emailLogLines(logs string) []string {
	var lines []string
	for line := range strings.SplitSeq(logs, "\n") {
		line = strings.TrimRight(line, "\r \t")
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// Drops comment lines and repeated blank lines from a WHOIS record.
func cleanWhoisForEmail(whois string) string {
	var out []string
	blank := true
	for line := range strings.SplitSeq(whois, "\n") {
		line = strings.TrimRight(line, "\r \t")
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "%") {
			continue
		}
		if trimmed == "" {
			if !blank {
				out = append(out, "")
			}
			blank = true
			continue
		}
		out = append(out, line)
		blank = false
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

// Picks the WHOIS fields a responder needs: network, name, owner, country, AS number and abuse contact.
func whoisKeyFacts(whois, lang string) []emailDetail {
	fields := enrichment.ParseWhois(whois)
	get := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := fields[k].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	asn := get("whois.asn")
	if asn != "" {
		asn = "AS" + asn
	}
	facts := []emailDetail{
		{Label: getEmailTranslation(lang, "email.whois.network"), Value: get("whois.cidr", "whois.net_range"), Mono: true},
		{Label: getEmailTranslation(lang, "email.whois.net_name"), Value: get("whois.net_name")},
		{Label: getEmailTranslation(lang, "email.whois.organisation"), Value: get("whois.org_name", "whois.org_id")},
		{Label: getEmailTranslation(lang, "email.ban.details.country"), Value: get("whois.country")},
		{Label: getEmailTranslation(lang, "email.whois.asn"), Value: asn},
		{Label: getEmailTranslation(lang, "email.whois.abuse"), Value: get("whois.abuse_email")},
	}
	return nonEmptyDetails(facts)
}

// Removes rows without a value.
func nonEmptyDetails(details []emailDetail) []emailDetail {
	out := details[:0:0]
	for _, d := range details {
		if strings.TrimSpace(d.Value) != "" {
			out = append(out, d)
		}
	}
	return out
}

// Fills the parts that the ban and unban emails share.
func eventEmailContent(lang, accent, summaryKey, ip, jail, hostname, whois string, facts []emailDetail, inst emailInstance) emailContent {
	host := hostname
	if host == "" {
		host = "-"
	}
	c := emailContent{
		Lang:    lang,
		Accent:  accent,
		Summary: fillEmailTemplate(getEmailTranslation(lang, summaryKey), map[string]string{"ip": ip, "jail": jail, "host": host}),
		Facts:   nonEmptyDetails(facts),
		IP:      ip,

		WhoisTitle:     getEmailTranslation(lang, "email.whois.summary_title"),
		WhoisFacts:     whoisKeyFacts(whois, lang),
		WhoisFullTitle: getEmailTranslation(lang, "email.whois.full_title"),
		WhoisFull:      cleanWhoisForEmail(whois),
		NoWhois:        getEmailTranslation(lang, "email.whois.no_data"),
	}
	setEmailFooter(&c, inst)
	return c
}

// Fills the footer that names the sending instance and the reason for the email.
func setEmailFooter(c *emailContent, inst emailInstance) {
	if inst.URL != "" {
		c.SentBy = getEmailTranslation(c.Lang, "email.footer.sent_by_url")
		c.URL = inst.URL
	} else {
		c.SentBy = fillEmailTemplate(getEmailTranslation(c.Lang, "email.footer.sent_by_host"), map[string]string{"host": inst.Host})
	}
	c.Reason = getEmailTranslation(c.Lang, "email.footer.reason")
}

// Builds the ban email of the minimal template.
func composeBanEmail(lang, ip, jail, hostname, failures, whois, logs, country string, at time.Time, inst emailInstance) alertEmail {
	facts := []emailDetail{
		{Label: getEmailTranslation(lang, "email.field.ip"), Value: ip, Mono: true},
		{Label: getEmailTranslation(lang, "email.ban.details.jail"), Value: jail},
		{Label: getEmailTranslation(lang, "email.ban.details.hostname"), Value: hostname},
		{Label: getEmailTranslation(lang, "email.ban.details.country"), Value: country},
		{Label: getEmailTranslation(lang, "email.ban.details.failed_attempts"), Value: failures},
		{Label: getEmailTranslation(lang, "email.field.time"), Value: formatEmailTime(at)},
	}
	c := eventEmailContent(lang, emailAccentBan, "email.ban.summary", ip, jail, hostname, whois, facts, inst)
	c.LogsTitle = getEmailTranslation(lang, "email.ban.logs_title")
	c.LogsNote = fillEmailTemplate(getEmailTranslation(lang, "email.ban.logs_note"), map[string]string{"ip": ip, "marker": emailLogMarker})
	c.Logs = logs
	c.NoLogs = getEmailTranslation(lang, "email.logs.no_data")
	return alertEmail{
		Subject: emailSubject(getEmailTranslation(lang, "email.subject.ban"), ip, jail, hostname),
		HTML:    buildMinimalEmailBody(c),
		Text:    buildPlainTextEmailBody(c),
		Event:   "ban",
	}
}

// Builds the unban email of the minimal template.
func composeUnbanEmail(lang, ip, jail, hostname, whois, country string, at time.Time, inst emailInstance) alertEmail {
	facts := []emailDetail{
		{Label: getEmailTranslation(lang, "email.field.ip"), Value: ip, Mono: true},
		{Label: getEmailTranslation(lang, "email.unban.details.jail"), Value: jail},
		{Label: getEmailTranslation(lang, "email.unban.details.hostname"), Value: hostname},
		{Label: getEmailTranslation(lang, "email.unban.details.country"), Value: country},
		{Label: getEmailTranslation(lang, "email.field.time"), Value: formatEmailTime(at)},
	}
	c := eventEmailContent(lang, emailAccentUnban, "email.unban.summary", ip, jail, hostname, whois, facts, inst)
	return alertEmail{
		Subject: emailSubject(getEmailTranslation(lang, "email.subject.unban"), ip, jail, hostname),
		HTML:    buildMinimalEmailBody(c),
		Text:    buildPlainTextEmailBody(c),
		Event:   "unban",
	}
}

// Describes the connection security of the SMTP settings, never the credentials.
func smtpSecurityFacts(s config.SMTPSettings, lang string) (encryption, auth string) {
	implicitTLS, startTLS := smtpTLSMode(s.Port, s.UseTLS)
	switch {
	case implicitTLS:
		encryption = "TLS (SMTPS)"
	case startTLS:
		encryption = "STARTTLS"
	default:
		encryption = getEmailTranslation(lang, "email.test.encryption.none")
	}
	if (implicitTLS || startTLS) && s.InsecureSkipVerify {
		encryption += ", " + getEmailTranslation(lang, "email.test.cert_not_verified")
	}
	method := strings.ToLower(strings.TrimSpace(s.AuthMethod))
	switch {
	case method == "none" || s.Username == "" || s.Password == "":
		auth = getEmailTranslation(lang, "email.test.auth.none")
	case method == "" || method == "auto":
		auth = "LOGIN"
	default:
		auth = strings.ToUpper(method)
	}
	return encryption, auth
}

// Builds the test email of the minimal template.
func composeTestEmail(lang, recipients string, s config.SMTPSettings, at time.Time, inst emailInstance) alertEmail {
	encryption, auth := smtpSecurityFacts(s, lang)
	c := emailContent{
		Lang:    lang,
		Accent:  emailAccentTest,
		Summary: fillEmailTemplate(getEmailTranslation(lang, "email.test.summary"), map[string]string{"host": inst.Host}),
		Facts: nonEmptyDetails([]emailDetail{
			{Label: getEmailTranslation(lang, "email.test.details.recipient"), Value: recipients},
			{Label: getEmailTranslation(lang, "email.test.details.smtp_server"), Value: net.JoinHostPort(s.Host, strconv.Itoa(s.Port)), Mono: true},
			{Label: getEmailTranslation(lang, "email.test.details.encryption"), Value: encryption},
			{Label: getEmailTranslation(lang, "email.test.details.auth"), Value: auth},
			{Label: getEmailTranslation(lang, "email.test.details.sender"), Value: s.From},
			{Label: getEmailTranslation(lang, "email.field.time"), Value: formatEmailTime(at)},
		}),
	}
	setEmailFooter(&c, inst)
	return alertEmail{
		Subject: emailSubject(getEmailTranslation(lang, "email.subject.test"), "", "", inst.Host),
		HTML:    buildMinimalEmailBody(c),
		Text:    buildPlainTextEmailBody(c),
		Event:   "test",
	}
}

// Escapes text and keeps the product name on one line.
func escapeEmailText(s string) string {
	return strings.ReplaceAll(html.EscapeString(s), "Fail2ban-UI", `<span style="white-space:nowrap;">Fail2ban-UI</span>`)
}

// Renders a two-column facts table with hairline row separators.
func renderEmailFacts(facts []emailDetail) string {
	var b strings.Builder
	b.WriteString(`<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;border-top:1px solid ` + emailRuleColor + `;" class="f2b-rule">`)
	for _, f := range facts {
		valueFont := emailFontStack
		if f.Mono {
			valueFont = emailMonoStack
		}
		fmt.Fprintf(&b, `<tr><td width="150" valign="top" class="f2b-rule f2b-muted f2b-label" style="width:150px;padding:6px 12px 6px 0;border-bottom:1px solid %s;font-family:%s;font-size:14px;line-height:20px;color:%s;">%s</td>`+
			`<td valign="top" class="f2b-rule f2b-text" style="padding:6px 0;border-bottom:1px solid %s;font-family:%s;font-size:14px;line-height:20px;color:%s;word-break:break-word;overflow-wrap:anywhere;">%s</td></tr>`,
			emailRuleColor, emailFontStack, emailMutedColor, html.EscapeString(f.Label),
			emailRuleColor, valueFont, emailTextColor, html.EscapeString(f.Value))
	}
	b.WriteString(`</table>`)
	return b.String()
}

// Renders log lines in a wrapping monospace block; lines that contain ip get a marker and the address in bold.
func renderEmailLogs(logs, ip string) string {
	var b strings.Builder
	b.WriteString(`<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" class="f2b-code" style="border-collapse:collapse;background-color:` + emailCodeBg + `;">`)
	for _, line := range emailLogLines(logs) {
		marker := "&nbsp;"
		if len(ipTokenSpans(line, ip)) > 0 {
			marker = `<b style="color:` + emailAccentBan + `;" class="f2b-marker">` + emailLogMarker + `</b>`
		}
		fmt.Fprintf(&b, `<tr><td width="18" valign="top" style="width:18px;padding:2px 0 2px 8px;font-family:%s;font-size:12px;line-height:18px;">%s</td>`+
			`<td valign="top" class="f2b-text" style="padding:2px 8px 2px 4px;font-family:%s;font-size:12px;line-height:18px;color:%s;white-space:pre-wrap;word-break:break-word;overflow-wrap:anywhere;">%s</td></tr>`,
			emailMonoStack, marker, emailMonoStack, emailTextColor, markIPInLogLine(line, ip))
	}
	b.WriteString(`</table>`)
	return b.String()
}

// Renders the minimal email template: plain tables, no background colors, no images.
func buildMinimalEmailBody(c emailContent) string {
	esc := html.EscapeString
	var body strings.Builder
	heading := func(title, note string) {
		fmt.Fprintf(&body, `<tr><td style="padding:24px 0 6px 0;font-family:%s;font-size:14px;line-height:20px;font-weight:bold;color:%s;" class="f2b-text">%s</td></tr>`, emailFontStack, emailTextColor, esc(title))
		if note != "" {
			fmt.Fprintf(&body, `<tr><td style="padding:0 0 6px 0;font-family:%s;font-size:13px;line-height:18px;color:%s;" class="f2b-muted">%s</td></tr>`, emailFontStack, emailMutedColor, esc(note))
		}
	}
	muted := func(text string) {
		fmt.Fprintf(&body, `<tr><td style="padding:0;font-family:%s;font-size:14px;line-height:20px;color:%s;" class="f2b-muted">%s</td></tr>`, emailFontStack, emailMutedColor, esc(text))
	}
	if len(c.Facts) > 0 {
		writeStrings(&body, `<tr><td style="padding:16px 0 0 0;">`, renderEmailFacts(c.Facts), `</td></tr>`)
	}
	if c.LogsTitle != "" {
		lines := emailLogLines(c.Logs)
		if len(lines) == 0 {
			heading(c.LogsTitle, "")
			muted(c.NoLogs)
		} else {
			heading(c.LogsTitle, c.LogsNote)
			writeStrings(&body, `<tr><td style="padding:0;">`, renderEmailLogs(c.Logs, c.IP), `</td></tr>`)
		}
	}
	if c.WhoisTitle != "" {
		heading(c.WhoisTitle, "")
		if len(c.WhoisFacts) > 0 {
			writeStrings(&body, `<tr><td style="padding:0;">`, renderEmailFacts(c.WhoisFacts), `</td></tr>`)
		} else if c.WhoisFull == "" {
			muted(c.NoWhois)
		}
		if c.WhoisFull != "" {
			fmt.Fprintf(&body, `<tr><td style="padding:16px 0 4px 0;font-family:%s;font-size:12px;line-height:18px;color:%s;" class="f2b-muted">%s</td></tr>`, emailFontStack, emailMutedColor, esc(c.WhoisFullTitle))
			fmt.Fprintf(&body, `<tr><td style="padding:0;"><pre class="f2b-muted" style="margin:0;font-family:%s;font-size:11px;line-height:16px;color:%s;white-space:pre-wrap;word-break:break-word;overflow-wrap:anywhere;">%s</pre></td></tr>`, emailMonoStack, emailMutedColor, esc(c.WhoisFull))
		}
	}

	sentBy := escapeEmailText(c.SentBy)
	if c.URL != "" {
		before, after, _ := strings.Cut(c.SentBy, "{url}")
		sentBy = escapeEmailText(before) + `<a href="` + esc(c.URL) + `" style="color:` + emailMutedColor + `;text-decoration:underline;" class="f2b-muted">` + esc(c.URL) + `</a>` + escapeEmailText(after)
	}

	var page strings.Builder
	writeStrings(&page, `<!DOCTYPE html>
<html lang="`, esc(emailLangTag(c.Lang)), `">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="supported-color-schemes" content="light dark">
<title>`, esc(c.Summary), `</title>
<style>
@media (prefers-color-scheme: dark) {
  .f2b-page { background-color:#161616 !important; }
  .f2b-text, .f2b-text td { color:#e6e6e6 !important; }
  .f2b-muted { color:#a4abb3 !important; }
  .f2b-rule { border-color:#3a3f45 !important; }
  .f2b-code { background-color:#22262b !important; }
  .f2b-marker { color:#ff8a80 !important; }
}
@media only screen and (max-width:480px) {
  .f2b-label { width:112px !important; }
}
</style>
</head>
<body class="f2b-page" style="margin:0;padding:0;background-color:#ffffff;">
<div style="display:none;max-height:0;overflow:hidden;mso-hide:all;font-size:1px;line-height:1px;color:#ffffff;">`, esc(c.Summary), `</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" class="f2b-page" style="background-color:#ffffff;">
<tr><td style="padding:16px;">
<!--[if mso]><table role="presentation" width="640" cellpadding="0" cellspacing="0" border="0"><tr><td><![endif]-->
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:640px;border-top:3px solid `, c.Accent, `;">
<tr><td class="f2b-text" style="padding:16px 0 0 0;font-family:`, emailFontStack, `;font-size:16px;line-height:24px;font-weight:bold;color:`, emailTextColor, `;">`, escapeEmailText(c.Summary), `</td></tr>
`)
	page.WriteString(body.String())
	fmt.Fprintf(&page, `
<tr><td style="height:28px;line-height:28px;font-size:0;">&nbsp;</td></tr>
<tr><td class="f2b-rule f2b-muted" style="padding:12px 0 0 0;border-top:1px solid %s;font-family:%s;font-size:12px;line-height:18px;color:%s;">%s<br>%s</td></tr>
</table>
<!--[if mso]></td></tr></table><![endif]-->
</td></tr>
</table>
</body>
</html>
`, emailRuleColor, emailFontStack, emailMutedColor, sentBy, escapeEmailText(c.Reason))
	return page.String()
}

// Renders the same content as plain text for the text/plain part.
func buildPlainTextEmailBody(c emailContent) string {
	width := 0
	for _, f := range append(append([]emailDetail{}, c.Facts...), c.WhoisFacts...) {
		width = max(width, utf8.RuneCountInString(f.Label))
	}
	var b strings.Builder
	facts := func(details []emailDetail) {
		for _, f := range details {
			writeStrings(&b, f.Label, strings.Repeat(" ", width-utf8.RuneCountInString(f.Label)+3), f.Value, "\n")
		}
	}
	writeStrings(&b, c.Summary, "\n\n")
	facts(c.Facts)
	if c.LogsTitle != "" {
		writeStrings(&b, "\n", c.LogsTitle, "\n")
		lines := emailLogLines(c.Logs)
		if len(lines) == 0 {
			writeStrings(&b, c.NoLogs, "\n")
		} else {
			writeStrings(&b, c.LogsNote, "\n\n")
			for _, line := range lines {
				prefix := "  "
				if len(ipTokenSpans(line, c.IP)) > 0 {
					prefix = emailLogMarker + " "
				}
				writeStrings(&b, prefix, line, "\n")
			}
		}
	}
	if c.WhoisTitle != "" {
		writeStrings(&b, "\n", c.WhoisTitle, "\n")
		facts(c.WhoisFacts)
		if len(c.WhoisFacts) == 0 && c.WhoisFull == "" {
			writeStrings(&b, c.NoWhois, "\n")
		}
		if c.WhoisFull != "" {
			writeStrings(&b, "\n", c.WhoisFullTitle, "\n", c.WhoisFull, "\n")
		}
	}
	writeStrings(&b, "\n-- \n", strings.ReplaceAll(c.SentBy, "{url}", c.URL), "\n", c.Reason, "\n")
	return b.String()
}

// Renders the default responsive email template.
func buildModernEmailBody(title, intro string, details []emailDetail, whoisHTML, logsHTML, whoisTitle, logsTitle, footerText string) string {
	detailRows := renderEmailDetails(details)
	year := strconv.Itoa(time.Now().Year())
	return fmt.Sprintf(`<!DOCTYPE html>
<html>
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta http-equiv="X-UA-Compatible" content="IE=edge">
  <title>%s</title>
  <style>
    * { box-sizing: border-box; }
    body { margin:0; padding:0; background-color:#f6f8fb; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; color:#1f2933; line-height:1.6; -webkit-font-smoothing:antialiased; -moz-osx-font-smoothing:grayscale; }
    .email-wrapper { width:100%%; padding:20px 10px; }
    .email-container { max-width:640px; margin:0 auto; background:#ffffff; border-radius:20px; box-shadow:0 4px 20px rgba(0,0,0,0.08), 0 0 0 1px rgba(0,0,0,0.04); overflow:hidden; }
    .email-header { background:linear-gradient(135deg,#004cff 0%%,#6c2bd9 100%%); background-color:#004cff; color:#ffffff !important; padding:32px 28px; text-align:center; }
    .email-header-brand { margin:0 0 8px; font-size:11px; letter-spacing:0.3em; text-transform:uppercase; opacity:0.9; font-weight:600; color:#ffffff !important; }
    .email-header-title { margin:0 0 10px; font-size:26px; font-weight:700; line-height:1.2; color:#ffffff !important; }
    .email-header a { color:#ffffff !important; text-decoration:underline; }
    .email-header a:hover { color:#e0e7ff !important; }
    .email-body { padding:36px 28px; }
    a { color:#2563eb; text-decoration:none; }
    a:hover { color:#1d4ed8; text-decoration:underline; }
    .email-intro { font-size:16px; line-height:1.7; margin:0 0 28px; color:#4b5563; }
    .email-details-wrapper { background:#f9fafb; border-radius:12px; padding:20px; margin:0 0 32px; border:1px solid #e5e7eb; }
    .email-details-wrapper p { margin:8px 0; font-size:14px; line-height:1.6; color:#111827; }
    .email-details-wrapper p:first-child { margin-top:0; }
    .email-details-wrapper p:last-child { margin-bottom:0; }
    .email-detail-label { font-weight:700; color:#374151; margin-right:8px; }
    .email-section { margin:36px 0 0; }
    .email-section-title { font-size:13px; text-transform:uppercase; letter-spacing:0.1em; color:#6b7280; margin:0 0 16px; font-weight:700; }
    .email-terminal { background:#111827; color:#f3f4f6; padding:20px; font-family:"SFMono-Regular","Consolas","Liberation Mono","Courier New",monospace; border-radius:12px; font-size:12px; line-height:1.7; white-space:pre-wrap; word-break:break-word; overflow-x:auto; margin:0; }
    .email-log-stack { background:#0f172a; border-radius:12px; padding:16px; }
    .email-log-line { font-family:"SFMono-Regular","Consolas","Liberation Mono","Courier New",monospace; font-size:12px; line-height:1.6; color:#cbd5f5; padding:8px 12px; border-radius:8px; margin:0 0 6px; background:rgba(255,255,255,0.05); }
    .email-log-line:last-child { margin-bottom:0; }
    .email-log-line-alert { background:rgba(248,113,113,0.25); color:#ffffff; border:1px solid rgba(248,113,113,0.5); }
    .email-muted { color:#9ca3af; font-size:13px; line-height:1.6; }
    .email-footer { border-top:1px solid #e5e7eb; padding:24px 28px; font-size:12px; color:#6b7280; text-align:center; background:#fafbfc; }
    .email-footer-text { margin:0 0 8px; }
    .email-footer-copyright { margin:0; font-size:11px; color:#9ca3af; }
    @media only screen and (max-width:600px) {
      .email-wrapper { padding:12px 8px; }
      .email-header { padding:24px 20px; background-color:#004cff !important; }
      .email-header-brand { color:#ffffff !important; }
      .email-header-title { font-size:22px; color:#ffffff !important; }
      .email-body { padding:28px 20px; }
      .email-intro { font-size:15px; }
      .email-details-wrapper { padding:16px; }
      .email-details-wrapper p { font-size:14px; margin:10px 0; }
      .email-footer { padding:20px 16px; }
    }
    @media only screen and (max-width:480px) {
      .email-header { background-color:#004cff !important; }
      .email-header-brand { color:#ffffff !important; }
      .email-header-title { font-size:20px; color:#ffffff !important; }
      .email-body { padding:24px 16px; }
      .email-details-wrapper { padding:12px; }
    }
    @media print {
      .email-header { background:#004cff !important; background-color:#004cff !important; color:#ffffff !important; }
      .email-header-brand { color:#ffffff !important; }
      .email-header-title { color:#ffffff !important; }
      .email-header a { color:#ffffff !important; }
      a { color:#2563eb !important; }
    }
  </style>
</head>
<body>
  <div class="email-wrapper">
    <div class="email-container">
      <div class="email-header">
        <p class="email-header-brand">Fail2ban-UI</p>
        <h1 class="email-header-title">%s</h1>
      </div>
      <div class="email-body">
        <p class="email-intro">%s</p>
        <div class="email-details-wrapper">
          %s
        </div>
        <div class="email-section">
          <p class="email-section-title">%s</p>
          %s
        </div>
        <div class="email-section">
          <p class="email-section-title">%s</p>
          %s
        </div>
      </div>
      <div class="email-footer">
        <p class="email-footer-text">%s</p>
        <p class="email-footer-copyright">© %s Swissmakers GmbH. All rights reserved.</p>
      </div>
    </div>
  </div>
</body>
</html>`, html.EscapeString(title), html.EscapeString(title), html.EscapeString(intro), detailRows, html.EscapeString(whoisTitle), whoisHTML, html.EscapeString(logsTitle), logsHTML, html.EscapeString(footerText), year)
}

// Builds table rows for the modern/LOTR email templates.
func renderEmailDetails(details []emailDetail) string {
	return renderDetailRows(details, "email-detail-label", `<p class="email-muted">No metadata available.</p>`)
}

func renderDetailRows(details []emailDetail, labelClass, empty string) string {
	if len(details) == 0 {
		return empty
	}
	var b strings.Builder
	for _, d := range details {
		fmt.Fprintf(&b, "<p><span class=\"%s\">%s:</span> %s</p>\n", labelClass, html.EscapeString(d.Label), html.EscapeString(d.Value))
	}
	return b.String()
}

// Escaped text in the dark monospace block of the classic template.
func classicPre(text string) string {
	return `<pre style="background: #222; color: #ddd; font-family: 'Courier New', Courier, monospace; font-size: 12px; padding: 10px; border-radius: 5px; overflow-x: auto; white-space: pre-wrap;">` + html.EscapeString(text) + `</pre>`
}

// Wraps raw WHOIS text in a styled <pre> block for email.
func formatWhoisForEmail(whois string, lang string, isModern bool) string {
	noDataMsg := getEmailTranslation(lang, "email.whois.no_data")
	if strings.TrimSpace(whois) == "" {
		if isModern {
			return `<p class="email-muted">` + html.EscapeString(noDataMsg) + `</p>`
		}
		return classicPre(noDataMsg)
	}
	if isModern {
		return `<pre class="email-terminal">` + html.EscapeString(whois) + `</pre>`
	}
	return classicPre(whois)
}

// Highlights suspicious lines and HTTP status codes in email logs.
func formatLogsForEmail(ip, logs string, lang string, isModern bool) string {
	noLogsMsg := getEmailTranslation(lang, "email.logs.no_data")
	if strings.TrimSpace(logs) == "" {
		if isModern {
			return `<p class="email-muted">` + html.EscapeString(noLogsMsg) + `</p>`
		}
		return classicPre(noLogsMsg)
	}
	if isModern {
		var b strings.Builder
		b.WriteString(`<div class="email-log-stack">`)
		lines := strings.SplitSeq(logs, "\n")
		for line := range lines {
			trimmed := strings.TrimRight(line, "\r")
			if trimmed == "" {
				continue
			}
			class := "email-log-line"
			if isSuspiciousLogLineEmail(trimmed, ip) {
				class = "email-log-line email-log-line-alert"
			}
			b.WriteString(`<div class="`)
			b.WriteString(class)
			b.WriteString(`">`)
			b.WriteString(html.EscapeString(trimmed))
			b.WriteString(`</div>`)
		}
		b.WriteString(`</div>`)
		return b.String()
	}
	return classicPre(logs)
}

// Checks if the line contains known attack indicators.
func isSuspiciousLogLineEmail(line, ip string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false
	}
	lowered := strings.ToLower(trimmed)
	containsIP := ip != "" && strings.Contains(trimmed, ip)
	statusCode := extractStatusCodeFromLine(trimmed)
	hasBadStatus := statusCode >= 300
	hasIndicator := false
	for _, indicator := range suspiciousLogIndicators {
		if strings.Contains(lowered, indicator) {
			hasIndicator = true
			break
		}
	}
	if containsIP {
		return hasBadStatus || hasIndicator
	}
	return (hasBadStatus || hasIndicator) && ip == ""
}

// Parses the HTTP status code from a log line.
func extractStatusCodeFromLine(line string) int {
	if match := httpQuotedStatusPattern.FindStringSubmatch(line); len(match) == 2 {
		if code, err := strconv.Atoi(match[1]); err == nil {
			return code
		}
	}
	if match := httpPlainStatusPattern.FindStringSubmatch(line); len(match) == 2 {
		if code, err := strconv.Atoi(match[1]); err == nil {
			return code
		}
	}
	return 0
}

// Composes and sends the ban notification email.
func sendBanAlert(ip, jail, hostname, failures, whois, logs, country string, settings config.AppSettings) error {
	lang := settings.Language
	if lang == "" {
		lang = "en"
	}
	isLOTRMode := config.IsLOTRModeActive(settings.AlertCountries)
	if !isLOTRMode && getEmailStyle() == "minimal" {
		return sendEmail(settings.Destemail, composeBanEmail(lang, ip, jail, hostname, failures, whois, logs, country, time.Now(), currentEmailInstance(settings)), settings)
	}
	var subject string
	if isLOTRMode {
		subject = fmt.Sprintf("[Middle-earth] %s: %s %s %s",
			getEmailTranslation(lang, "lotr.email.title"),
			ip,
			getEmailTranslation(lang, "email.ban.subject.from"),
			hostname)
	} else {
		subject = emailSubject(getEmailTranslation(lang, "email.subject.ban"), ip, jail, hostname)
	}
	emailStyle := getEmailStyle()
	isModern := emailStyle == "modern"

	var title, intro, whoisTitle, logsTitle, footerText string
	if isLOTRMode {
		title = getEmailTranslation(lang, "lotr.email.title")
		intro = getEmailTranslation(lang, "lotr.email.intro")
		whoisTitle = getEmailTranslation(lang, "email.ban.whois_title")
		logsTitle = getEmailTranslation(lang, "email.ban.logs_title")
		footerText = getEmailTranslation(lang, "lotr.email.footer")
	} else {
		title = getEmailTranslation(lang, "email.ban.title")
		intro = getEmailTranslation(lang, "email.ban.intro")
		whoisTitle = getEmailTranslation(lang, "email.ban.whois_title")
		logsTitle = getEmailTranslation(lang, "email.ban.logs_title")
		footerText = getEmailTranslation(lang, "email.footer.text")
	}
	supportEmail := "support@swissmakers.ch"

	var details []emailDetail
	if isLOTRMode {
		bannedIPLabel := getEmailTranslation(lang, "lotr.email.details.dark_servant_location")
		jailLabel := getEmailTranslation(lang, "lotr.email.details.realm_protection")
		countryLabelKey := getEmailTranslation(lang, "lotr.email.details.origins")
		var countryLabel string
		if country != "" {
			countryLabel = fmt.Sprintf("%s %s", countryLabelKey, country)
		} else {
			countryLabel = fmt.Sprintf("%s Unknown", countryLabelKey)
		}
		timestampLabel := getEmailTranslation(lang, "lotr.email.details.banished_at")

		details = []emailDetail{
			{Label: bannedIPLabel, Value: ip},
			{Label: jailLabel, Value: jail},
			{Label: getEmailTranslation(lang, "email.ban.details.hostname"), Value: hostname},
			{Label: getEmailTranslation(lang, "email.ban.details.failed_attempts"), Value: failures},
			{Label: countryLabel, Value: ""},
			{Label: timestampLabel, Value: time.Now().UTC().Format(time.RFC3339)},
		}
	} else {
		details = []emailDetail{
			{Label: getEmailTranslation(lang, "email.ban.details.banned_ip"), Value: ip},
			{Label: getEmailTranslation(lang, "email.ban.details.jail"), Value: jail},
			{Label: getEmailTranslation(lang, "email.ban.details.hostname"), Value: hostname},
			{Label: getEmailTranslation(lang, "email.ban.details.failed_attempts"), Value: failures},
			{Label: getEmailTranslation(lang, "email.ban.details.country"), Value: country},
			{Label: getEmailTranslation(lang, "email.ban.details.timestamp"), Value: time.Now().UTC().Format(time.RFC3339)},
		}
	}

	whoisHTML := formatWhoisForEmail(whois, lang, isModern)
	logsHTML := formatLogsForEmail(ip, logs, lang, isModern)

	var body string
	if isLOTRMode {
		body = buildLOTREmailBody(title, getEmailTranslation(lang, "lotr.email.you_shall_not_pass"), intro, details, whoisHTML, logsHTML, whoisTitle, logsTitle, footerText)
	} else if isModern {
		body = buildModernEmailBody(title, intro, details, whoisHTML, logsHTML, whoisTitle, logsTitle, footerText)
	} else {
		body = buildClassicEmailBody(title, intro, details, whoisHTML, logsHTML, whoisTitle, logsTitle, footerText, supportEmail)
	}

	return sendEmail(settings.Destemail, alertEmail{Subject: subject, HTML: body, Event: "ban"}, settings)
}

// Composes and sends the unban notification email.
func sendUnbanAlert(ip, jail, hostname, whois, country string, settings config.AppSettings) error {
	lang := settings.Language
	if lang == "" {
		lang = "en"
	}
	isLOTRMode := config.IsLOTRModeActive(settings.AlertCountries)
	if !isLOTRMode && getEmailStyle() == "minimal" {
		return sendEmail(settings.Destemail, composeUnbanEmail(lang, ip, jail, hostname, whois, country, time.Now(), currentEmailInstance(settings)), settings)
	}
	var subject string
	if isLOTRMode {
		subject = fmt.Sprintf("[Middle-earth] %s: %s %s %s",
			getEmailTranslation(lang, "lotr.email.unban.title"),
			ip,
			getEmailTranslation(lang, "email.unban.subject.from"),
			hostname)
	} else {
		subject = emailSubject(getEmailTranslation(lang, "email.subject.unban"), ip, jail, hostname)
	}
	emailStyle := getEmailStyle()
	isModern := emailStyle == "modern"

	var title, intro, whoisTitle, footerText string
	if isLOTRMode {
		title = getEmailTranslation(lang, "lotr.email.unban.title")
		intro = getEmailTranslation(lang, "lotr.email.unban.intro")
		whoisTitle = getEmailTranslation(lang, "email.ban.whois_title")
		footerText = getEmailTranslation(lang, "lotr.email.footer")
	} else {
		title = getEmailTranslation(lang, "email.unban.title")
		intro = getEmailTranslation(lang, "email.unban.intro")
		whoisTitle = getEmailTranslation(lang, "email.ban.whois_title")
		footerText = getEmailTranslation(lang, "email.footer.text")
	}
	supportEmail := "support@swissmakers.ch"
	var details []emailDetail
	if isLOTRMode {
		details = []emailDetail{
			{Label: getEmailTranslation(lang, "lotr.email.unban.details.restored_ip"), Value: ip},
			{Label: getEmailTranslation(lang, "email.unban.details.jail"), Value: jail},
			{Label: getEmailTranslation(lang, "email.unban.details.hostname"), Value: hostname},
			{Label: getEmailTranslation(lang, "email.unban.details.country"), Value: country},
			{Label: getEmailTranslation(lang, "email.unban.details.timestamp"), Value: time.Now().UTC().Format(time.RFC3339)},
		}
	} else {
		details = []emailDetail{
			{Label: getEmailTranslation(lang, "email.unban.details.unbanned_ip"), Value: ip},
			{Label: getEmailTranslation(lang, "email.unban.details.jail"), Value: jail},
			{Label: getEmailTranslation(lang, "email.unban.details.hostname"), Value: hostname},
			{Label: getEmailTranslation(lang, "email.unban.details.country"), Value: country},
			{Label: getEmailTranslation(lang, "email.unban.details.timestamp"), Value: time.Now().UTC().Format(time.RFC3339)},
		}
	}

	whoisHTML := formatWhoisForEmail(whois, lang, isModern)

	var body string
	if isLOTRMode {
		body = buildLOTREmailBody(title, getEmailTranslation(lang, "lotr.email.you_shall_not_pass"), intro, details, whoisHTML, "", whoisTitle, "", footerText)
	} else if isModern {
		body = buildModernEmailBody(title, intro, details, whoisHTML, "", whoisTitle, "", footerText)
	} else {
		body = buildClassicEmailBody(title, intro, details, whoisHTML, "", whoisTitle, "", footerText, supportEmail)
	}
	return sendEmail(settings.Destemail, alertEmail{Subject: subject, HTML: body, Event: "unban"}, settings)
}

// Sends a test email to verify the SMTP configuration.
func TestEmailHandler(c *gin.Context) {
	settings := config.GetSettings()
	if !emailConfigured(settings) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "destination email, SMTP host and sender address are required", "messageKey": "settings.errors.smtp_not_configured"})
		return
	}

	lang := settings.Language
	if lang == "" {
		lang = "en"
	}
	inst := currentEmailInstance(settings)
	var email alertEmail
	emailStyle := getEmailStyle()
	if emailStyle == "minimal" {
		email = composeTestEmail(lang, settings.Destemail, settings.SMTP, time.Now(), inst)
	} else {
		testDetails := []emailDetail{
			{Label: getEmailTranslation(lang, "email.test.details.recipient"), Value: settings.Destemail},
			{Label: getEmailTranslation(lang, "email.test.details.smtp_host"), Value: settings.SMTP.Host},
			{Label: getEmailTranslation(lang, "email.test.details.triggered_at"), Value: time.Now().Format(time.RFC1123)},
		}

		title := getEmailTranslation(lang, "email.test.title")
		intro := getEmailTranslation(lang, "email.test.intro")
		whoisTitle := getEmailTranslation(lang, "email.ban.whois_title")
		logsTitle := getEmailTranslation(lang, "email.ban.logs_title")
		footerText := getEmailTranslation(lang, "email.footer.text")
		whoisNoData := getEmailTranslation(lang, "email.test.whois_no_data")
		supportEmail := "support@swissmakers.ch"
		isModern := emailStyle == "modern"

		whoisHTML := classicPre(whoisNoData)
		if isModern {
			whoisHTML = `<p class="email-muted">` + html.EscapeString(whoisNoData) + `</p>`
		}

		sampleLogs := getEmailTranslation(lang, "email.test.sample_logs")
		logsHTML := formatLogsForEmail("", sampleLogs, lang, isModern)

		var testBody string
		if isModern {
			testBody = buildModernEmailBody(title, intro, testDetails, whoisHTML, logsHTML, whoisTitle, logsTitle, footerText)
		} else {
			testBody = buildClassicEmailBody(title, intro, testDetails, whoisHTML, logsHTML, whoisTitle, logsTitle, footerText, supportEmail)
		}
		subject := emailSubject(getEmailTranslation(lang, "email.subject.test"), "", "", inst.Host)
		email = alertEmail{Subject: subject, HTML: testBody, Event: "test"}
	}

	err := sendEmail(settings.Destemail, email, settings)
	if err != nil {
		log.Printf("ERROR: Test email failed: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to send test email: " + err.Error()})
		return
	}
	log.Println("Test email sent successfully!")
	resp := gin.H{"message": "Test email sent successfully!"}
	if smtpPlaintextAuth(settings.SMTP) {
		resp["warning"] = "SMTP credentials were sent over an unencrypted connection"
		resp["warningKey"] = "settings.email.warning_plaintext_auth"
	}
	c.JSON(http.StatusOK, resp)
}

// Returns the SMTP auth mechanism based on authMethod ("none", "auto", "login", "plain", "cram-md5").
func getSMTPAuth(username, password, authMethod, host string) (smtp.Auth, error) {
	authMethod = strings.ToLower(strings.TrimSpace(authMethod))
	if authMethod == "none" {
		return nil, nil
	}
	if username == "" || password == "" {
		return nil, nil
	}
	if authMethod == "" || authMethod == "auto" {
		// Auto-detect: prefers LOGIN for Office365/Gmail
		authMethod = "login"
	}
	switch authMethod {
	case "login":
		return LoginAuth(username, password), nil
	case "plain":
		return smtp.PlainAuth("", username, password, host), nil
	case "cram-md5":
		return smtp.CRAMMD5Auth(username, password), nil
	default:
		return nil, fmt.Errorf("unsupported auth method: %s (supported: none, login, plain, cram-md5)", authMethod)
	}
}

// Implements the LOGIN authentication mechanism used by Office365, Gmail, and other providers that require LOGIN instead of PLAIN
type loginAuth struct {
	username, password string
}

func LoginAuth(username, password string) smtp.Auth {
	return &loginAuth{username, password}
}

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	// No initial response; let the server challenge with "Username:" first.
	// Some SMTP servers reject the non-standard initial-response variant of LOGIN.
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if more {
		switch string(fromServer) {
		case "Username:":
			return []byte(a.username), nil
		case "Password:":
			return []byte(a.password), nil
		default:
			return nil, errors.New("unexpected server challenge")
		}
	}
	return nil, nil
}
