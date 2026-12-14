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
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/swissmakers/fail2ban-ui/internal/config"
)

// Builds a minimal IPv4-only IP2Location BIN file (database type 1, country column only) in which
// 8.8.8.0/24 maps to the given country code and everything else is unknown ("-").
func writeTestIP2LocationBIN(t *testing.T, path, country string) {
	t.Helper()
	le := binary.LittleEndian
	header := make([]byte, 64)
	header[0] = 1  // database type: DB1
	header[1] = 2  // columns: IP from + country
	header[2] = 26 // year
	header[3] = 12 // month
	header[4] = 1  // day
	strings := append([]byte{2}, country...)
	strings = append(strings, 1, '-')
	unknownPtr := uint32(64 + 1 + len(country))
	rows := make([]byte, 0, 40)
	addRow := func(from uint32, ptr uint32) {
		row := make([]byte, 8)
		le.PutUint32(row[0:], from)
		le.PutUint32(row[4:], ptr)
		rows = append(rows, row...)
	}
	addRow(0x00000000, unknownPtr)
	addRow(0x08080800, 64)
	addRow(0x08080900, unknownPtr)
	addRow(0xFFFFFFFF, unknownPtr)
	rows = append(rows, make([]byte, 8)...)
	le.PutUint32(header[5:], 3)                         // IPv4 row count
	le.PutUint32(header[9:], uint32(64+len(strings)+1)) // IPv4 data address (1-based)
	header[29] = 1                                      // product code: IP2Location
	le.PutUint32(header[31:], uint32(64+len(strings)+len(rows)))
	data := append(append(header, strings...), rows...)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLookupCountryIP2Location(t *testing.T) {
	path := filepath.Join(t.TempDir(), "IP2LOCATION-LITE-DB1.BIN")
	writeTestIP2LocationBIN(t, path, "US")

	tests := []struct {
		name string
		ip   string
		want string
	}{
		{name: "known IPv4", ip: "8.8.8.8", want: "US"},
		{name: "unknown IPv4", ip: "1.1.1.1", want: ""},
		{name: "IPv6 missing in IPv4 only database", ip: "2001:db8::1", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := lookupCountry(tt.ip, "ip2location", path)
			if err != nil {
				t.Fatalf("lookupCountry returned error: %v", err)
			}
			if got != tt.want {
				t.Fatalf("lookupCountry(%q) = %q, want %q", tt.ip, got, tt.want)
			}
		})
	}
}

func TestLookupCountryIP2LocationInvalidIP(t *testing.T) {
	if _, err := lookupCountryIP2Location("not-an-ip", filepath.Join(t.TempDir(), "missing.BIN")); err == nil || !strings.Contains(err.Error(), "invalid IP address") {
		t.Fatalf("expected invalid IP error, got %v", err)
	}
}

func TestLookupCountryIP2LocationMissingFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.BIN")
	if _, err := lookupCountry("8.8.8.8", "ip2location", missing); err == nil || !strings.Contains(err.Error(), missing) {
		t.Fatalf("expected an error naming %s, got %v", missing, err)
	}
}

func TestLookupCountryIP2LocationDefaultPath(t *testing.T) {
	// An empty path and the MaxMind default path both select the IP2Location default file.
	for _, dbPath := range []string{"", config.DefaultGeoIPDatabasePath} {
		_, err := lookupCountry("8.8.8.8", "ip2location", dbPath)
		if err == nil || !strings.Contains(err.Error(), config.DefaultIP2LocationDatabasePath) {
			t.Fatalf("path %q: expected an error naming %s, got %v", dbPath, config.DefaultIP2LocationDatabasePath, err)
		}
	}
}

func TestLookupCountryIP2LocationReloadsChangedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "IP2LOCATION-LITE-DB1.BIN")
	writeTestIP2LocationBIN(t, path, "US")
	if got, err := lookupCountryIP2Location("8.8.8.8", path); err != nil || got != "US" {
		t.Fatalf("first lookup = %q, %v; want US", got, err)
	}

	writeTestIP2LocationBIN(t, path, "DE")
	later := time.Now().Add(time.Minute)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatal(err)
	}
	if got, err := lookupCountryIP2Location("8.8.8.8", path); err != nil || got != "DE" {
		t.Fatalf("lookup after update = %q, %v; want DE", got, err)
	}
}
