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
	"net/http"
	"net/http/httptest"
	"testing"
)

func withInternetDataServer(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	prev := internetDataLookupURL
	internetDataLookupURL = srv.URL + "/"
	t.Cleanup(func() { internetDataLookupURL = prev })
}

func TestLookupCountryInternetData(t *testing.T) {
	var gotPath string
	withInternetDataServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ip":"8.8.8.8","is_bogon":false,"location":{"continent":"NA","country":"US","country_name":"United States"},"asn":{"asn":15169,"name":"Google LLC"}}`))
	})

	country, err := lookupCountry("8.8.8.8", "internetdata", "")
	if err != nil {
		t.Fatalf("lookupCountry: %v", err)
	}
	if country != "US" {
		t.Fatalf("country = %q, want US", country)
	}
	if gotPath != "/8.8.8.8" {
		t.Fatalf("path = %q, want /8.8.8.8", gotPath)
	}
}

func TestLookupCountryInternetDataBogonHasNoCountry(t *testing.T) {
	withInternetDataServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"10.0.0.1","is_bogon":true,"location":{"continent":"","country":""}}`))
	})

	country, err := lookupCountryInternetData("10.0.0.1")
	if err != nil || country != "" {
		t.Fatalf("got (%q, %v), want an empty country and no error", country, err)
	}
}

func TestLookupCountryInternetDataErrors(t *testing.T) {
	withInternetDataServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	})

	if _, err := lookupCountryInternetData("203.0.113.9"); err == nil {
		t.Fatal("expected an error on a 429")
	}
	if _, err := lookupCountryInternetData("203.0.113.0/24"); err == nil {
		t.Fatal("expected an error for a CIDR, which must never reach the URL")
	}
}

func TestInternetDataIsRemoteProvider(t *testing.T) {
	for provider, want := range map[string]bool{"builtin": true, "internetdata": true, "maxmind": false, "": false} {
		if got := isRemoteGeoIPProvider(provider); got != want {
			t.Errorf("isRemoteGeoIPProvider(%q) = %v, want %v", provider, got, want)
		}
	}
}
