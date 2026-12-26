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

package main

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestStopHTTPServerCancelsSlowRequests(t *testing.T) {
	started, cancelled := make(chan struct{}), make(chan struct{})
	server := &http.Server{Handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		close(cancelled)
	})}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve(listener)
	go func() {
		if resp, err := http.Get("http://" + listener.Addr().String()); err == nil {
			resp.Body.Close()
		}
	}()
	<-started

	begin := time.Now()
	stopHTTPServer(context.Background(), server, 50*time.Millisecond)
	if took := time.Since(begin); took > 2*time.Second {
		t.Fatalf("stopping took %s, want about the grace period", took)
	}
	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("the running request was not cancelled")
	}
}

func TestShutdownFitsIntoContainerStopTimeout(t *testing.T) {
	const containerStopTimeout = 10 * time.Second
	if shutdownTimeout >= containerStopTimeout || requestGrace >= shutdownTimeout {
		t.Fatalf("requestGrace %s < shutdownTimeout %s < %s must hold", requestGrace, shutdownTimeout, containerStopTimeout)
	}
}
