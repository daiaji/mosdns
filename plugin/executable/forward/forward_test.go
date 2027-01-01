/*
 * Copyright (C) 2020-2022, IrineSistiana
 *
 * This file is part of mosdns.
 *
 * mosdns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * mosdns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package fastforward

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// recordingDoHServer records the HTTP method of every request and always
// answers 403, which is all these tests need.
func recordingDoHServer(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var methods []string
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		http.Error(w, "[Noob method]", http.StatusForbidden)
	}))
	return ts, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), methods...)
	}
}

func exchangeOnce(t *testing.T, f *Forward) {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// The server rejects the query on purpose, so the error is expected. Only
	// the request method matters here.
	_, _ = f.us[0].u.ExchangeContext(ctx, wire)
}

func TestUpstreamMethodDefaultIsGet(t *testing.T) {
	ts, methods := recordingDoHServer(t)
	defer ts.Close()

	f, err := NewForward(&Args{Upstreams: []UpstreamConfig{{Addr: ts.URL, InsecureSkipVerify: true}}}, Opts{})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	exchangeOnce(t, f)
	got := methods()
	if len(got) != 1 || got[0] != http.MethodGet {
		t.Fatalf("methods = %v, want [GET]", got)
	}
}

func TestUpstreamMethodPost(t *testing.T) {
	ts, methods := recordingDoHServer(t)
	defer ts.Close()

	f, err := NewForward(&Args{Upstreams: []UpstreamConfig{{Addr: ts.URL, Method: "post", InsecureSkipVerify: true}}}, Opts{})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	exchangeOnce(t, f)
	got := methods()
	if len(got) != 1 || got[0] != http.MethodPost {
		t.Fatalf("methods = %v, want [POST]", got)
	}
}

func TestUpstreamMethodOnNonDoHIsRejected(t *testing.T) {
	_, err := NewForward(&Args{Upstreams: []UpstreamConfig{{Addr: "udp://127.0.0.1:53", Method: "post"}}}, Opts{})
	if err == nil {
		t.Fatal("method on a udp upstream was accepted")
	}
}
