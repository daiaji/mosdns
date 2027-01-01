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

package doh

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/miekg/dns"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

const testQueryID = 0x1234

func testQueryWire(t *testing.T) []byte {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	m.Id = testQueryID
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type recordedReq struct {
	method   string
	ctype    string
	query    []byte
	rawQuery string
}

// testDoHServer answers DoH requests and records what it received. allow is
// "get", "post" or "both"; other methods get failStatus.
type testDoHServer struct {
	mu         sync.Mutex
	reqs       []recordedReq
	allow      string
	failStatus int
}

func (s *testDoHServer) setAllow(allow string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.allow = allow
}

func (s *testDoHServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.reqs)
}

func (s *testDoHServer) last() recordedReq {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reqs[len(s.reqs)-1]
}

func (s *testDoHServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var wire []byte
	var err error
	switch r.Method {
	case http.MethodGet:
		wire, err = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
	case http.MethodPost:
		wire, err = io.ReadAll(r.Body)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	s.reqs = append(s.reqs, recordedReq{
		method:   r.Method,
		ctype:    r.Header.Get("content-type"),
		query:    append([]byte(nil), wire...),
		rawQuery: r.URL.RawQuery,
	})
	allowed := s.allow == "both" || strings.EqualFold(s.allow, r.Method)
	s.mu.Unlock()

	if !allowed {
		http.Error(w, "[Noob method]", s.failStatus)
		return
	}

	q := new(dns.Msg)
	if err := q.Unpack(wire); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp := new(dns.Msg)
	resp.SetReply(q)
	resp.Answer = append(resp.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.IPv4(192, 0, 2, 1),
	})
	b, err := resp.Pack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("content-type", "application/dns-message")
	w.Write(b)
}

func newTestUpstream(t *testing.T, url string, rt http.RoundTripper, method Method) *Upstream {
	t.Helper()
	u, err := NewUpstream(url, rt, zap.NewNop(), method)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// exchangeQuery runs one query and returns a copy of the response body.
func exchangeQuery(t *testing.T, u *Upstream) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, err := u.ExchangeContext(ctx, testQueryWire(t))
	if err != nil {
		t.Fatalf("exchange failed: %v", err)
	}
	defer pool.ReleaseBuf(r)
	return append([]byte(nil), (*r)...)
}

func assertValidResponse(t *testing.T, wire []byte) {
	t.Helper()
	m := new(dns.Msg)
	if err := m.Unpack(wire); err != nil {
		t.Fatalf("invalid response: %v", err)
	}
	if m.Id != testQueryID {
		t.Fatalf("response id = %d, want %d", m.Id, testQueryID)
	}
	if len(m.Answer) != 1 {
		t.Fatalf("response has %d answers, want 1", len(m.Answer))
	}
}

func TestParseMethod(t *testing.T) {
	tests := []struct {
		in      string
		want    Method
		wantErr bool
	}{
		{"", MethodGet, false},
		{"get", MethodGet, false},
		{"GET", MethodGet, false},
		{" post ", MethodPost, false},
		{"auto", MethodAuto, false},
		{"AUTO", MethodAuto, false},
		{"json", MethodGet, true},
	}
	for _, tt := range tests {
		got, err := ParseMethod(tt.in)
		if (err != nil) != tt.wantErr {
			t.Errorf("ParseMethod(%q) error = %v, wantErr %v", tt.in, err, tt.wantErr)
			continue
		}
		if !tt.wantErr && got != tt.want {
			t.Errorf("ParseMethod(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestGetMethod(t *testing.T) {
	srv := &testDoHServer{allow: "both", failStatus: http.StatusForbidden}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	u := newTestUpstream(t, ts.URL, http.DefaultTransport, MethodGet)
	assertValidResponse(t, exchangeQuery(t, u))

	if got := srv.count(); got != 1 {
		t.Fatalf("got %d requests, want 1", got)
	}
	req := srv.last()
	if req.method != http.MethodGet {
		t.Fatalf("method = %s, want GET", req.method)
	}
	if req.ctype != "" {
		t.Fatalf("content-type = %q, want empty", req.ctype)
	}
	if req.query[0] != 0 || req.query[1] != 0 {
		t.Fatalf("query id = %d, want 0", uint16(req.query[0])<<8|uint16(req.query[1]))
	}
}

func TestGetQueryHasNoBase64Padding(t *testing.T) {
	var (
		mu       sync.Mutex
		rawQuery string
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		rawQuery = r.URL.RawQuery
		mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
	}))
	defer ts.Close()

	u := newTestUpstream(t, ts.URL, http.DefaultTransport, MethodGet)
	_, _ = u.ExchangeContext(context.Background(), testQueryWire(t))

	mu.Lock()
	got := rawQuery
	mu.Unlock()

	if !strings.HasPrefix(got, "dns=") {
		t.Fatalf("raw query = %q, want dns= prefix", got)
	}
	if strings.Contains(got[len("dns="):], "=") {
		t.Fatalf("raw query = %q contains base64 padding", got)
	}
}

func TestEndpointQueryPreservedAcrossMethods(t *testing.T) {
	srv := &testDoHServer{allow: "both", failStatus: http.StatusForbidden}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	endpoint := ts.URL + "/dns-query?token=abc"

	t.Run("get keeps endpoint query", func(t *testing.T) {
		u := newTestUpstream(t, endpoint, http.DefaultTransport, MethodGet)
		assertValidResponse(t, exchangeQuery(t, u))
		if got := srv.last().rawQuery; !strings.HasPrefix(got, "token=abc&dns=") {
			t.Fatalf("GET raw query = %q, want token=abc&dns=...", got)
		}
	})
	t.Run("post keeps endpoint query", func(t *testing.T) {
		u := newTestUpstream(t, endpoint, http.DefaultTransport, MethodPost)
		assertValidResponse(t, exchangeQuery(t, u))
		if got := srv.last().rawQuery; got != "token=abc" {
			t.Fatalf("POST raw query = %q, want token=abc", got)
		}
	})
	t.Run("auto fallback keeps endpoint query", func(t *testing.T) {
		srv.setAllow("post")
		u := newTestUpstream(t, endpoint, http.DefaultTransport, MethodAuto)
		assertValidResponse(t, exchangeQuery(t, u))
		last := srv.last()
		if last.method != http.MethodPost || last.rawQuery != "token=abc" {
			t.Fatalf("auto fallback = %s %q, want POST token=abc", last.method, last.rawQuery)
		}
	})
}

func TestPostMethod(t *testing.T) {
	srv := &testDoHServer{allow: "both", failStatus: http.StatusForbidden}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	u := newTestUpstream(t, ts.URL, http.DefaultTransport, MethodPost)
	assertValidResponse(t, exchangeQuery(t, u))

	req := srv.last()
	if req.method != http.MethodPost {
		t.Fatalf("method = %s, want POST", req.method)
	}
	if req.ctype != "application/dns-message" {
		t.Fatalf("content-type = %q, want application/dns-message", req.ctype)
	}
	if req.query[0] != 0 || req.query[1] != 0 {
		t.Fatal("post query id was not zeroed")
	}
	if len(req.query) != len(testQueryWire(t)) {
		t.Fatalf("post body len = %d, want %d", len(req.query), len(testQueryWire(t)))
	}
}

func TestPostOnlyServer(t *testing.T) {
	srv := &testDoHServer{allow: "post", failStatus: http.StatusForbidden}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	t.Run("get fails", func(t *testing.T) {
		u := newTestUpstream(t, ts.URL, http.DefaultTransport, MethodGet)
		_, err := u.ExchangeContext(context.Background(), testQueryWire(t))
		if err == nil {
			t.Fatal("GET against a POST-only server unexpectedly succeeded")
		}
		if !strings.Contains(err.Error(), "403") {
			t.Fatalf("error = %v, want a 403", err)
		}
	})

	t.Run("post works", func(t *testing.T) {
		u := newTestUpstream(t, ts.URL, http.DefaultTransport, MethodPost)
		assertValidResponse(t, exchangeQuery(t, u))
	})
}

func TestGetOnlyServerRejectsPost(t *testing.T) {
	srv := &testDoHServer{allow: "get", failStatus: http.StatusMethodNotAllowed}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	u := newTestUpstream(t, ts.URL, http.DefaultTransport, MethodPost)
	_, err := u.ExchangeContext(context.Background(), testQueryWire(t))
	if err == nil || !strings.Contains(err.Error(), "405") {
		t.Fatalf("error = %v, want a 405", err)
	}
}

func TestGetRequestDoesNotShareHeaders(t *testing.T) {
	u := newTestUpstream(t, "https://doh.example/dns-query", http.DefaultTransport, MethodGet)
	wire := testQueryWire(t)
	req1, err := u.newRequest(context.Background(), MethodGet, wire)
	if err != nil {
		t.Fatal(err)
	}
	req1.Header.Set("X-Test", "mutated")
	req2, err := u.newRequest(context.Background(), MethodGet, wire)
	if err != nil {
		t.Fatal(err)
	}
	if got := req2.Header.Get("X-Test"); got != "" {
		t.Fatalf("GET request headers leaked between requests: X-Test=%q", got)
	}
}

func TestAutoFallsBackAndRemembers(t *testing.T) {
	srv := &testDoHServer{allow: "post", failStatus: http.StatusForbidden}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	u := newTestUpstream(t, ts.URL, http.DefaultTransport, MethodAuto)

	// First query: GET is rejected, POST succeeds.
	assertValidResponse(t, exchangeQuery(t, u))
	if got := srv.count(); got != 2 {
		t.Fatalf("first query made %d requests, want 2 (GET then POST)", got)
	}

	// Second query: the working method is remembered.
	assertValidResponse(t, exchangeQuery(t, u))
	if got := srv.count(); got != 3 {
		t.Fatalf("second query made %d requests in total, want 3 (only POST)", got)
	}
	if last := srv.last().method; last != http.MethodPost {
		t.Fatalf("second query used %s, want POST", last)
	}
}

func TestAutoKeepsGetWhenSupported(t *testing.T) {
	srv := &testDoHServer{allow: "both", failStatus: http.StatusForbidden}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	u := newTestUpstream(t, ts.URL, http.DefaultTransport, MethodAuto)
	assertValidResponse(t, exchangeQuery(t, u))
	assertValidResponse(t, exchangeQuery(t, u))

	if got := srv.count(); got != 2 {
		t.Fatalf("made %d requests, want 2 (one GET each)", got)
	}
	if last := srv.last().method; last != http.MethodGet {
		t.Fatalf("used %s, want GET", last)
	}
}

func TestAutoSwitchesBack(t *testing.T) {
	srv := &testDoHServer{allow: "post", failStatus: http.StatusForbidden}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	u := newTestUpstream(t, ts.URL, http.DefaultTransport, MethodAuto)
	assertValidResponse(t, exchangeQuery(t, u)) // remembers POST
	if got := srv.count(); got != 2 {
		t.Fatalf("got %d requests, want 2", got)
	}

	// The server changes its mind: only GET works now.
	srv.setAllow("get")
	assertValidResponse(t, exchangeQuery(t, u))
	if got := srv.count(); got != 4 {
		t.Fatalf("got %d requests, want 4 (POST rejected, then GET)", got)
	}
	if last := srv.last().method; last != http.MethodGet {
		t.Fatalf("used %s, want GET", last)
	}

	// The switch back is remembered too.
	assertValidResponse(t, exchangeQuery(t, u))
	if got := srv.count(); got != 5 {
		t.Fatalf("got %d requests, want 5 (only GET)", got)
	}
}

// A 400 means the server read the request but rejected its content. It must
// not be treated as "method unsupported": if the client switched to POST here,
// this server would happily answer it, doubling the traffic for every query.
func TestAutoDoesNotSwitchOnBadRequest(t *testing.T) {
	var (
		mu    sync.Mutex
		calls []string
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method)
		mu.Unlock()

		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		wire, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		q := new(dns.Msg)
		if err := q.Unpack(wire); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp := new(dns.Msg)
		resp.SetReply(q)
		b, err := resp.Pack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("content-type", "application/dns-message")
		w.Write(b)
	}))
	defer ts.Close()

	u := newTestUpstream(t, ts.URL, http.DefaultTransport, MethodAuto)
	_, err := u.ExchangeContext(context.Background(), testQueryWire(t))
	if err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("error = %v, want a 400", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 1 || calls[0] != http.MethodGet {
		t.Fatalf("requests = %v, want exactly one GET (400 must not switch the method)", calls)
	}
	if got := Method(u.current.Load()); got != MethodGet {
		t.Fatalf("remembered method = %s, want get", got)
	}
}

func TestAutoDoesNotSwitchOnServerError(t *testing.T) {
	var calls int
	var mu sync.Mutex
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()

	u := newTestUpstream(t, ts.URL, http.DefaultTransport, MethodAuto)
	_, err := u.ExchangeContext(context.Background(), testQueryWire(t))
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("error = %v, want a 500", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("made %d requests, want 1 (5xx must not switch the method)", calls)
	}
}

type errorRoundTripper struct {
	calls int
}

func (r *errorRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	r.calls++
	return nil, errors.New("boom")
}

type trackingReadCloser struct {
	r   io.Reader
	eof bool
}

func (t *trackingReadCloser) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if errors.Is(err, io.EOF) {
		t.eof = true
	}
	return n, err
}

func (t *trackingReadCloser) Close() error { return nil }

type responseRoundTripper func(*http.Request) (*http.Response, error)

func (f responseRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestNonOKResponseDrainsBody(t *testing.T) {
	body := &trackingReadCloser{r: strings.NewReader(strings.Repeat("x", 4096))}
	u := newTestUpstream(t, "https://doh.example/dns-query", responseRoundTripper(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusBadGateway, Body: body, Request: req}, nil
	}), MethodPost)

	if _, err := u.do(context.Background(), MethodPost, testQueryWire(t)); err == nil {
		t.Fatal("expected an error for a non-200 response")
	}
	if !body.eof {
		t.Fatal("non-200 response body was not drained")
	}
}

func TestExchangeContextRejectsShortQuery(t *testing.T) {
	u := newTestUpstream(t, "https://doh.example/dns-query", http.DefaultTransport, MethodPost)
	if _, err := u.ExchangeContext(context.Background(), []byte{1, 2}); err == nil {
		t.Fatal("short query was accepted")
	}
}

// DoH endpoints are often configured with credentials in the query string, so
// the switch log must not echo the endpoint as configured.
func TestAutoMethodSwitchLogOmitsEndpointQuery(t *testing.T) {
	srv := &testDoHServer{allow: "post", failStatus: http.StatusForbidden}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	core, logs := observer.New(zap.InfoLevel)
	u, err := NewUpstream(ts.URL+"/dns-query?token=secret-token", http.DefaultTransport, zap.New(core), MethodAuto)
	if err != nil {
		t.Fatal(err)
	}
	assertValidResponse(t, exchangeQuery(t, u))

	entries := logs.FilterMessage("doh method switched").All()
	if len(entries) != 1 {
		t.Fatalf("got %d switch logs, want 1", len(entries))
	}
	logged, ok := entries[0].ContextMap()["url"].(string)
	if !ok || logged == "" {
		t.Fatalf("switch log has no url field: %v", entries[0].ContextMap())
	}
	if strings.Contains(logged, "secret-token") || strings.Contains(logged, "?") {
		t.Fatalf("switch log leaked the endpoint query: %q", logged)
	}
	if !strings.HasSuffix(logged, "/dns-query") {
		t.Fatalf("switch log url = %q, want the endpoint path", logged)
	}
}

func TestLogURLOmitsQueryAndPassword(t *testing.T) {
	u, err := NewUpstream("https://user:pass@doh.example:8443/dns-query?token=abc#frag", http.DefaultTransport, nil, MethodGet)
	if err != nil {
		t.Fatal(err)
	}
	got := u.logURL()
	if strings.Contains(got, "abc") || strings.Contains(got, "pass") || strings.Contains(got, "?") || strings.Contains(got, "#") {
		t.Fatalf("logURL() = %q, want no query, fragment or password", got)
	}
	if got != "https://user:xxxxx@doh.example:8443/dns-query" {
		t.Fatalf("logURL() = %q", got)
	}
}

func TestAutoDoesNotSwitchOnTransportError(t *testing.T) {
	rt := new(errorRoundTripper)
	u := newTestUpstream(t, "https://doh.example/dns-query", rt, MethodAuto)
	_, err := u.ExchangeContext(context.Background(), testQueryWire(t))
	if err == nil {
		t.Fatal("expected an error")
	}
	if rt.calls != 1 {
		t.Fatalf("made %d attempts, want 1 (transport errors must not switch the method)", rt.calls)
	}
}
