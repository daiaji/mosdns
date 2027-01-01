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

package best_ip

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/ip_tester"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// deadProber 让所有探测失败，避免测试绑定真实端口。
type deadProber struct{}

func (deadProber) Probe(context.Context, netip.Addr) ip_tester.ProbeResult {
	return ip_tester.ProbeResult{LossRate: 1}
}

func TestCheckFamilyRetriesEmptyState(t *testing.T) {
	p := &BestIP{args: &Args{}, logger: zap.NewNop()}
	state := NewIPFamilyState(true)

	if !p.checkFamily(context.Background(), state, "IPv4", true, false, time.Now().Add(-time.Hour), nil) {
		t.Fatal("empty state with an old scan should trigger a rescan")
	}
	if p.checkFamily(context.Background(), state, "IPv4", true, false, time.Now().Add(-time.Minute), nil) {
		t.Fatal("empty state with a recent scan should not trigger a rescan")
	}
}

func TestCheckFamilySkipsUnconfiguredFamily(t *testing.T) {
	p := &BestIP{args: &Args{}, logger: zap.NewNop()}
	state := NewIPFamilyState(false)

	if p.checkFamily(context.Background(), state, "IPv6", false, true, time.Now().Add(-time.Hour), nil) {
		t.Fatal("an unconfigured empty family must not trigger a rescan")
	}
}

func TestHasFamilySources(t *testing.T) {
	cases := []struct {
		name           string
		args           Args
		wantV4, wantV6 bool
	}{
		{"none", Args{}, false, false},
		{"v4 file", Args{IPListFile: "ip.txt"}, true, false},
		{"v4 sets", Args{IPv4Sets: []string{"china"}}, true, false},
		{"v6 file", Args{IPv6ListFile: "ipv6.txt"}, false, true},
		{"v6 sets", Args{IPv6Sets: []string{"global"}}, false, true},
		{"both", Args{IPListFile: "ip.txt", IPv6Sets: []string{"global"}}, true, true},
	}
	for _, tc := range cases {
		v4, v6 := tc.args.hasFamilySources()
		if v4 != tc.wantV4 || v6 != tc.wantV6 {
			t.Errorf("%s: hasFamilySources() = (%v, %v), want (%v, %v)", tc.name, v4, v6, tc.wantV4, tc.wantV6)
		}
	}
}

func TestScanDue(t *testing.T) {
	now := time.Now()
	interval := time.Hour

	if !scanDue(now, time.Time{}, interval) {
		t.Fatal("zero lastScan should be due")
	}
	if scanDue(now, now.Add(-30*time.Minute), interval) {
		t.Fatal("30m into a 1h interval should not be due")
	}
	if !scanDue(now, now.Add(-61*time.Minute), interval) {
		t.Fatal("61m into a 1h interval should be due")
	}
}

func TestArgsIntervalClamped(t *testing.T) {
	a := &Args{Interval: 1}
	a.init()
	if a.Interval != minConfiguredInterval {
		t.Fatalf("interval = %d, want %d", a.Interval, minConfiguredInterval)
	}
}

func TestFamilyBudgets(t *testing.T) {
	if v4, v6 := familyBudgets(true, true, 100); v4 != 50 || v6 != 50 {
		t.Fatalf("budgets = (%d, %d), want (50, 50)", v4, v6)
	}
	if v4, v6 := familyBudgets(true, true, 101); v4+v6 != 101 || v4 < 1 || v6 < 1 {
		t.Fatalf("budgets = (%d, %d), want a split summing to 101", v4, v6)
	}
	if v4, v6 := familyBudgets(true, true, 1); v4 < 0 || v6 < 0 || v4+v6 != 1 {
		t.Fatalf("budgets = (%d, %d), want a split summing to 1", v4, v6)
	}
	if v4, v6 := familyBudgets(true, false, 100); v4 != 100 || v6 != 0 {
		t.Fatalf("budgets = (%d, %d), want (100, 0)", v4, v6)
	}
	if v4, v6 := familyBudgets(false, true, 100); v4 != 0 || v6 != 100 {
		t.Fatalf("budgets = (%d, %d), want (0, 100)", v4, v6)
	}
}

func TestSamplesForFile(t *testing.T) {
	if got := samplesForFile(true, 256, 32); got != 32 {
		t.Fatalf("IPv6 file samples = %d, want 32", got)
	}
	if got := samplesForFile(false, 256, 32); got != 256 {
		t.Fatalf("IPv4 file samples = %d, want 256", got)
	}
}

func TestSamplesForPrefixUsesActualFamily(t *testing.T) {
	cases := []struct {
		prefix string
		want   int
	}{
		{"192.0.2.0/24", 256},
		{"::ffff:192.0.2.0/120", 256},
		{"::ffff:192.0.2.0/95", 32},
		{"2001:db8::/32", 32},
	}
	for _, tc := range cases {
		if got := samplesForPrefix(netip.MustParsePrefix(tc.prefix), 256, 32); got != tc.want {
			t.Errorf("samplesForPrefix(%s) = %d, want %d", tc.prefix, got, tc.want)
		}
	}
}

func TestArgsDefaultPortFollowsScheme(t *testing.T) {
	a := &Args{URL: "http://example.com/file"}
	a.init()
	if a.Port != 80 {
		t.Fatalf("http URL default port = %d, want 80", a.Port)
	}

	a = &Args{URL: "https://example.com/file"}
	a.init()
	if a.Port != 443 {
		t.Fatalf("https URL default port = %d, want 443", a.Port)
	}

	a = &Args{URL: "http://example.com/file", Port: 8443}
	a.init()
	if a.Port != 8443 {
		t.Fatalf("explicit port = %d, want 8443", a.Port)
	}
}

func TestIsIPv4Prefix(t *testing.T) {
	cases := []struct {
		prefix string
		want   bool
	}{
		{"192.0.2.0/24", true},
		{"::ffff:192.0.2.0/120", true},
		{"::ffff:192.0.2.0/95", false},
		{"2001:db8::/32", false},
	}
	for _, tc := range cases {
		if got := isIPv4Prefix(netip.MustParsePrefix(tc.prefix)); got != tc.want {
			t.Errorf("isIPv4Prefix(%s) = %v, want %v", tc.prefix, got, tc.want)
		}
	}
}

func TestProbeTimeout(t *testing.T) {
	if got := probeTimeout(time.Second, 200*time.Millisecond); got != time.Second {
		t.Fatalf("probeTimeout = %v, want default 1s", got)
	}
	if got := probeTimeout(time.Second, 3*time.Second); got != 3*time.Second {
		t.Fatalf("probeTimeout = %v, want max_latency 3s", got)
	}
}

func TestCheckFamilyKeepsPoolWhenAllChecksFail(t *testing.T) {
	ip := netip.MustParseAddr("127.0.0.1")
	state := NewIPFamilyState(true)
	state.InitFromCache([]IPDetail{{IP: ip, FirstSeen: time.Now().Add(-time.Hour).Unix()}})
	p := &BestIP{
		args:          &Args{Port: 443, HealthMaxRetries: 1, MaxLatency: 200},
		logger:        zap.NewNop(),
		v4State:       state,
		v6State:       NewIPFamilyState(false),
		aliveOverride: func(context.Context, netip.Addr) bool { return false },
	}

	p.checkFamily(context.Background(), state, "IPv4", true, false, time.Now().Add(-time.Hour), nil)

	if got := state.GetIPs(); len(got) != 1 || got[0] != ip {
		t.Fatalf("state IPs = %v, want [%s] preserved", got, ip)
	}
}

func TestCheckFamilyUpdatesStateOnSpeedDropOnly(t *testing.T) {
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	keep := netip.MustParseAddr("127.0.0.1")
	drop := netip.MustParseAddr("127.0.0.2")
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		local, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
		w.WriteHeader(http.StatusOK)
		if ok && local.IP.Equal(net.IP(drop.AsSlice())) {
			return
		}
		_, _ = w.Write(make([]byte, 64*1024))
	})
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	state := NewIPFamilyState(true)
	state.InitFromCache([]IPDetail{
		{IP: keep, FirstSeen: time.Now().Add(-time.Hour).Unix()},
		{IP: drop, FirstSeen: time.Now().Add(-time.Hour).Unix()},
	})
	cacheFile := filepath.Join(t.TempDir(), "cache.json")
	p := &BestIP{
		args: &Args{
			Port:             port,
			HealthMaxRetries: 1,
			MaxLatency:       200,
			Routines:         2,
			URL:              "http://probe.invalid/",
			DownloadURL:      "http://probe.invalid/",
			DownloadTime:     1,
			MinSpeed:         0.001,
			CacheFile:        cacheFile,
		},
		logger:  zap.NewNop(),
		v4State: state,
		v6State: NewIPFamilyState(false),
	}

	p.checkFamily(context.Background(), state, "IPv4", true, true, time.Now(), nil)

	got := state.GetIPs()
	if len(got) != 1 || got[0] != keep {
		t.Fatalf("state IPs = %v, want [%s] after speed-only drop", got, keep)
	}
	if _, err := os.Stat(cacheFile); err != nil {
		t.Fatalf("cache file was not written after speed-only drop: %v", err)
	}
}

func startLocalHTTPServer(t *testing.T, handler http.HandlerFunc) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = srv.Close() }
}

func hijackAndClose(w http.ResponseWriter) {
	if hj, ok := w.(http.Hijacker); ok {
		if conn, _, err := hj.Hijack(); err == nil {
			_ = conn.Close()
		}
	}
}

func TestCheckFamilyDropsSpeedErrorWhenOthersSucceed(t *testing.T) {
	keep := netip.MustParseAddr("127.0.0.1")
	fail := netip.MustParseAddr("127.0.0.2")
	port, closeSrv := startLocalHTTPServer(t, func(w http.ResponseWriter, r *http.Request) {
		local, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
		if ok && local.IP.Equal(net.IP(fail.AsSlice())) {
			hijackAndClose(w)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(make([]byte, 64*1024))
	})
	defer closeSrv()

	state := NewIPFamilyState(true)
	state.InitFromCache([]IPDetail{
		{IP: keep, FirstSeen: time.Now().Add(-time.Hour).Unix()},
		{IP: fail, FirstSeen: time.Now().Add(-time.Hour).Unix()},
	})
	p := &BestIP{
		args: &Args{
			Port:             port,
			HealthMaxRetries: 1,
			MaxLatency:       200,
			Routines:         2,
			URL:              "http://probe.invalid/",
			DownloadURL:      "http://probe.invalid/",
			DownloadTime:     1,
			MinSpeed:         0.001,
		},
		logger:  zap.NewNop(),
		v4State: state,
		v6State: NewIPFamilyState(false),
	}

	p.checkFamily(context.Background(), state, "IPv4", true, true, time.Now(), nil)

	got := state.GetIPs()
	if len(got) != 1 || got[0] != keep {
		t.Fatalf("state IPs = %v, want [%s] after speed error drop", got, keep)
	}
}

func TestCheckFamilyKeepsPoolWhenAllSpeedErrors(t *testing.T) {
	keep := netip.MustParseAddr("127.0.0.1")
	other := netip.MustParseAddr("127.0.0.2")
	port, closeSrv := startLocalHTTPServer(t, func(w http.ResponseWriter, r *http.Request) {
		hijackAndClose(w)
	})
	defer closeSrv()

	state := NewIPFamilyState(true)
	state.InitFromCache([]IPDetail{
		{IP: keep, FirstSeen: time.Now().Add(-time.Hour).Unix()},
		{IP: other, FirstSeen: time.Now().Add(-time.Hour).Unix()},
	})
	p := &BestIP{
		args: &Args{
			Port:             port,
			HealthMaxRetries: 1,
			MaxLatency:       200,
			Routines:         2,
			URL:              "http://probe.invalid/",
			DownloadURL:      "http://probe.invalid/",
			DownloadTime:     1,
			MinSpeed:         0.001,
		},
		logger:  zap.NewNop(),
		v4State: state,
		v6State: NewIPFamilyState(false),
	}

	p.checkFamily(context.Background(), state, "IPv4", true, true, time.Now(), nil)

	got := state.GetIPs()
	if len(got) != 2 {
		t.Fatalf("state IPs = %v, want both preserved when all speed checks fail", got)
	}
}

func TestLoadIPsFromFileSkipsOtherFamily(t *testing.T) {
	file := filepath.Join(t.TempDir(), "ip.txt")
	if err := os.WriteFile(file, []byte("2001:db8::1\n127.0.0.1\n127.0.0.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range 50 {
		v4 := make(map[netip.Addr]struct{})
		v6 := make(map[netip.Addr]struct{})
		loadIPsFromFile(file, "IPv4 File", 16, true, false, 10, 0, v4, v6, zap.NewNop())
		if len(v4) != 2 || len(v6) != 0 {
			t.Fatalf("iteration %d: loaded v4=%v v6=%v, want 2 IPv4 and no IPv6", i, v4, v6)
		}
	}
}

func TestPerformHealthCheckDoesNotUpdateSpeedTimeWithoutSpeedCheck(t *testing.T) {
	state := NewIPFamilyState(true)
	state.InitFromCache([]IPDetail{{IP: netip.MustParseAddr("127.0.0.1"), FirstSeen: time.Now().Add(-time.Hour).Unix()}})
	p := &BestIP{
		args: &Args{
			Port:               443,
			HealthMaxRetries:   1,
			MaxLatency:         200,
			Routines:           1,
			SpeedCheckInterval: 1,
		},
		logger: zap.NewNop(),
		// 所有候选都探测失败：没有存活 IP 时不会触发下载测速，正好验证
		// lastSpeedCheckTime 不被改动。
		v4State:       state,
		v6State:       NewIPFamilyState(false),
		aliveOverride: func(context.Context, netip.Addr) bool { return false },
	}
	old := time.Now().Add(-time.Hour)
	p.lastSpeedCheckTime = old

	p.performHealthCheck(context.Background())

	if !p.lastSpeedCheckTime.Equal(old) {
		t.Fatalf("lastSpeedCheckTime = %v, want unchanged %v without a speed check", p.lastSpeedCheckTime, old)
	}
}

func TestPerformHealthCheckDoesNotUpdateSpeedTimeWhenCanceled(t *testing.T) {
	p := &BestIP{
		args:    &Args{SpeedCheckInterval: 1, Routines: 1},
		logger:  zap.NewNop(),
		v4State: NewIPFamilyState(true),
		v6State: NewIPFamilyState(false),
	}
	old := time.Now().Add(-time.Hour)
	p.lastSpeedCheckTime = old

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p.performHealthCheck(ctx)

	if !p.lastSpeedCheckTime.Equal(old) {
		t.Fatalf("lastSpeedCheckTime = %v, want unchanged %v", p.lastSpeedCheckTime, old)
	}
}

func TestStartLoopRetriesStartupWithoutCandidates(t *testing.T) {
	oldBackoff := startupRetryBackoff
	startupRetryBackoff = []time.Duration{5 * time.Millisecond}
	defer func() { startupRetryBackoff = oldBackoff }()

	core, logs := observer.New(zap.WarnLevel)
	p := &BestIP{
		args:    &Args{Interval: 3600},
		logger:  zap.New(core),
		v4State: NewIPFamilyState(true),
		v6State: NewIPFamilyState(false),
	}
	closeSignal := make(chan struct{})
	done := make(chan struct{})
	go func() {
		p.startLoop(closeSignal)
		close(done)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for logs.FilterMessage("no candidate IP available, retrying later").Len() == 0 {
		if time.Now().After(deadline) {
			close(closeSignal)
			<-done
			t.Fatal("startLoop did not schedule a startup retry")
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(closeSignal)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("startLoop did not stop after close signal")
	}
}

func TestRunTaskAllCandidatesFailDoesNotLockScanTime(t *testing.T) {
	file := filepath.Join(t.TempDir(), "ips.txt")
	if err := os.WriteFile(file, []byte("127.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &Args{
		IPListFile:          file,
		PingTimes:           1,
		Routines:            1,
		MaxLatency:          10,
		DownloadTime:        1,
		ReturnCount:         1,
		TestCount:           1,
		MaxSamplesPerPrefix: 1,
		MaxTotalSamples:     1,
	}
	a.init()
	p := &BestIP{
		args:           a,
		logger:         zap.NewNop(),
		v4State:        NewIPFamilyState(true),
		v6State:        NewIPFamilyState(false),
		proberOverride: deadProber{},
	}
	sig := make(chan struct{})
	if ok := p.runTask(sig); ok {
		t.Fatal("runTask returned true when every candidate failed and both pools are empty")
	}
	close(sig)
	if !p.lastFullScan.IsZero() {
		t.Fatalf("lastFullScan = %v, want zero after all candidates failed", p.lastFullScan)
	}
}

func TestRunTaskNoCandidatesDoesNotLockScanTime(t *testing.T) {
	p := &BestIP{
		args:    &Args{},
		logger:  zap.NewNop(),
		v4State: NewIPFamilyState(true),
		v6State: NewIPFamilyState(false),
	}
	closed := make(chan struct{})
	close(closed)
	if ok := p.runTask(closed); ok {
		t.Fatal("runTask returned true without loading any candidate IP")
	}
	if !p.lastFullScan.IsZero() {
		t.Fatalf("lastFullScan = %v, want zero after failed load", p.lastFullScan)
	}
}
