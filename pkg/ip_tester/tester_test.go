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

package ip_tester

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

var errDownloadFailed = errors.New("download failed")

// deadProber 永远返回丢包，便于断言 PingAll 不会产出结果。
type deadProber struct{}

func (deadProber) Probe(context.Context, netip.Addr) ProbeResult {
	return ProbeResult{LossRate: 1.0}
}

// fixedProber 固定返回同一个探测结果。
type fixedProber struct{ res ProbeResult }

func (p fixedProber) Probe(context.Context, netip.Addr) ProbeResult {
	return p.res
}

func testIPv4List(n int) []netip.Addr {
	ips := make([]netip.Addr, 0, n)
	for i := range n {
		ips = append(ips, netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}))
	}
	return ips
}

func TestTesterUsesDownloadPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	payload := make([]byte, 64<<10)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer ts.Close()

	tester := NewTester(Options{
		TestURL:      ts.URL,
		TestPort:     closedPort,
		DownloadPort: ts.Listener.Addr().(*net.TCPAddr).Port,
		DownloadTime: 50 * time.Millisecond,
	}, deadProber{}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	speed, _, err := tester.TestDownloadSpeed(ctx, netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatalf("download via DownloadPort failed: %v", err)
	}
	if speed <= 0 {
		t.Fatalf("speed = %v, want > 0", speed)
	}
}

func TestRunCapsDownloadAttempts(t *testing.T) {
	tester := NewTester(Options{
		Routines:      16,
		MaxLatency:    time.Second,
		DownloadCount: 2,
		DownloadTime:  time.Millisecond,
	}, fixedProber{res: ProbeResult{Latency: time.Millisecond}}, nil)

	downloads := 0
	tester.downloadSpeed = func(context.Context, netip.Addr) (float64, string, error) {
		downloads++
		return 0, "", errDownloadFailed
	}

	if got := tester.Run(context.Background(), testIPv4List(100)); len(got) != 0 {
		t.Fatalf("got %d results, want 0", len(got))
	}
	if want := 2 * downloadAttemptFactor; downloads != want {
		t.Fatalf("download attempts = %d, want %d", downloads, want)
	}
}

func TestRunDropsUnknownLocationWhenFiltering(t *testing.T) {
	tester := NewTester(Options{
		Routines:      4,
		MaxLatency:    time.Second,
		DownloadCount: 2,
		DownloadTime:  time.Millisecond,
		MatchLocation: []string{"SJC"},
	}, fixedProber{res: ProbeResult{Latency: time.Millisecond}}, nil)

	downloads := 0
	tester.downloadSpeed = func(context.Context, netip.Addr) (float64, string, error) {
		downloads++
		return 100 * 1024 * 1024, "", nil
	}

	if got := tester.Run(context.Background(), testIPv4List(8)); len(got) != 0 {
		t.Fatalf("got %d results, want 0", len(got))
	}
	if downloads != 0 {
		t.Fatalf("downloaded %d candidates, want 0", downloads)
	}
}

func TestCheckSpeedVerdicts(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	newTester := func(match []string) *Tester {
		tester := NewTester(Options{
			DownloadCount: 1,
			DownloadTime:  time.Millisecond,
			MinSpeed:      10,
			MatchLocation: match,
		}, nil, nil)
		return tester
	}

	t.Run("accepted", func(t *testing.T) {
		tester := newTester(nil)
		tester.downloadSpeed = func(context.Context, netip.Addr) (float64, string, error) {
			return 100 * 1024 * 1024, "SJC", nil
		}
		res, verdict, err := tester.CheckSpeed(context.Background(), ip)
		if err != nil || verdict != SpeedOK || res.IP != ip || res.Location != "SJC" {
			t.Fatalf("CheckSpeed = (%+v, %v, %v), want accepted SJC", res, verdict, err)
		}
	})

	t.Run("below min speed", func(t *testing.T) {
		tester := newTester(nil)
		tester.downloadSpeed = func(context.Context, netip.Addr) (float64, string, error) {
			return 1024 * 1024, "", nil
		}
		_, verdict, err := tester.CheckSpeed(context.Background(), ip)
		if err != nil || verdict != SpeedBelowMin {
			t.Fatalf("CheckSpeed verdict = %v err = %v, want SpeedBelowMin", verdict, err)
		}
	})

	t.Run("location mismatch", func(t *testing.T) {
		tester := newTester([]string{"SJC"})
		tester.downloadSpeed = func(context.Context, netip.Addr) (float64, string, error) {
			return 100 * 1024 * 1024, "LAX", nil
		}
		res, verdict, err := tester.CheckSpeed(context.Background(), ip)
		if err != nil || verdict != SpeedLocationMismatch || res.Location != "LAX" {
			t.Fatalf("CheckSpeed = (%+v, %v, %v), want location mismatch LAX", res, verdict, err)
		}
	})

	t.Run("download error", func(t *testing.T) {
		tester := newTester(nil)
		tester.downloadSpeed = func(context.Context, netip.Addr) (float64, string, error) {
			return 0, "", errDownloadFailed
		}
		res, _, err := tester.CheckSpeed(context.Background(), ip)
		if !errors.Is(err, errDownloadFailed) || res.IP != ip {
			t.Fatalf("CheckSpeed = (%+v, %v), want the download error for %s", res, err, ip)
		}
	})
}

func TestRunDefaultsDownloadCountWhenUnset(t *testing.T) {
	tester := NewTester(Options{
		Routines:      4,
		MaxLatency:    time.Second,
		DownloadCount: 0,
		DownloadTime:  time.Millisecond,
	}, fixedProber{res: ProbeResult{Latency: time.Millisecond}}, nil)

	downloads := 0
	tester.downloadSpeed = func(context.Context, netip.Addr) (float64, string, error) {
		downloads++
		return 100 * 1024 * 1024, "", nil
	}

	got := tester.Run(context.Background(), testIPv4List(32))
	if len(got) != defaultDownloadCount {
		t.Fatalf("got %d results, want the default %d", len(got), defaultDownloadCount)
	}
	if downloads != defaultDownloadCount {
		t.Fatalf("download attempts = %d, want %d", downloads, defaultDownloadCount)
	}
}

func TestPingAllCancelStopsEnqueue(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	ips := make([]netip.Addr, 0, 64)
	for i := range 64 {
		ips = append(ips, netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}))
	}

	tester := NewTester(Options{Routines: 4}, deadProber{}, nil)
	done := make(chan []IPResult, 1)
	go func() {
		done <- tester.PingAll(ctx, ips)
	}()

	select {
	case res := <-done:
		if len(res) != 0 {
			t.Fatalf("got %d results after cancel, want 0", len(res))
		}
	case <-time.After(time.Second):
		t.Fatal("PingAll did not return after context cancel")
	}
}
