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
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/matcher/netlist"
)

func TestDownloadSpeedTestRejectsInvalidURL(t *testing.T) {
	client := &http.Client{}
	_, _, err := DownloadSpeedTest(context.Background(), client, "://bad-url", time.Second, nil)
	if err == nil {
		t.Fatal("expected invalid URL error")
	}
}

func TestProberPingTimesDefaultsToOne(t *testing.T) {
	if got := NewTCPProber(443, 0).PingTimes; got != 1 {
		t.Fatalf("TCP prober pingTimes = %d, want 1", got)
	}
	if got := NewTCPProber(443, -3).PingTimes; got != 1 {
		t.Fatalf("TCP prober negative pingTimes = %d, want 1", got)
	}
	if got := NewHTTPProber("http://example.com", 80, 0, 0, nil, nil).PingTimes; got != 1 {
		t.Fatalf("HTTP prober pingTimes = %d, want 1", got)
	}
}

func TestHTTPProberUsesConfiguredPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	accepted := make(chan struct{}, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			conn.Close()
			accepted <- struct{}{}
		}
	}()

	client := NewBoundHTTPClientWithTLS(netip.MustParseAddr("127.0.0.1"), port, time.Second, false)
	defer client.CloseIdleConnections()
	transport := client.Transport.(*http.Transport)
	if !transport.ForceAttemptHTTP2 {
		t.Fatal("probe HTTP transport must keep HTTP/2 enabled with a custom TLS config")
	}
	conn, err := transport.DialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	conn.Close()

	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("dial did not reach the configured port")
	}
}

func TestGenerateIPsFromIPv4MappedPrefix(t *testing.T) {
	prefix := netip.PrefixFrom(netip.MustParseAddr("::ffff:198.51.100.0"), 120)
	ips := GenerateIPsFromCIDR(rand.New(rand.NewPCG(1, 0)), prefix, 1)
	if len(ips) != 1 {
		t.Fatalf("generated %d IPs, want 1", len(ips))
	}
	if !ips[0].Is4() || !netip.MustParsePrefix("198.51.100.0/24").Contains(ips[0]) {
		t.Fatalf("generated IP %s is not in restored IPv4 prefix", ips[0])
	}
}

func TestGenerateIPsFromCIDRIPv4SamplesWholePrefix(t *testing.T) {
	assertUniquePrefix := func(t *testing.T, rng *rand.Rand, prefix netip.Prefix, limit, want int) []netip.Addr {
		t.Helper()
		ips := GenerateIPsFromCIDR(rng, prefix, limit)
		if len(ips) != want {
			t.Fatalf("%s: generated %d IPs, want %d", prefix, len(ips), want)
		}
		seen := make(map[netip.Addr]struct{}, len(ips))
		for _, ip := range ips {
			if !ip.Is4() {
				t.Fatalf("%s: generated non-IPv4 %s", prefix, ip)
			}
			if !prefix.Contains(ip) {
				t.Fatalf("%s: generated %s outside prefix", prefix, ip)
			}
			if _, ok := seen[ip]; ok {
				t.Fatalf("%s: duplicate %s", prefix, ip)
			}
			seen[ip] = struct{}{}
		}
		return ips
	}

	assertUniquePrefix(t, rand.New(rand.NewPCG(1, 0)), netip.MustParsePrefix("198.51.100.0/24"), 256, 256)
	// 未 mask 的输入也必须按 /24 处理。
	assertUniquePrefix(t, rand.New(rand.NewPCG(2, 0)), netip.MustParsePrefix("198.51.100.42/24"), 256, 256)
	assertUniquePrefix(t, rand.New(rand.NewPCG(3, 0)), netip.MustParsePrefix("203.0.113.128/25"), 256, 128)

	// 大前缀必须跨 /16 分布，而不是只落在前缀起始的那个 /16。
	ips := assertUniquePrefix(t, rand.New(rand.NewPCG(4, 0)), netip.MustParsePrefix("104.16.0.0/12"), 256, 256)
	secondOctets := make(map[byte]struct{})
	for _, ip := range ips {
		b := ip.As4()
		secondOctets[b[1]] = struct{}{}
	}
	if len(secondOctets) < 2 {
		t.Fatalf("104.16.0.0/12 samples did not spread across /16s: %v", secondOctets)
	}
}

func TestGenerateIPsFromCIDRIPv6Samples(t *testing.T) {
	prefix := netip.MustParsePrefix("2001:db8:abcd::/48")
	ips := GenerateIPsFromCIDR(rand.New(rand.NewPCG(2, 0)), prefix, 16)
	if len(ips) != 16 {
		t.Fatalf("generated %d IPs, want 16", len(ips))
	}
	seen := make(map[netip.Addr]struct{}, len(ips))
	for _, ip := range ips {
		if !prefix.Contains(ip) {
			t.Fatalf("generated IP %s is outside %s", ip, prefix)
		}
		if _, ok := seen[ip]; ok {
			t.Fatalf("duplicate IP %s", ip)
		}
		seen[ip] = struct{}{}
	}
	if ips[0].As16()[6] == 0 && ips[0].As16()[7] == 0 {
		t.Fatalf("generated IP %s did not randomize host bytes near the prefix boundary", ips[0])
	}

	// hostBits <= 12 时必须返回前缀内的全部唯一地址。
	small := netip.MustParsePrefix("2001:db8::/126")
	ips = GenerateIPsFromCIDR(rand.New(rand.NewPCG(3, 0)), small, 16)
	if len(ips) != 4 {
		t.Fatalf("generated %d IPs for /126, want 4", len(ips))
	}
	for _, ip := range ips {
		if !small.Contains(ip) {
			t.Fatalf("generated IP %s is outside %s", ip, small)
		}
	}
}

type errAfterDataReader struct {
	data []byte
	err  error
}

func (r *errAfterDataReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func TestParseIPsWithLimitFuncStopsEarly(t *testing.T) {
	var b strings.Builder
	for i := range 10 {
		b.WriteString(netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}).String())
		b.WriteByte('\n')
	}
	emitted := 0
	err := ParseIPsWithLimitFunc(strings.NewReader(b.String()), 1, func(netip.Addr) bool {
		emitted++
		return emitted < 3
	})
	if err != nil {
		t.Fatalf("ParseIPsWithLimitFunc() error = %v", err)
	}
	if emitted != 3 {
		t.Fatalf("emitted %d IPs, want 3 before stopping", emitted)
	}
}

func TestParseIPsWithLimitFuncShufflesLines(t *testing.T) {
	var b strings.Builder
	for i := range 16 {
		b.WriteString(netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}).String())
		b.WriteByte('\n')
	}
	var ips []netip.Addr
	err := parseIPsWithLimitFunc(strings.NewReader(b.String()), 1, rand.New(rand.NewPCG(1, 0)), func(ip netip.Addr) bool {
		ips = append(ips, ip)
		return true
	})
	if err != nil {
		t.Fatalf("parseIPsWithLimitFunc() error = %v", err)
	}
	if len(ips) != 16 {
		t.Fatalf("parsed %d IPs, want 16", len(ips))
	}
	ordered := true
	for i, ip := range ips {
		want := netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
		if ip != want {
			ordered = false
			break
		}
	}
	if ordered {
		t.Fatal("parsed IPs kept their input order; lines were not shuffled")
	}
}

func TestParseIPsWithLimitFuncReturnsScannerError(t *testing.T) {
	wantErr := errors.New("read failed")
	r := &errAfterDataReader{data: []byte("192.0.2.0/24\n"), err: wantErr}
	err := ParseIPsWithLimitFunc(r, 1, func(netip.Addr) bool { return true })
	if !errors.Is(err, wantErr) {
		t.Fatalf("ParseIPsWithLimitFunc error = %v, want %v", err, wantErr)
	}
}

func TestSpeedSamplerWindowAdvance(t *testing.T) {
	t0 := time.Unix(1000, 0)
	s := newSpeedSampler(t0, 100*time.Millisecond)

	// 一次 300ms 的间隔只产生一次取样，速度按真实经过时间计算。
	s.observe(t0.Add(300*time.Millisecond), 300)
	if got, want := s.value(), 1000.0; math.Abs(got-want) > 1e-9 {
		t.Fatalf("ewma value = %v, want %v", got, want)
	}
	if !s.next.After(t0.Add(300 * time.Millisecond)) {
		t.Fatalf("next window %v is not after now", s.next)
	}
	if !s.lastTime.Equal(t0.Add(300*time.Millisecond)) || s.lastBytes != 300 {
		t.Fatalf("last sample = (%v, %d)", s.lastTime, s.lastBytes)
	}

	// 未到下一个窗口：不取样。
	s.observe(t0.Add(350*time.Millisecond), 300)
	if !s.lastTime.Equal(t0.Add(300 * time.Millisecond)) {
		t.Fatalf("sampled before next window: %v", s.lastTime)
	}

	// 下一次取样使用真实经过时间（200ms），不会补出空窗口。
	s.observe(t0.Add(500*time.Millisecond), 600)
	want := 1000 + (1500-1000)*(2.0/31)
	if got := s.value(); math.Abs(got-want) > 1e-9 {
		t.Fatalf("ewma value = %v, want %v", got, want)
	}
	if !s.lastTime.Equal(t0.Add(500*time.Millisecond)) || s.lastBytes != 600 {
		t.Fatalf("last sample = (%v, %d)", s.lastTime, s.lastBytes)
	}
	if !s.next.After(t0.Add(500 * time.Millisecond)) {
		t.Fatalf("next window %v is not after now", s.next)
	}

	// 小于最小间隔的尾部增量不取样，避免除零/极端放大。
	s.finish(t0.Add(505*time.Millisecond), 1<<20)
	if s.lastBytes != 600 {
		t.Fatalf("sub-interval finish changed sample: %d", s.lastBytes)
	}
}

// The prefixes exported by netlist.List.GetPrefixes are 4-in-6 with bits+96.
// GenerateIPsFromCIDR must turn them back into plain, in-range IPv4 addresses;
// this is the contract best_ip relies on.
func TestGenerateIPsFromNetlistPrefixes(t *testing.T) {
	list := netlist.NewList()
	list.Append(netip.MustParsePrefix("192.0.2.0/24"))
	list.Sort()

	prefixes := list.GetPrefixes()
	if len(prefixes) != 1 {
		t.Fatalf("got %d prefixes, want 1", len(prefixes))
	}

	ips := GenerateIPsFromCIDR(rand.New(rand.NewPCG(7, 0)), prefixes[0], 32)
	if len(ips) != 32 {
		t.Fatalf("generated %d IPs, want 32", len(ips))
	}
	block := netip.MustParsePrefix("192.0.2.0/24")
	for _, ip := range ips {
		if !ip.Is4() {
			t.Fatalf("generated %s, want a plain IPv4 address", ip)
		}
		if !block.Contains(ip) {
			t.Fatalf("generated %s outside %s", ip, block)
		}
	}
}

func TestDownloadSpeedTestReturnsReadError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("response writer does not support hijacking")
			return
		}
		conn, bufrw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = bufrw.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nContent-Type: application/octet-stream\r\n\r\nshort")
		_ = bufrw.Flush()
	}))
	defer ts.Close()

	_, _, err := DownloadSpeedTest(context.Background(), ts.Client(), ts.URL, time.Second, nil)
	if err == nil {
		t.Fatal("expected an error for a truncated download body")
	}
}

func TestDownloadSpeedTestAllowsNormalEOF(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(10 * time.Millisecond)
		_, _ = w.Write([]byte("small payload"))
	}))
	defer ts.Close()

	speed, _, err := DownloadSpeedTest(context.Background(), ts.Client(), ts.URL, time.Second, nil)
	if err != nil {
		t.Fatalf("DownloadSpeedTest() error = %v", err)
	}
	if speed <= 0 {
		t.Fatalf("DownloadSpeedTest() speed = %v, want > 0", speed)
	}
}

func TestDefaultLocationParserCaseInsensitive(t *testing.T) {
	header := make(http.Header)
	header.Set("Server", "CloudFlare")
	header.Set("cf-ray", "abc-SJC1")
	if got := DefaultLocationParser(header); got != "SJC" {
		t.Fatalf("DefaultLocationParser() = %q, want SJC", got)
	}
}

func TestHTTPProberChecksStatusInPrecisionPhase(t *testing.T) {
	var requests atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) <= 2 {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer ts.Close()

	port := ts.Listener.Addr().(*net.TCPAddr).Port
	prober := NewHTTPProber(ts.URL, port, 2, http.StatusOK, nil, nil)
	res := prober.Probe(context.Background(), netip.MustParseAddr("127.0.0.1"))
	if res.LossRate != 0.5 {
		t.Fatalf("LossRate = %v, want 0.5 (second ping returned 403)", res.LossRate)
	}
	if got := requests.Load(); got != 3 {
		t.Fatalf("requests = %d, want 3", got)
	}
}

func TestBoundHTTPClientTLSVerifyDefault(t *testing.T) {
	client := NewBoundHTTPClientWithTLS(netip.MustParseAddr("127.0.0.1"), 443, time.Second, false)
	tr := client.Transport.(*http.Transport)
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("default bound HTTP client must verify TLS certificates")
	}
	insecure := NewBoundHTTPClientWithTLS(netip.MustParseAddr("127.0.0.1"), 443, time.Second, true)
	tr = insecure.Transport.(*http.Transport)
	if tr.TLSClientConfig == nil || !tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("NewBoundHTTPClientWithTLS(true) must skip TLS verification")
	}
}

func TestGenerateIPv6CapsLimitToPrefixSize(t *testing.T) {
	prefix := netip.MustParsePrefix("2001:db8::/115")
	ips := GenerateIPsFromCIDR(rand.New(rand.NewPCG(8, 0)), prefix, 1<<30)
	if len(ips) == 0 || len(ips) > 8192 {
		t.Fatalf("generated %d IPs for /115, want in (0, 8192]", len(ips))
	}
}

func TestGenerateIPsFromCIDRKeepsShort4In6PrefixAsIPv6(t *testing.T) {
	prefix := netip.MustParsePrefix("::ffff:192.0.2.0/95")
	ips := GenerateIPsFromCIDR(rand.New(rand.NewPCG(9, 0)), prefix, 16)
	if len(ips) == 0 {
		t.Fatal("no IP generated")
	}
	for _, ip := range ips {
		if !prefix.Contains(ip) {
			t.Fatalf("generated %s outside %s", ip, prefix)
		}
	}
}
