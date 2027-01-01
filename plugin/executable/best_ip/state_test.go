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
	"net/netip"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/ip_tester"
)

func TestIPFamilyStateReplaceAllRetainsHistory(t *testing.T) {
	state := NewIPFamilyState(true)
	ip := netip.MustParseAddr("192.0.2.10")
	oldFirstSeen := time.Now().Add(-time.Hour).Unix()
	state.InitFromCache([]IPDetail{{IP: ip, FirstSeen: oldFirstSeen}})

	newLogs, deadLogs := state.ReplaceAll([]ip_tester.IPResult{{
		IP:            ip,
		Latency:       12 * time.Millisecond,
		DownloadSpeed: 20 * 1024 * 1024,
	}}, time.Now().Unix())

	if len(newLogs) != 1 {
		t.Fatalf("got %d new logs, want 1", len(newLogs))
	}
	if len(deadLogs) != 0 {
		t.Fatalf("got dead logs %v, want none", deadLogs)
	}
	_, history, initialCount := state.GetSnapshot()
	if history[ip] != oldFirstSeen {
		t.Fatalf("history timestamp = %d, want %d", history[ip], oldFirstSeen)
	}
	if initialCount != 1 {
		t.Fatalf("initial count = %d, want 1", initialCount)
	}
}

func TestTopIPsReturnsPrefixInOrder(t *testing.T) {
	state := NewIPFamilyState(true)
	state.InitFromCache([]IPDetail{
		{IP: netip.MustParseAddr("192.0.2.1")},
		{IP: netip.MustParseAddr("192.0.2.2")},
		{IP: netip.MustParseAddr("192.0.2.3")},
	})

	got := state.TopIPs(2)
	if len(got) != 2 || got[0] != netip.MustParseAddr("192.0.2.1") || got[1] != netip.MustParseAddr("192.0.2.2") {
		t.Fatalf("TopIPs(2) = %v, want [192.0.2.1 192.0.2.2]", got)
	}
	if all := state.TopIPs(5); len(all) != 3 {
		t.Fatalf("TopIPs(5) = %v, want all 3 addresses", all)
	}
	if none := state.TopIPs(0); none != nil {
		t.Fatalf("TopIPs(0) = %v, want nil", none)
	}
	// The returned slice must not alias the internal one.
	got[0] = netip.Addr{}
	if again := state.TopIPs(2); again[0] != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("TopIPs returned an aliased slice: %v", again)
	}
}

func TestIPFamilyStateInitFromCacheValidatesFamily(t *testing.T) {
	state := NewIPFamilyState(true)
	state.InitFromCache([]IPDetail{
		{IP: netip.MustParseAddr("192.0.2.1"), FirstSeen: 1},
		{IP: netip.MustParseAddr("::ffff:192.0.2.2"), FirstSeen: 2},
		{IP: netip.MustParseAddr("2001:db8::1"), FirstSeen: 3},
		{IP: netip.Addr{}, FirstSeen: 4},
	})

	got := state.GetIPs()
	if len(got) != 2 {
		t.Fatalf("kept %d entries, want 2: %v", len(got), got)
	}
	for _, ip := range got {
		if !ip.Is4() {
			t.Fatalf("kept non-IPv4 entry %s", ip)
		}
	}
	if !state.Has(netip.MustParseAddr("192.0.2.2")) {
		t.Fatal("4-in-6 IPv4 entry was not normalized to a plain IPv4 address")
	}
}

func TestIPFamilyStateReplaceAllNormalizesAndDeduplicates(t *testing.T) {
	state := NewIPFamilyState(true)
	_, _ = state.ReplaceAll([]ip_tester.IPResult{
		{IP: netip.MustParseAddr("::ffff:192.0.2.9"), Latency: time.Millisecond},
		{IP: netip.MustParseAddr("192.0.2.9"), Latency: 2 * time.Millisecond},
		{IP: netip.MustParseAddr("2001:db8::1"), Latency: 3 * time.Millisecond},
		{IP: netip.Addr{}, Latency: 4 * time.Millisecond},
	}, time.Now().Unix())

	got := state.GetIPs()
	if len(got) != 1 || got[0] != netip.MustParseAddr("192.0.2.9") {
		t.Fatalf("state IPs = %v, want [192.0.2.9]", got)
	}
}

func TestIPFamilyStateReplaceAllKeepsOldStateOnEmptyResult(t *testing.T) {
	state := NewIPFamilyState(false)
	ip := netip.MustParseAddr("2001:db8::1")
	// A first_seen older than an hour would have been reported as dead by the
	// old code even though the pool is kept untouched.
	state.InitFromCache([]IPDetail{{IP: ip, FirstSeen: time.Now().Add(-2 * time.Hour).Unix()}})

	newLogs, deadLogs := state.ReplaceAll(nil, time.Now().Unix())

	if len(newLogs) != 0 || len(deadLogs) != 0 {
		t.Fatalf("newLogs=%v deadLogs=%v, want both empty when the old pool is kept", newLogs, deadLogs)
	}
	got := state.GetIPs()
	if len(got) != 1 || got[0] != ip {
		t.Fatalf("state IPs = %v, want [%s]", got, ip)
	}
}

func TestIPFamilyStateUpdateHealthyPreservesOrder(t *testing.T) {
	state := NewIPFamilyState(true)
	fast := netip.MustParseAddr("192.0.2.1")
	slow := netip.MustParseAddr("192.0.2.2")
	state.InitFromCache([]IPDetail{
		{IP: fast, FirstSeen: 10},
		{IP: slow, FirstSeen: 20},
	})

	// Probes finish out of order; the pool rank must stay [fast, slow].
	state.UpdateHealthy([]netip.Addr{slow, fast})

	got := state.GetIPs()
	if len(got) != 2 || got[0] != fast || got[1] != slow {
		t.Fatalf("IPs = %v, want [%s %s]", got, fast, slow)
	}
}

func TestIPFamilyStateUpdateHealthyPrunesHistory(t *testing.T) {
	state := NewIPFamilyState(true)
	alive := netip.MustParseAddr("192.0.2.1")
	dead := netip.MustParseAddr("192.0.2.2")
	state.InitFromCache([]IPDetail{
		{IP: alive, FirstSeen: 10},
		{IP: dead, FirstSeen: 20},
	})

	state.UpdateHealthy([]netip.Addr{alive})

	if got := state.GetIPs(); len(got) != 1 || got[0] != alive {
		t.Fatalf("IPs = %v, want [%s]", got, alive)
	}
	if state.Has(dead) {
		t.Fatal("dead address remained in FastMap")
	}
	_, history, _ := state.GetSnapshot()
	if len(history) != 1 || history[alive] != 10 {
		t.Fatalf("history = %v, want only %s:10", history, alive)
	}
}
