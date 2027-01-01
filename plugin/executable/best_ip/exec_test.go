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
	"net/netip"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/miekg/dns"
)

func TestExecReturnsConfiguredARecords(t *testing.T) {
	plugin := &BestIP{
		args:    &Args{ReturnCount: 1, TTL: 30},
		v4State: NewIPFamilyState(true),
		v6State: NewIPFamilyState(false),
	}
	plugin.v4State.InitFromCache([]IPDetail{
		{IP: netip.MustParseAddr("192.0.2.1")},
		{IP: netip.MustParseAddr("192.0.2.2")},
	})

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	qCtx := query_context.NewContext(q)

	if err := plugin.Exec(context.Background(), qCtx); err != nil {
		t.Fatalf("Exec returned error: %v", err)
	}

	resp := qCtx.R()
	if resp == nil {
		t.Fatal("response is nil")
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("answer count = %d, want 1", len(resp.Answer))
	}
	rr, ok := resp.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("answer type = %T, want *dns.A", resp.Answer[0])
	}
	if rr.A.String() != "192.0.2.1" || rr.Hdr.Ttl != 30 {
		t.Fatalf("answer = %s ttl=%d, want 192.0.2.1 ttl=30", rr.A, rr.Hdr.Ttl)
	}
}

func TestExecIgnoresNonINClass(t *testing.T) {
	plugin := &BestIP{
		args:    &Args{ReturnCount: 1, TTL: 30},
		v4State: NewIPFamilyState(true),
		v6State: NewIPFamilyState(false),
	}
	plugin.v4State.InitFromCache([]IPDetail{{IP: netip.MustParseAddr("192.0.2.1")}})

	q := new(dns.Msg)
	q.Question = []dns.Question{{
		Name:   "example.com.",
		Qtype:  dns.TypeA,
		Qclass: dns.ClassCHAOS,
	}}
	qCtx := query_context.NewContext(q)

	if err := plugin.Exec(context.Background(), qCtx); err != nil {
		t.Fatalf("Exec returned error: %v", err)
	}
	if qCtx.R() != nil {
		t.Fatalf("Exec answered a class CH query with %v, want no response", qCtx.R())
	}
}

func TestMatchNormalizesIPv4MappedAddress(t *testing.T) {
	p := &BestIP{
		args:    &Args{},
		v4State: NewIPFamilyState(true),
		v6State: NewIPFamilyState(false),
	}
	p.v4State.InitFromCache([]IPDetail{{IP: netip.MustParseAddr("192.0.2.1")}})

	if !p.Match(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("plain IPv4 address did not match")
	}
	mapped := netip.MustParseAddr("::ffff:192.0.2.1")
	if !mapped.Is4In6() {
		t.Fatalf("test address %s is not 4-in-6", mapped)
	}
	if !p.Match(mapped) {
		t.Fatal("4-in-6 IPv4 address did not match")
	}
}

// A 4-in-6 cache entry must not end up as a 16-byte dns.A payload: that makes
// EntryHandler fail to pack the response and the client gets nothing.
func TestExecNormalizesCacheAddresses(t *testing.T) {
	p := &BestIP{
		args:    &Args{ReturnCount: 1, TTL: 30},
		v4State: NewIPFamilyState(true),
		v6State: NewIPFamilyState(false),
	}
	p.v4State.InitFromCache([]IPDetail{{IP: netip.MustParseAddr("::ffff:192.0.2.1")}})
	if !p.Match(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("normalized cache entry did not match IPv4")
	}

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	qCtx := query_context.NewContext(q)
	if err := p.Exec(context.Background(), qCtx); err != nil {
		t.Fatalf("Exec returned error: %v", err)
	}

	resp := qCtx.R()
	if resp == nil {
		t.Fatal("response is nil")
	}
	if _, err := resp.Pack(); err != nil {
		t.Fatalf("response does not pack: %v", err)
	}
	rr, ok := resp.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("answer type = %T, want *dns.A", resp.Answer[0])
	}
	if len(rr.A) != 4 || rr.A.String() != "192.0.2.1" {
		t.Fatalf("answer = %v, want a 4-byte 192.0.2.1", rr.A)
	}
}
