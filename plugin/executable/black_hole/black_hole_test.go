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

package black_hole

import (
	"context"
	"net/netip"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
)

func TestBlackHoleResponse(t *testing.T) {
	b, err := NewBlackHole([]string{"1.1.1.1", "2606:4700::1"})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		qtype    uint16
		wantAddr netip.Addr
	}{
		{dns.TypeA, netip.MustParseAddr("1.1.1.1")},
		{dns.TypeAAAA, netip.MustParseAddr("2606:4700::1")},
	}
	for _, tt := range tests {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", tt.qtype)
		r := b.Response(q)
		if r == nil {
			t.Fatalf("qtype %d: no response", tt.qtype)
		}
		if len(r.Answer) != 1 {
			t.Fatalf("qtype %d: got %d answers, want 1", tt.qtype, len(r.Answer))
		}
		switch a := r.Answer[0].(type) {
		case *dns.A:
			if got := netip.MustParseAddr(a.A.String()); got != tt.wantAddr {
				t.Fatalf("qtype %d: got %s, want %s", tt.qtype, got, tt.wantAddr)
			}
		case *dns.AAAA:
			if got := netip.MustParseAddr(a.AAAA.String()); got != tt.wantAddr {
				t.Fatalf("qtype %d: got %s, want %s", tt.qtype, got, tt.wantAddr)
			}
		default:
			t.Fatalf("qtype %d: unexpected answer type %T", tt.qtype, r.Answer[0])
		}
	}

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeTXT)
	if r := b.Response(q); r != nil {
		t.Fatal("unexpected response for a TXT query")
	}

	qCtx := query_context.NewContext(q)
	if err := b.Exec(context.Background(), qCtx); err != nil {
		t.Fatal(err)
	}
	if qCtx.R() != nil {
		t.Fatal("Exec set a response for a TXT query")
	}
}

func TestBlackHoleInit(t *testing.T) {
	v, err := Init(nil, &Args{IPs: []string{"192.0.2.1"}})
	if err != nil {
		t.Fatal(err)
	}
	b, ok := v.(*BlackHole)
	if !ok {
		t.Fatalf("Init returned %T, want *BlackHole", v)
	}
	if len(b.ipv4) != 1 || b.ipv4[0] != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("unexpected ipv4 set: %v", b.ipv4)
	}
}

func TestRespIPExecAliasRemoved(t *testing.T) {
	if setup := sequence.GetExecQuickSetup("resp_ip"); setup != nil {
		t.Fatal("resp_ip must not be registered as an executable")
	}
}
