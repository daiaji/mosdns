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

package ip_set

import (
	"net/netip"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/pkg/matcher/netlist"
)

func TestMatcherGroupGetPrefixes(t *testing.T) {
	v4 := netlist.NewList()
	v4.Append(netip.MustParsePrefix("192.0.2.0/24"))
	v4.Sort()

	v6 := netlist.NewList()
	v6.Append(netip.MustParsePrefix("2001:db8::/32"))
	v6.Sort()

	nested := MatcherGroup{v6}
	group := MatcherGroup{v4, nested}

	got := group.GetPrefixes()
	if len(got) != 2 {
		t.Fatalf("GetPrefixes returned %d prefixes, want 2: %v", len(got), got)
	}

	seen := make(map[string]struct{}, len(got))
	var v4Internal bool
	for _, p := range got {
		seen[p.Addr().Unmap().String()] = struct{}{}
		// Documented representation: IPv4 is exported as 4-in-6 with bits+96.
		if p.Addr().Unmap().String() == "192.0.2.0" && p.Addr().Is4In6() && p.Bits() == 120 {
			v4Internal = true
		}
	}
	if _, ok := seen["192.0.2.0"]; !ok {
		t.Fatalf("missing IPv4 prefix in %v", got)
	}
	if _, ok := seen["2001:db8::"]; !ok {
		t.Fatalf("missing nested IPv6 prefix in %v", got)
	}
	if !v4Internal {
		t.Fatalf("IPv4 prefix is not exported as ::ffff:c000:200/120: %v", got)
	}
}
