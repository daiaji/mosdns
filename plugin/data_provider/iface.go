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

package data_provider

import (
	"net/netip"

	"github.com/IrineSistiana/mosdns/v5/pkg/matcher/domain"
	"github.com/IrineSistiana/mosdns/v5/pkg/matcher/netlist"
)

// DomainMatcherProvider is implemented by domain data providers.
type DomainMatcherProvider interface {
	GetDomainMatcher() domain.Matcher[struct{}]
}

// IPMatcherProvider is implemented by IP data providers.
type IPMatcherProvider interface {
	GetIPMatcher() netlist.Matcher
}

// PrefixProvider is implemented by IP data providers that can export their
// prefixes, such as ip_set and best_ip consumers.
//
// The returned slice is a copy owned by the caller. Prefixes use the
// netlist.List internal representation: IPv4 prefixes are stored as IPv4-mapped
// IPv6 addresses with the mask length increased by 96 (192.0.2.0/24 is
// returned as ::ffff:c000:200/120). Use netip.Prefix.Addr().Unmap() and
// subtract 96 from Bits() to recover a plain IPv4 prefix; see
// netlist.List.GetPrefixes.
type PrefixProvider interface {
	GetPrefixes() []netip.Prefix
}
