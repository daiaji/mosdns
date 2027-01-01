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

	"github.com/IrineSistiana/mosdns/v5/pkg/utils"
)

func TestArgsLegacyMatchColoAlias(t *testing.T) {
	legacy := &Args{}
	if err := utils.WeakDecode(map[string]any{"match_colo": []any{"hkg", "NRT"}}, legacy); err != nil {
		t.Fatalf("decode legacy match_colo: %v", err)
	}
	legacy.init()
	if len(legacy.MatchLocation) != 2 || legacy.MatchLocation[0] != "hkg" || legacy.MatchLocation[1] != "NRT" {
		t.Fatalf("MatchLocation = %v, want [hkg NRT]", legacy.MatchLocation)
	}

	both := &Args{}
	if err := utils.WeakDecode(map[string]any{
		"match_location": []any{"HKG"},
		"match_colo":     []any{"hkg", "LAX"},
	}, both); err != nil {
		t.Fatalf("decode both keys: %v", err)
	}
	both.init()
	if len(both.MatchLocation) != 2 || both.MatchLocation[0] != "HKG" || both.MatchLocation[1] != "LAX" {
		t.Fatalf("MatchLocation = %v, want [HKG LAX]", both.MatchLocation)
	}
}

func TestInitFromCacheDropsInvalidAndForeignEntries(t *testing.T) {
	data, err := parseCacheData([]byte(`{"v4":[{"first_seen":1},{"ip":"::ffff:192.0.2.1","first_seen":2}],"last_scan_time":9}`))
	if err != nil {
		t.Fatalf("parseCacheData: %v", err)
	}

	state := NewIPFamilyState(true)
	state.InitFromCache(data.V4)

	got := state.GetIPs()
	if len(got) != 1 || got[0] != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("state IPs = %v, want [192.0.2.1]", got)
	}
}

func TestParseCacheDataLegacyAndNew(t *testing.T) {
	legacy := []byte(`{"v4":["1.2.3.4","::ffff:5.6.7.8"],"v6":["2001:db8::1"],"timestamp":123}`)
	data, err := parseCacheData(legacy)
	if err != nil {
		t.Fatalf("parse legacy cache: %v", err)
	}
	if data.LastScanTime != 123 {
		t.Fatalf("LastScanTime = %d, want 123", data.LastScanTime)
	}
	if len(data.V4) != 2 || data.V4[0].IP != netip.MustParseAddr("1.2.3.4") || data.V4[1].IP != netip.MustParseAddr("5.6.7.8") {
		t.Fatalf("V4 = %+v", data.V4)
	}
	if len(data.V6) != 1 || data.V6[0].IP != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("V6 = %+v", data.V6)
	}

	state := NewIPFamilyState(true)
	state.InitFromCache(data.V4)
	_, history, _ := state.GetSnapshot()
	if history[netip.MustParseAddr("1.2.3.4")] == 0 {
		t.Fatal("legacy cache entry kept a zero first_seen")
	}

	current := []byte(`{"v4":[{"ip":"192.0.2.1","first_seen":99}],"v6":[],"last_scan_time":456}`)
	data, err = parseCacheData(current)
	if err != nil {
		t.Fatalf("parse current cache: %v", err)
	}
	if data.LastScanTime != 456 || len(data.V4) != 1 || data.V4[0].FirstSeen != 99 {
		t.Fatalf("parsed cache = %+v", data)
	}

	if _, err := parseCacheData([]byte(`{"v4":`)); err == nil {
		t.Fatal("corrupt cache should return an error")
	}
}
