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
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/zap"
)

func TestSaveCacheZeroLastFullScanWritesZero(t *testing.T) {
	cacheFile := filepath.Join(t.TempDir(), "best_ip_cache.json")
	p := &BestIP{
		args:    &Args{CacheFile: cacheFile},
		logger:  zap.NewNop(),
		v4State: NewIPFamilyState(true),
		v6State: NewIPFamilyState(false),
	}

	p.saveCache()

	b, err := os.ReadFile(cacheFile)
	if err != nil {
		t.Fatalf("read cache: %v", err)
	}
	data, err := parseCacheData(b)
	if err != nil {
		t.Fatalf("parse cache: %v", err)
	}
	if data.LastScanTime != 0 {
		t.Fatalf("LastScanTime = %d, want 0 for zero lastFullScan", data.LastScanTime)
	}
}

func TestLoadCacheZeroLastScanTimeLeavesZero(t *testing.T) {
	cacheFile := filepath.Join(t.TempDir(), "best_ip_cache.json")
	content := `{"v4":[{"ip":"192.0.2.1","first_seen":100}],"v6":[],"last_scan_time":0}`
	if err := os.WriteFile(cacheFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &BestIP{
		args:    &Args{CacheFile: cacheFile},
		logger:  zap.NewNop(),
		v4State: NewIPFamilyState(true),
		v6State: NewIPFamilyState(false),
	}

	p.loadCache()

	if !p.lastFullScan.IsZero() || !p.lastSpeedCheckTime.IsZero() {
		t.Fatalf("zero cache timestamp produced lastFullScan=%v lastSpeedCheckTime=%v", p.lastFullScan, p.lastSpeedCheckTime)
	}
	if !p.v4State.Has(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("cached IPv4 address was not loaded")
	}
}

func TestSaveCacheCreatesParentDir(t *testing.T) {
	cacheFile := filepath.Join(t.TempDir(), "nested", "state", "best_ip_cache.json")
	p := &BestIP{
		args:    &Args{CacheFile: cacheFile},
		logger:  zap.NewNop(),
		v4State: NewIPFamilyState(true),
		v6State: NewIPFamilyState(false),
	}

	p.saveCache()

	if _, err := os.Stat(cacheFile); err != nil {
		t.Fatalf("cache file was not created: %v", err)
	}
}

func TestSaveCacheAtomic(t *testing.T) {
	dir := t.TempDir()
	cacheFile := filepath.Join(dir, "best_ip_cache.json")

	p := &BestIP{
		args:    &Args{CacheFile: cacheFile},
		logger:  zap.NewNop(),
		v4State: NewIPFamilyState(true),
		v6State: NewIPFamilyState(false),
	}
	ip := netip.MustParseAddr("192.0.2.1")
	p.v4State.InitFromCache([]IPDetail{{IP: ip, FirstSeen: 100}})
	p.lastFullScan = time.Unix(123, 0)

	p.saveCache()

	b, err := os.ReadFile(cacheFile)
	if err != nil {
		t.Fatalf("read cache: %v", err)
	}
	data, err := parseCacheData(b)
	if err != nil {
		t.Fatalf("parse cache: %v", err)
	}
	if data.LastScanTime != 123 || len(data.V4) != 1 || data.V4[0].IP != ip {
		t.Fatalf("cache content = %+v", data)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(cacheFile) {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("leftover files after save: %v", names)
	}
}
