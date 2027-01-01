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
	"testing"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/utils"
)

func TestPluginTypesAreRegistered(t *testing.T) {
	if _, ok := coremain.GetPluginType(PluginType); !ok {
		t.Fatalf("plugin type %q is not registered", PluginType)
	}
	if _, ok := coremain.GetPluginType(legacyPluginType); !ok {
		t.Fatalf("legacy plugin type %q is not registered", legacyPluginType)
	}
}

func TestArgsDefaultsAndDecode(t *testing.T) {
	info, ok := coremain.GetPluginType(PluginType)
	if !ok {
		t.Fatalf("plugin type %q is not registered", PluginType)
	}
	args := info.NewArgs()
	cfg := map[string]any{
		"url":                    "https://speed.cloudflare.com/__down?bytes=1000",
		"port":                   8443,
		"ipv4_sets":              []any{"cloudflare_v4"},
		"ipv6_sets":              []any{"cloudflare_v6"},
		"return_count":           3,
		"min_speed":              0.001,
		"insecure_skip_verify":   true,
		"max_samples_per_prefix": 4,
		"max_total_samples":      8,
	}
	if err := utils.WeakDecode(cfg, args); err != nil {
		t.Fatalf("decode args: %v", err)
	}

	a := args.(*Args)
	a.init()
	if a.Port != 8443 || a.ReturnCount != 3 {
		t.Fatalf("decoded args = port %d return_count %d", a.Port, a.ReturnCount)
	}
	if a.MaxSamplesPerPrefix != 4 || a.MaxTotalSamples != 8 {
		t.Fatalf("sample limits = per_prefix %d total %d", a.MaxSamplesPerPrefix, a.MaxTotalSamples)
	}
	if a.MinSpeed != 0.001 {
		t.Fatalf("min_speed = %f, want 0.001", a.MinSpeed)
	}
	if !a.InsecureSkipVerify {
		t.Fatal("insecure_skip_verify was not decoded")
	}
	if a.Routines <= 0 || a.PingTimes <= 0 || a.TTL == 0 {
		t.Fatalf("defaults were not initialized: %+v", a)
	}
}

func TestArgsValidation(t *testing.T) {
	cases := []struct {
		name string
		args Args
	}{
		{"port too low", Args{Port: -1}},
		{"port too high", Args{Port: 70000}},
		{"negative min latency", Args{MinLatency: -1}},
		{"min above max", Args{MinLatency: 300, MaxLatency: 200}},
		{"max loss over one", Args{MaxLossRate: 1.5}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Init(nil, &tc.args); err == nil {
				t.Fatalf("Init(%+v) unexpectedly succeeded", tc.args)
			}
		})
	}
}

func TestResolveDownloadPortAndTesterOptions(t *testing.T) {
	if got := resolveDownloadPort(0, "https://cdn.example/file"); got != 443 {
		t.Fatalf("https download port = %d, want 443", got)
	}
	if got := resolveDownloadPort(0, "http://cdn.example/file"); got != 80 {
		t.Fatalf("http download port = %d, want 80", got)
	}
	if got := resolveDownloadPort(8443, "http://cdn.example/file"); got != 8443 {
		t.Fatalf("explicit port = %d, want 8443", got)
	}
	if got := resolveDownloadPort(0, "https://host:8443/x"); got != 8443 {
		t.Fatalf("https URL port = %d, want 8443", got)
	}
	if got := resolveDownloadPort(0, "http://host:8080/x"); got != 8080 {
		t.Fatalf("http URL port = %d, want 8080", got)
	}

	a := &Args{URL: "http://probe.example/file", DownloadURL: "https://cdn.example/file"}
	a.init()
	opts := a.ToTesterOptions(nil, resolveDownloadPort(0, a.DownloadURL))
	if a.Port != 80 || opts.TestPort != 80 {
		t.Fatalf("probe port = args %d opts %d, want 80", a.Port, opts.TestPort)
	}
	if opts.DownloadPort != 443 {
		t.Fatalf("download port = %d, want 443", opts.DownloadPort)
	}
}

func TestArgsNegativeDefaults(t *testing.T) {
	a := &Args{MaxLatency: -5, SpeedCheckInterval: -1, Interval: -1}
	a.init()
	if a.MaxLatency != 200 {
		t.Fatalf("negative max_latency = %d, want default 200", a.MaxLatency)
	}
	if a.SpeedCheckInterval != 14400 {
		t.Fatalf("negative speed_check_interval = %d, want default 14400", a.SpeedCheckInterval)
	}
	if a.Interval != 3600 {
		t.Fatalf("negative interval = %d, want default 3600", a.Interval)
	}
	a = &Args{EnableHTTPing: true, MaxLatency: -5}
	a.init()
	if a.MaxLatency != 600 {
		t.Fatalf("negative max_latency with httping = %d, want default 600", a.MaxLatency)
	}
}
