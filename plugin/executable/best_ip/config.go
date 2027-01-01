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
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this library.  If not, see <http://www.gnu.org/licenses/>.
 */

package best_ip

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/ip_tester"
	"github.com/IrineSistiana/mosdns/v5/pkg/utils"
	"go.uber.org/zap"
)

const (
	minScanInterval        = 30 * time.Minute
	maxHealthCheckInterval = 5 * time.Minute
	minConfiguredInterval  = 60 // seconds
	recycleThresholdRate   = 0.5
)

// startupRetryBackoff delays startup retries when no candidate IP could be
// loaded yet (for example because peer plugins are not registered).
var startupRetryBackoff = []time.Duration{
	time.Second, 5 * time.Second, 30 * time.Second, 30 * time.Second, 30 * time.Second,
}

type Args struct {
	URL                string   `yaml:"url"`
	DownloadURL        string   `yaml:"download_url"` // 下载测速 URL, 默认与 url 相同; httping 判定与下载测速可用不同源
	Port               int      `yaml:"port"`
	MaxLatency         int      `yaml:"max_latency"`
	MinLatency         int      `yaml:"min_latency"`
	MaxLossRate        float64  `yaml:"max_loss_rate"`
	MinSpeed           float64  `yaml:"min_speed"`
	TestCount          int      `yaml:"test_count"`
	PingTimes          int      `yaml:"ping_times"`
	Routines           int      `yaml:"routines"`
	IPListFile         string   `yaml:"ip_list_file"`
	IPv6ListFile       string   `yaml:"ipv6_list_file"`
	IPv4Sets           []string `yaml:"ipv4_sets"`
	IPv6Sets           []string `yaml:"ipv6_sets"`
	Interval           int      `yaml:"interval"`
	SpeedCheckInterval int      `yaml:"speed_check_interval"`
	ReturnCount        int      `yaml:"return_count"`
	TTL                uint32   `yaml:"ttl"`
	EnableHTTPing      bool     `yaml:"enable_httping"`
	HTTPingStatusCode  int      `yaml:"httping_status_code"`
	InsecureSkipVerify bool     `yaml:"insecure_skip_verify"`
	MatchLocation      []string `yaml:"match_location"`
	// MatchColo 是旧版 cf_best_ip 的字段名，仅用于兼容旧配置。
	// Deprecated: 使用 match_location。
	MatchColo            []string `yaml:"match_colo"`
	DownloadTime         int      `yaml:"download_time"`
	CacheFile            string   `yaml:"cache_file"`
	HealthMaxRetries     int      `yaml:"health_max_retries"`
	MaxSamplesPerPrefix  int      `yaml:"max_samples_per_prefix"`
	IPv6SamplesPerPrefix int      `yaml:"ipv6_samples_per_prefix"`
	MaxTotalSamples      int      `yaml:"max_total_samples"`
}

func setDefault[T comparable](val *T, zero T, def T) {
	if *val == zero {
		*val = def
	}
}

// probeTimeout ensures a configured max_latency is reachable instead of being
// silently cut off by the prober's shorter default timeout.
func probeTimeout(base, maxLatency time.Duration) time.Duration {
	if maxLatency > base {
		return maxLatency
	}
	return base
}

// defaultPortForURL returns the standard port for the probe URL scheme.
// best_ip connects to a chosen IP directly, so an http:// URL must not use
// the 443 default.
func defaultPortForURL(rawURL string) int {
	u, err := url.Parse(rawURL)
	if err == nil {
		if p := u.Port(); p != "" {
			if port, err := strconv.Atoi(p); err == nil && port > 0 && port <= 65535 {
				return port
			}
		}
		if strings.EqualFold(u.Scheme, "http") {
			return 80
		}
	}
	return 443
}

// resolveDownloadPort picks the port used by download speed tests. An explicit
// port applies to both url and download_url; otherwise the port follows
// download_url's own scheme.
func resolveDownloadPort(explicitPort int, downloadURL string) int {
	if explicitPort != 0 {
		return explicitPort
	}
	return defaultPortForURL(downloadURL)
}

// isIPv4Prefix reports whether a prefix samples as IPv4 in GenerateIPsFromCIDR.
// netlist stores IPv4 prefixes as 4-in-6 with bits+96; a shorter 4-in-6 prefix
// is kept as IPv6 there, so it must not consume the IPv4 budget.
func isIPv4Prefix(p netip.Prefix) bool {
	if !p.IsValid() || !p.Addr().Unmap().Is4() {
		return false
	}
	return !p.Addr().Is6() || p.Bits() >= 96
}

// mergeLocationFilters 合并新旧配置键，按大小写不敏感去重，保留先出现的写法。
func mergeLocationFilters(location, legacyColo []string) []string {
	seen := make(map[string]struct{}, len(location)+len(legacyColo))
	merged := make([]string, 0, len(location)+len(legacyColo))
	for _, v := range append(append([]string(nil), location...), legacyColo...) {
		key := strings.ToUpper(v)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		merged = append(merged, v)
	}
	return merged
}

// init fills defaults. It must run before validate and before any helper that
// reads Port or DownloadURL, including resolveDownloadPort.
func (a *Args) init() {
	utils.SetDefaultString(&a.URL, "https://speed.cloudflare.com/__down?bytes=50000000")
	utils.SetDefaultString(&a.DownloadURL, a.URL)
	if len(a.MatchColo) > 0 {
		a.MatchLocation = mergeLocationFilters(a.MatchLocation, a.MatchColo)
	}
	if a.Port == 0 {
		a.Port = defaultPortForURL(a.URL)
	}

	defaultMaxLatency := 200
	if a.EnableHTTPing {
		defaultMaxLatency = 600
	}
	if a.MaxLatency <= 0 {
		a.MaxLatency = defaultMaxLatency
	}

	if a.MaxLossRate <= 0.001 {
		a.MaxLossRate = 0.2
	}

	if a.Routines < 1 {
		a.Routines = 200
	}

	if a.PingTimes < 1 {
		a.PingTimes = 3
	}

	if a.ReturnCount < 1 {
		a.ReturnCount = 2
	}

	if a.TestCount < 1 {
		a.TestCount = a.ReturnCount * 5
	}

	if a.DownloadTime < 1 {
		a.DownloadTime = 5
	}

	if a.MinSpeed <= 0 {
		a.MinSpeed = 15.0
	}

	setDefault(&a.Interval, 0, 3600)
	if a.Interval < 0 {
		a.Interval = 3600
	} else if a.Interval < minConfiguredInterval {
		a.Interval = minConfiguredInterval
	}
	if a.SpeedCheckInterval <= 0 {
		a.SpeedCheckInterval = 14400
	}

	if a.HealthMaxRetries < 1 {
		a.HealthMaxRetries = 3
	}
	if a.MaxSamplesPerPrefix < 1 {
		a.MaxSamplesPerPrefix = 256
	}
	// IPv6 地址空间巨大, 默认每段 256 个随机唯一即可 (全量覆盖无意义且会被 max_total_samples 截断)
	if a.IPv6SamplesPerPrefix < 1 {
		a.IPv6SamplesPerPrefix = 256
	}
	if a.MaxTotalSamples < 1 {
		a.MaxTotalSamples = 20000
	}

	utils.SetDefaultUnsignNum(&a.TTL, 60)
}

// validate checks the normalized values. Call it after init.
func (a *Args) validate() error {
	if a.Port < 1 || a.Port > 65535 {
		return fmt.Errorf("invalid port %d: must be between 1 and 65535", a.Port)
	}
	if a.MinLatency < 0 {
		return fmt.Errorf("invalid min_latency %d: must be non-negative", a.MinLatency)
	}
	if a.MinLatency > a.MaxLatency {
		return fmt.Errorf("min_latency %d must not exceed max_latency %d", a.MinLatency, a.MaxLatency)
	}
	if a.MaxLossRate > 1 {
		return fmt.Errorf("invalid max_loss_rate %v: must be between 0 and 1", a.MaxLossRate)
	}
	return nil
}

func (a *Args) ToTesterOptions(logger *zap.Logger, downloadPort int) ip_tester.Options {
	var upperLoc []string
	for _, c := range a.MatchLocation {
		upperLoc = append(upperLoc, strings.ToUpper(c))
	}
	return ip_tester.Options{
		TestURL:            a.DownloadURL, // 下载测速用 download_url, httping 判定用 url
		TestPort:           a.Port,
		DownloadPort:       downloadPort,
		Routines:           a.Routines,
		MaxLatency:         time.Duration(a.MaxLatency) * time.Millisecond,
		MinLatency:         time.Duration(a.MinLatency) * time.Millisecond,
		MaxLossRate:        float32(a.MaxLossRate),
		MinSpeed:           a.MinSpeed,
		DownloadCount:      a.TestCount,
		DownloadTime:       time.Duration(a.DownloadTime) * time.Second,
		DisableDownload:    false,
		MatchLocation:      upperLoc,
		Logger:             logger,
		InsecureSkipVerify: a.InsecureSkipVerify,
	}
}

func (a *Args) hasFamilySources() (hasV4, hasV6 bool) {
	hasV4 = a.IPListFile != "" || len(a.IPv4Sets) > 0
	hasV6 = a.IPv6ListFile != "" || len(a.IPv6Sets) > 0
	return
}
