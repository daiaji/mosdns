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
	"context"
	"math/rand/v2"
	"net/netip"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/ip_tester"
	"github.com/IrineSistiana/mosdns/v5/plugin/data_provider"
	"go.uber.org/zap"
)

// runTask 加载候选地址并做一次全量测速。返回值表示本次之后插件是否已有可用 IP。
func (p *BestIP) runTask(closeSignal <-chan struct{}) bool {
	if !p.isRunning.CompareAndSwap(false, true) {
		return true
	}
	defer p.isRunning.Store(false)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		select {
		case <-closeSignal:
			cancel()
		case <-ctx.Done():
		}
	}()

	p.logger.Info("starting best_ip scan (dual-stack independent)",
		zap.String("file_v4", p.args.IPListFile),
		zap.String("file_v6", p.args.IPv6ListFile))

	start := time.Now()

	uniqueIPv4 := make(map[netip.Addr]struct{})
	uniqueIPv6 := make(map[netip.Addr]struct{})
	rng := rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 0))

	hasV4, hasV6 := p.args.hasFamilySources()
	v4Budget, v6Budget := familyBudgets(hasV4, hasV6, p.args.MaxTotalSamples)
	p.logger.Info("candidate address budget", zap.Int("ipv4", v4Budget), zap.Int("ipv6", v6Budget))

	addToMap := func(ip netip.Addr) bool {
		ip = ip.Unmap()
		if !ip.IsValid() {
			return true
		}
		if ip.Is4() {
			if len(uniqueIPv4) >= v4Budget {
				return false
			}
			uniqueIPv4[ip] = struct{}{}
			return true
		}
		if len(uniqueIPv6) >= v6Budget {
			return false
		}
		uniqueIPv6[ip] = struct{}{}
		return true
	}

	loadFromSets := func(tags []string) {
		var prefixes []netip.Prefix
		for _, tag := range tags {
			plugin := p.mosdns.GetPlugin(tag)
			if plugin == nil {
				p.logger.Warn("ip_set plugin not found", zap.String("tag", tag))
				continue
			}
			if pp, ok := plugin.(data_provider.PrefixProvider); ok {
				tagPrefixes := pp.GetPrefixes()
				p.logger.Info("loaded prefixes from ip_set", zap.String("tag", tag), zap.Int("count", len(tagPrefixes)))
				prefixes = append(prefixes, tagPrefixes...)
			} else {
				p.logger.Warn("plugin does not export IP prefixes", zap.String("tag", tag))
			}
		}
		rng.Shuffle(len(prefixes), func(i, j int) {
			prefixes[i], prefixes[j] = prefixes[j], prefixes[i]
		})
		for _, prefix := range prefixes {
			fullV4 := len(uniqueIPv4) >= v4Budget
			fullV6 := len(uniqueIPv6) >= v6Budget
			if fullV4 && fullV6 {
				break
			}
			isV4 := isIPv4Prefix(prefix)
			if (isV4 && fullV4) || (!isV4 && fullV6) {
				continue
			}
			samples := samplesForPrefix(prefix, p.args.MaxSamplesPerPrefix, p.args.IPv6SamplesPerPrefix)
			generated := ip_tester.GenerateIPsFromCIDR(rng, prefix, samples)
			for _, ip := range generated {
				if !addToMap(ip) {
					break
				}
			}
		}
	}

	loadIPsFromFile(p.args.IPListFile, "IPv4 File", samplesForFile(false, p.args.MaxSamplesPerPrefix, p.args.IPv6SamplesPerPrefix), true, false, v4Budget, v6Budget, uniqueIPv4, uniqueIPv6, p.logger)
	loadFromSets(p.args.IPv4Sets)
	loadIPsFromFile(p.args.IPv6ListFile, "IPv6 File", samplesForFile(true, p.args.MaxSamplesPerPrefix, p.args.IPv6SamplesPerPrefix), false, true, v4Budget, v6Budget, uniqueIPv4, uniqueIPv6, p.logger)
	loadFromSets(p.args.IPv6Sets)

	var ipsV4, ipsV6 []netip.Addr
	for ip := range uniqueIPv4 {
		ipsV4 = append(ipsV4, ip)
	}
	for ip := range uniqueIPv6 {
		ipsV6 = append(ipsV6, ip)
	}

	p.logger.Info("IP list built",
		zap.Int("ipv4_candidates", len(ipsV4)),
		zap.Int("ipv6_candidates", len(ipsV6)))

	if len(ipsV4) == 0 && len(ipsV6) == 0 {
		p.logger.Error("no valid IP range loaded, scan aborted")
		return false
	}

	p.stateMu.Lock()
	p.lastFullScan = start
	p.stateMu.Unlock()

	opts := p.args.ToTesterOptions(p.logger, p.downloadPortOrDefault())

	var prober ip_tester.Prober
	switch {
	case p.proberOverride != nil:
		prober = p.proberOverride
	case p.args.EnableHTTPing:
		hp := ip_tester.NewHTTPProber(
			p.args.URL,
			p.args.Port,
			p.args.PingTimes,
			p.args.HTTPingStatusCode,
			ip_tester.DefaultLocationParser,
			opts.MatchLocation,
		)
		hp.Timeout = probeTimeout(hp.Timeout, opts.MaxLatency)
		hp.InsecureSkipVerify = p.args.InsecureSkipVerify
		prober = hp
	default:
		tp := ip_tester.NewTCPProber(p.args.Port, p.args.PingTimes)
		tp.Timeout = probeTimeout(tp.Timeout, opts.MaxLatency)
		prober = tp
	}

	tester := ip_tester.NewTester(opts, prober, ip_tester.DefaultLocationParser)

	var v4Results, v6Results []ip_tester.IPResult

	if len(ipsV4) > 0 {
		p.logger.Info("IPv4 probe started", zap.Int("candidates", len(ipsV4)))
		v4Results = tester.Run(ctx, ipsV4)
	}

	if ctx.Err() == nil && len(ipsV6) > 0 {
		p.logger.Info("IPv6 probe started", zap.Int("candidates", len(ipsV6)))
		v6Results = tester.Run(ctx, ipsV6)
	}

	if ctx.Err() != nil {
		p.logger.Warn("scan interrupted")
		return true
	}

	duration := time.Since(start)
	now := time.Now().Unix()

	logV4New, logV4Dead := p.v4State.ReplaceAll(v4Results, now)
	logV6New, logV6Dead := p.v6State.ReplaceAll(v6Results, now)

	updated := len(v4Results) > 0 || len(v6Results) > 0
	bothEmpty := p.v4State.IsEmpty() && p.v6State.IsEmpty()

	p.stateMu.Lock()
	if updated || !bothEmpty {
		nowTime := time.Now()
		p.lastFullScan = nowTime
		p.lastSpeedCheckTime = nowTime
	} else {
		// No results and both pools are empty: leave the scan time unset so
		// startLoop's startup retry backoff runs instead of waiting 30 minutes.
		p.lastFullScan = time.Time{}
	}
	p.stateMu.Unlock()

	if updated {
		p.saveCache()
		p.logger.Info("best_ip scan finished",
			zap.Duration("elapsed", duration),
			zap.Int("ipv4_results", len(v4Results)),
			zap.Int("ipv6_results", len(v6Results)))

		if len(logV4New) > 0 {
			p.logger.Info("[IPv4] top5", zap.Strings("entries", logV4New))
		}
		if len(logV6New) > 0 {
			p.logger.Info("[IPv6] top5", zap.Strings("entries", logV6New))
		}
		if len(logV4Dead) > 0 {
			p.logger.Info("[IPv4] dropped this scan", zap.Strings("entries", logV4Dead))
		}
		if len(logV6Dead) > 0 {
			p.logger.Info("[IPv6] dropped this scan", zap.Strings("entries", logV6Dead))
		}
	} else {
		p.logger.Warn("scan finished without any matching IP", zap.Duration("elapsed", duration),
			zap.Int("ipv4_input", len(ipsV4)), zap.Int("ipv6_input", len(ipsV6)))
	}
	return !bothEmpty
}
