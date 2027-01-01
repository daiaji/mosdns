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
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/ip_tester"
	"go.uber.org/zap"
)

func (p *BestIP) isIPAlive(ctx context.Context, ip netip.Addr) bool {
	if p.aliveOverride != nil {
		return p.aliveOverride(ctx, ip)
	}
	// 复用 ip_tester.TCPProber 但使用短超时
	prober := ip_tester.NewTCPProber(p.args.Port, p.args.HealthMaxRetries)
	prober.Timeout = probeTimeout(3*time.Second, time.Duration(p.args.MaxLatency)*time.Millisecond)
	res := prober.Probe(ctx, ip)
	return res.LossRate < 1.0
}

// checkSpeedAndCategorize 对存活 IP 逐个做下载测速并分类。端口回退、超时、
// 地区解析和速度阈值都交给 ip_tester.Tester.CheckSpeed，这里只保留 best_ip
// 自己的池策略：全部测速失败视为测速源或本地网络临时故障，保留原池。
func (p *BestIP) checkSpeedAndCategorize(ctx context.Context, ips []netip.Addr) ([]netip.Addr, []string, []string) {
	if len(ips) == 0 {
		return nil, nil, nil
	}
	opts := p.args.ToTesterOptions(p.logger, p.downloadPortOrDefault())
	tester := ip_tester.NewTester(opts, nil, ip_tester.DefaultLocationParser)

	var kept, errIPs []netip.Addr
	var dropLogs, errLogs []string

	for _, ip := range ips {
		if ctx.Err() != nil {
			break
		}
		res, verdict, err := tester.CheckSpeed(ctx, ip)
		if ctx.Err() != nil {
			break
		}
		if err != nil {
			errLogs = append(errLogs, fmt.Sprintf("%s (download test failed: %v)", ip.String(), err))
			errIPs = append(errIPs, ip)
			continue
		}
		switch verdict {
		case ip_tester.SpeedOK:
			kept = append(kept, ip)
		case ip_tester.SpeedLocationMismatch:
			dropLogs = append(dropLogs, fmt.Sprintf("%s (location mismatch: %s)", ip.String(), res.Location))
		default:
			dropLogs = append(dropLogs, fmt.Sprintf("%s (speed below min: %.2fMiB/s)", ip.String(), res.DownloadSpeed/1024/1024))
		}
	}

	// 全部失败视为测速源或本地网络临时故障，保留原池；
	// 至少有一个 IP 正常完成测速时，将失败的单 IP 视为淘汰。
	if len(errIPs) == len(ips) {
		return append(kept, errIPs...), dropLogs, errLogs
	}
	for _, ip := range errIPs {
		dropLogs = append(dropLogs, fmt.Sprintf("%s (dropped after download test error)", ip.String()))
	}
	return kept, dropLogs, errLogs
}

// checkAndCategorize 并发做 TCP 存活探测，把结果分成存活与淘汰两类并生成日志。
func (p *BestIP) checkAndCategorize(ctx context.Context, ips []netip.Addr, history map[netip.Addr]int64) ([]netip.Addr, []string, []string) {
	if len(ips) == 0 {
		return nil, nil, nil
	}
	type checkResult struct {
		ip    netip.Addr
		alive bool
	}
	workers := p.args.Routines
	if workers < 1 {
		workers = 1
	}
	if workers > len(ips) {
		workers = len(ips)
	}
	jobs := make(chan netip.Addr)
	resChan := make(chan checkResult, len(ips))
	var wg sync.WaitGroup

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for targetIP := range jobs {
				alive := p.isIPAlive(ctx, targetIP)
				select {
				case resChan <- checkResult{ip: targetIP, alive: alive}:
				case <-ctx.Done():
					return
				}
			}
		}()
	}

enqueue:
	for _, ip := range ips {
		select {
		case jobs <- ip:
		case <-ctx.Done():
			break enqueue
		}
	}
	close(jobs)

	wg.Wait()
	close(resChan)

	var healthyIPs []netip.Addr
	var deadLogs []string
	var aliveLogs []string
	now := time.Now().Unix()

	for res := range resChan {
		ipStr := res.ip.String()
		firstSeen := history[res.ip]
		if firstSeen == 0 {
			firstSeen = now
		}
		uptime := time.Since(time.Unix(firstSeen, 0))
		durationStr := formatDuration(uptime)

		if res.alive {
			healthyIPs = append(healthyIPs, res.ip)
			aliveLogs = append(aliveLogs, fmt.Sprintf("%s (alive for: %s)", ipStr, durationStr))
		} else {
			deadLogs = append(deadLogs, fmt.Sprintf("%s (lived: %s)", ipStr, durationStr))
		}
	}
	return healthyIPs, deadLogs, aliveLogs
}

func (p *BestIP) shouldTriggerRescan(currentCount int, initialCount int) bool {
	if initialCount == 0 && currentCount == 0 {
		return true
	}
	if initialCount > 0 && float64(currentCount) < float64(initialCount)*recycleThresholdRate {
		return true
	}
	if currentCount < p.args.ReturnCount {
		return true
	}
	return false
}

func (p *BestIP) checkFamily(ctx context.Context, state *IPFamilyState, name string, configured bool, doSpeedCheck bool, lastScan time.Time, speedChecked *bool) bool {
	ips, history, initCount := state.GetSnapshot()

	if len(ips) == 0 {
		if !configured {
			// An unconfigured family has no source to reload from. Returning
			// true here would trigger a full scan every 30 minutes even when
			// only the other family is configured.
			return false
		}
		// 空状态必须允许重试：否则首次扫描失败或过滤后无结果时，插件会永久空闲。
		return time.Since(lastScan) > minScanInterval
	}

	healthy, deadLogs, aliveLogs := p.checkAndCategorize(ctx, ips, history)
	if ctx.Err() != nil {
		return false
	}

	var speedDeadLogs []string
	if doSpeedCheck && len(healthy) > 0 {
		if speedChecked != nil {
			*speedChecked = true
		}
		p.logger.Info("low-frequency download speed check triggered", zap.String("family", name), zap.Int("candidates", len(healthy)))
		var speedErrLogs []string
		originalHealthy := healthy
		healthy, speedDeadLogs, speedErrLogs = p.checkSpeedAndCategorize(ctx, healthy)
		if ctx.Err() != nil {
			return false
		}
		if len(speedErrLogs) > 0 {
			switch {
			case len(healthy) == 0:
				p.logger.Warn("download speed check returned errors and no usable result", zap.String("family", name), zap.Strings("errors", speedErrLogs))
			case len(healthy) == len(originalHealthy):
				p.logger.Warn("download speed check failed for every candidate, keeping the old pool", zap.String("family", name), zap.Strings("errors", speedErrLogs))
			default:
				p.logger.Info("health check: low-frequency speed check dropped some candidates", zap.String("family", name), zap.Strings("errors", speedErrLogs))
			}
		}
		if len(healthy) == 0 && len(originalHealthy) > 0 {
			p.logger.Warn("download speed check returned no usable result, keeping the previous alive pool", zap.String("family", name))
			healthy = originalHealthy
			speedDeadLogs = nil
		}
		if len(speedDeadLogs) > 0 {
			p.logger.Info("health check: low-frequency speed check dropped candidates", zap.String("family", name), zap.Strings("dropped", speedDeadLogs))
		}
	}

	changed := false
	if len(deadLogs) > 0 || len(speedDeadLogs) > 0 {
		if len(healthy) == 0 {
			// A short local outage must not wipe the live pool. Keep the old
			// state and let the rescan logic retry later.
			p.logger.Warn("health check: all candidates unreachable, keeping the previous alive pool and waiting for rescan",
				zap.String("family", name), zap.Strings("dead", deadLogs))
		} else {
			if len(deadLogs) > 0 {
				p.logger.Info("health check: dead candidates found", zap.String("family", name), zap.Strings("dead", deadLogs), zap.Strings("alive", aliveLogs))
			}
			state.UpdateHealthy(healthy)
			changed = true
		}
	}

	if changed {
		p.saveCache()
	}

	if !configured {
		// Cached addresses of an unconfigured family can still be pruned by
		// health checks, but there is no source to justify a full rescan.
		return false
	}

	if p.shouldTriggerRescan(len(healthy), initCount) {
		if time.Since(lastScan) > minScanInterval {
			p.logger.Warn("low survival rate, triggering full rescan", zap.String("family", name))
			return true
		}
	}

	return false
}

func (p *BestIP) performHealthCheck(ctx context.Context) bool {
	p.stateMu.Lock()
	lastScan := p.lastFullScan
	lastSpeed := p.lastSpeedCheckTime
	p.stateMu.Unlock()

	doSpeedCheck := false
	if time.Since(lastSpeed) > time.Duration(p.args.SpeedCheckInterval)*time.Second {
		doSpeedCheck = true
	}

	hasV4, hasV6 := p.args.hasFamilySources()
	speedChecked := false
	rescanV4 := p.checkFamily(ctx, p.v4State, "IPv4", hasV4, doSpeedCheck, lastScan, &speedChecked)
	rescanV6 := p.checkFamily(ctx, p.v6State, "IPv6", hasV6, doSpeedCheck, lastScan, &speedChecked)

	if doSpeedCheck && ctx.Err() == nil && speedChecked {
		p.stateMu.Lock()
		p.lastSpeedCheckTime = time.Now()
		p.stateMu.Unlock()
	}

	return rescanV4 || rescanV6
}

func formatDuration(d time.Duration) string {
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	if days == 0 {
		return fmt.Sprintf("%dh", hours)
	}
	return fmt.Sprintf("%dd%dh", days, hours)
}
