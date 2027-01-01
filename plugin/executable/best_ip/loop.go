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
	"time"

	"go.uber.org/zap"
)

// scanDue 判断是否到达全量测速周期。
func scanDue(now, lastScan time.Time, interval time.Duration) bool {
	if interval <= 0 {
		interval = minScanInterval
	}
	if lastScan.IsZero() {
		return true
	}
	return now.Sub(lastScan) >= interval
}

// startLoop 是插件的调度循环：到点做全量测速，其余时间做健康检查，
// 没有可用候选时按 startupRetryBackoff 重试。
func (p *BestIP) startLoop(closeSignal <-chan struct{}) {
	isEmpty := p.v4State.IsEmpty() && p.v6State.IsEmpty()
	trigger := make(chan struct{}, 1)

	if isEmpty {
		p.logger.Info("no usable cache, starting the first scan now")
		trigger <- struct{}{}
	} else {
		p.logger.Info("cached IPs loaded, plugin ready")
	}

	scanInterval := time.Duration(p.args.Interval) * time.Second
	// 全量测速周期可能很长；健康检查需要更密的节奏，才能及时发现失效 IP。
	tick := scanInterval
	if tick > maxHealthCheckInterval {
		tick = maxHealthCheckInterval
	}
	if tick <= 0 {
		tick = maxHealthCheckInterval
	}
	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-closeSignal:
			cancel()
		case <-ctx.Done():
		}
	}()

	// Startup may run before peer plugins (for example ip_set) are
	// registered. Retry briefly instead of waiting for the next full tick.
	retryBackoff := startupRetryBackoff
	retryAttempt := 0
	var retryTimer *time.Timer
	var retryC <-chan time.Time
	defer func() {
		if retryTimer != nil {
			retryTimer.Stop()
		}
	}()
	scheduleRetry := func() {
		if retryAttempt >= len(retryBackoff) {
			return
		}
		d := retryBackoff[retryAttempt]
		retryAttempt++
		if retryTimer != nil {
			retryTimer.Stop()
		}
		retryTimer = time.NewTimer(d)
		retryC = retryTimer.C
		p.logger.Warn("no candidate IP available, retrying later",
			zap.Duration("delay", d), zap.Int("attempt", retryAttempt))
	}
	maybeRetry := func() {
		if p.v4State.IsEmpty() && p.v6State.IsEmpty() {
			scheduleRetry()
		}
	}

	for {
		select {
		case <-ctx.Done():
			p.logger.Info("shutdown signal received, stopping scan loop")
			return
		case <-ticker.C:
			p.stateMu.Lock()
			lastScan := p.lastFullScan
			p.stateMu.Unlock()
			if scanDue(time.Now(), lastScan, scanInterval) {
				p.logger.Info("full scan interval reached, starting full scan")
				if p.runTask(closeSignal) {
					retryAttempt = 0
				} else {
					maybeRetry()
				}
				continue
			}

			needRescan := p.performHealthCheck(ctx)
			if needRescan {
				select {
				case trigger <- struct{}{}:
				default:
				}
			}
		case <-trigger:
			if p.runTask(closeSignal) {
				retryAttempt = 0
			} else {
				maybeRetry()
			}
		case <-retryC:
			retryC = nil
			retryTimer = nil
			if p.v4State.IsEmpty() && p.v6State.IsEmpty() {
				if p.runTask(closeSignal) {
					retryAttempt = 0
				} else {
					maybeRetry()
				}
			}
		}
	}
}
