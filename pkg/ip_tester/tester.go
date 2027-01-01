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

package ip_tester

import (
	"context"
	"net/netip"
	"sort"
	"sync"
	"time"

	"go.uber.org/zap"
)

// downloadAttemptFactor 把下载测速尝试次数限制为 DownloadCount 的倍数，
// 避免 min_speed 过滤掉大量候选时长时间占用后台任务。
const downloadAttemptFactor = 3

// defaultDownloadCount 用于 DownloadCount 未配置（<=0）时，避免 Run 立即返回空结果。
const defaultDownloadCount = 10

// SpeedVerdict 是 CheckSpeed 对单个 IP 下载测速结果的分类，与 Run 的过滤规则一致。
type SpeedVerdict int

const (
	// SpeedOK 表示地区和速度都通过过滤。
	SpeedOK SpeedVerdict = iota
	// SpeedBelowMin 表示下载速度低于 MinSpeed。
	SpeedBelowMin
	// SpeedLocationMismatch 表示地区不在 MatchLocation 允许列表内。
	SpeedLocationMismatch
)

type Tester struct {
	opt    Options
	prober Prober
	parser LocationParser

	// downloadSpeed 默认是 TestDownloadSpeed，测试中可注入。
	downloadSpeed func(ctx context.Context, ip netip.Addr) (float64, string, error)
}

// NewTester 构造函数，依赖注入 Prober 和 Parser
func NewTester(opt Options, prober Prober, parser LocationParser) *Tester {
	t := &Tester{
		opt:    opt,
		prober: prober,
		parser: parser,
	}
	t.downloadSpeed = t.TestDownloadSpeed
	return t
}

// PingAll 执行并发 Ping，不进行过滤，只返回原始结果
func (t *Tester) PingAll(ctx context.Context, ips []netip.Addr) []IPResult {
	if len(ips) == 0 {
		return nil
	}

	numWorkers := t.opt.Routines
	if numWorkers < 1 {
		numWorkers = 1
	}
	if numWorkers > len(ips) {
		numWorkers = len(ips)
	}

	jobs := make(chan netip.Addr, len(ips))
	results := make(chan IPResult, len(ips))
	var wg sync.WaitGroup

	for range numWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case ip, ok := <-jobs:
					if !ok {
						return
					}
					// 调用注入的 Prober
					res := t.prober.Probe(ctx, ip)
					if res.LossRate < 1.0 {
						results <- IPResult{
							IP:       ip,
							Latency:  res.Latency,
							LossRate: res.LossRate,
							Location: res.Location,
						}
					}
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
	close(results)

	var output []IPResult
	for res := range results {
		output = append(output, res)
	}
	return output
}

func (t *Tester) TestDownloadSpeed(ctx context.Context, ip netip.Addr) (float64, string, error) {
	port := t.opt.DownloadPort
	if port <= 0 {
		port = t.opt.TestPort
	}
	client := NewBoundHTTPClientWithTLS(ip, port, t.opt.DownloadTime+time.Second*5, t.opt.InsecureSkipVerify)
	defer client.CloseIdleConnections()
	return DownloadSpeedTest(ctx, client, t.opt.TestURL, t.opt.DownloadTime, t.parser)
}

// CheckSpeed 对单个 IP 做一次下载测速，并按 Run 的同一套规则（地区、MinSpeed）
// 给出分类。端口回退、超时和地区解析都走 t.downloadSpeed，调用方无需自己拼
// HTTP client，也不会绕过测试注入点。
func (t *Tester) CheckSpeed(ctx context.Context, ip netip.Addr) (IPResult, SpeedVerdict, error) {
	speed, loc, err := t.downloadSpeed(ctx, ip)
	if err != nil {
		return IPResult{IP: ip}, SpeedBelowMin, err
	}
	res := IPResult{IP: ip, DownloadSpeed: speed, Location: loc}
	if len(t.opt.MatchLocation) > 0 && !CheckLocationMatch(loc, t.opt.MatchLocation) {
		return res, SpeedLocationMismatch, nil
	}
	if speed < t.opt.MinSpeed*1024*1024 {
		return res, SpeedBelowMin, nil
	}
	return res, SpeedOK, nil
}

func (t *Tester) Run(ctx context.Context, ipList []netip.Addr) []IPResult {
	pingResults := t.PingAll(ctx, ipList)
	if ctx.Err() != nil {
		return nil
	}

	downloadCount := t.opt.DownloadCount
	if downloadCount < 1 {
		downloadCount = defaultDownloadCount
	}

	if t.opt.Logger != nil {
		t.opt.Logger.Info("ping finished", zap.Int("probed", len(ipList)), zap.Int("alive", len(pingResults)))
	}

	var candidates []IPResult
	droppedByLatency := 0
	droppedByLoss := 0
	droppedByLoc := 0

	for _, res := range pingResults {
		if res.Latency < t.opt.MinLatency || res.Latency > t.opt.MaxLatency {
			droppedByLatency++
			continue
		}
		if res.LossRate > t.opt.MaxLossRate {
			droppedByLoss++
			continue
		}

		// 地区过滤与下载后阶段保持一致：未知地区视为不匹配。
		if len(t.opt.MatchLocation) > 0 && !CheckLocationMatch(res.Location, t.opt.MatchLocation) {
			droppedByLoc++
			continue
		}
		candidates = append(candidates, res)
	}

	if t.opt.Logger != nil {
		t.opt.Logger.Info("ping filter result",
			zap.Int("kept", len(candidates)),
			zap.Int("dropped_latency", droppedByLatency),
			zap.Int("dropped_loss", droppedByLoss),
			zap.Int("dropped_location", droppedByLoc))
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].LossRate != candidates[j].LossRate {
			return candidates[i].LossRate < candidates[j].LossRate
		}
		return candidates[i].Latency < candidates[j].Latency
	})

	if t.opt.DisableDownload {
		limit := downloadCount
		if len(candidates) < limit {
			limit = len(candidates)
		}
		return candidates[:limit]
	}

	// 3. 串行下载
	// 下载测速很慢，必须限制尝试次数：否则 min_speed 过滤掉大量候选时会跑上数小时。
	maxAttempts := downloadCount * downloadAttemptFactor
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	var finalResults []IPResult
	attempts := 0
	for _, res := range candidates {
		if ctx.Err() != nil {
			break
		}
		if len(finalResults) >= downloadCount {
			break
		}
		if attempts >= maxAttempts {
			if t.opt.Logger != nil {
				t.opt.Logger.Warn("download test attempt cap reached, stopping early",
					zap.Int("attempts", attempts),
					zap.Int("max_attempts", maxAttempts),
					zap.Int("remaining_candidates", len(candidates)-attempts))
			}
			break
		}
		attempts++

		speed, loc, err := t.downloadSpeed(ctx, res.IP)
		if err != nil {
			// 记录下载失败原因
			if t.opt.Logger != nil {
				t.opt.Logger.Debug("download speed test failed", zap.String("ip", res.IP.String()), zap.Error(err))
			}
			continue
		}

		res.DownloadSpeed = speed
		if res.Location == "" {
			res.Location = loc
		}

		// [再次过滤] 下载测速后，我们肯定有了地区信息，这里进行最终的地区匹配检查
		if len(t.opt.MatchLocation) > 0 {
			if !CheckLocationMatch(res.Location, t.opt.MatchLocation) {
				if t.opt.Logger != nil {
					t.opt.Logger.Debug("filtered: location mismatch after download test", zap.String("ip", res.IP.String()), zap.String("loc", res.Location))
				}
				continue
			}
		}

		if res.DownloadSpeed < t.opt.MinSpeed*1024*1024 {
			if t.opt.Logger != nil {
				t.opt.Logger.Debug("filtered: download speed below min_speed", zap.String("ip", res.IP.String()), zap.Float64("speed_mib_s", res.DownloadSpeed/1024/1024))
			}
			continue
		}
		finalResults = append(finalResults, res)
	}

	sort.Slice(finalResults, func(i, j int) bool {
		return finalResults[i].DownloadSpeed > finalResults[j].DownloadSpeed
	})

	return finalResults
}
