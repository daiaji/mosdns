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
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"math/rand/v2"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/ip_tester"
	"github.com/IrineSistiana/mosdns/v5/pkg/matcher/netlist"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/pkg/utils"
	"github.com/IrineSistiana/mosdns/v5/plugin/data_provider"
	"github.com/miekg/dns"
	"go.uber.org/zap"
)

const PluginType = "best_ip"
const legacyPluginType = "cf_best_ip"

const (
	minScanInterval        = 30 * time.Minute
	maxHealthCheckInterval = 5 * time.Minute
	minConfiguredInterval  = 60 // 秒
	recycleThresholdRate   = 0.5
)

// startupRetryBackoff delays startup retries when no candidate IP could be
// loaded yet (for example because peer plugins are not registered).
var startupRetryBackoff = []time.Duration{
	time.Second, 5 * time.Second, 30 * time.Second, 30 * time.Second, 30 * time.Second,
}

func init() {
	coremain.RegNewPluginFunc(PluginType, Init, func() any { return new(Args) })
	coremain.RegNewPluginFunc(legacyPluginType, Init, func() any { return new(Args) })
}

var _ data_provider.IPMatcherProvider = (*BestIP)(nil)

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

type cacheData struct {
	V4           ipDetailList `json:"v4"`
	V6           ipDetailList `json:"v6"`
	LastScanTime int64        `json:"last_scan_time"`
	// Timestamp 是旧版缓存的时间字段，仅在 last_scan_time 缺失时使用。
	Timestamp int64 `json:"timestamp"`
}

// ipDetailList 兼容旧缓存里的纯 IP 字符串数组。
type ipDetailList []IPDetail

func (l *ipDetailList) UnmarshalJSON(b []byte) error {
	var details []IPDetail
	if err := json.Unmarshal(b, &details); err == nil {
		for i := range details {
			details[i].IP = details[i].IP.Unmap()
		}
		*l = details
		return nil
	}
	var addrs []string
	if err := json.Unmarshal(b, &addrs); err != nil {
		return err
	}
	out := make([]IPDetail, 0, len(addrs))
	for _, s := range addrs {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return fmt.Errorf("invalid cached ip %q: %w", s, err)
		}
		out = append(out, IPDetail{IP: addr.Unmap()})
	}
	*l = out
	return nil
}

// parseCacheData 解析新旧两种缓存格式。
func parseCacheData(b []byte) (cacheData, error) {
	var data cacheData
	if err := json.Unmarshal(b, &data); err != nil {
		return cacheData{}, err
	}
	if data.LastScanTime == 0 {
		data.LastScanTime = data.Timestamp
	}
	return data, nil
}

type BestIP struct {
	args         *Args
	logger       *zap.Logger
	mosdns       *coremain.Mosdns
	downloadPort int

	v4State *IPFamilyState
	v6State *IPFamilyState

	stateMu            sync.Mutex
	lastFullScan       time.Time
	lastSpeedCheckTime time.Time

	isRunning atomic.Bool
}

func Init(bp *coremain.BP, args any) (any, error) {
	a := args.(*Args)
	rawInterval := a.Interval
	rawPort := a.Port
	a.init()
	downloadPort := resolveDownloadPort(rawPort, a.DownloadURL)

	if a.Port < 1 || a.Port > 65535 {
		return nil, fmt.Errorf("invalid port %d: must be between 1 and 65535", a.Port)
	}
	if a.MinLatency < 0 {
		return nil, fmt.Errorf("invalid min_latency %d: must be non-negative", a.MinLatency)
	}
	if a.MinLatency > a.MaxLatency {
		return nil, fmt.Errorf("min_latency %d must not exceed max_latency %d", a.MinLatency, a.MaxLatency)
	}
	if a.MaxLossRate > 1 {
		return nil, fmt.Errorf("invalid max_loss_rate %v: must be between 0 and 1", a.MaxLossRate)
	}

	p := &BestIP{
		args:         a,
		logger:       bp.L(),
		mosdns:       bp.M(),
		downloadPort: downloadPort,
		v4State:      NewIPFamilyState(true),
		v6State:      NewIPFamilyState(false),
	}

	if rawInterval > 0 && rawInterval < minConfiguredInterval {
		p.logger.Warn("interval 过小，已提升到下限", zap.Int("配置值", rawInterval), zap.Int("实际值", a.Interval))
	}
	if len(a.MatchLocation) > 0 && !a.EnableHTTPing {
		p.logger.Warn("match_location 需要 enable_httping：TCPing 模式无法在预探测阶段识别地区，未知地区会被视为不匹配")
	}

	p.loadCache()

	// 挂载到 SafeClose，实现优雅退出
	bp.M().GetSafeClose().Attach(func(done func(), closeSignal <-chan struct{}) {
		defer done() // 通知主程序任务已结束
		p.startLoop(closeSignal)
	})

	return p, nil
}

func (p *BestIP) GetIPMatcher() netlist.Matcher {
	return p
}

// Match 实现 netlist.Matcher 接口
func (p *BestIP) Match(addr netip.Addr) bool {
	// Plugins may hand us a 16-byte IPv4 net.IP (net.IPv4, net.ParseIP),
	// which decodes as a 4-in-6 address whose Is4() is false. Normalize before
	// picking the family so resp_ip keeps matching those answers.
	addr = addr.Unmap()
	if addr.Is4() {
		return p.v4State.Has(addr)
	} else if addr.Is6() {
		return p.v6State.Has(addr)
	}
	return false
}

func (p *BestIP) Exec(ctx context.Context, qCtx *query_context.Context) error {
	q := qCtx.Q()
	if len(q.Question) != 1 {
		return nil
	}
	qtype := q.Question[0].Qtype
	var ips []netip.Addr
	var rtype uint16

	if qtype == dns.TypeA {
		ips = p.v4State.GetIPs()
		rtype = dns.TypeA
	} else if qtype == dns.TypeAAAA {
		ips = p.v6State.GetIPs()
		rtype = dns.TypeAAAA
	}

	if len(ips) == 0 {
		return nil
	}

	r := new(dns.Msg)
	r.SetReply(q)
	r.Authoritative = true

	count := 0
	for _, ip := range ips {
		if count >= p.args.ReturnCount {
			break
		}
		if rtype == dns.TypeA {
			rr := &dns.A{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: p.args.TTL},
				A:   ip.AsSlice(),
			}
			r.Answer = append(r.Answer, rr)
			count++
		} else if rtype == dns.TypeAAAA {
			rr := &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: p.args.TTL},
				AAAA: ip.AsSlice(),
			}
			r.Answer = append(r.Answer, rr)
			count++
		}
	}

	if len(r.Answer) > 0 {
		qCtx.SetResponse(r)
	}

	return nil
}

func (p *BestIP) downloadPortOrDefault() int {
	if p.downloadPort > 0 {
		return p.downloadPort
	}
	if p.args.Port > 0 {
		return p.args.Port
	}
	return defaultPortForURL(p.args.DownloadURL)
}

func (p *BestIP) isIPAlive(ctx context.Context, ip netip.Addr) bool {
	// 复用 ip_tester.TCPProber 但使用短超时
	prober := ip_tester.NewTCPProber(p.args.Port, p.args.HealthMaxRetries)
	prober.Timeout = probeTimeout(3*time.Second, time.Duration(p.args.MaxLatency)*time.Millisecond)
	res := prober.Probe(ctx, ip)
	return res.LossRate < 1.0
}

func (p *BestIP) checkSpeedAndCategorize(ctx context.Context, ips []netip.Addr) ([]netip.Addr, []string, []string) {
	if len(ips) == 0 {
		return nil, nil, nil
	}
	var kept []netip.Addr
	var errIPs []netip.Addr
	var dropLogs []string
	var errLogs []string
	minSpeedBytes := p.args.MinSpeed * 1024 * 1024
	duration := time.Duration(p.args.DownloadTime) * time.Second

	for _, ip := range ips {
		if ctx.Err() != nil {
			break
		}
		client := ip_tester.NewBoundHTTPClientWithTLS(ip, p.downloadPortOrDefault(), duration+5*time.Second, p.args.InsecureSkipVerify)
		speed, loc, err := ip_tester.DownloadSpeedTest(ctx, client, p.args.DownloadURL, duration, ip_tester.DefaultLocationParser)
		client.CloseIdleConnections()

		if ctx.Err() != nil {
			break
		}
		if err != nil {
			errLogs = append(errLogs, fmt.Sprintf("%s (下载测速失败: %v)", ip.String(), err))
			errIPs = append(errIPs, ip)
			continue
		}
		if len(p.args.MatchLocation) > 0 && !ip_tester.CheckLocationMatch(loc, p.args.MatchLocation) {
			dropLogs = append(dropLogs, fmt.Sprintf("%s (地区不匹配: %s)", ip.String(), loc))
			continue
		}
		if speed >= minSpeedBytes {
			kept = append(kept, ip)
		} else {
			dropLogs = append(dropLogs, fmt.Sprintf("%s (速度不足: %.2fMiB/s)", ip.String(), speed/1024/1024))
		}
	}

	// 全部失败视为测速源或本地网络临时故障，保留原池；
	// 至少有一个 IP 正常完成测速时，将失败的单 IP 视为淘汰。
	if len(errIPs) == len(ips) {
		return append(kept, errIPs...), dropLogs, errLogs
	}
	for _, ip := range errIPs {
		dropLogs = append(dropLogs, fmt.Sprintf("%s (下载测速异常淘汰)", ip.String()))
	}
	return kept, dropLogs, errLogs
}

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

	for i := 0; i < workers; i++ {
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
			aliveLogs = append(aliveLogs, fmt.Sprintf("%s (已存活: %s)", ipStr, durationStr))
		} else {
			deadLogs = append(deadLogs, fmt.Sprintf("%s (享年: %s)", ipStr, durationStr))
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

// familyBudgets 把单次扫描的候选地址预算分配给 IPv4/IPv6。
// 两族都配置时对半分，避免先加载的 IPv4 把 IPv6 的候选名额吃光。
func familyBudgets(hasV4, hasV6 bool, maxTotal int) (v4Max, v6Max int) {
	if maxTotal < 1 {
		maxTotal = 1
	}
	switch {
	case hasV4 && hasV6:
		v4Max = maxTotal / 2
		if v4Max < 1 {
			v4Max = 1
		}
		v6Max = maxTotal - v4Max
		if v6Max < 1 {
			if v4Max > 1 {
				v4Max--
				v6Max = 1
			} else {
				v6Max = 0
			}
		}
	case hasV4:
		v4Max = maxTotal
	case hasV6:
		v6Max = maxTotal
	}
	return
}

// samplesForFile 返回列表文件的取样上限；IPv6 使用独立配置。
func samplesForFile(isIPv6 bool, v4Samples, v6Samples int) int {
	if isIPv6 {
		return v6Samples
	}
	return v4Samples
}

// samplesForPrefix returns the per-prefix sample limit for the prefix's actual
// family, not the list it was loaded from.
func samplesForPrefix(prefix netip.Prefix, v4Samples, v6Samples int) int {
	if isIPv4Prefix(prefix) {
		return v4Samples
	}
	return v6Samples
}

func (p *BestIP) hasFamilySources() (hasV4, hasV6 bool) {
	hasV4 = p.args.IPListFile != "" || len(p.args.IPv4Sets) > 0
	hasV6 = p.args.IPv6ListFile != "" || len(p.args.IPv6Sets) > 0
	return
}

func (p *BestIP) startLoop(closeSignal <-chan struct{}) {
	isEmpty := p.v4State.IsEmpty() && p.v6State.IsEmpty()
	trigger := make(chan struct{}, 1)

	if isEmpty {
		p.logger.Info("没有可用缓存，立即开始首次测速")
		trigger <- struct{}{}
	} else {
		p.logger.Info("已加载缓存 IP，服务已就绪")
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
		p.logger.Warn("没有可用候选 IP，稍后重试",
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
			p.logger.Info("收到关闭信号，停止测速任务")
			return
		case <-ticker.C:
			p.stateMu.Lock()
			lastScan := p.lastFullScan
			p.stateMu.Unlock()
			if scanDue(time.Now(), lastScan, scanInterval) {
				p.logger.Info("到达全量测速周期，开始全量测速")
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
		p.logger.Info(fmt.Sprintf("触发低频下载测速 (%s)", name), zap.Int("候选数", len(healthy)))
		var speedErrLogs []string
		originalHealthy := healthy
		healthy, speedDeadLogs, speedErrLogs = p.checkSpeedAndCategorize(ctx, healthy)
		if ctx.Err() != nil {
			return false
		}
		if len(speedErrLogs) > 0 {
			switch {
			case len(healthy) == 0:
				p.logger.Warn(fmt.Sprintf("下载测速出现错误且无可用结果 (%s)", name), zap.Strings("错误", speedErrLogs))
			case len(healthy) == len(originalHealthy):
				p.logger.Warn(fmt.Sprintf("下载测速全部失败，保留原 IP 池 (%s)", name), zap.Strings("错误", speedErrLogs))
			default:
				p.logger.Info(fmt.Sprintf("健康检查: 低频测速部分异常淘汰 (%s)", name), zap.Strings("错误", speedErrLogs))
			}
		}
		if len(healthy) == 0 && len(originalHealthy) > 0 {
			p.logger.Warn(fmt.Sprintf("下载测速无可用结果，保留原存活池 (%s)", name))
			healthy = originalHealthy
			speedDeadLogs = nil
		}
		if len(speedDeadLogs) > 0 {
			p.logger.Info(fmt.Sprintf("健康检查: 低频测速淘汰 (%s)", name), zap.Strings("淘汰", speedDeadLogs))
		}
	}

	changed := false
	if len(deadLogs) > 0 || len(speedDeadLogs) > 0 {
		if len(healthy) == 0 {
			// A short local outage must not wipe the live pool. Keep the old
			// state and let the rescan logic retry later.
			p.logger.Warn(fmt.Sprintf("健康检查: %s 全部失联，保留原存活池并等待重扫", name),
				zap.Strings("阵亡", deadLogs))
		} else {
			if len(deadLogs) > 0 {
				p.logger.Info(fmt.Sprintf("健康检查: 发现 %s 阵亡", name), zap.Strings("阵亡", deadLogs), zap.Strings("幸存", aliveLogs))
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
			p.logger.Warn(fmt.Sprintf("%s 存活率不足，触发全量更新", name))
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

	hasV4, hasV6 := p.hasFamilySources()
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
		return fmt.Sprintf("%d分钟", int(d.Minutes()))
	}
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	if days == 0 {
		return fmt.Sprintf("%d小时", hours)
	}
	return fmt.Sprintf("%d天%d小时", days, hours)
}

// loadIPsFromFile reads a list file and fills the maps for the requested
// families. Lines for an unwanted family are ignored instead of stopping the
// whole file scan early.
func loadIPsFromFile(file, typ string, samples int, wantV4, wantV6 bool, v4Budget, v6Budget int, uniqueIPv4, uniqueIPv6 map[netip.Addr]struct{}, logger *zap.Logger) {
	if file == "" {
		return
	}
	f, err := os.Open(file)
	if err != nil {
		logger.Error("打开列表文件失败", zap.String("type", typ), zap.Error(err))
		return
	}
	defer f.Close()

	err = ip_tester.ParseIPsWithLimitFunc(f, samples, func(ip netip.Addr) bool {
		ip = ip.Unmap()
		if !ip.IsValid() {
			return true
		}
		if ip.Is4() {
			if wantV4 && len(uniqueIPv4) < v4Budget {
				uniqueIPv4[ip] = struct{}{}
			}
		} else if wantV6 && len(uniqueIPv6) < v6Budget {
			uniqueIPv6[ip] = struct{}{}
		}
		doneV4 := !wantV4 || len(uniqueIPv4) >= v4Budget
		doneV6 := !wantV6 || len(uniqueIPv6) >= v6Budget
		return !(doneV4 && doneV6)
	})
	if err != nil {
		logger.Error("解析列表失败", zap.String("type", typ), zap.Error(err))
	}
}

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

	p.logger.Info("开始优选 IP 测速任务 (双栈独立运行模式)",
		zap.String("file_v4", p.args.IPListFile),
		zap.String("file_v6", p.args.IPv6ListFile))

	start := time.Now()

	uniqueIPv4 := make(map[netip.Addr]struct{})
	uniqueIPv6 := make(map[netip.Addr]struct{})
	rng := rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 0))

	hasV4, hasV6 := p.hasFamilySources()
	v4Budget, v6Budget := familyBudgets(hasV4, hasV6, p.args.MaxTotalSamples)
	p.logger.Info("候选地址预算", zap.Int("IPv4", v4Budget), zap.Int("IPv6", v6Budget))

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
				p.logger.Warn("找不到 ip_set 插件", zap.String("tag", tag))
				continue
			}
			if pp, ok := plugin.(data_provider.PrefixProvider); ok {
				tagPrefixes := pp.GetPrefixes()
				p.logger.Info("从 ip_set 加载段", zap.String("tag", tag), zap.Int("数量", len(tagPrefixes)))
				prefixes = append(prefixes, tagPrefixes...)
			} else {
				p.logger.Warn("插件不支持导出 IP 段", zap.String("tag", tag))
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

	p.logger.Info("IP 列表生成完成",
		zap.Int("IPv4待测", len(ipsV4)),
		zap.Int("IPv6待测", len(ipsV6)))

	if len(ipsV4) == 0 && len(ipsV6) == 0 {
		p.logger.Error("没有加载到任何有效的 IP 段，终止测速")
		return false
	}

	p.stateMu.Lock()
	p.lastFullScan = start
	p.stateMu.Unlock()

	opts := p.args.ToTesterOptions(p.logger, p.downloadPortOrDefault())

	var prober ip_tester.Prober
	if p.args.EnableHTTPing {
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
	} else {
		tp := ip_tester.NewTCPProber(p.args.Port, p.args.PingTimes)
		tp.Timeout = probeTimeout(tp.Timeout, opts.MaxLatency)
		prober = tp
	}

	tester := ip_tester.NewTester(opts, prober, ip_tester.DefaultLocationParser)

	var v4Results, v6Results []ip_tester.IPResult

	if len(ipsV4) > 0 {
		p.logger.Info(">>> 开始 IPv4 测速流程 <<<", zap.Int("数量", len(ipsV4)))
		v4Results = tester.Run(ctx, ipsV4)
	}

	if ctx.Err() == nil && len(ipsV6) > 0 {
		p.logger.Info(">>> 开始 IPv6 测速流程 <<<", zap.Int("数量", len(ipsV6)))
		v6Results = tester.Run(ctx, ipsV6)
	}

	if ctx.Err() != nil {
		p.logger.Warn("测速任务被中断")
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
		p.logger.Info("优选 IP 更新完成",
			zap.Duration("总耗时", duration),
			zap.Int("v4优选结果", len(v4Results)),
			zap.Int("v6优选结果", len(v6Results)))

		if len(logV4New) > 0 {
			p.logger.Info("[IPv4] Top5", zap.Strings("列表", logV4New))
		}
		if len(logV6New) > 0 {
			p.logger.Info("[IPv6] Top5", zap.Strings("列表", logV6New))
		}
		if len(logV4Dead) > 0 {
			p.logger.Info("[IPv4] 本次淘汰", zap.Strings("列表", logV4Dead))
		}
		if len(logV6Dead) > 0 {
			p.logger.Info("[IPv6] 本次淘汰", zap.Strings("列表", logV6Dead))
		}
	} else {
		p.logger.Warn("测速完成但未找到符合条件的 IP", zap.Duration("耗时", duration),
			zap.Int("v4输入", len(ipsV4)), zap.Int("v6输入", len(ipsV6)))
	}
	return !bothEmpty
}

func (p *BestIP) loadCache() {
	if p.args.CacheFile == "" {
		return
	}
	b, err := os.ReadFile(p.args.CacheFile)
	if err != nil {
		if !os.IsNotExist(err) {
			p.logger.Error("读取缓存失败", zap.String("file", p.args.CacheFile), zap.Error(err))
		}
		return
	}
	data, err := parseCacheData(b)
	if err != nil {
		p.logger.Error("解析缓存失败", zap.Error(err))
		return
	}

	p.v4State.InitFromCache(data.V4)
	p.v6State.InitFromCache(data.V6)

	p.stateMu.Lock()
	if data.LastScanTime > 0 {
		t := time.Unix(data.LastScanTime, 0)
		p.lastFullScan = t
		p.lastSpeedCheckTime = t
	} else {
		p.lastFullScan = time.Time{}
		p.lastSpeedCheckTime = time.Time{}
	}
	p.stateMu.Unlock()

	p.logger.Info("已加载缓存", zap.Int("v4", len(p.v4State.GetIPs())), zap.Int("v6", len(p.v6State.GetIPs())))
}

func (p *BestIP) saveCache() {
	if p.args.CacheFile == "" {
		return
	}
	var scanTime int64
	p.stateMu.Lock()
	if !p.lastFullScan.IsZero() {
		scanTime = p.lastFullScan.Unix()
	}
	p.stateMu.Unlock()

	data := cacheData{
		LastScanTime: scanTime,
		V4:           ipDetailList(p.v4State.ExportForCache()),
		V6:           ipDetailList(p.v6State.ExportForCache()),
	}

	b, err := json.Marshal(data)
	if err != nil {
		p.logger.Error("序列化缓存失败", zap.Error(err))
		return
	}
	dir := filepath.Dir(p.args.CacheFile)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		p.logger.Error("创建缓存目录失败", zap.String("file", p.args.CacheFile), zap.Error(err))
		return
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(p.args.CacheFile)+".tmp-*")
	if err != nil {
		p.logger.Error("创建缓存临时文件失败", zap.String("file", dir), zap.Error(err))
		return
	}
	tmpFile := f.Name()
	removeTemp := func() { _ = os.Remove(tmpFile) }
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		removeTemp()
		p.logger.Error("写入缓存临时文件失败", zap.String("file", tmpFile), zap.Error(err))
		return
	}
	if err := f.Chmod(0o644); err != nil {
		_ = f.Close()
		removeTemp()
		p.logger.Error("设置缓存临时文件权限失败", zap.String("file", tmpFile), zap.Error(err))
		return
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		removeTemp()
		p.logger.Error("同步缓存临时文件失败", zap.String("file", tmpFile), zap.Error(err))
		return
	}
	if err := f.Close(); err != nil {
		removeTemp()
		p.logger.Error("关闭缓存临时文件失败", zap.String("file", tmpFile), zap.Error(err))
		return
	}
	if err := os.Rename(tmpFile, p.args.CacheFile); err != nil {
		removeTemp()
		p.logger.Error("替换缓存文件失败", zap.String("file", p.args.CacheFile), zap.Error(err))
	}
}
