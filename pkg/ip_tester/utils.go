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
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/IrineSistiana/mosdns/v5/pkg/utils"
)

// 正则表达式 (移植自 CloudflareSpeedTest，适配多种 CDN)
var (
	RegexpLocationIATACode    = regexp.MustCompile(`[A-Z]{3}`)  // 机场三字码
	RegexpLocationCountryCode = regexp.MustCompile(`[A-Z]{2}`)  // 国家二字码
	RegexpLocationGcore       = regexp.MustCompile(`^[a-z]{2}`) // Gcore 城市码
)

// SimpleEWMA 简化的指数加权移动平均实现，用于平滑下载速度计算
// 移植自 CloudflareSpeedTest 的核心算法思想
type SimpleEWMA struct {
	decay float64
	value float64
	init  bool
}

// NewEWMA 创建 EWMA 计算器
// age: 衰减因子相关参数，CFST 默认约为 30
func NewEWMA(age float64) *SimpleEWMA {
	return &SimpleEWMA{
		decay: 2.0 / (age + 1),
	}
}

func (e *SimpleEWMA) Add(n float64) {
	if !e.init {
		e.value = n
		e.init = true
	} else {
		e.value = (n * e.decay) + (e.value * (1 - e.decay))
	}
}

func (e *SimpleEWMA) Value() float64 {
	return e.value
}

// minSpeedSampleInterval 是两次速度取样之间的最小间隔。
// 更短的增量会合并到下一次取样，避免除零或极端放大的速度。
const minSpeedSampleInterval = 10 * time.Millisecond

// speedSampler 按真实经过的时间给 EWMA 取样。
// 与固定时间片计数器相比，读取阻塞后不会补出多个空窗口，也不会用错窗口起点。
type speedSampler struct {
	ewma      *SimpleEWMA
	slice     time.Duration
	next      time.Time
	lastTime  time.Time
	lastBytes int64
}

func newSpeedSampler(start time.Time, slice time.Duration) *speedSampler {
	if slice <= 0 {
		slice = minSpeedSampleInterval
	}
	return &speedSampler{
		ewma:     NewEWMA(30),
		slice:    slice,
		next:     start.Add(slice),
		lastTime: start,
	}
}

// observe 记录 now 时刻的累计读取字节数；只有到达取样窗口时才产生一次取样。
func (s *speedSampler) observe(now time.Time, total int64) {
	if !now.After(s.next) {
		return
	}
	s.sample(now, total)
	for !s.next.After(now) {
		s.next = s.next.Add(s.slice)
	}
}

// finish 对最后一个不完整窗口取样，避免尾部数据丢失。
func (s *speedSampler) finish(now time.Time, total int64) {
	s.sample(now, total)
}

func (s *speedSampler) sample(now time.Time, total int64) {
	elapsed := now.Sub(s.lastTime)
	if elapsed < minSpeedSampleInterval {
		return
	}
	speed := float64(total-s.lastBytes) / elapsed.Seconds()
	if math.IsInf(speed, 0) || math.IsNaN(speed) {
		return
	}
	s.ewma.Add(speed)
	s.lastTime = now
	s.lastBytes = total
}

func (s *speedSampler) value() float64 {
	return s.ewma.Value()
}

// ParseIPs 从 io.Reader 解析 IP (CIDR 展开/随机取样)
func ParseIPs(r io.Reader) ([]netip.Addr, error) {
	return ParseIPsWithLimit(r, 256)
}

func ParseIPsWithLimit(r io.Reader, samplesPerPrefix int) ([]netip.Addr, error) {
	return parseIPsWithLimit(r, samplesPerPrefix, rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 0)))
}

// ParseIPsWithLimitFunc parses the list and calls emit for every generated IP.
// Parsing stops as soon as emit returns false, so the caller can enforce its
// candidate budget without expanding the whole file into memory.
func ParseIPsWithLimitFunc(r io.Reader, samplesPerPrefix int, emit func(netip.Addr) bool) error {
	return parseIPsWithLimitFunc(r, samplesPerPrefix, rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 0)), emit)
}

func parseIPsWithLimit(r io.Reader, samplesPerPrefix int, rng *rand.Rand) ([]netip.Addr, error) {
	var ips []netip.Addr
	err := parseIPsWithLimitFunc(r, samplesPerPrefix, rng, func(ip netip.Addr) bool {
		ips = append(ips, ip)
		return true
	})
	return ips, err
}

func parseIPsWithLimitFunc(r io.Reader, samplesPerPrefix int, rng *rand.Rand, emit func(netip.Addr) bool) error {
	var lines []string
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := scanner.Text()
		// 先移除 # 注释
		line = utils.RemoveComment(line, "#")
		// 再去除空白
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lines = append(lines, line)
	}
	if err := scanner.Err(); err != nil {
		return err
	}

	// Shuffle entries before sampling so large files do not starve prefixes
	// near the end when the caller's total sample budget is reached.
	rng.Shuffle(len(lines), func(i, j int) { lines[i], lines[j] = lines[j], lines[i] })

	unparsed := 0
	for _, line := range lines {
		// 尝试解析为 CIDR
		prefix, err := netip.ParsePrefix(line)
		if err == nil {
			generated := GenerateIPsFromCIDR(rng, prefix, samplesPerPrefix)
			for _, ip := range generated {
				if !emit(ip) {
					return nil
				}
			}
			continue
		}

		// 尝试解析为单 IP
		if addr, err := netip.ParseAddr(line); err == nil {
			if !emit(addr.Unmap()) {
				return nil
			}
		} else {
			unparsed++
		}
	}
	if unparsed > 0 {
		slog.Warn("ip_tester: ignored unparsable lines", "count", unparsed)
	}
	return nil
}

// maxEnumerableAddrs 是"直接枚举 + 洗牌"的地址数量上限。
// 小前缀（如 /24）用它保证能取到前缀内的全部唯一地址；
// 大前缀改用随机采样，避免为了一次取样生成百万级切片。
const maxEnumerableAddrs = 4096

// GenerateIPsFromCIDR 在前缀内均匀取样最多 limit 个地址。
// 传入的 prefix 不必已 mask，函数内部会先 mask。
//
// prefix 可以是 netlist.List.GetPrefixes 返回的内部形式（IPv4 前缀为
// 4-in-6 地址、掩码 +96，见该方法的文档）；返回的地址总是 Unmap 后的普通
// IPv4/IPv6 地址。
func GenerateIPsFromCIDR(rng *rand.Rand, prefix netip.Prefix, limit int) []netip.Addr {
	if limit < 1 {
		limit = 1
	}
	if !prefix.IsValid() {
		return nil
	}

	startIP := prefix.Addr().Unmap()
	bits := prefix.Bits()
	// netlist.List 把 IPv4 前缀存成 IPv4-mapped IPv6（bits+96），这里还原成真实 IPv4 前缀。
	// A 4-in-6 prefix shorter than /96 is not an IPv4 prefix; keep it as
	// IPv6 instead of turning it into 0.0.0.0/0.
	if prefix.Addr().Is6() && startIP.Is4() {
		if bits < 96 {
			return generateIPv6(rng, prefix.Masked(), limit)
		}
		bits -= 96
	}

	if startIP.Is4() {
		return generateIPv4(rng, startIP, bits, limit)
	}
	return generateIPv6(rng, prefix.Masked(), limit)
}

func generateIPv4(rng *rand.Rand, addr netip.Addr, bits, limit int) []netip.Addr {
	if bits < 0 {
		bits = 0
	}
	if bits > 32 {
		bits = 32
	}
	if bits == 32 {
		return []netip.Addr{netip.AddrFrom4(addr.As4())}
	}

	newAddr := func(u uint32) netip.Addr {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], u)
		return netip.AddrFrom4(b)
	}

	hostBits := 32 - bits
	hostMask := ^uint32(0) >> uint(32-hostBits)
	addrBytes := addr.As4()
	base := binary.BigEndian.Uint32(addrBytes[:]) &^ hostMask
	total := uint64(1) << uint(hostBits)
	want := limit
	if uint64(want) > total {
		want = int(total)
	}

	if total <= maxEnumerableAddrs {
		all := make([]netip.Addr, 0, int(total))
		for i := uint64(0); i < total; i++ {
			all = append(all, newAddr(base|uint32(i)))
		}
		rng.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
		return all[:want]
	}

	seen := make(map[uint32]struct{}, want)
	out := make([]netip.Addr, 0, want)
	for attempts := want*4 + 16; len(out) < want && attempts > 0; attempts-- {
		u := base | (rng.Uint32() & hostMask)
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, newAddr(u))
	}
	// 理论上前缀足够大时几乎不会走到这里；顺序补齐保证返回数量确定。
	for u := base; len(out) < want; u++ {
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, newAddr(u))
		if u == base|hostMask {
			break
		}
	}
	return out
}

func generateIPv6(rng *rand.Rand, prefix netip.Prefix, limit int) []netip.Addr {
	bits := prefix.Bits()
	if bits == 128 {
		return []netip.Addr{prefix.Addr()}
	}

	base := prefix.Addr().As16()
	hostBits := 128 - bits

	// hostBits <= 12 时直接枚举全部地址后洗牌，保证小前缀返回全部唯一地址。
	if hostBits <= 12 {
		total := 1 << uint(hostBits)
		want := limit
		if want > total {
			want = total
		}
		all := make([]netip.Addr, 0, total)
		for i := range total {
			b := base
			b[14] |= byte(i >> 8)
			b[15] |= byte(i)
			all = append(all, netip.AddrFrom16(b))
		}
		rng.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
		return all[:want]
	}

	if hostBits < 64 {
		total := uint64(1) << uint(hostBits)
		if uint64(limit) > total {
			limit = int(total)
		}
	}
	seen := make(map[netip.Addr]struct{}, limit)
	out := make([]netip.Addr, 0, limit)
	for attempts := limit*4 + 16; len(out) < limit && attempts > 0; attempts-- {
		b := base
		for i := bits / 8; i < len(b); i++ {
			b[i] = byte(rng.IntN(256))
		}
		if rem := bits % 8; rem != 0 {
			i := bits / 8
			mask := byte(0xff << uint(8-rem))
			b[i] = (base[i] & mask) | byte(rng.IntN(1<<uint(8-rem)))
		}
		a := netip.AddrFrom16(b)
		if _, ok := seen[a]; ok {
			continue
		}
		seen[a] = struct{}{}
		out = append(out, a)
	}
	return out
}

// CheckLocationMatch 检查 Location 是否匹配
func CheckLocationMatch(loc string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	if loc == "" {
		return false
	}
	upperLoc := strings.ToUpper(loc)
	for _, a := range allowed {
		if strings.ToUpper(a) == upperLoc {
			return true
		}
	}
	return false
}

// DefaultLocationParser 移植 CFST 的完整地区解析逻辑
func DefaultLocationParser(header http.Header) string {
	// Cloudflare
	if strings.EqualFold(header.Get("server"), "cloudflare") {
		if v := header.Get("cf-ray"); v != "" {
			return RegexpLocationIATACode.FindString(v)
		}
	}
	// AWS CloudFront
	if v := header.Get("x-amz-cf-pop"); v != "" {
		return RegexpLocationIATACode.FindString(v)
	}
	// Fastly
	if v := header.Get("x-served-by"); v != "" {
		if matches := RegexpLocationIATACode.FindAllString(v, -1); len(matches) > 0 {
			return matches[len(matches)-1]
		}
	}
	// CDN77
	if strings.EqualFold(header.Get("server"), "CDN77-Turbo") {
		if v := header.Get("x-77-pop"); v != "" {
			return RegexpLocationCountryCode.FindString(v)
		}
	}
	// BunnyCDN
	if v := header.Get("server"); len(v) >= len("BunnyCDN-") && strings.EqualFold(v[:len("BunnyCDN-")], "BunnyCDN-") {
		return RegexpLocationCountryCode.FindString(strings.ToUpper(v[len("BunnyCDN-"):]))
	}
	// Gcore
	if v := header.Get("x-id-fe"); v != "" {
		if match := RegexpLocationGcore.FindString(v); match != "" {
			return strings.ToUpper(match)
		}
	}
	// 通用兜底
	if v := header.Get("cf-ray"); v != "" {
		return RegexpLocationIATACode.FindString(v)
	}
	return ""
}

// NewBoundHTTPClient 构造绑定到指定 IP 的基础 HTTP Client
// 融合 MosDNS 的 IP 绑定能力与 CFST 的 Keep-Alive 特性
func NewBoundHTTPClient(ip netip.Addr, port int, timeout time.Duration) *http.Client {
	return NewBoundHTTPClientWithTLS(ip, port, timeout, false)
}

// NewBoundHTTPClientWithTLS is NewBoundHTTPClient with an explicit TLS
// verification switch for self-signed or special probe sources.
func NewBoundHTTPClientWithTLS(ip netip.Addr, port int, timeout time.Duration, insecureSkipVerify bool) *http.Client {
	connectTimeout := timeout
	if connectTimeout <= 0 {
		connectTimeout = time.Second * 2
	}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// 忽略传入的 domain，强制连接到指定 IP
			_, portStr, _ := net.SplitHostPort(addr)
			if port > 0 {
				portStr = fmt.Sprint(port)
			}
			targetAddr := net.JoinHostPort(ip.String(), portStr)

			d := net.Dialer{Timeout: connectTimeout}
			return d.DialContext(ctx, "tcp", targetAddr)
		},
		TLSHandshakeTimeout: connectTimeout,

		// [CFST 核心特性] 开启 Keep-Alive
		// 只有开启这个，才能测出纯粹的 HTTP 传输延迟，而不是每次都加上 TCP 握手时间
		DisableKeepAlives: false,

		// 增大连接池配置，防止并发高时无法复用
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     time.Second * 15,

		// A non-nil TLSClientConfig disables net/http's automatic HTTP/2
		// enablement; keep HTTP/2 available for TLS probes.
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: insecureSkipVerify},
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		// CFST 逻辑：禁止自动重定向，手动处理状态码
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// DownloadSpeedTest 独立的下载测速函数
// 移植 CFST 的 EWMA 算法和切片测速逻辑
func DownloadSpeedTest(ctx context.Context, client *http.Client, url string, duration time.Duration, parser LocationParser) (float64, string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	req.Close = true

	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return 0, "", fmt.Errorf("bad status: %d", resp.StatusCode)
	}

	// 只把收到响应头之后的时间算进下载测速，避免把 TCP/TLS 握手与 TTFB
	// 填进第一个 0 字节样本。
	start := time.Now()
	loc := ""
	if parser != nil {
		loc = parser(resp.Header)
	}

	// 使用 pool 获取 buffer (复用 MosDNS 机制)
	bufPtr := pool.GetBuf(32 * 1024)
	defer pool.ReleaseBuf(bufPtr)
	buffer := *bufPtr

	// 初始化 EWMA 取样器，使用 duration 作为 age 参考 (CFST 默认为 30)
	timeSlice := duration / 100
	if timeSlice < time.Millisecond*100 {
		timeSlice = time.Millisecond * 100
	}
	sampler := newSpeedSampler(start, timeSlice)
	deadline := start.Add(duration)

	var contentRead int64

	for {
		if ctx.Err() != nil {
			return 0, loc, ctx.Err()
		}

		now := time.Now()
		// 1. EWMA 取样（按真实经过时间计算）
		sampler.observe(now, contentRead)

		// 2. 超时检查
		if now.After(deadline) {
			break
		}

		// 3. 读取数据
		n, err := resp.Body.Read(buffer)
		if n > 0 {
			contentRead += int64(n)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return 0, loc, err
		}
	}

	now := time.Now()
	// 对最后一个不完整窗口取样
	sampler.finish(now, contentRead)

	// 计算平均速度作为兜底
	elapsed := now.Sub(start).Seconds()
	if elapsed <= 0 {
		return 0, loc, nil
	}
	avgSpeed := float64(contentRead) / elapsed

	// 优先返回 EWMA 值，如果测速时间太短 EWMA 未收敛，则返回平均值
	ewmaSpeed := sampler.value()
	if ewmaSpeed == 0 || elapsed < 1.0 || math.IsInf(ewmaSpeed, 0) || math.IsNaN(ewmaSpeed) {
		return avgSpeed, loc, nil
	}

	return ewmaSpeed, loc, nil
}
