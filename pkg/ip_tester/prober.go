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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// Prober 抽象探测接口
type Prober interface {
	Probe(ctx context.Context, ip netip.Addr) ProbeResult
}

// TCPProber 实现 TCP 握手探测
type TCPProber struct {
	Port      int
	PingTimes int
	Timeout   time.Duration
}

func NewTCPProber(port, pingTimes int) *TCPProber {
	if pingTimes < 1 {
		pingTimes = 1
	}
	return &TCPProber{
		Port:      port,
		PingTimes: pingTimes,
		Timeout:   time.Second * 1, // 默认值，可由调用方修改
	}
}

func (p *TCPProber) Probe(ctx context.Context, ip netip.Addr) ProbeResult {
	address := net.JoinHostPort(ip.String(), fmt.Sprint(p.Port))
	var total time.Duration
	success := 0
	dialer := net.Dialer{Timeout: p.Timeout}

	for i := 0; i < p.PingTimes; i++ {
		if ctx.Err() != nil {
			break
		}
		start := time.Now()
		conn, err := dialer.DialContext(ctx, "tcp", address)
		if err == nil {
			total += time.Since(start)
			success++
			conn.Close()
		}
	}

	if success == 0 {
		return ProbeResult{LossRate: 1.0}
	}
	return ProbeResult{
		Latency:  total / time.Duration(success),
		LossRate: float32(p.PingTimes-success) / float32(p.PingTimes),
	}
}

// HTTPProber 实现 HTTP HEAD 探测
// 移植自 CloudflareSpeedTest，支持 Keep-Alive 复用和两阶段探测
type HTTPProber struct {
	URL                string
	Port               int
	PingTimes          int
	StatusCode         int
	Parser             LocationParser
	MatchLocation      []string // 地区过滤器，前置到探测阶段以提高效率
	Timeout            time.Duration
	InsecureSkipVerify bool
}

func (p *HTTPProber) validStatus(code int) bool {
	if p.StatusCode == 0 {
		return code == http.StatusOK || code == http.StatusMovedPermanently || code == http.StatusFound
	}
	return code == p.StatusCode
}

func NewHTTPProber(url string, port, pingTimes, code int, parser LocationParser, matchLocation []string) *HTTPProber {
	if pingTimes < 1 {
		pingTimes = 1
	}
	return &HTTPProber{
		URL:           url,
		Port:          port,
		PingTimes:     pingTimes,
		StatusCode:    code,
		Parser:        parser,
		MatchLocation: matchLocation,
		Timeout:       time.Second * 2, // CFST 默认超时
	}
}

func (p *HTTPProber) Probe(ctx context.Context, ip netip.Addr) ProbeResult {
	// 使用启用 Keep-Alive 的 Client
	client := NewBoundHTTPClientWithTLS(ip, p.Port, p.Timeout, p.InsecureSkipVerify)
	defer client.CloseIdleConnections()

	// 统一 Header 设置函数，模拟浏览器行为
	setHeaders := func(req *http.Request) {
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	}

	// ==========================================
	// 阶段一：暖机 & 资格审查 (Warm-up & Check)
	// ==========================================
	req, err := http.NewRequestWithContext(ctx, "HEAD", p.URL, nil)
	if err != nil {
		return ProbeResult{LossRate: 1.0}
	}
	setHeaders(req)

	resp, err := client.Do(req)
	if err != nil {
		return ProbeResult{LossRate: 1.0}
	}
	// 关键：读取并关闭 Body，以便复用连接；限制排空量，避免异常服务端拖慢探测。
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()

	// 1. 检查状态码 (CFST 默认逻辑)
	if !p.validStatus(resp.StatusCode) {
		return ProbeResult{LossRate: 1.0}
	}

	// 2. 解析地区
	loc := ""
	if p.Parser != nil {
		loc = p.Parser(resp.Header)
	}

	// 3. 地区过滤 (CFST 的优化：不匹配地区直接判定为丢包，停止后续探测)
	if len(p.MatchLocation) > 0 {
		if !CheckLocationMatch(loc, p.MatchLocation) {
			return ProbeResult{LossRate: 1.0}
		}
	}

	// ==========================================
	// 阶段二：精准延迟测试 (Precision Measurement)
	// ==========================================
	var total time.Duration
	success := 0

	for i := 0; i < p.PingTimes; i++ {
		if ctx.Err() != nil {
			break
		}

		// 每次必须新建 Request，因为 Context 和 Body 状态不可复用
		pingReq, err := http.NewRequestWithContext(ctx, "HEAD", p.URL, nil)
		if err != nil {
			return ProbeResult{LossRate: 1.0}
		}
		setHeaders(pingReq)

		// CFST 逻辑：最后一次请求主动发送 Connection: close，优雅关闭连接
		if i == p.PingTimes-1 {
			pingReq.Header.Set("Connection", "close")
		}

		start := time.Now()
		r, err := client.Do(pingReq)
		if err == nil {
			io.Copy(io.Discard, io.LimitReader(r.Body, 4096))
			r.Body.Close()
			if p.validStatus(r.StatusCode) {
				total += time.Since(start)
				success++
			}
		}
		// 不需要 Sleep，追求尽快测完，利用 Keep-Alive 连续发送
	}

	if success == 0 {
		return ProbeResult{LossRate: 1.0}
	}

	return ProbeResult{
		Latency:  total / time.Duration(success),
		LossRate: float32(p.PingTimes-success) / float32(p.PingTimes),
		Location: loc,
	}
}
